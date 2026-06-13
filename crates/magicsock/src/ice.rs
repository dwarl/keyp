//! ICE engine state and background task for stage S3. The task gathers + exchanges candidates,
//! runs connectivity checks via `CheckEngine`, and switches the data path. Inbound non-QUIC frames
//! arrive over `inbound_rx`, populated by the reader background task in `lib.rs`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use keyp_wire::ice::{Candidate, CandidateKind, CandidateList};
use keyp_wire::relay::RelayFrame;

use crate::checks::{Action, CheckEngine};
use crate::direct::{encode_ping, encode_pong};
use crate::socket::DatagramSocket;

/// A non-QUIC frame the reader task forwards to the ICE task.
#[derive(Debug)]
pub enum InboundSignal {
    /// The relay told us our external address.
    Reflexive(SocketAddr),
    /// The peer's candidate list arrived (opaque `Signal` payload).
    Signal(Vec<u8>),
    /// A direct-path connectivity-check request from `from` (`body` is a postcard `Probe`).
    Ping { from: SocketAddr, body: Vec<u8> },
    /// A direct-path connectivity-check response from `from` (`body` is a postcard `Probe`).
    Pong { from: SocketAddr, body: Vec<u8> },
}

/// Shared ICE state. Read by tests/path logic; written by the ICE task.
#[derive(Debug, Default)]
pub struct IceState {
    pub local: Vec<Candidate>,
    pub remote: Vec<Candidate>,
    pub srflx: Option<SocketAddr>,
}

const ANNOUNCE_INTERVAL: Duration = Duration::from_millis(50);
const ANNOUNCE_RETRIES: u32 = 4;
/// How often the engine is ticked for retransmits / keepalive / timeout.
const TICK_INTERVAL: Duration = Duration::from_millis(100);

fn send_candidate_list(
    socket: &Arc<dyn DatagramSocket>,
    relay_addr: SocketAddr,
    session_id: [u8; 16],
    local: &[Candidate],
) {
    let list = CandidateList {
        session_id,
        candidates: local.to_vec(),
    };
    let Ok(payload) = keyp_wire::ice::encode_candidate_list(&list) else {
        return;
    };
    if let Ok(bytes) = (RelayFrame::Signal {
        session_id,
        payload,
    })
    .encode()
    {
        let _ = socket.try_send_to(&bytes, relay_addr);
    }
}

/// Perform one engine action over the socket / shared path handle.
async fn run_action(
    socket: &Arc<dyn DatagramSocket>,
    active_direct: &Arc<Mutex<Option<SocketAddr>>>,
    action: Action,
) {
    match action {
        Action::SendPing { to, probe } => {
            if let Ok(body) = keyp_wire::ice::encode_probe(&probe) {
                let _ = socket.try_send_to(&encode_ping(&body), to);
            }
        }
        Action::SendPong { to, probe } => {
            if let Ok(body) = keyp_wire::ice::encode_probe(&probe) {
                let _ = socket.try_send_to(&encode_pong(&body), to);
            }
        }
        Action::SetActiveDirect(target) => {
            *active_direct.lock().expect("active_direct mutex poisoned") = target;
        }
    }
}

async fn run_actions(
    socket: &Arc<dyn DatagramSocket>,
    active_direct: &Arc<Mutex<Option<SocketAddr>>>,
    actions: Vec<Action>,
) {
    for action in actions {
        run_action(socket, active_direct, action).await;
    }
}

/// OS-random seed for probe tx_ids; falls back to a clock-derived value rather than panicking.
fn random_txid_seed() -> u64 {
    let mut b = [0u8; 8];
    match getrandom::getrandom(&mut b) {
        Ok(()) => u64::from_le_bytes(b),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15),
    }
}

/// Remote candidate addresses currently known, highest priority first.
fn remote_addrs(state: &Arc<Mutex<IceState>>) -> Vec<SocketAddr> {
    let mut cands = state
        .lock()
        .expect("ice state mutex poisoned")
        .remote
        .clone();
    cands.sort_by_key(|c| std::cmp::Reverse(c.priority));
    cands.into_iter().map(|c| c.addr.into()).collect()
}

/// The ICE background task: gather + announce candidates, then run checks and switch the path.
#[allow(clippy::too_many_arguments)]
pub async fn run_ice(
    socket: Arc<dyn DatagramSocket>,
    relay_addr: SocketAddr,
    session_id: [u8; 16],
    controlling: bool,
    state: Arc<Mutex<IceState>>,
    active_direct: Arc<Mutex<Option<SocketAddr>>>,
    mut inbound_rx: mpsc::Receiver<InboundSignal>,
) {
    {
        let host = socket.host_candidates();
        state.lock().expect("ice state mutex poisoned").local = host;
    }
    for _ in 0..ANNOUNCE_RETRIES {
        let local = state
            .lock()
            .expect("ice state mutex poisoned")
            .local
            .clone();
        send_candidate_list(&socket, relay_addr, session_id, &local);
        tokio::time::sleep(ANNOUNCE_INTERVAL).await;
    }

    let mut engine = CheckEngine::new(controlling, Instant::now(), random_txid_seed());
    let mut tick = tokio::time::interval(TICK_INTERVAL);

    loop {
        tokio::select! {
            maybe = inbound_rx.recv() => {
                let Some(signal) = maybe else { break };
                let now = Instant::now();
                match signal {
                    InboundSignal::Reflexive(addr) => {
                        let resend = {
                            let mut s = state.lock().expect("ice state mutex poisoned");
                            if s.srflx == Some(addr) {
                                false
                            } else {
                                s.srflx = Some(addr);
                                s.local.retain(|c| c.kind != CandidateKind::ServerReflexive);
                                s.local
                                    .push(Candidate::new(CandidateKind::ServerReflexive, addr.into()));
                                true
                            }
                        };
                        if resend {
                            let local = state.lock().expect("ice state mutex poisoned").local.clone();
                            send_candidate_list(&socket, relay_addr, session_id, &local);
                        }
                    }
                    InboundSignal::Signal(payload) => {
                        if let Ok(list) = keyp_wire::ice::decode_candidate_list(&payload) {
                            let was_empty = {
                                let mut s = state.lock().expect("ice state mutex poisoned");
                                let was_empty = s.remote.is_empty();
                                s.remote = list.candidates;
                                was_empty
                            };
                            if was_empty {
                                let local =
                                    state.lock().expect("ice state mutex poisoned").local.clone();
                                send_candidate_list(&socket, relay_addr, session_id, &local);
                            }
                            let actions = engine.set_remote_candidates(&remote_addrs(&state), now);
                            run_actions(&socket, &active_direct, actions).await;
                        }
                    }
                    InboundSignal::Ping { from, body } => {
                        if let Ok(probe) = keyp_wire::ice::decode_probe(&body) {
                            let actions = engine.on_ping(from, probe, now);
                            run_actions(&socket, &active_direct, actions).await;
                        }
                    }
                    InboundSignal::Pong { from, body } => {
                        if let Ok(probe) = keyp_wire::ice::decode_probe(&body) {
                            let actions = engine.on_pong(from, probe, now);
                            run_actions(&socket, &active_direct, actions).await;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                let actions = engine.on_tick(Instant::now());
                run_actions(&socket, &active_direct, actions).await;
            }
        }
    }
}
