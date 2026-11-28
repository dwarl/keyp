//! By-code rendezvous (S5): one mailbox request helper, a per-slot mailbox client, and the
//! PAKE-over-mailbox handshake for both roles. The mailbox is untrusted — it carries only opaque
//! SPAKE2 messages, confirmation tags, and the AEAD-sealed connection info (spec §5–6).

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use keyp_pake::{start, Code, PakeState, Side};
use keyp_transport::connect;
use keyp_wire::mailbox::{
    decode_connect_info, decode_response, encode_connect_info, encode_request, frame_body,
    split_body, ConnectInfo, MailboxRequest, MailboxResponse, Slot, Token, BODY_KIND_CONFIRM,
    BODY_KIND_CONNECT_INFO, BODY_KIND_PAKE, MAILBOX_VERSION,
};

/// Response size cap for one mailbox request (mirrors the server's request cap).
const MAILBOX_LIMIT: usize = 64 * 1024;
/// How often to poll `Fetch` while the wait is young.
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// How long to keep polling at [`POLL_INTERVAL`] before backing off.
const FAST_POLL_PHASE: Duration = Duration::from_secs(30);
/// Ceiling of the backed-off poll interval.
const MAX_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// How long the sender waits for the receiver; just under the server's 600 s cell TTL so we fail
/// with a clear message instead of polling a cell that no longer exists.
const SENDER_DEADLINE: Duration = Duration::from_secs(590);
/// How long the receiver waits for each reply: the sender is already there.
const RECEIVER_DEADLINE: Duration = Duration::from_secs(110);

// The ONLY place the two unrelated enums meet: the sender claims slot A and confirms as pake
// side A; the receiver opens slot B and confirms as side B. Mixing these up makes the PAKE fail
// exactly like a wrong code — never pair `Slot` with `Side` anywhere else.
const SENDER_SLOT: Slot = Slot::A;
const SENDER_SIDE: Side = Side::A;
const RECEIVER_SLOT: Slot = Slot::B;
const RECEIVER_SIDE: Side = Side::B;

/// Marker error: the nameplate does not exist on the server (or expired). The binary maps this
/// to the dedicated "not found" exit code.
#[derive(Debug)]
pub struct CodeNotFound;

impl std::fmt::Display for CodeNotFound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("code not found or expired; ask the sender for a fresh code")
    }
}

impl std::error::Error for CodeNotFound {}

/// The pause before the next `Fetch`: fast while a peer is likely to show up soon, then doubling
/// up to [`MAX_POLL_INTERVAL`]. Each `Fetch` is a new connection (the server answers one request
/// per connection), so a long wait must not keep polling at the fast rate.
fn next_poll_interval(previous: Duration, elapsed: Duration) -> Duration {
    if elapsed < FAST_POLL_PHASE {
        POLL_INTERVAL
    } else {
        (previous * 2).min(MAX_POLL_INTERVAL)
    }
}

/// One mailbox request/response over a fresh QUIC connection (TOFU — the mailbox is untrusted).
async fn mailbox_request(addr: SocketAddr, request: MailboxRequest) -> Result<MailboxResponse> {
    let connection = connect(addr).await.context("connecting to the mailbox")?;
    let (mut tx, mut rx) = connection.open_bi().await?;
    tx.write_all(&keyp_wire::frame(
        keyp_wire::TAG_MAILBOX,
        MAILBOX_VERSION,
        &encode_request(&request)?,
    ))
    .await?;
    tx.finish()?;
    let bytes = rx.read_to_end(MAILBOX_LIMIT).await?;
    decode_response(&bytes)
}

/// This side's view of one rendezvous cell: slot + token + a buffer of fetched-but-unconsumed
/// bodies (one `Fetch` can deliver several).
struct MailboxClient {
    addr: SocketAddr,
    nameplate: u64,
    slot: Slot,
    token: Token,
    pending: Vec<Vec<u8>>,
}

impl MailboxClient {
    async fn add(&self, kind: u8, payload: &[u8]) -> Result<()> {
        match mailbox_request(
            self.addr,
            MailboxRequest::Add {
                nameplate: self.nameplate,
                slot: self.slot,
                token: self.token,
                body: frame_body(kind, payload),
            },
        )
        .await?
        {
            MailboxResponse::Added => Ok(()),
            MailboxResponse::Error { message } => bail!("mailbox error: {message}"),
            other => bail!("mailbox rejected add: {other:?}"),
        }
    }

    /// Take the first buffered body of `kind`, leaving others (including duplicates of already
    /// consumed kinds) in place.
    fn take(&mut self, kind: u8) -> Result<Option<Vec<u8>>> {
        let Some(i) = self
            .pending
            .iter()
            .position(|b| matches!(split_body(b), Ok((k, _)) if k == kind))
        else {
            return Ok(None);
        };
        let body = self.pending.remove(i);
        let (_, payload) = split_body(&body)?;
        Ok(Some(payload.to_vec()))
    }

    /// Wait for the peer's next body of `kind`, polling `Fetch` until the handshake deadline.
    async fn recv(&mut self, kind: u8) -> Result<Vec<u8>> {
        let budget = match self.slot {
            SENDER_SLOT => SENDER_DEADLINE,
            _ => RECEIVER_DEADLINE,
        };
        let started = tokio::time::Instant::now();
        let deadline = started + budget;
        let mut interval = POLL_INTERVAL;
        loop {
            if let Some(payload) = self.take(kind)? {
                return Ok(payload);
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("timed out waiting for the other side (codes expire after 10 minutes)");
            }
            // A transient transport failure must not burn the one-shot cell: retry until the
            // deadline. Protocol-level answers (NotFound / Error) stay fatal.
            match mailbox_request(
                self.addr,
                MailboxRequest::Fetch {
                    nameplate: self.nameplate,
                    slot: self.slot,
                    token: self.token,
                },
            )
            .await
            {
                Ok(MailboxResponse::Messages { bodies }) => self.pending.extend(bodies),
                Ok(MailboxResponse::NotFound) => return Err(anyhow!(CodeNotFound)),
                Ok(MailboxResponse::Error { message }) => bail!("mailbox error: {message}"),
                Ok(other) => bail!("mailbox rejected fetch: {other:?}"),
                Err(_) => {}
            }
            if let Some(payload) = self.take(kind)? {
                return Ok(payload);
            }
            interval = next_poll_interval(interval, started.elapsed());
            // Do not oversleep the deadline, so the timeout error comes on time.
            tokio::time::sleep(
                interval.min(deadline.saturating_duration_since(tokio::time::Instant::now())),
            )
            .await;
        }
    }
}

/// The sender's rendezvous, split in two so the caller can print the code before blocking on
/// the receiver.
pub struct SenderHandshake {
    client: MailboxClient,
    state: PakeState,
    pub code: Code,
}

/// Claim a cell, generate the code, and post our PAKE message. Returns immediately; the caller
/// prints `code` and then awaits [`SenderHandshake::finish`].
pub async fn sender_claim(mailbox_addr: SocketAddr) -> Result<SenderHandshake> {
    let (nameplate, token) = match mailbox_request(mailbox_addr, MailboxRequest::Claim).await? {
        MailboxResponse::Claimed { nameplate, token } => (nameplate, token),
        MailboxResponse::Error { message } => bail!("mailbox error: {message}"),
        other => bail!("mailbox rejected claim: {other:?}"),
    };
    let code = Code::generate(nameplate)?;
    let (state, msg) = start(&code);
    let client = MailboxClient {
        addr: mailbox_addr,
        nameplate,
        slot: SENDER_SLOT,
        token,
        pending: Vec::new(),
    };
    client.add(BODY_KIND_PAKE, &msg).await?;
    Ok(SenderHandshake {
        client,
        state,
        code,
    })
}

impl SenderHandshake {
    /// Complete the PAKE with the receiver, mutually confirm the key, then post `info` sealed
    /// under it. Returns once the connection info is delivered to the mailbox.
    pub async fn finish(mut self, info: &ConnectInfo) -> Result<()> {
        let peer_msg = self.client.recv(BODY_KIND_PAKE).await?;
        let key = self.state.finish(&peer_msg)?;
        self.client
            .add(BODY_KIND_CONFIRM, key.confirmation(SENDER_SIDE).as_bytes())
            .await?;
        let tag = parse_confirmation(&self.client.recv(BODY_KIND_CONFIRM).await?)?;
        if !key.verify_peer_confirmation(RECEIVER_SIDE, &tag) {
            bail!("key confirmation failed — the receiver used a different code");
        }
        // Only after the receiver proved knowledge of the code does the connection info go out.
        let sealed = key.seal(SENDER_SIDE, &encode_connect_info(info)?);
        self.client.add(BODY_KIND_CONNECT_INFO, &sealed).await?;
        Ok(())
    }
}

/// The receiver's whole rendezvous: open the cell, run the PAKE, mutually confirm, then decrypt
/// the sender's connection info.
pub async fn receiver_handshake(mailbox_addr: SocketAddr, code: &Code) -> Result<ConnectInfo> {
    let token = match mailbox_request(
        mailbox_addr,
        MailboxRequest::Open {
            nameplate: code.nameplate,
        },
    )
    .await?
    {
        MailboxResponse::Opened { token } => token,
        MailboxResponse::NotFound => return Err(anyhow!(CodeNotFound)),
        MailboxResponse::Error { message } => bail!("mailbox error: {message}"),
        other => bail!("mailbox rejected open: {other:?}"),
    };
    let (state, msg) = start(code);
    let mut client = MailboxClient {
        addr: mailbox_addr,
        nameplate: code.nameplate,
        slot: RECEIVER_SLOT,
        token,
        pending: Vec::new(),
    };
    client.add(BODY_KIND_PAKE, &msg).await?;
    let peer_msg = client.recv(BODY_KIND_PAKE).await?;
    let key = state.finish(&peer_msg)?;
    client
        .add(
            BODY_KIND_CONFIRM,
            key.confirmation(RECEIVER_SIDE).as_bytes(),
        )
        .await?;
    let tag = parse_confirmation(&client.recv(BODY_KIND_CONFIRM).await?)?;
    if !key.verify_peer_confirmation(SENDER_SIDE, &tag) {
        bail!("wrong code (key confirmation failed) — ask the sender for a fresh code");
    }
    let sealed = client.recv(BODY_KIND_CONNECT_INFO).await?;
    let plain = key.open(SENDER_SIDE, &sealed)?;
    decode_connect_info(&plain).map_err(|_| {
        anyhow!("the other side runs an older keyp; both sides need keyp 0.4 or newer")
    })
}

/// A confirmation tag is exactly the 32 bytes of a blake3 hash.
fn parse_confirmation(payload: &[u8]) -> Result<blake3::Hash> {
    let bytes: [u8; 32] = payload
        .try_into()
        .map_err(|_| anyhow!("malformed confirmation tag"))?;
    Ok(blake3::Hash::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_parses_only_exactly_32_bytes() {
        assert!(parse_confirmation(&[0u8; 32]).is_ok());
        assert!(parse_confirmation(&[0u8; 31]).is_err());
        assert!(parse_confirmation(&[0u8; 33]).is_err());
    }

    #[test]
    fn take_picks_first_of_kind_and_leaves_the_rest() {
        let mut client = MailboxClient {
            addr: "127.0.0.1:1".parse().unwrap(),
            nameplate: 1,
            slot: Slot::A,
            token: [0u8; 16],
            pending: vec![
                frame_body(BODY_KIND_PAKE, &[1]),
                frame_body(BODY_KIND_CONFIRM, &[2]),
                frame_body(BODY_KIND_PAKE, &[3]),
            ],
        };
        assert_eq!(client.take(BODY_KIND_CONFIRM).unwrap(), Some(vec![2]));
        assert_eq!(client.take(BODY_KIND_CONFIRM).unwrap(), None);
        // The two PAKE bodies are untouched and come out in order.
        assert_eq!(client.take(BODY_KIND_PAKE).unwrap(), Some(vec![1]));
        assert_eq!(client.take(BODY_KIND_PAKE).unwrap(), Some(vec![3]));
    }

    #[test]
    fn poll_interval_stays_fast_for_the_first_half_minute() {
        let mut previous = POLL_INTERVAL;
        for secs in [0, 1, 10, 29] {
            previous = next_poll_interval(previous, Duration::from_secs(secs));
            assert_eq!(previous, Duration::from_millis(500), "at {secs} s");
        }
    }

    #[test]
    fn poll_interval_doubles_after_fast_phase_up_to_the_cap() {
        let at = Duration::from_secs(30);
        let mut interval = Duration::from_millis(500);
        let mut seen = Vec::new();
        for _ in 0..6 {
            interval = next_poll_interval(interval, at);
            seen.push(interval.as_millis());
        }
        assert_eq!(seen, [1000, 2000, 4000, 5000, 5000, 5000]);
    }

    #[test]
    fn backoff_bounds_sender_polls_over_the_whole_deadline() {
        // Ignoring round-trip time, count the Fetch connections a sender makes before giving up.
        let mut elapsed = Duration::ZERO;
        let mut interval = POLL_INTERVAL;
        let mut polls = 0;
        while elapsed < SENDER_DEADLINE {
            polls += 1;
            interval = next_poll_interval(interval, elapsed);
            elapsed += interval;
        }
        // Was 1180 with a flat 500 ms interval.
        assert!(polls <= 180, "{polls} polls");
        assert_eq!(MAX_POLL_INTERVAL, Duration::from_secs(5));
    }

    #[test]
    fn role_constants_pair_slot_a_with_side_a() {
        // Pin the one-place mapping: a swap here is the bug this module exists to prevent.
        assert!(matches!((SENDER_SLOT, SENDER_SIDE), (Slot::A, Side::A)));
        assert!(matches!((RECEIVER_SLOT, RECEIVER_SIDE), (Slot::B, Side::B)));
    }
}
