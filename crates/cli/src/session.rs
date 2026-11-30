//! Transfer sessions without a user interface: reaching the relay and discovery servers, handing
//! out a key or code, finding the sender, and running one transfer. Nothing here prints or reads
//! the terminal. Progress goes out as [`TransferEvent`]s on a channel, and whether to accept an
//! offer is up to the caller's `decide`, so the CLI and a GUI can drive the same code.
//!
//! Receiving is split in two so the caller can vet the sender between the steps: `locate_by_key`
//! or `locate_by_code` learns who the sender is without connecting to it, then [`receive`]
//! connects (pinning that identity) and takes the files.

use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use keyp_core::{receive_files, send_files, CoreError, Offer, ReceiveResult, SendOutcome, Source};
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect, connect_on, Connection, Server};
use keyp_wire::discovery::{
    decode_response, encode_request, record_signing_bytes, unpublish_signing_bytes,
    DiscoveryRequest, DiscoveryResponse, Record, SignedRecord, DISCOVERY_VERSION,
};
use keyp_wire::mailbox::ConnectInfo;
use keyp_wire::relay::Role;
use keyp_wire::ticket::{Ticket, OLD_TICKET_MSG, TICKET_VERSION};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::identity_store::load_or_generate;
use crate::receiver_auth::{self, AUTH_FAILED};
use crate::{contact, mailbox};

/// How long a published record stays valid (seconds); within the discovery server's max TTL.
const RECORD_TTL_SECS: u64 = 600;
const DISCOVERY_LIMIT: usize = 64 * 1024;
/// How long the sender waits for a receiver once the key or code is out.
const RECEIVER_WAIT: Duration = Duration::from_secs(600);
/// How long the sender gives one connection attempt to finish its QUIC handshake.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(5);
/// How many peers may fail the receiver proof before a send gives up.
pub const MAX_REJECTED_PEERS: usize = 5;
/// What a frontend says on [`TransferEvent::RejectedPeer`].
pub const REJECTED_PEER_NOTE: &str =
    "someone tried to connect without the right code or key; still waiting";
/// How long either side waits for the peer's graceful close before tearing down anyway (B10).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
const PATH_POLL: Duration = Duration::from_millis(300);
/// How long a broken transfer waits for the peer's close, to tell a cancel from a failure.
const CLOSE_REASON_WAIT: Duration = Duration::from_millis(500);
/// Close reason sent with [`AUTH_FAILED`]; an older receiver shows it as is.
const AUTH_FAILED_REASON: &[u8] = b"keyp 0.4 or newer is required";
const REJECTED_MSG: &str = "the sender rejected this connection (wrong or outdated key/code)";
const HANDSHAKE_TIMEOUT_MSG: &str =
    "could not reach the sender \u{2014} it may be offline, or the \
     connection was taken by another device; ask for a new key/code";

/// What a running session reports. The final outcome is the function's return value, not an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferEvent {
    /// Direct mode: the sender listens here, under this identity fingerprint.
    Listening {
        addr: SocketAddr,
        fingerprint: String,
    },
    /// By key: the `kp_…` key to hand to the receiver.
    Key(String),
    /// By code: the short code to hand to the receiver.
    Code(String),
    /// The sender is waiting for a receiver.
    WaitingForReceiver,
    /// By code, sending: the receiver proved it knows the code.
    PeerAuthenticated,
    /// Sending by key or code: the connected receiver proved the per-send secret.
    ReceiverAuthenticated,
    /// Sending by key or code: a peer failed the proof and was evicted; still waiting.
    RejectedPeer,
    /// Direct receive: the certificate fingerprint the sender presented (not checked against
    /// anything), or `None` if it presented none.
    PeerFingerprint(Option<String>),
    /// The peer connected. When receiving by key or code, its identity matched the pinned one.
    Connected,
    /// The network path in use; sent when it changes.
    Path { kind: PathKind },
    /// Bytes transferred so far, counting any already held from an earlier attempt.
    Progress(u64),
    /// Sending: the files are delivered; now waiting for the recipient to share its identity.
    Delivered,
    /// Sending: the recipient's proven identity fingerprint, or `None` if it did not share.
    Recipient(Option<[u8; 32]>),
    /// Receiving: we chose to share our identity, but the sender had stopped waiting for it.
    IdentityNotDelivered,
    /// Receiving: our identity proof was delivered to the sender.
    IdentityShared,
}

/// Why a session failed, in categories a frontend can act on.
#[derive(thiserror::Error, Debug)]
pub enum SessionError {
    /// Bad input or configuration, or a destination problem the user has to fix.
    #[error("{0}")]
    Usage(String),
    /// The relay, discovery, or the peer could not be reached, or the connection broke.
    #[error("{0:#}")]
    Network(anyhow::Error),
    /// The key or code is unknown to the server, or expired.
    #[error("key or code not found or expired")]
    NotFound,
    /// The peer abandoned the transfer on purpose.
    #[error("the other side cancelled the transfer")]
    Cancelled,
    /// Sending: [`MAX_REJECTED_PEERS`] devices that connected did not prove the per-send secret,
    /// so nothing was sent and the key or code is spent.
    #[error(
        "another device (or a keyp older than 0.4) tried to receive this and failed \
         authentication; nothing was sent. Run send again for a new key/code."
    )]
    ReceiverNotAuthenticated,
    /// A network-class failure whose message is already user-ready (refused or outdated peer).
    #[error("{0}")]
    Explained(String),
    /// The connection broke after the offer was accepted; what arrived is kept for a resume.
    #[error("{}", connection_lost_message(*sending))]
    ConnectionLost { sending: bool },
    #[error("{0:#}")]
    Other(anyhow::Error),
}

impl From<anyhow::Error> for SessionError {
    fn from(e: anyhow::Error) -> Self {
        SessionError::Other(e)
    }
}

impl From<CoreError> for SessionError {
    fn from(e: CoreError) -> Self {
        match e {
            // A failure once bytes are flowing is, to the user, a network failure.
            CoreError::Io(_) | CoreError::Protocol(_) | CoreError::NotConfirmed(_) => {
                SessionError::Network(anyhow::Error::new(e))
            }
            CoreError::IncompatibleVersion(_) => SessionError::Explained(e.to_string()),
            CoreError::PeerReported(_) => SessionError::Other(anyhow::Error::new(e)),
            CoreError::DestinationExists(_)
            | CoreError::Busy(_)
            | CoreError::UnsafeStaging(_)
            | CoreError::SourceChanged(_)
            | CoreError::Source(_) => SessionError::Usage(e.to_string()),
        }
    }
}

fn connection_lost_message(sending: bool) -> &'static str {
    if sending {
        "the connection to the other side was lost during the transfer. What arrived is kept \u{2014} send the same files again and receive into the same folder to resume."
    } else {
        "the connection to the other side was lost during the transfer. What arrived is kept \u{2014} receive again into the same folder to resume."
    }
}

type Result<T> = std::result::Result<T, SessionError>;

/// Shown when a send source is, or contains, keyp's own configuration folder.
pub const CONFIG_REFUSED_MSG: &str =
    "refusing to send keyp's own configuration folder (it holds your identity key)";

/// Refuse a source whose files lie in keyp's config dir (a directory source is already expanded
/// to its files, so a parent of the config dir is caught too).
fn refuse_protected(source: &Source) -> Result<()> {
    refuse_in(source, &crate::paths::config_dir()?)
}

fn refuse_in(source: &Source, config_dir: &Path) -> Result<()> {
    let config = crate::paths::canonical_or_raw(config_dir);
    if source
        .paths()
        .iter()
        .any(|p| crate::paths::is_protected_in(p, &config))
    {
        return Err(SessionError::Explained(CONFIG_REFUSED_MSG.to_string()));
    }
    Ok(())
}

fn usage(e: anyhow::Error) -> SessionError {
    SessionError::Usage(format!("{e:#}"))
}

fn emit(events: &UnboundedSender<TransferEvent>, event: TransferEvent) {
    // A frontend that stopped listening must not abort the transfer.
    let _ = events.send(event);
}

// ---- sending ----------------------------------------------------------------------------------

/// Publish a fresh key, wait for one receiver, and send `source` to it.
pub async fn send_by_key(
    source: &Source,
    config: &Config,
    events: UnboundedSender<TransferEvent>,
) -> Result<SendOutcome> {
    refuse_protected(source)?;
    let identity = load_or_generate()?;
    let relay_url = config.relay_url().map_err(usage)?;
    let discovery_addr = resolve(&config.discovery_url().map_err(usage)?)
        .await
        .map_err(SessionError::Network)?;
    let relay_addr = resolve(&relay_url).await.map_err(SessionError::Network)?;

    let session_id = new_session_id()?;
    let auth_secret = new_auth_secret()?;
    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A, &auth_secret)
        .await
        .map_err(SessionError::Network)?;
    let server = Server::bind_on(magic.clone(), &identity)?;

    let now = now_unix()?;
    let record = Record {
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        relay_addr: relay_url,
        issued_at: now,
        expires_at: now + RECORD_TTL_SECS,
    };
    let signed = SignedRecord {
        sig: identity.sign(&record_signing_bytes(&record))?,
        signing_key: identity.verifying_key(),
        record,
    };
    match discovery_request(discovery_addr, DiscoveryRequest::Publish { record: signed })
        .await
        .map_err(SessionError::Network)?
    {
        DiscoveryResponse::PublishOk => {}
        other => {
            return Err(SessionError::Other(anyhow::anyhow!(
                "discovery rejected publish: {other:?}"
            )))
        }
    }

    let ticket = Ticket {
        version: TICKET_VERSION,
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        auth_secret: *auth_secret,
        content_hash: None,
    }
    .encode()?;
    // ALWAYS unpublish (single-use) however the transfer ends, so the key can't be resolved
    // again while it points at a finished/closed session (B20); the guard covers a dropped future.
    let mut unpublish = Unpublish {
        discovery_addr,
        request: Some(DiscoveryRequest::Unpublish {
            id_fingerprint: identity.id_fingerprint(),
            session_id,
            sig: identity.sign(&unpublish_signing_bytes(
                &identity.id_fingerprint(),
                &session_id,
            ))?,
        }),
    };
    emit(&events, TransferEvent::Key(ticket));
    emit(&events, TransferEvent::WaitingForReceiver);

    let outcome = serve_one_transfer(&server, magic, &auth_secret, source, &events).await;
    unpublish.now().await;
    outcome
}

/// Withdraws a published key: awaited on the normal path, spawned if the session is dropped.
struct Unpublish {
    discovery_addr: SocketAddr,
    request: Option<DiscoveryRequest>,
}

impl Unpublish {
    async fn now(&mut self) {
        if let Some(request) = self.request.take() {
            let _ = discovery_request(self.discovery_addr, request).await;
        }
    }
}

impl Drop for Unpublish {
    fn drop(&mut self) {
        let (Some(request), Ok(runtime)) =
            (self.request.take(), tokio::runtime::Handle::try_current())
        else {
            return;
        };
        let addr = self.discovery_addr;
        runtime.spawn(async move {
            let _ = discovery_request(addr, request).await;
        });
    }
}

/// Claim a short code, run the PAKE handshake with whoever enters it to hand over the sealed
/// connection info, then send `source`. Nothing is published to discovery.
pub async fn send_by_code(
    source: &Source,
    config: &Config,
    events: UnboundedSender<TransferEvent>,
) -> Result<SendOutcome> {
    refuse_protected(source)?;
    let identity = load_or_generate()?;
    let relay_url = config.relay_url().map_err(usage)?;
    let discovery_addr = resolve(&config.discovery_url().map_err(usage)?)
        .await
        .map_err(SessionError::Network)?;
    let relay_addr = resolve(&relay_url).await.map_err(SessionError::Network)?;

    let session_id = new_session_id()?;
    let auth_secret = new_auth_secret()?;
    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A, &auth_secret)
        .await
        .map_err(SessionError::Network)?;
    let server = Server::bind_on(magic.clone(), &identity)?;

    let handshake = mailbox::sender_claim(discovery_addr)
        .await
        .map_err(SessionError::Network)?;
    emit(&events, TransferEvent::Code(handshake.code.to_string()));
    emit(&events, TransferEvent::WaitingForReceiver);

    // The session_id is revealed only to the peer that proved knowledge of the code (closes B1).
    let info = ConnectInfo {
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        relay_addr: relay_url,
        auth_secret: *auth_secret,
    };
    handshake.finish(&info).await?;
    drop(info);
    emit(&events, TransferEvent::PeerAuthenticated);

    serve_one_transfer(&server, magic, &auth_secret, source, &events).await
}

/// Dev/LAN mode: listen on `listen` and send `source` to the first receiver that connects.
pub async fn send_direct(
    source: &Source,
    listen: SocketAddr,
    events: UnboundedSender<TransferEvent>,
) -> Result<SendOutcome> {
    refuse_protected(source)?;
    let identity = load_or_generate()?;
    let server = Server::bind(listen, &identity)?;
    emit(
        &events,
        TransferEvent::Listening {
            addr: server.local_addr()?,
            fingerprint: identity.fingerprint(),
        },
    );
    emit(&events, TransferEvent::WaitingForReceiver);

    let connection = server.accept().await.map_err(SessionError::Network)?;
    emit(&events, TransferEvent::Connected);
    let (tx, rx) = connection
        .accept_bi()
        .await
        .map_err(SessionError::Network)?;
    let mut streams = Streams::new(&connection, tx, rx);
    let started = AtomicBool::new(false);
    let outcome = send_files(
        &mut streams.tx,
        &mut streams.rx,
        source,
        progress(&events, &started),
    )
    .await;
    streams.armed = false;
    let outcome = peer_cancel(&connection, outcome, &started, true).await;
    await_recipient(&connection, &outcome, &events).await;
    connection.close();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server.wait_idle()).await;
    outcome
}

/// Accept one receiver on `server` and, once it proves `auth_secret`, send `source` over it. A
/// peer that fails the proof gets nothing: it is closed and evicted from the relay and the wait
/// goes on, until the [`MAX_REJECTED_PEERS`]th failure ends the send.
async fn serve_one_transfer(
    server: &Server,
    magic: Arc<MagicSocket>,
    auth_secret: &[u8; 32],
    source: &Source,
    events: &UnboundedSender<TransferEvent>,
) -> Result<SendOutcome> {
    let deadline = tokio::time::Instant::now() + RECEIVER_WAIT;
    let connection = accept_authenticated(server, auth_secret, deadline, || {
        magic.evict_peer();
        emit(events, TransferEvent::RejectedPeer);
    })
    .await?;
    emit(events, TransferEvent::ReceiverAuthenticated);
    emit(events, TransferEvent::Connected);
    let watcher = spawn_path_watcher(magic, events.clone());
    let (tx, rx) = connection
        .accept_bi()
        .await
        .map_err(SessionError::Network)?;
    let mut streams = Streams::new(&connection, tx, rx);
    let started = AtomicBool::new(false);
    let outcome = send_files(
        &mut streams.tx,
        &mut streams.rx,
        source,
        progress(events, &started),
    )
    .await;
    drop(watcher);
    streams.armed = false;
    // Before our own close, which replaces the peer's close reason.
    let outcome = peer_cancel(&connection, outcome, &started, true).await;
    await_recipient(&connection, &outcome, events).await;
    // Close on every outcome: a receiver that refused or failed is waiting for this, so that what
    // it told us is delivered before either side tears down (B10, B27).
    connection.close();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server.wait_idle()).await;
    outcome
}

/// After a delivered transfer, give the recipient the chance to share its identity.
async fn await_recipient(
    connection: &Connection,
    outcome: &Result<SendOutcome>,
    events: &UnboundedSender<TransferEvent>,
) {
    if matches!(outcome, Ok(SendOutcome::Completed)) {
        emit(events, TransferEvent::Delivered);
        let recipient = contact::sender_exchange(connection).await;
        emit(events, TransferEvent::Recipient(recipient));
    }
}

/// A transfer's streams. While `armed`, dropping them (the session future was dropped
/// mid-transfer) cancels the transfer, so the peer sees [`SessionError::Cancelled`] rather than
/// a broken connection.
struct Streams<'a> {
    connection: &'a Connection,
    tx: quinn::SendStream,
    rx: quinn::RecvStream,
    armed: bool,
}

impl<'a> Streams<'a> {
    fn new(connection: &'a Connection, tx: quinn::SendStream, rx: quinn::RecvStream) -> Self {
        Self {
            connection,
            tx,
            rx,
            armed: true,
        }
    }
}

impl Drop for Streams<'_> {
    fn drop(&mut self) {
        if self.armed {
            keyp_transport::cancel_streams(&mut self.tx, &mut self.rx);
            self.connection.cancel();
        }
    }
}

/// A transfer that broke because the peer cancelled it is reported as such. When only the
/// connection close says so, it can arrive a moment after the stream broke, so wait briefly.
/// Any other stream failure once the offer was accepted (`started`) is a lost connection.
async fn peer_cancel<T>(
    connection: &Connection,
    result: std::result::Result<T, CoreError>,
    started: &AtomicBool,
    sending: bool,
) -> Result<T> {
    match &result {
        Err(CoreError::Io(e)) if keyp_transport::is_peer_cancel(e) => {
            return Err(SessionError::Cancelled)
        }
        Err(CoreError::Io(_) | CoreError::Protocol(_)) => {
            let _ = tokio::time::timeout(CLOSE_REASON_WAIT, connection.closed()).await;
            if connection.cancelled_by_peer() {
                return Err(SessionError::Cancelled);
            }
        }
        _ => {}
    }
    result.map_err(|e| classify_error(e, started.load(Ordering::Relaxed), sending))
}

/// Map a failed transfer; `started` means the offer was accepted.
fn classify_error(e: CoreError, started: bool, sending: bool) -> SessionError {
    match e {
        // OS-coded I/O errors are local (disk full, permissions); only stream errors are lost links.
        CoreError::Io(ref io) if started && io.raw_os_error().is_none() => {
            SessionError::ConnectionLost { sending }
        }
        CoreError::Protocol(_) if started => SessionError::ConnectionLost { sending },
        e => e.into(),
    }
}

type Proof<'a> = Pin<Box<dyn Future<Output = (Connection, bool)> + Send + 'a>>;

/// Wait until `deadline` for a receiver that proves `auth_secret`. Connection attempts handshake
/// concurrently, each within [`HANDSHAKE_WAIT`], so one that never completes cannot hold up the
/// next; established connections are checked one at a time. Until an eviction, every attempt
/// comes from the peer holding the relay slot, so a failed proof closes all of them, then
/// `on_rejected` runs (it evicts that peer), until the [`MAX_REJECTED_PEERS`]th failure ends the
/// send.
async fn accept_authenticated(
    server: &Server,
    auth_secret: &[u8; 32],
    deadline: tokio::time::Instant,
    mut on_rejected: impl FnMut(),
) -> Result<Connection> {
    let mut handshakes = JoinSet::new();
    let mut ready: VecDeque<Connection> = VecDeque::new();
    let mut proof: Option<Proof<'_>> = None;
    let mut rejected = 0;
    loop {
        if proof.is_none() {
            if let Some(connection) = ready.pop_front() {
                proof = Some(Box::pin(async move {
                    let proved = receiver_auth::verify(&connection, auth_secret).await;
                    (connection, proved)
                }));
            }
        }
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => {
                return Err(SessionError::Network(anyhow::anyhow!(
                    "no receiver connected in time; run send again"
                )));
            }
            incoming = server.accept_incoming() => {
                let incoming = incoming.map_err(SessionError::Network)?;
                handshakes.spawn(tokio::time::timeout(HANDSHAKE_WAIT, incoming));
            }
            Some(handshake) = handshakes.join_next() => match handshake {
                Ok(Ok(Ok(connection))) => ready.push_back(Connection::from(connection)),
                Ok(Ok(Err(e))) => tracing::debug!(error = %e, "incoming connection failed"),
                Ok(Err(_)) => tracing::debug!("incoming handshake timed out"),
                Err(e) => tracing::debug!(error = %e, "handshake task failed"),
            },
            (connection, proved) = async { proof.as_mut().expect("guarded").await },
                if proof.is_some() =>
            {
                proof = None;
                if proved {
                    return Ok(connection);
                }
                connection.close_with(AUTH_FAILED, AUTH_FAILED_REASON);
                handshakes.abort_all();
                while let Some(handshake) = handshakes.join_next().await {
                    if let Ok(Ok(Ok(other))) = handshake {
                        ready.push_back(Connection::from(other));
                    }
                }
                for other in ready.drain(..) {
                    other.close_with(AUTH_FAILED, AUTH_FAILED_REASON);
                }
                // Flush the closes before the eviction stops the relay forwarding to this peer.
                let _ = tokio::time::timeout(SHUTDOWN_GRACE, server.wait_idle()).await;
                drop(connection);
                rejected += 1;
                if rejected == MAX_REJECTED_PEERS {
                    return Err(SessionError::ReceiverNotAuthenticated);
                }
                on_rejected();
            }
        }
    }
}

// ---- receiving --------------------------------------------------------------------------------

/// Find the sender behind a `kp_…` key. Does not contact the sender.
pub async fn locate_by_key(key: &str, config: &Config) -> Result<ConnectInfo> {
    let ticket = Ticket::decode(key).map_err(|e| {
        // The old-key copy already says what to do; other decode errors need the context.
        if e.to_string() == OLD_TICKET_MSG {
            SessionError::Other(e)
        } else {
            SessionError::Other(e.context("invalid key"))
        }
    })?;
    let discovery_addr = resolve(&config.discovery_url().map_err(usage)?)
        .await
        .map_err(SessionError::Network)?;

    match discovery_request(
        discovery_addr,
        DiscoveryRequest::Resolve {
            id_fingerprint: ticket.id_fingerprint,
            session_id: ticket.session_id,
        },
    )
    .await
    .map_err(SessionError::Network)?
    {
        DiscoveryResponse::Resolved { record } => Ok(ConnectInfo {
            id_fingerprint: ticket.id_fingerprint,
            session_id: ticket.session_id,
            relay_addr: record.record.relay_addr,
            auth_secret: ticket.auth_secret,
        }),
        DiscoveryResponse::NotFound => Err(SessionError::NotFound),
        other => Err(SessionError::Other(anyhow::anyhow!(
            "discovery error: {other:?}"
        ))),
    }
}

/// Run the PAKE handshake for a short code, which authenticates the sender and yields its sealed
/// connection info. Does not contact the sender.
pub async fn locate_by_code(code: &str, config: &Config) -> Result<ConnectInfo> {
    let code = keyp_pake::Code::parse(code).map_err(|_| {
        SessionError::Usage("not a kp_ key or a short code (<number>-word-word)".to_string())
    })?;
    let discovery_addr = resolve(&config.discovery_url().map_err(usage)?)
        .await
        .map_err(SessionError::Network)?;

    mailbox::receiver_handshake(discovery_addr, &code)
        .await
        .map_err(|e| {
            if e.downcast_ref::<mailbox::CodeNotFound>().is_some() {
                SessionError::NotFound
            } else {
                SessionError::Other(e)
            }
        })
}

/// Connect to the sender in `info` through the relay (upgrading to a direct path when possible),
/// pinning its identity, and receive into `out`. `decide` sees the offer and how many of its
/// bytes are already here, and says whether to accept. `on_outcome` sees how the transfer ended
/// as soon as that is known, before the wait for the sender's close. After a completed transfer,
/// `share` is asked (with the sender's fingerprint) whether to prove our identity to the sender;
/// it may block, but must then use `tokio::task::block_in_place`.
pub async fn receive(
    info: &ConnectInfo,
    out: &Path,
    decide: impl FnOnce(&Offer, u64) -> bool,
    share: impl FnOnce(&[u8; 32]) -> bool,
    on_outcome: impl FnOnce(&std::result::Result<ReceiveResult, CoreError>),
    events: UnboundedSender<TransferEvent>,
) -> Result<ReceiveResult> {
    let relay_addr = resolve(&info.relay_addr)
        .await
        .map_err(SessionError::Network)?;
    let magic =
        MagicSocket::connect_via_relay(relay_addr, info.session_id, Role::B, &info.auth_secret)
            .await
            .map_err(SessionError::Network)?;
    let connection = connect_on(magic.clone(), SYNTHETIC_PEER_ADDR, info.id_fingerprint)
        .await
        .map_err(|e| {
            if keyp_transport::is_timeout(&e) {
                SessionError::Explained(HANDSHAKE_TIMEOUT_MSG.to_string())
            } else {
                SessionError::Network(
                    e.context("connecting to the sender (identity mismatch or sender offline)"),
                )
            }
        })?;
    emit(&events, TransferEvent::Connected);

    let watcher = spawn_path_watcher(magic, events.clone());
    receiver_auth::prove(&connection, &info.auth_secret)
        .await
        .map_err(|e| rejected_or(&connection, SessionError::Network(e)))?;
    let (tx, rx) = connection
        .open_bi()
        .await
        .map_err(|e| rejected_or(&connection, SessionError::Network(e)))?;
    let mut streams = Streams::new(&connection, tx, rx);
    let started = AtomicBool::new(false);
    let result = receive_files(
        &mut streams.tx,
        &mut streams.rx,
        out,
        decide,
        progress(&events, &started),
    )
    .await;
    drop(watcher);
    streams.armed = false;
    on_outcome(&result);
    if matches!(result, Ok(ReceiveResult::Completed { .. })) {
        // The identity is loaded (or created) only once the user chose to share it.
        let decide = || {
            if !share(&info.id_fingerprint) {
                return None;
            }
            load_or_generate()
                .map_err(|e| tracing::warn!("not sharing identity: {e:#}"))
                .ok()
        };
        match contact::receiver_exchange(&connection, decide).await {
            contact::Exchange::Undelivered => emit(&events, TransferEvent::IdentityNotDelivered),
            contact::Exchange::Shared => emit(&events, TransferEvent::IdentityShared),
            _ => {}
        }
    }
    await_sender_close(&connection, &mut streams.tx, &result).await;
    peer_cancel(&connection, result, &started, false)
        .await
        .map_err(|e| rejected_or(&connection, e))
}

/// The sender closing with [`AUTH_FAILED`] explains whatever broke the receive.
fn rejected_or(connection: &Connection, error: SessionError) -> SessionError {
    if connection.closed_by_peer_with(AUTH_FAILED) {
        SessionError::Explained(REJECTED_MSG.to_string())
    } else {
        error
    }
}

/// Dev/LAN mode: connect straight to a sender at `addr` and receive into `out`. The sender's
/// identity is not checked; its fingerprint is reported as [`TransferEvent::PeerFingerprint`].
/// Our identity is never shared with an unverified sender.
pub async fn receive_direct(
    addr: SocketAddr,
    out: &Path,
    decide: impl FnOnce(&Offer, u64) -> bool,
    on_outcome: impl FnOnce(&std::result::Result<ReceiveResult, CoreError>),
    events: UnboundedSender<TransferEvent>,
) -> Result<ReceiveResult> {
    let connection = connect(addr).await.map_err(SessionError::Network)?;
    emit(
        &events,
        TransferEvent::PeerFingerprint(connection.peer_fingerprint()),
    );
    let (tx, rx) = connection.open_bi().await.map_err(SessionError::Network)?;
    let mut streams = Streams::new(&connection, tx, rx);
    let started = AtomicBool::new(false);
    let result = receive_files(
        &mut streams.tx,
        &mut streams.rx,
        out,
        decide,
        progress(&events, &started),
    )
    .await;
    streams.armed = false;
    on_outcome(&result);
    if matches!(result, Ok(ReceiveResult::Completed { .. })) {
        contact::receiver_decline(&connection).await;
    }
    await_sender_close(&connection, &mut streams.tx, &result).await;
    peer_cancel(&connection, result, &started, false).await
}

/// When our last message is a verdict (done, refused, mismatch, can't store), wait for the sender
/// to close so that it is delivered before our endpoint goes away (B10, B27). Pointless once the
/// connection itself has failed.
async fn await_sender_close(
    connection: &Connection,
    tx: &mut quinn::SendStream,
    result: &std::result::Result<ReceiveResult, CoreError>,
) {
    if matches!(
        result,
        Err(CoreError::Io(_)
            | CoreError::Protocol(_)
            | CoreError::IncompatibleVersion(_)
            | CoreError::PeerReported(_)
            | CoreError::NotConfirmed(_))
    ) {
        return;
    }
    let _ = tx.finish();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, connection.closed()).await;
}

// ---- shared -----------------------------------------------------------------------------------

/// Core reports progress for the first time right after Accept, so the first call marks the
/// transfer as started.
fn progress<'a>(
    events: &UnboundedSender<TransferEvent>,
    started: &'a AtomicBool,
) -> impl FnMut(u64) + 'a {
    let events = events.clone();
    move |n| {
        started.store(true, Ordering::Relaxed);
        emit(&events, TransferEvent::Progress(n))
    }
}

/// How the peer is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Relay,
    DirectLan,
    DirectInternet,
}

/// Classify the active direct address; `None` means traffic goes through the relay.
/// LAN is IPv4 private, link-local or loopback; everything else (CGNAT, IPv6) is Internet.
pub fn classify(addr: Option<SocketAddr>) -> PathKind {
    match addr.map(|a| a.ip()) {
        None => PathKind::Relay,
        Some(std::net::IpAddr::V4(ip))
            if ip.is_private() || ip.is_link_local() || ip.is_loopback() =>
        {
            PathKind::DirectLan
        }
        Some(_) => PathKind::DirectInternet,
    }
}

/// Stops the path watcher when dropped, including when the session itself is dropped.
struct PathWatcher(tokio::task::JoinHandle<()>);

impl Drop for PathWatcher {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Report the active path whenever it changes, until the returned watcher is dropped.
fn spawn_path_watcher(
    magic: Arc<MagicSocket>,
    events: UnboundedSender<TransferEvent>,
) -> PathWatcher {
    PathWatcher(tokio::spawn(async move {
        let mut last = None;
        loop {
            let kind = classify(magic.active_direct());
            if last != Some(kind) {
                last = Some(kind);
                emit(&events, TransferEvent::Path { kind });
            }
            tokio::time::sleep(PATH_POLL).await;
        }
    }))
}

fn new_session_id() -> Result<[u8; 16]> {
    let mut session_id = [0u8; 16];
    getrandom::getrandom(&mut session_id)
        .map_err(|e| SessionError::Other(anyhow::anyhow!("generating a session id: {e}")))?;
    Ok(session_id)
}

fn new_auth_secret() -> Result<Zeroizing<[u8; 32]>> {
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *secret)
        .map_err(|e| SessionError::Other(anyhow::anyhow!("generating an auth secret: {e}")))?;
    Ok(secret)
}

/// One discovery request/response over a fresh QUIC connection (TOFU — discovery is untrusted).
async fn discovery_request(
    addr: SocketAddr,
    request: DiscoveryRequest,
) -> anyhow::Result<DiscoveryResponse> {
    let connection = connect(addr).await.context("connecting to discovery")?;
    let (mut tx, mut rx) = connection.open_bi().await?;
    tx.write_all(&keyp_wire::frame(
        keyp_wire::TAG_DISCOVERY,
        DISCOVERY_VERSION,
        &encode_request(&request)?,
    ))
    .await?;
    tx.finish()?;
    let bytes = rx.read_to_end(DISCOVERY_LIMIT).await?;
    decode_response(&bytes)
}

fn now_unix() -> anyhow::Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Resolve a `host:port` (optionally prefixed with a `scheme://`) to a socket address.
async fn resolve(url: &str) -> anyhow::Result<SocketAddr> {
    let host_port = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    tokio::net::lookup_host(host_port)
        .await
        .with_context(|| format!("resolving {host_port}"))?
        .next()
        .with_context(|| format!("no address for {host_port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn source_in_config_dir_is_refused_before_any_network_work() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("keyp");
        std::fs::create_dir(&cfg).unwrap();
        std::fs::write(cfg.join("identity.pem"), b"k").unwrap();
        std::fs::write(d.path().join("ok.txt"), b"x").unwrap();

        let bad = keyp_core::prepare(std::slice::from_ref(&cfg))
            .await
            .unwrap();
        let parent = keyp_core::prepare(&[d.path().to_path_buf()]).await.unwrap();
        let ok = keyp_core::prepare(&[d.path().join("ok.txt")])
            .await
            .unwrap();
        for s in [&bad, &parent] {
            assert!(matches!(
                refuse_in(s, &cfg),
                Err(SessionError::Explained(m)) if m == CONFIG_REFUSED_MSG
            ));
        }
        assert!(refuse_in(&ok, &cfg).is_ok());
    }

    fn kind_of(ip: &str) -> PathKind {
        classify(Some(SocketAddr::new(ip.parse().unwrap(), 4000)))
    }

    #[test]
    fn classify_splits_lan_from_internet() {
        assert_eq!(classify(None), PathKind::Relay);
        for ip in [
            "192.168.1.5",
            "10.0.0.2",
            "172.16.0.1",
            "172.31.255.255",
            "169.254.3.4",
            "127.0.0.1",
        ] {
            assert_eq!(kind_of(ip), PathKind::DirectLan, "{ip}");
        }
        for ip in ["172.32.0.1", "100.64.0.1", "8.8.8.8", "2001:db8::1"] {
            assert_eq!(kind_of(ip), PathKind::DirectInternet, "{ip}");
        }
    }

    #[tokio::test]
    async fn resolve_strips_a_scheme_prefix() {
        let a = resolve("127.0.0.1:7824").await.unwrap();
        let b = resolve("quic://127.0.0.1:7824").await.unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port(), 7824);
    }

    #[tokio::test]
    async fn the_sender_stops_waiting_for_a_receiver() {
        let identity = keyp_identity::Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_millis(50);
        let result = accept_authenticated(&server, &[0; 32], deadline, || {}).await;

        match result {
            Err(SessionError::Network(e)) => assert!(e.to_string().contains("no receiver")),
            _ => panic!("expected a network error"),
        }
    }

    #[tokio::test]
    async fn an_old_key_is_reported_standalone() {
        // postcard of a v1 ticket: version varint, fingerprint, session id, no content hash.
        let mut bytes = vec![1u8];
        bytes.extend([3u8; 32]);
        bytes.extend([9u8; 16]);
        bytes.push(0);
        let key = format!(
            "kp_{}",
            data_encoding::BASE32_NOPAD
                .encode(&bytes)
                .to_ascii_lowercase()
        );
        let err = locate_by_key(&key, &Config::default()).await.unwrap_err();
        assert_eq!(err.to_string(), OLD_TICKET_MSG);

        let err = locate_by_key("kp_!!", &Config::default())
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("invalid key: "), "{err}");
    }

    fn io() -> CoreError {
        CoreError::Io(std::io::Error::other("reset"))
    }

    #[test]
    fn late_failure_is_connection_lost() {
        for sending in [true, false] {
            let e = classify_error(io(), true, sending);
            assert!(matches!(e, SessionError::ConnectionLost { sending: s } if s == sending));
        }
        assert!(classify_error(CoreError::Protocol("x".into()), true, false)
            .to_string()
            .contains("receive again"));
        assert!(classify_error(io(), true, true)
            .to_string()
            .contains("send the same files again"));
        // Other classes stay as they were.
        assert!(matches!(
            classify_error(CoreError::PeerReported("x".into()), true, true),
            SessionError::Other(_)
        ));
        assert!(matches!(
            classify_error(CoreError::Busy("x".into()), true, false),
            SessionError::Usage(_)
        ));
    }

    #[test]
    fn local_failures_stay_visible() {
        let disk_full = CoreError::Io(std::io::Error::from_raw_os_error(28));
        assert!(matches!(
            classify_error(disk_full, true, false),
            SessionError::Network(_)
        ));
        let changed = CoreError::SourceChanged("a".into());
        assert!(matches!(
            classify_error(changed, true, true),
            SessionError::Usage(_)
        ));
        let unconfirmed = CoreError::NotConfirmed(std::io::Error::other("x"));
        assert!(matches!(
            classify_error(unconfirmed, true, false),
            SessionError::Network(_)
        ));
    }

    #[test]
    fn early_failure_keeps_old_message() {
        assert!(matches!(
            classify_error(io(), false, true),
            SessionError::Network(_)
        ));
        assert!(matches!(
            classify_error(CoreError::Protocol("x".into()), false, false),
            SessionError::Network(_)
        ));
    }

    #[test]
    fn a_staging_conflict_is_a_usage_error() {
        for e in [
            CoreError::Busy("x".into()),
            CoreError::UnsafeStaging("x".into()),
            CoreError::Source("x".into()),
        ] {
            assert!(matches!(SessionError::from(e), SessionError::Usage(_)));
        }
    }
}
