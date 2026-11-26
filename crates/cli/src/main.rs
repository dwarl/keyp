//! The `keyp` command-line entry point: `keygen`, `send`, `recv`.
//!
//! Glue: loads the local identity, then either transfers directly by address (S1 dev path) or
//! connects by key through the relay + discovery servers (S2). End-to-end behaviour is covered by
//! the integration test; building blocks are unit-tested in their own crates.

use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keyp_cli::identity_store::load_or_generate;
use keyp_cli::mailbox;
use keyp_core::{
    prepare, receive_files, send_files, staging_dir, CoreError, Offer, ReceiveResult, SendOutcome,
    Source,
};
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect, connect_on, Connection, Server};
use keyp_wire::discovery::{
    decode_response, encode_request, record_signing_bytes, unpublish_signing_bytes,
    DiscoveryRequest, DiscoveryResponse, Record, SignedRecord, DISCOVERY_VERSION,
};
use keyp_wire::mailbox::ConnectInfo;
use keyp_wire::relay::Role;
use keyp_wire::ticket::{Ticket, TICKET_VERSION};

/// How long a published record stays valid (seconds); within the discovery server's max TTL.
const RECORD_TTL_SECS: u64 = 600;
const DISCOVERY_LIMIT: usize = 64 * 1024;
/// How long `send` waits for a receiver once the key or code is out.
const RECEIVER_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
/// How long the receiver has to answer the accept prompt.
const PROMPT_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
/// How many entries of a multi-file offer or result are listed before summarising.
const LISTED: usize = 10;
/// How long the receiver waits for the sender's graceful close before tearing down anyway (B10).
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Parser)]
#[command(name = "keyp", about = "Secure 1:1 P2P file transfer by key", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate (and store) this machine's identity, then print its fingerprint.
    Keygen,
    /// Send files or folders. By key through the relay by default, or directly with `--listen`.
    Send {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Dev/LAN mode: listen on this address directly instead of using the relay.
        #[arg(long)]
        listen: Option<SocketAddr>,
        /// Hand out a short speakable code instead of a kp_ key (PAKE-secured).
        #[arg(long, conflicts_with = "listen")]
        code: bool,
    },
    /// Receive a file. By key (`kp_…`) by default, or directly with `--connect`.
    Recv {
        /// The kp_… key or the short code from the sender.
        #[arg(conflicts_with = "connect")]
        ticket: Option<String>,
        /// Dev/LAN mode: connect to this sender address directly.
        #[arg(long)]
        connect: Option<SocketAddr>,
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long)]
        yes: bool,
        /// Refuse senders not already in your trust store (overrides config trust_mode).
        #[arg(long)]
        strict: bool,
    },
    /// Check env + connectivity to the relay and discovery servers.
    Doctor,
    /// Manage the trusted-senders contacts book.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
    /// Show effective configuration and its sources.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
}

#[derive(clap::Subcommand)]
enum TrustAction {
    /// List trusted contacts.
    List,
    /// Add or name a contact: `keyp trust add <name> <fingerprint>`.
    Add { name: String, fingerprint: String },
    /// Remove a contact by name or fingerprint.
    Remove { key: String },
}

#[derive(clap::Subcommand)]
enum ConfigAction {
    /// Show effective config (endpoints + sources + trust mode + path).
    Show,
}

/// A CLI failure with a category that maps to a process exit code.
enum CliError {
    Usage(String),          // 2 — bad invocation / missing configuration
    Network(anyhow::Error), // 3 — relay/discovery/peer unreachable
    Verification,           // 4 — received bytes failed the BLAKE3 check
    Declined,               // 5 — receiver declined the transfer
    NotFound,               // 6 — key not found or expired
    Other(anyhow::Error),   // 1 — anything else
}

impl CliError {
    fn code(&self) -> u8 {
        match self {
            CliError::Other(_) => 1,
            CliError::Usage(_) => 2,
            CliError::Network(_) => 3,
            CliError::Verification => 4,
            CliError::Declined => 5,
            CliError::NotFound => 6,
        }
    }

    fn report(&self) {
        let msg = match self {
            CliError::Usage(m) => format!("usage: {m}"),
            CliError::Network(e) => format!("network error: {}", display_safe(&format!("{e:#}"))),
            CliError::Verification => {
                "integrity check failed: the received file did not match its hash".to_string()
            }
            CliError::Declined => "the receiver declined the transfer".to_string(),
            CliError::NotFound => "key not found or expired; ask the sender to re-send".to_string(),
            CliError::Other(e) => format!("error: {}", display_safe(&format!("{e:#}"))),
        };
        eprintln!("{msg}");
    }
}

impl From<anyhow::Error> for CliError {
    fn from(e: anyhow::Error) -> Self {
        CliError::Other(e)
    }
}

impl From<CoreError> for CliError {
    fn from(e: CoreError) -> Self {
        match e {
            // A failure once bytes are flowing is, to a calling script, a network failure.
            CoreError::Io(_) | CoreError::Protocol(_) | CoreError::IncompatibleVersion(_) => {
                CliError::Network(anyhow::Error::new(e))
            }
            CoreError::PeerReported(_) => CliError::Other(anyhow::Error::new(e)),
            CoreError::DestinationExists(_)
            | CoreError::Busy(_)
            | CoreError::UnsafeStaging(_)
            | CoreError::Source(_) => CliError::Usage(display_safe(&e.to_string())),
        }
    }
}

#[tokio::main]
async fn main() {
    keyp_observability::init(keyp_observability::Profile::Client);
    let result = match Cli::parse().command {
        Command::Keygen => keygen().map_err(CliError::from),
        Command::Send {
            paths,
            listen,
            code,
        } => match prepare_source(&paths).await {
            Err(e) => Err(e),
            Ok(source) => match (listen, code) {
                (Some(addr), _) => send_direct(source, addr).await,
                (None, true) => send_by_code(source).await,
                (None, false) => send_by_key(source).await,
            },
        },
        Command::Recv {
            ticket,
            connect,
            out,
            yes,
            strict,
        } => match (connect, ticket) {
            (Some(addr), _) => recv_direct(addr, out, yes).await,
            (None, Some(input)) => {
                if input.starts_with("kp_") {
                    recv_by_key(input, out, yes, strict).await
                } else {
                    recv_by_code(input, out, yes, strict).await
                }
            }
            (None, None) => Err(CliError::Usage(
                "provide a kp_ key, or use --connect <addr> for direct mode".to_string(),
            )),
        },
        Command::Doctor => run_doctor().await,
        Command::Trust { action } => run_trust(action),
        Command::Config { action } => run_config(action),
    };
    if let Err(e) = result {
        e.report();
        std::process::exit(e.code() as i32);
    }
}

fn keygen() -> Result<()> {
    let identity = load_or_generate()?;
    println!("identity ready");
    println!("fingerprint: {}", identity.fingerprint());
    Ok(())
}

async fn run_doctor() -> std::result::Result<(), CliError> {
    let report = keyp_cli::doctor::run().await;
    report.print();
    if report.failed() {
        // Map "something is unreachable/misconfigured" onto the existing network exit code.
        Err(CliError::Network(anyhow::anyhow!(
            "doctor reported failures"
        )))
    } else {
        Ok(())
    }
}

// ---- trust + config subcommands ----------------------------------------------------------------

fn run_trust(action: TrustAction) -> std::result::Result<(), CliError> {
    let dir = keyp_cli::paths::config_dir().map_err(CliError::Other)?;
    let mut store = keyp_cli::trust::TrustStore::load(&dir).map_err(CliError::Other)?;
    match action {
        TrustAction::List => {
            if store.list().is_empty() {
                println!("no trusted contacts yet");
            }
            for c in store.list() {
                let name = c.name.as_deref().unwrap_or("(unnamed)");
                println!(
                    "{}  {}  first_seen={}",
                    keyp_cli::trust::hex(&c.fingerprint),
                    display_safe(name),
                    c.first_seen
                );
            }
        }
        TrustAction::Add { name, fingerprint } => {
            let fp = keyp_cli::trust::parse_fingerprint(&fingerprint)
                .map_err(|e| CliError::Usage(e.to_string()))?;
            store
                .add(&name, fp, now_unix().map_err(CliError::Other)?)
                .map_err(|e| CliError::Usage(e.to_string()))?;
            store.save(&dir).map_err(CliError::Other)?;
            println!(
                "added {} -> {}",
                display_safe(&name),
                keyp_cli::trust::hex(&fp)
            );
        }
        TrustAction::Remove { key } => {
            let removed = store
                .remove(&key)
                .map_err(|e| CliError::Usage(e.to_string()))?;
            store.save(&dir).map_err(CliError::Other)?;
            println!("{}", if removed { "removed" } else { "not found" });
        }
    }
    Ok(())
}

fn run_config(action: ConfigAction) -> std::result::Result<(), CliError> {
    let ConfigAction::Show = action;
    let dir = keyp_cli::paths::config_dir().map_err(CliError::Other)?;
    let path = dir.join("config.toml");
    let config = keyp_cli::config::Config::load(&dir).map_err(CliError::Other)?;
    println!(
        "config file: {} ({})",
        path.display(),
        if path.exists() { "exists" } else { "absent" }
    );
    print_endpoint("relay_url", "KEYP_RELAY_URL", config.relay_url.as_deref());
    print_endpoint(
        "discovery_url",
        "KEYP_DISCOVERY_URL",
        config.discovery_url.as_deref(),
    );
    println!("trust_mode:    {:?}", config.trust_mode);
    Ok(())
}

/// Print an endpoint line tagging where the effective value came from.
fn print_endpoint(field: &str, env_name: &str, config_value: Option<&str>) {
    match std::env::var(env_name).ok().filter(|s| !s.is_empty()) {
        Some(v) => println!("{field}: {} (from env {env_name})", display_safe(&v)),
        None => match config_value {
            Some(v) => println!("{field}: {} (from config.toml)", display_safe(v)),
            None => println!("{field}: (unset)"),
        },
    }
}

// ---- progress bar helpers ----------------------------------------------------------------------

/// A handle shared between the transfer task and the path watcher: the active progress bar.
type BarSlot = Arc<StdMutex<Option<indicatif::ProgressBar>>>;

/// Create a byte-level progress bar showing transferred/total, speed, ETA, and a trailing message.
fn progress_bar(total: u64) -> indicatif::ProgressBar {
    let pb = indicatif::ProgressBar::new(total);
    pb.set_style(
        indicatif::ProgressStyle::with_template(
            "{bar:30} {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
        )
        .expect("valid template")
        .progress_chars("=>-"),
    );
    pb
}

// ---- by key (S2) -------------------------------------------------------------------------------

/// Collect and hash what is to be sent, reporting anything that will be left out.
async fn prepare_source(paths: &[PathBuf]) -> std::result::Result<Source, CliError> {
    println!("hashing...");
    let source = prepare(paths).await?;
    for path in source.skipped() {
        eprintln!(
            "warning: skipping {} (not a regular file or directory)",
            display_safe(&path.display().to_string())
        );
    }
    let offer = source.offer();
    println!(
        "ready to send {} file(s), {} bytes",
        offer.files.len(),
        offer.total_size()
    );
    Ok(source)
}

/// Poll the active transport path every 300 ms and update the progress bar's trailing message.
/// Runs until aborted by the caller.
fn spawn_path_watcher(magic: Arc<MagicSocket>, bar: BarSlot) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let label = if magic.active_direct().is_some() {
                "path: direct"
            } else {
                "path: relayed"
            };
            if let Some(pb) = bar.lock().unwrap().as_ref() {
                pb.set_message(label);
            }
        }
    })
}

async fn send_by_key(source: Source) -> std::result::Result<(), CliError> {
    let identity = load_or_generate()?;
    let config = load_config()?;
    let relay_url = config
        .relay_url()
        .map_err(|e| CliError::Usage(e.to_string()))?;
    let discovery_addr = resolve(
        &config
            .discovery_url()
            .map_err(|e| CliError::Usage(e.to_string()))?,
    )
    .await
    .map_err(CliError::Network)?;
    let relay_addr = resolve(&relay_url).await.map_err(CliError::Network)?;

    let mut session_id = [0u8; 16];
    getrandom::getrandom(&mut session_id)
        .map_err(|e| anyhow::anyhow!("generating a session id: {e}"))?;

    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A)
        .await
        .map_err(CliError::Network)?;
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
        .map_err(CliError::Network)?
    {
        DiscoveryResponse::PublishOk => {}
        other => {
            return Err(CliError::Other(anyhow::anyhow!(
                "discovery rejected publish: {other:?}"
            )))
        }
    }

    let ticket = Ticket {
        version: TICKET_VERSION,
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        content_hash: None,
    }
    .encode()?;
    println!("key: {ticket}");
    println!("waiting for the receiver — keep this running until the transfer completes...");

    // Run the transfer, then ALWAYS unpublish (single-use) regardless of how it ended, so the
    // key can't be resolved again while it points at a finished/closed session (B20).
    let outcome = serve_one_transfer(&server, magic.clone(), &source).await;

    let sig = identity.sign(&unpublish_signing_bytes(
        &identity.id_fingerprint(),
        &session_id,
    ))?;
    let _ = discovery_request(
        discovery_addr,
        DiscoveryRequest::Unpublish {
            id_fingerprint: identity.id_fingerprint(),
            session_id,
            sig,
        },
    )
    .await;

    outcome
}

/// Accept one connection on `server` and send `path` over it with a progress bar + path watcher.
async fn serve_one_transfer(
    server: &Server,
    magic: Arc<MagicSocket>,
    source: &Source,
) -> std::result::Result<(), CliError> {
    let connection = accept_receiver(server, RECEIVER_WAIT).await?;

    let total = source.offer().total_size();
    let bar: BarSlot = Arc::new(StdMutex::new(Some(progress_bar(total))));
    // ProgressBar is Arc-backed; this clone is a second handle to the same bar (one for the
    // watcher slot, one for the send closure).
    let pb = bar.lock().unwrap().clone().unwrap();
    let watcher = spawn_path_watcher(magic, bar.clone());
    let (mut tx, mut rx) = connection.accept_bi().await.map_err(CliError::Network)?;
    let outcome = send_files(&mut tx, &mut rx, source, |n| pb.set_position(n)).await;
    watcher.abort();
    // Close on every outcome: a receiver that refused or failed is waiting for this, so that what
    // it told us is delivered before either side tears down (B10, B27).
    connection.close();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server.wait_idle()).await;
    finish_send(outcome?, &pb)
}

/// Wait up to `wait` for the receiver to connect.
async fn accept_receiver(
    server: &Server,
    wait: std::time::Duration,
) -> std::result::Result<Connection, CliError> {
    tokio::time::timeout(wait, server.accept())
        .await
        .map_err(|_| {
            CliError::Network(anyhow::anyhow!(
                "no receiver connected in time; run send again"
            ))
        })?
        .map_err(CliError::Network)
}

fn finish_send(
    outcome: SendOutcome,
    pb: &indicatif::ProgressBar,
) -> std::result::Result<(), CliError> {
    match outcome {
        SendOutcome::Completed => {
            pb.finish_with_message("done");
            Ok(())
        }
        SendOutcome::Declined => {
            pb.finish_and_clear();
            Err(CliError::Declined)
        }
    }
}

/// Send by short code (S5): claim a mailbox slot, hand out the speakable code, run the PAKE
/// handshake to deliver the sealed connection info, then serve the transfer like by-key mode.
/// Nothing is published to discovery — the receiver gets everything via the mailbox.
async fn send_by_code(source: Source) -> std::result::Result<(), CliError> {
    let identity = load_or_generate()?;
    let config = load_config()?;
    let relay_url = config
        .relay_url()
        .map_err(|e| CliError::Usage(e.to_string()))?;
    let discovery_addr = resolve(
        &config
            .discovery_url()
            .map_err(|e| CliError::Usage(e.to_string()))?,
    )
    .await
    .map_err(CliError::Network)?;
    let relay_addr = resolve(&relay_url).await.map_err(CliError::Network)?;

    let mut session_id = [0u8; 16];
    getrandom::getrandom(&mut session_id)
        .map_err(|e| anyhow::anyhow!("generating a session id: {e}"))?;

    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A)
        .await
        .map_err(CliError::Network)?;
    let server = Server::bind_on(magic.clone(), &identity)?;

    let handshake = mailbox::sender_claim(discovery_addr)
        .await
        .map_err(CliError::Network)?;
    println!("code: {}", handshake.code);
    println!("on the other machine: keyp recv {}", handshake.code);
    println!("waiting for the receiver — the code expires in 10 minutes...");

    // PAKE + key confirmation + sealed connection info. The session_id is revealed only to the
    // peer that proved knowledge of the code (closes B1).
    let info = ConnectInfo {
        id_fingerprint: identity.id_fingerprint(),
        session_id,
        relay_addr: relay_url,
    };
    handshake.finish(&info).await.map_err(CliError::Other)?;
    println!("receiver authenticated; transferring...");

    serve_one_transfer(&server, magic, &source).await
}

async fn recv_by_key(
    ticket_str: String,
    out: PathBuf,
    yes: bool,
    strict: bool,
) -> std::result::Result<(), CliError> {
    let ticket = Ticket::decode(&ticket_str)
        .context("invalid key")
        .map_err(CliError::Other)?;
    let config = load_config()?;
    let discovery_addr = resolve(
        &config
            .discovery_url()
            .map_err(|e| CliError::Usage(e.to_string()))?,
    )
    .await
    .map_err(CliError::Network)?;

    let signed = match discovery_request(
        discovery_addr,
        DiscoveryRequest::Resolve {
            id_fingerprint: ticket.id_fingerprint,
            session_id: ticket.session_id,
        },
    )
    .await
    .map_err(CliError::Network)?
    {
        DiscoveryResponse::Resolved { record } => record,
        DiscoveryResponse::NotFound => return Err(CliError::NotFound),
        other => {
            return Err(CliError::Other(anyhow::anyhow!(
                "discovery error: {other:?}"
            )))
        }
    };

    let (sender_label, record_fp) = trust_gate(ticket.id_fingerprint, strict, &config)?;
    relay_receive(
        &signed.record.relay_addr,
        ticket.session_id,
        ticket.id_fingerprint,
        out,
        yes,
        sender_label,
        record_fp,
    )
    .await
}

/// Receive by short code (S5): run the PAKE handshake against the mailbox to authenticate the
/// sender and decrypt the connection info, then reuse the relay connect + receive path.
async fn recv_by_code(
    code_str: String,
    out: PathBuf,
    yes: bool,
    strict: bool,
) -> std::result::Result<(), CliError> {
    let code = keyp_pake::Code::parse(&code_str).map_err(|_| {
        CliError::Usage("not a kp_ key or a short code (<number>-word-word)".to_string())
    })?;
    let config = load_config()?;
    let discovery_addr = resolve(
        &config
            .discovery_url()
            .map_err(|e| CliError::Usage(e.to_string()))?,
    )
    .await
    .map_err(CliError::Network)?;

    let info = match mailbox::receiver_handshake(discovery_addr, &code).await {
        Ok(info) => info,
        Err(e) if e.downcast_ref::<mailbox::CodeNotFound>().is_some() => {
            return Err(CliError::NotFound)
        }
        Err(e) => return Err(CliError::Other(e)),
    };
    println!("code accepted; sender authenticated");

    let (sender_label, record_fp) = trust_gate(info.id_fingerprint, strict, &config)?;
    relay_receive(
        &info.relay_addr,
        info.session_id,
        info.id_fingerprint,
        out,
        yes,
        sender_label,
        record_fp,
    )
    .await
}

/// Connect to the sender via the relay (with the S3 direct upgrade) pinning `id_fingerprint`,
/// then receive one file into `out`.
async fn relay_receive(
    relay_addr_url: &str,
    session_id: [u8; 16],
    id_fingerprint: [u8; 32],
    out: PathBuf,
    yes: bool,
    sender_label: String,
    record_fp: Option<(PathBuf, [u8; 32])>,
) -> std::result::Result<(), CliError> {
    let relay_addr = resolve(relay_addr_url).await.map_err(CliError::Network)?;
    let magic = MagicSocket::connect_via_relay(relay_addr, session_id, Role::B)
        .await
        .map_err(CliError::Network)?;
    let connection = connect_on(magic.clone(), SYNTHETIC_PEER_ADDR, id_fingerprint)
        .await
        .context("connecting to the sender (identity mismatch or sender offline)")
        .map_err(CliError::Network)?;
    println!("connected to the sender (identity verified)");

    let bar: BarSlot = Arc::new(StdMutex::new(None));
    let watcher = spawn_path_watcher(magic.clone(), bar.clone());
    let (mut tx, mut rx) = connection.open_bi().await.map_err(CliError::Network)?;
    let result =
        receive_and_report(&mut tx, &mut rx, &out, yes, bar, sender_label, record_fp).await;
    watcher.abort();
    await_sender_close(&connection, &mut tx, &result).await;
    result
}

/// One discovery request/response over a fresh QUIC connection (TOFU — discovery is untrusted).
async fn discovery_request(
    addr: SocketAddr,
    request: DiscoveryRequest,
) -> Result<DiscoveryResponse> {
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

// ---- direct (S1 dev/LAN) -----------------------------------------------------------------------

async fn send_direct(source: Source, listen: SocketAddr) -> std::result::Result<(), CliError> {
    let identity = load_or_generate()?;
    let server = Server::bind(listen, &identity)?;
    println!("listening on {}", server.local_addr()?);
    println!("your fingerprint: {}", identity.fingerprint());
    println!("waiting for the receiver to connect...");

    let pb = progress_bar(source.offer().total_size());
    let connection = server.accept().await.map_err(CliError::Network)?;
    let (mut tx, mut rx) = connection.accept_bi().await.map_err(CliError::Network)?;
    let outcome = send_files(&mut tx, &mut rx, &source, |n| pb.set_position(n)).await;
    connection.close();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server.wait_idle()).await;
    finish_send(outcome?, &pb)
}

async fn recv_direct(
    addr: SocketAddr,
    out: PathBuf,
    yes: bool,
) -> std::result::Result<(), CliError> {
    let connection = connect(addr).await.map_err(CliError::Network)?;
    match connection.peer_fingerprint() {
        Some(fp) => println!("sender fingerprint: {fp}"),
        None => println!("warning: sender presented no certificate"),
    }
    let (mut tx, mut rx) = connection.open_bi().await.map_err(CliError::Network)?;
    let result = receive_and_report(
        &mut tx,
        &mut rx,
        &out,
        yes,
        Arc::new(StdMutex::new(None)),
        "direct connection".to_string(),
        None,
    )
    .await;
    await_sender_close(&connection, &mut tx, &result).await;
    result
}

// ---- shared ------------------------------------------------------------------------------------

/// When our last message is a verdict (done, refused, mismatch), wait for the sender to close so
/// that it is delivered before our endpoint goes away (B10, B27).
async fn await_sender_close(
    connection: &Connection,
    tx: &mut quinn::SendStream,
    result: &std::result::Result<(), CliError>,
) {
    if matches!(result, Err(CliError::Network(_) | CliError::Other(_))) {
        return;
    }
    let _ = tx.finish();
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, connection.closed()).await;
}

/// Receive a file, showing a progress bar after the offer is accepted.
///
/// The bar is lazily inserted into `bar` inside `decide` so the path watcher can update its
/// message as soon as the bar exists, without a separate synchronisation mechanism.
async fn receive_and_report(
    tx: &mut quinn::SendStream,
    rx: &mut quinn::RecvStream,
    out: &std::path::Path,
    yes: bool,
    bar: BarSlot,
    sender_label: String,
    record_fp: Option<(PathBuf, [u8; 32])>,
) -> std::result::Result<(), CliError> {
    let bar_d = bar.clone();
    let mut staged = None;
    let decide = |offer: &Offer, present: u64| {
        let accepted = accept_offer(offer, present, yes, &sender_label);
        if accepted {
            staged = Some(staging_dir(out, offer));
            *bar_d.lock().unwrap() = Some(progress_bar(offer.total_size()));
            if let Some((dir, fp)) = &record_fp {
                if let Err(e) = remember_sender(dir, fp) {
                    eprintln!("warning: could not update trust store: {e:#}");
                }
            }
        }
        accepted
    };
    let bar_p = bar.clone();
    let on_progress = move |n: u64| {
        if let Some(pb) = bar_p.lock().unwrap().as_ref() {
            pb.set_position(n);
        }
    };

    let result = receive_files(tx, rx, out, decide, on_progress).await;
    // After a failure, say what is left on disk and how to use it.
    if !matches!(result, Ok(ReceiveResult::Completed { .. })) {
        if let Some(dir) = staged.filter(|dir| dir.join("data").is_dir()) {
            eprintln!(
                "partial data kept in {} for a day; run the transfer again with the same --out to resume",
                display_safe(&dir.display().to_string())
            );
        }
    }
    let result = result?;
    if let Some(pb) = bar.lock().unwrap().as_ref() {
        pb.finish_with_message("done");
    }
    match result {
        ReceiveResult::Rejected => {
            println!("declined.");
            return Err(CliError::Declined);
        }
        ReceiveResult::Completed { offer, paths } => {
            match offer.files.as_slice() {
                [file] => println!(
                    "received {} ({} bytes) [verified]",
                    display_safe(&file.name),
                    file.size
                ),
                files => println!(
                    "received {} files ({} bytes) [verified]",
                    files.len(),
                    offer.total_size()
                ),
            }
            for path in paths.iter().take(LISTED) {
                println!("saved to {}", display_safe(&path.display().to_string()));
            }
            if paths.len() > LISTED {
                println!("... and {} more", paths.len() - LISTED);
            }
        }
        ReceiveResult::HashMismatch { name, .. } => {
            println!("received {} [MISMATCH] — discarded", display_safe(&name));
            return Err(CliError::Verification);
        }
    }
    Ok(())
}

/// Strip control characters from a peer-controlled string before printing it, so a crafted
/// filename or error message cannot inject ANSI escapes into the user's terminal (CP-11).
fn display_safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// The lines shown to the receiver before accepting; peer-controlled names are sanitised.
fn describe_offer(offer: &Offer) -> Vec<String> {
    if let ([file], true) = (offer.files.as_slice(), offer.dirs.is_empty()) {
        if !file.name.contains('/') {
            return vec![format!(
                "incoming file: {} ({} bytes)",
                display_safe(&file.name),
                file.size
            )];
        }
    }
    let top = offer.top_level();
    let mut names: Vec<String> = top.iter().take(LISTED).map(|n| display_safe(n)).collect();
    if top.len() > LISTED {
        names.push("...".to_string());
    }
    let mut lines = vec![format!(
        "incoming: {} files, {} bytes: {}",
        offer.files.len(),
        offer.total_size(),
        names.join(", ")
    )];
    for file in offer.files.iter().take(LISTED) {
        lines.push(format!(
            "  {} ({} bytes)",
            display_safe(&file.name),
            file.size
        ));
    }
    if offer.files.len() > LISTED {
        lines.push(format!("  ... and {} more", offer.files.len() - LISTED));
    }
    lines
}

fn accept_offer(offer: &Offer, present: u64, yes: bool, sender_label: &str) -> bool {
    for line in describe_offer(offer) {
        println!("{line}");
    }
    println!("{}", display_safe(sender_label));
    if present > 0 {
        println!(
            "resuming: {present} of {} bytes already here",
            offer.total_size()
        );
    }
    if yes {
        return true;
    }
    print!("accept? [y/N] ");
    let _ = std::io::stdout().flush();
    let (tx, rx) = std::sync::mpsc::channel();
    // A plain thread: a blocked stdin read cannot be cancelled, only abandoned.
    std::thread::spawn(move || {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            line.clear();
        }
        let _ = tx.send(line);
    });
    // `block_in_place` keeps the connection driven by other workers while we wait.
    match tokio::task::block_in_place(|| parse_answer(rx.recv_timeout(PROMPT_WAIT))) {
        Answer::Yes => true,
        Answer::No => false,
        Answer::TimedOut => {
            println!("\nno answer in 10 minutes");
            false
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    TimedOut,
}

fn parse_answer(line: std::result::Result<String, RecvTimeoutError>) -> Answer {
    match line {
        Ok(line) if matches!(line.trim(), "y" | "Y" | "yes") => Answer::Yes,
        Err(RecvTimeoutError::Timeout) => Answer::TimedOut,
        _ => Answer::No,
    }
}

/// Load config from the standard dir, mapping IO/parse errors to a usage error.
fn load_config() -> std::result::Result<keyp_cli::config::Config, CliError> {
    let dir = keyp_cli::paths::config_dir().map_err(CliError::Other)?;
    keyp_cli::config::Config::load(&dir).map_err(|e| CliError::Usage(format!("{e:#}")))
}

/// Evaluate the trust gate for a sender fingerprint. Returns the prompt label and, when this is a
/// new sender under TOFU, the (dir, fingerprint) to record on accept. Strict + unknown → Declined.
#[allow(clippy::type_complexity)]
fn trust_gate(
    fp: [u8; 32],
    strict: bool,
    config: &keyp_cli::config::Config,
) -> std::result::Result<(String, Option<(PathBuf, [u8; 32])>), CliError> {
    let dir = keyp_cli::paths::config_dir().map_err(CliError::Other)?;
    let store = keyp_cli::trust::TrustStore::load(&dir).map_err(CliError::Other)?;
    let mode = if strict {
        keyp_cli::config::TrustMode::Strict
    } else {
        config.trust_mode
    };
    match keyp_cli::trust::gate(&store, &fp, mode) {
        keyp_cli::trust::Gate::Refuse { reason } => {
            println!("{reason}");
            Err(CliError::Declined)
        }
        keyp_cli::trust::Gate::Proceed { label, record } => {
            Ok((label, if record { Some((dir, fp)) } else { None }))
        }
    }
}

/// Record a first-seen sender in the trust store (TOFU). Best-effort: a write failure must NOT fail
/// a verified transfer.
fn remember_sender(dir: &std::path::Path, fp: &[u8; 32]) -> anyhow::Result<()> {
    let mut store = keyp_cli::trust::TrustStore::load(dir)?;
    if store.record_tofu(*fp, now_unix()?) {
        store.save(dir)?;
    }
    Ok(())
}

fn now_unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Resolve a `host:port` (optionally prefixed with a `scheme://`) to a socket address.
async fn resolve(url: &str) -> Result<SocketAddr> {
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
    async fn resolve_strips_a_scheme_prefix() {
        let a = resolve("127.0.0.1:7824").await.unwrap();
        let b = resolve("quic://127.0.0.1:7824").await.unwrap();
        assert_eq!(a, b);
        assert_eq!(a.port(), 7824);
    }

    fn offer(names: &[&str]) -> Offer {
        Offer {
            files: names
                .iter()
                .map(|name| keyp_wire::FileEntry {
                    name: name.to_string(),
                    size: 2,
                    hash: [0; 32],
                })
                .collect(),
            dirs: Vec::new(),
        }
    }

    #[test]
    fn send_takes_several_paths_and_needs_at_least_one() {
        let cli = Cli::try_parse_from(["keyp", "send", "a", "b", "--code"]).unwrap();
        assert!(matches!(cli.command, Command::Send { paths, code: true, .. } if paths.len() == 2));
        assert!(Cli::try_parse_from(["keyp", "send"]).is_err());
    }

    #[test]
    fn a_single_file_is_described_on_one_line() {
        assert_eq!(
            describe_offer(&offer(&["a.txt"])),
            ["incoming file: a.txt (2 bytes)"]
        );
    }

    #[test]
    fn a_folder_is_described_with_totals_and_a_capped_listing() {
        let names: Vec<String> = (0..14).map(|i| format!("pics/{i:02}.jpg")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();

        let lines = describe_offer(&offer(&names));

        assert_eq!(lines[0], "incoming: 14 files, 28 bytes: pics");
        assert_eq!(lines[1], "  pics/00.jpg (2 bytes)");
        assert_eq!(lines.len(), 12);
        assert_eq!(lines[11], "  ... and 4 more");
    }

    #[test]
    fn an_unusable_source_is_a_usage_error() {
        assert_eq!(CliError::from(CoreError::Source("x".into())).code(), 2);
    }

    #[test]
    fn only_an_explicit_yes_accepts_and_silence_times_out() {
        for yes in ["y\n", "Y", " yes \n"] {
            assert_eq!(parse_answer(Ok(yes.to_string())), Answer::Yes);
        }
        for no in ["", "\n", "n", "yep"] {
            assert_eq!(parse_answer(Ok(no.to_string())), Answer::No);
        }
        assert_eq!(
            parse_answer(Err(RecvTimeoutError::Timeout)),
            Answer::TimedOut
        );
        assert_eq!(
            parse_answer(Err(RecvTimeoutError::Disconnected)),
            Answer::No
        );
    }

    #[tokio::test]
    async fn the_sender_stops_waiting_for_a_receiver() {
        let identity = keyp_identity::Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();

        let result = accept_receiver(&server, std::time::Duration::from_millis(50)).await;

        match result {
            Err(CliError::Network(e)) => assert!(e.to_string().contains("no receiver")),
            _ => panic!("expected a network error"),
        }
    }

    #[test]
    fn a_staging_conflict_is_a_usage_error() {
        assert_eq!(CliError::from(CoreError::Busy("x".into())).code(), 2);
        assert_eq!(
            CliError::from(CoreError::UnsafeStaging("x".into())).code(),
            2
        );
    }

    #[test]
    fn exit_codes_match_categories() {
        assert_eq!(CliError::Usage("x".into()).code(), 2);
        assert_eq!(CliError::Network(anyhow::anyhow!("x")).code(), 3);
        assert_eq!(CliError::Verification.code(), 4);
        assert_eq!(CliError::Declined.code(), 5);
        assert_eq!(CliError::NotFound.code(), 6);
        assert_eq!(CliError::Other(anyhow::anyhow!("x")).code(), 1);
    }
}
