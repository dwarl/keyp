//! The `keyp` command-line entry point: `keygen`, `send`, `recv`, `doctor`, `trust`, `config`.
//!
//! A terminal frontend over [`keyp_cli::session`]: it prints the session's events, draws the
//! progress bar, asks before accepting an offer, and maps outcomes to exit codes. End-to-end
//! behaviour is covered by the integration tests; building blocks are unit-tested in their crates.

use std::io::{IsTerminal, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use clap::{Parser, Subcommand};
use keyp_cli::contact::{self, ShareOverride};
use keyp_cli::display_safe;
use keyp_cli::identity_store::load_or_generate;
use keyp_cli::rate::RateMeter;
use keyp_cli::session::{self, PathKind, SessionError, TransferEvent};
use keyp_core::{
    prepare_with_progress, staging_dir, CoreError, Offer, ReceiveResult, SendOutcome, Source,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

/// How long the receiver has to answer the accept prompt.
const PROMPT_WAIT: std::time::Duration = std::time::Duration::from_secs(600);
/// How many entries of a multi-file offer or result are listed before summarising.
const LISTED: usize = 10;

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
        /// UNAUTHENTICATED dev/LAN mode: listen on this address directly instead of using the relay;
        /// anyone who can reach it receives the files.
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
        /// UNAUTHENTICATED dev/LAN mode: connect to this sender address directly; the sender's
        /// identity is not verified.
        #[arg(long)]
        connect: Option<SocketAddr>,
        #[arg(long, default_value = ".")]
        out: PathBuf,
        #[arg(long)]
        yes: bool,
        /// Refuse senders not already in your trust store (overrides config trust_mode).
        #[arg(long)]
        strict: bool,
        /// After the transfer, show your identity to the sender without asking.
        #[arg(long, conflicts_with_all = ["no_share_identity", "connect"])]
        share_identity: bool,
        /// After the transfer, do not show your identity to the sender.
        #[arg(long)]
        no_share_identity: bool,
    },
    /// Check env + connectivity to the relay and discovery servers.
    Doctor,
    /// Manage the trusted-senders contacts book.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
    /// Show, back up or restore this machine's identity key.
    Identity {
        #[command(subcommand)]
        action: IdentityAction,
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
enum IdentityAction {
    /// Print this machine's fingerprint (generating an identity if missing).
    Show,
    /// Write a copy of the identity key to a new file.
    Export { file: PathBuf },
    /// Replace the identity with an exported key file.
    Import {
        file: PathBuf,
        /// Replace a different existing identity (it is backed up first).
        #[arg(long)]
        force: bool,
    },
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
    Explained(String),      // 3 — network-class failure with user-ready copy (no prefix)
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
            CliError::Network(_) | CliError::Explained(_) => 3,
            CliError::Verification => 4,
            CliError::Declined => 5,
            CliError::NotFound => 6,
        }
    }

    fn report(&self) {
        let msg = match self {
            // May quote a peer-supplied name (e.g. a destination that already exists).
            CliError::Usage(m) => format!("usage: {}", display_safe(m)),
            CliError::Network(e) => format!("network error: {}", display_safe(&format!("{e:#}"))),
            CliError::Explained(m) => display_safe(m),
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

impl From<SessionError> for CliError {
    fn from(e: SessionError) -> Self {
        match e {
            SessionError::Usage(m) => CliError::Usage(m),
            SessionError::Network(e) => CliError::Network(e),
            SessionError::NotFound => CliError::NotFound,
            // Same exit code as the dropped connection a peer's cancel used to look like.
            SessionError::Cancelled => {
                CliError::Network(anyhow::anyhow!("the other side cancelled the transfer"))
            }
            e @ (SessionError::ReceiverNotAuthenticated | SessionError::ConnectionLost { .. }) => {
                CliError::Explained(e.to_string())
            }
            SessionError::Explained(m) => CliError::Explained(m),
            SessionError::Other(e) => CliError::Other(e),
        }
    }
}

impl From<CoreError> for CliError {
    fn from(e: CoreError) -> Self {
        CliError::from(SessionError::from(e))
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
            Ok(source) => send(&source, listen, code).await,
        },
        Command::Recv {
            ticket,
            connect,
            out,
            yes,
            strict,
            share_identity,
            no_share_identity,
        } => match (connect, ticket) {
            (Some(addr), _) => recv_direct(addr, &out, yes).await,
            (None, Some(input)) => {
                let share = share_override(share_identity, no_share_identity);
                recv(&input, &out, yes, strict, share).await
            }
            (None, None) => Err(CliError::Usage(
                "provide a kp_ key, or use --connect <addr> for direct mode".to_string(),
            )),
        },
        Command::Doctor => run_doctor().await,
        Command::Trust { action } => run_trust(action),
        Command::Identity { action } => run_identity(action).map_err(CliError::from),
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
    println!(
        "fingerprint: {}",
        keyp_cli::fingerprint_grouped(&identity.fingerprint())
    );
    Ok(())
}

fn run_identity(action: IdentityAction) -> Result<()> {
    use keyp_cli::identity_store::{export_to, import_from};
    match action {
        IdentityAction::Show => println!(
            "{}",
            keyp_cli::fingerprint_grouped(&load_or_generate()?.fingerprint())
        ),
        IdentityAction::Export { file } => {
            export_to(&file)?;
            println!("exported to {}", file.display());
            eprintln!("warning: this file is your secret key — keep it private");
        }
        IdentityAction::Import { file, force } => {
            let hex =
                |fp: [u8; 32]| keyp_cli::fingerprint_grouped(&data_encoding::HEXLOWER.encode(&fp));
            let r = import_from(&file, force)?;
            let old = r.old.map_or_else(|| "none".to_string(), hex);
            println!("identity: {old} → {}", hex(r.new));
            if let Some(backup) = r.backup {
                println!("previous identity backed up to {}", backup.display());
            }
        }
    }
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
    print_endpoint(
        "relay_url",
        "KEYP_RELAY_URL",
        config.relay_url.as_deref(),
        keyp_cli::config::BUILTIN_RELAY_URL,
    );
    print_endpoint(
        "discovery_url",
        "KEYP_DISCOVERY_URL",
        config.discovery_url.as_deref(),
        keyp_cli::config::BUILTIN_DISCOVERY_URL,
    );
    println!("trust_mode:    {:?}", config.trust_mode);
    println!("share_identity: {:?}", config.share_identity);
    Ok(())
}

/// Print an endpoint line tagging where the effective value came from.
fn print_endpoint(
    field: &str,
    env_name: &str,
    config_value: Option<&str>,
    builtin: Option<&'static str>,
) {
    match std::env::var(env_name).ok().filter(|s| !s.is_empty()) {
        Some(v) => println!("{field}: {} (from env {env_name})", display_safe(&v)),
        None => match (config_value, keyp_cli::config::builtin(builtin)) {
            (Some(v), _) => println!("{field}: {} (from config.toml)", display_safe(v)),
            (None, Some(v)) => println!("{field}: {v} (built-in)"),
            (None, None) => println!("{field}: (unset)"),
        },
    }
}

// ---- running a session -------------------------------------------------------------------------

/// Run `session` to completion, handing each of its events to `show` as it arrives.
async fn drive<T>(
    session: impl std::future::Future<Output = std::result::Result<T, SessionError>>,
    mut events: UnboundedReceiver<TransferEvent>,
    mut show: impl FnMut(TransferEvent),
) -> std::result::Result<T, SessionError> {
    tokio::pin!(session);
    let result = loop {
        tokio::select! {
            result = &mut session => break result,
            Some(event) = events.recv() => show(event),
        }
    };
    while let Ok(event) = events.try_recv() {
        show(event);
    }
    result
}

/// The progress bar, created when the bytes start to flow, and the latest path label.
struct Bar {
    bar: Option<indicatif::ProgressBar>,
    path: Option<&'static str>,
    total: u64,
    meter: RateMeter,
    stats: String,
    stats_at: Option<Instant>,
}

impl Default for Bar {
    fn default() -> Self {
        Self {
            bar: None,
            path: None,
            total: 0,
            meter: RateMeter::new(Duration::from_secs(10), Duration::from_secs(3)),
            stats: String::new(),
            stats_at: None,
        }
    }
}

fn fmt_eta(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m", s / 3600, s % 3600 / 60),
    }
}

impl Bar {
    /// Show transferred/total, a steady average speed and ETA, and the path label.
    fn start(&mut self, total: u64) {
        let pb = indicatif::ProgressBar::new(total);
        pb.set_style(
            indicatif::ProgressStyle::with_template("{bar:30} {bytes}/{total_bytes} {msg}")
                .expect("valid template")
                .progress_chars("=>-"),
        );
        self.total = total;
        self.bar = Some(pb);
        self.refresh_message();
    }

    fn refresh_message(&self) {
        let Some(pb) = &self.bar else { return };
        let mut parts = Vec::new();
        if !self.stats.is_empty() {
            parts.push(self.stats.as_str());
        }
        if let Some(label) = self.path {
            parts.push(label);
        }
        pb.set_message(parts.join(" "));
    }

    fn set_path(&mut self, kind: PathKind) {
        self.path = Some(match kind {
            PathKind::DirectLan => "path: direct · LAN",
            PathKind::DirectInternet => "path: direct · internet",
            PathKind::Relay => "path: relayed",
        });
        self.refresh_message();
    }

    fn set_position(&mut self, n: u64) {
        let now = Instant::now();
        self.meter.update(now, n);
        let due = self
            .stats_at
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(1));
        if due {
            if let Some(rate) = self.meter.rate() {
                self.stats_at = Some(now);
                let eta = self
                    .meter
                    .eta(self.total.saturating_sub(n))
                    .map_or_else(|| "--".to_string(), fmt_eta);
                self.stats = format!("({}/s, ETA {eta})", indicatif::HumanBytes(rate as u64));
                self.refresh_message();
            }
        }
        if let Some(pb) = &self.bar {
            pb.set_position(n);
        }
    }

    /// One line to stderr that does not tear a bar being drawn.
    fn note(&self, line: &str) {
        match self.bar.as_ref().filter(|pb| !pb.is_finished()) {
            Some(pb) => pb.suspend(|| eprintln!("{line}")),
            None => eprintln!("{line}"),
        }
    }

    fn finish(&self) {
        if let Some(pb) = self.bar.as_ref().filter(|pb| !pb.is_finished()) {
            pb.finish_with_message("done");
        }
    }

    fn clear(&self) {
        if let Some(pb) = &self.bar {
            pb.finish_and_clear();
        }
    }
}

// ---- send --------------------------------------------------------------------------------------

/// Collect and hash what is to be sent, reporting anything that will be left out.
async fn prepare_source(paths: &[PathBuf]) -> std::result::Result<Source, CliError> {
    // Refuse before hashing anything; the session re-checks the expanded file list.
    let config_dir = keyp_cli::paths::config_dir()?;
    if paths
        .iter()
        .any(|p| keyp_cli::paths::is_protected_source(p, &config_dir))
    {
        return Err(CliError::Explained(session::CONFIG_REFUSED_MSG.to_string()));
    }
    // The bar draws only on a terminal; output read by a script still gets a line.
    if !std::io::stderr().is_terminal() {
        eprintln!("hashing...");
    }
    let bar = indicatif::ProgressBar::new(0);
    bar.set_style(
        indicatif::ProgressStyle::with_template(
            "hashing {bar:30} {percent:>3}% {bytes}/{total_bytes}",
        )
        .expect("valid template")
        .progress_chars("=>-"),
    );
    let source = prepare_with_progress(paths, |done, total| {
        bar.set_length(total);
        bar.set_position(done);
    })
    .await;
    bar.finish_and_clear();
    let source = source?;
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

/// Send by key (the default), by short code, or directly to whoever connects to `listen`.
async fn send(
    source: &Source,
    listen: Option<SocketAddr>,
    code: bool,
) -> std::result::Result<(), CliError> {
    let (events, rx) = unbounded_channel();
    let total = source.offer().total_size();
    match (listen, code) {
        (Some(addr), _) => {
            let mut view = Sending::new(total, "waiting for the receiver to connect...", false);
            let outcome = drive(session::send_direct(source, addr, events), rx, |e| {
                view.show(e)
            })
            .await?;
            view.finish(outcome)
        }
        (None, true) => {
            let config = load_config()?;
            let mut view = Sending::new(
                total,
                "waiting for the receiver — the code expires in 10 minutes...",
                true,
            );
            let outcome = drive(session::send_by_code(source, &config, events), rx, |e| {
                view.show(e)
            })
            .await?;
            view.finish(outcome)
        }
        (None, false) => {
            let config = load_config()?;
            let mut view = Sending::new(
                total,
                "waiting for the receiver — keep this running until the transfer completes...",
                false,
            );
            let outcome = drive(session::send_by_key(source, &config, events), rx, |e| {
                view.show(e)
            })
            .await?;
            view.finish(outcome)
        }
    }
}

/// How a send shows its session's events.
struct Sending {
    total: u64,
    waiting: &'static str,
    bar: Bar,
    /// A recipient that proved its identity but is not a named contact yet.
    unsaved: Option<[u8; 32]>,
    by_code: bool,
}

impl Sending {
    fn new(total: u64, waiting: &'static str, by_code: bool) -> Self {
        Self {
            total,
            waiting,
            by_code,
            bar: Bar::default(),
            unsaved: None,
        }
    }

    fn show(&mut self, event: TransferEvent) {
        match event {
            TransferEvent::Listening { addr, fingerprint } => {
                println!("listening on {addr}");
                println!(
                    "your fingerprint: {}",
                    keyp_cli::fingerprint_grouped(&fingerprint)
                );
            }
            TransferEvent::Key(key) => println!("key: {key}"),
            TransferEvent::Code(code) => {
                println!("code: {code}");
                println!("on the other machine: keyp recv {code}");
            }
            TransferEvent::WaitingForReceiver => println!("{}", self.waiting),
            TransferEvent::PeerAuthenticated => {
                println!("code accepted; connecting...")
            }
            TransferEvent::ReceiverAuthenticated => println!("receiver authenticated"),
            TransferEvent::RejectedPeer => self.bar.note(session::REJECTED_PEER_NOTE),
            TransferEvent::Connected => self.bar.start(self.total),
            TransferEvent::Path { kind } => self.bar.set_path(kind),
            TransferEvent::Progress(n) => self.bar.set_position(n),
            TransferEvent::PeerFingerprint(_)
            | TransferEvent::IdentityNotDelivered
            | TransferEvent::IdentityShared => {}
            TransferEvent::Delivered => {
                self.bar.finish();
                println!("delivered; waiting up to 60 s for the recipient…");
            }
            TransferEvent::Recipient(None) => println!("recipient did not share their identity"),
            TransferEvent::Recipient(Some(fp)) => match contact_name(&fp) {
                Some(name) => println!("received by {}", display_safe(&name)),
                None => {
                    println!(
                        "recipient shared their identity (fingerprint {}…)",
                        &keyp_cli::trust::hex(&fp)[..16]
                    );
                    self.unsaved = Some(fp);
                }
            },
        }
    }

    fn finish(&self, outcome: SendOutcome) -> std::result::Result<(), CliError> {
        match outcome {
            SendOutcome::Completed => {
                self.bar.finish();
                // Prompted only now, so the session's close was not held up by the prompt.
                if let Some(fp) = self.unsaved {
                    offer_to_save(fp, self.by_code);
                }
                Ok(())
            }
            SendOutcome::Declined => {
                self.bar.clear();
                Err(CliError::Declined)
            }
        }
    }
}

// ---- receive -----------------------------------------------------------------------------------

/// Receive by `kp_…` key or short code: find the sender, vet it against the trust store, then
/// connect and receive.
async fn recv(
    input: &str,
    out: &Path,
    yes: bool,
    strict: bool,
    over: Option<ShareOverride>,
) -> std::result::Result<(), CliError> {
    let config = load_config()?;
    let info = if input.starts_with("kp_") {
        session::locate_by_key(input, &config).await?
    } else {
        let info = session::locate_by_code(input, &config).await?;
        println!("code accepted; sender authenticated");
        info
    };
    let (sender_label, record_fp) = trust_gate(info.id_fingerprint, strict, &config)?;
    let dir = keyp_cli::paths::config_dir().map_err(CliError::Other)?;
    let store = keyp_cli::trust::TrustStore::load(&dir).map_err(CliError::Other)?;
    let sender_named = store.is_named_contact(&info.id_fingerprint);
    let setting = config.share_identity;
    let share = move |fp: &[u8; 32]| {
        contact::should_share(setting, over, &store, fp, || {
            ask_share(std::io::stdin().is_terminal(), || {
                read_line_within(contact::PROMPT_WAIT).unwrap_or_default()
            })
        })
    };

    let view = Receiving {
        sender_name: contact_name(&info.id_fingerprint),
        ..Receiving::default()
    };
    let decide = view.decider(out, yes, sender_label, record_fp);
    let (events, rx) = unbounded_channel();
    let session = session::receive(&info, out, decide, share, view.on_outcome(), events);
    let result = drive(session, rx, |e| view.show(e)).await;
    view.report(result)?;
    if !sender_named {
        println!(
            "to save this sender: keyp trust add <name> {}",
            keyp_cli::trust::hex(&info.id_fingerprint)
        );
    }
    Ok(())
}

/// Dev/LAN mode: receive straight from a sender at `addr`.
async fn recv_direct(addr: SocketAddr, out: &Path, yes: bool) -> std::result::Result<(), CliError> {
    let view = Receiving::default();
    let decide = view.decider(out, yes, "direct connection".to_string(), None);
    let (events, rx) = unbounded_channel();
    let session = session::receive_direct(addr, out, decide, view.on_outcome(), events);
    let result = drive(session, rx, |e| view.show(e)).await;
    view.report(result)
}

/// What a receive shares between its accept prompt and its event display.
#[derive(Default)]
struct Receiving {
    bar: Mutex<Bar>,
    /// Where an accepted offer is staged, for the resume hint after a failure.
    staged: Mutex<Option<PathBuf>>,
    announced: AtomicBool,
    /// The sender's contact name, when it is a saved contact.
    sender_name: Option<String>,
}

impl Receiving {
    /// The accept decision: show the offer, ask unless `yes`, and on accept start the progress
    /// bar and remember a first-seen sender (TOFU).
    fn decider<'a>(
        &'a self,
        out: &'a Path,
        yes: bool,
        sender_label: String,
        record_fp: Option<(PathBuf, [u8; 32])>,
    ) -> impl FnOnce(&Offer, u64) -> bool + 'a {
        move |offer: &Offer, present: u64| {
            let accepted = accept_offer(offer, present, yes, &sender_label);
            if accepted {
                *self.staged.lock().unwrap() = Some(staging_dir(out, offer));
                self.bar.lock().unwrap().start(offer.total_size());
                if let Some((dir, fp)) = &record_fp {
                    if let Err(e) = remember_sender(dir, fp) {
                        eprintln!("warning: could not update trust store: {e:#}");
                    }
                }
            }
            accepted
        }
    }

    fn show(&self, event: TransferEvent) {
        match event {
            TransferEvent::Connected => println!("connected to the sender (identity verified)"),
            TransferEvent::PeerFingerprint(Some(fp)) => {
                println!("sender fingerprint: {}", keyp_cli::fingerprint_grouped(&fp))
            }
            TransferEvent::PeerFingerprint(None) => {
                println!("warning: sender presented no certificate")
            }
            TransferEvent::Path { kind } => self.bar.lock().unwrap().set_path(kind),
            TransferEvent::Progress(n) => self.bar.lock().unwrap().set_position(n),
            TransferEvent::IdentityNotDelivered => {
                println!("the sender is no longer waiting; your identity was not shared")
            }
            TransferEvent::IdentityShared => match &self.sender_name {
                Some(name) => println!("shared your identity with {}", display_safe(name)),
                None => println!("your identity was shared with the sender"),
            },
            TransferEvent::Listening { .. }
            | TransferEvent::Key(_)
            | TransferEvent::Code(_)
            | TransferEvent::WaitingForReceiver
            | TransferEvent::PeerAuthenticated
            | TransferEvent::ReceiverAuthenticated
            | TransferEvent::RejectedPeer
            | TransferEvent::Delivered
            | TransferEvent::Recipient(_) => {}
        }
    }

    /// After a failure, say what is left on disk; `lost`: the error text already gives the
    /// resume advice.
    fn print_partial(&self, lost: bool) {
        let staged = self.staged.lock().unwrap().take();
        if let Some(dir) = staged.filter(|dir| dir.join("data").is_dir()) {
            let dir = display_safe(&dir.display().to_string());
            if lost {
                eprintln!("partial data kept in {dir}");
            } else {
                eprintln!(
                    "partial data kept in {dir} for a day; run the transfer again with the same --out to resume"
                );
            }
        }
    }

    /// Print how the receive ended (`None`: it failed), once. Called as soon as the outcome is
    /// known, before the session waits for the sender's close. A failure's partial-data note is
    /// printed by `report`, which knows the final error.
    fn announce(&self, outcome: Option<&ReceiveResult>) {
        if self.announced.swap(true, Ordering::SeqCst) {
            return;
        }
        if matches!(
            outcome,
            Some(ReceiveResult::Rejected | ReceiveResult::HashMismatch { .. })
        ) {
            self.print_partial(false);
        }
        let Some(outcome) = outcome else { return };
        self.bar.lock().unwrap().finish();
        match outcome {
            ReceiveResult::Rejected => println!("declined."),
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
                println!("received {} [MISMATCH] — discarded", display_safe(name))
            }
        }
    }

    /// Print the outcome if that has not happened yet, and map it to the exit status.
    fn report(
        &self,
        result: std::result::Result<ReceiveResult, SessionError>,
    ) -> std::result::Result<(), CliError> {
        self.announce(result.as_ref().ok());
        if let Err(e) = &result {
            self.print_partial(matches!(e, SessionError::ConnectionLost { .. }));
        }
        match result? {
            ReceiveResult::Rejected => Err(CliError::Declined),
            ReceiveResult::Completed { .. } => Ok(()),
            ReceiveResult::HashMismatch { .. } => Err(CliError::Verification),
        }
    }

    /// The session hook that announces the outcome before the close wait.
    fn on_outcome(&self) -> impl FnOnce(&std::result::Result<ReceiveResult, CoreError>) + '_ {
        |result| self.announce(result.as_ref().ok())
    }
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
    match parse_answer(read_line_within(PROMPT_WAIT)) {
        Answer::Yes => true,
        Answer::No => false,
        Answer::TimedOut => {
            println!("\nno answer in 10 minutes");
            false
        }
    }
}

/// Read one line from stdin, giving up after `wait`.
fn read_line_within(wait: std::time::Duration) -> std::result::Result<String, RecvTimeoutError> {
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
    tokio::task::block_in_place(|| rx.recv_timeout(wait))
}

/// The `recv` share flags as an override of the `share_identity` setting.
fn share_override(share: bool, no_share: bool) -> Option<ShareOverride> {
    match (share, no_share) {
        (true, _) => Some(ShareOverride::Share),
        (_, true) => Some(ShareOverride::Decline),
        _ => None,
    }
}

/// Ask whether to show our identity to the sender. Without a terminal the answer is no.
fn ask_share(is_tty: bool, read_line: impl FnOnce() -> String) -> bool {
    if !is_tty {
        return false;
    }
    print!("Show your identity to the sender so they can save you? [y/N] ");
    let _ = std::io::stdout().flush();
    matches!(
        read_line().trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    )
}

/// Ask for a name to save the recipient under; `None` without a terminal or for an empty answer.
fn ask_name(is_tty: bool, read_line: impl FnOnce() -> String) -> Option<String> {
    if !is_tty {
        return None;
    }
    print!("Save as contact — name (empty to skip): ");
    let _ = std::io::stdout().flush();
    let name = read_line().trim().to_string();
    (!name.is_empty()).then_some(name)
}

/// The recipient's contact name, if it is a named contact.
fn contact_name(fp: &[u8; 32]) -> Option<String> {
    let dir = keyp_cli::paths::config_dir().ok()?;
    let store = keyp_cli::trust::TrustStore::load(&dir).ok()?;
    store.get(fp)?.name.clone()
}

/// The comparison hint shown with the recipient's fingerprint before saving.
fn fingerprint_hint(by_code: bool) -> &'static str {
    if by_code {
        "Ask the recipient to run `keyp identity show` (or open Settings in the app) and compare. The code already proved who received it; this check is optional."
    } else {
        "Ask the recipient to run `keyp identity show` (or open Settings in the app) and compare."
    }
}

/// Ask whether the shown fingerprint matches; only an explicit yes counts. No terminal means no.
fn confirm_fingerprint(is_tty: bool, read_line: impl FnOnce() -> String) -> bool {
    if !is_tty {
        return false;
    }
    print!("Does it match? [y/N] ");
    let _ = std::io::stdout().flush();
    matches!(
        read_line().trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    )
}

/// The save dialogue: the name is only asked once the fingerprint is confirmed.
fn choose_contact_name(
    is_tty: bool,
    confirm: impl FnOnce() -> String,
    name: impl FnOnce() -> String,
) -> Option<String> {
    if !confirm_fingerprint(is_tty, confirm) {
        return None;
    }
    ask_name(is_tty, name)
}

/// Offer to save a recipient that shared its identity; nothing is written without a confirmed
/// fingerprint and a name.
fn offer_to_save(fp: [u8; 32], by_code: bool) {
    let is_tty = std::io::stdin().is_terminal();
    if is_tty {
        println!(
            "Recipient fingerprint: {}",
            keyp_cli::fingerprint_grouped(&keyp_cli::trust::hex(&fp))
        );
        println!("{}", fingerprint_hint(by_code));
    }
    let read = || read_line_within(PROMPT_WAIT).unwrap_or_default();
    let Some(name) = choose_contact_name(is_tty, read, read) else {
        if !is_tty {
            println!(
                "to save this recipient: keyp trust add <name> {}",
                keyp_cli::trust::hex(&fp)
            );
        }
        return;
    };
    let saved = (|| {
        let dir = keyp_cli::paths::config_dir()?;
        let mut store = keyp_cli::trust::TrustStore::load(&dir)?;
        store.add(&name, fp, now_unix()?)?;
        store.save(&dir)
    })();
    match saved {
        Ok(()) => println!("saved {} as a contact", display_safe(&name)),
        Err(e) => eprintln!(
            "warning: could not save the contact: {}",
            display_safe(&format!("{e:#}"))
        ),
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

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn a_staging_conflict_is_a_usage_error() {
        assert_eq!(CliError::from(CoreError::Busy("x".into())).code(), 2);
        assert_eq!(
            CliError::from(CoreError::UnsafeStaging("x".into())).code(),
            2
        );
    }

    #[test]
    fn session_errors_keep_their_exit_codes() {
        assert_eq!(CliError::from(SessionError::Usage("x".into())).code(), 2);
        assert_eq!(
            CliError::from(SessionError::Network(anyhow::anyhow!("x"))).code(),
            3
        );
        assert_eq!(
            CliError::from(SessionError::Explained("x".into())).code(),
            3
        );
        assert_eq!(
            CliError::from(SessionError::ReceiverNotAuthenticated).code(),
            3
        );
        assert_eq!(CliError::from(SessionError::NotFound).code(), 6);
        assert_eq!(CliError::from(SessionError::Cancelled).code(), 3);
        assert_eq!(
            CliError::from(SessionError::ConnectionLost { sending: true }).code(),
            3
        );
        assert_eq!(
            CliError::from(SessionError::Other(anyhow::anyhow!("x"))).code(),
            1
        );
    }

    #[tokio::test]
    async fn drive_delivers_every_event_before_returning() {
        let (events, rx) = unbounded_channel();
        let session = async move {
            for n in 0..100 {
                events.send(TransferEvent::Progress(n)).unwrap();
                tokio::task::yield_now().await;
            }
            Ok::<_, SessionError>(7)
        };
        let mut seen = Vec::new();

        let result = drive(session, rx, |e| seen.push(e)).await;

        assert!(matches!(result, Ok(7)));
        assert_eq!(
            seen,
            (0..100).map(TransferEvent::Progress).collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_early_announced_outcome_keeps_its_exit_code() {
        let outcome = |kind| match kind {
            0 => ReceiveResult::Rejected,
            1 => ReceiveResult::HashMismatch {
                offer: offer(&["a"]),
                name: "a".into(),
            },
            _ => ReceiveResult::Completed {
                offer: offer(&["a"]),
                paths: Vec::new(),
            },
        };
        for (kind, code) in [(0, Some(5)), (1, Some(4)), (2, None)] {
            let view = Receiving::default();
            view.on_outcome()(&Ok(outcome(kind)));
            assert!(view.announced.load(Ordering::SeqCst));
            assert_eq!(view.report(Ok(outcome(kind))).err().map(|e| e.code()), code);
        }

        let failed = Receiving::default();
        failed.on_outcome()(&Err(CoreError::Protocol("x".into())));
        let e = failed.report(Err(SessionError::Network(anyhow::anyhow!("x"))));
        assert_eq!(e.unwrap_err().code(), 3);
    }

    #[test]
    fn ask_without_tty_declines() {
        assert!(!ask_share(false, || panic!("must not read stdin")));
    }

    #[test]
    fn ask_accepts_yes() {
        for yes in ["y", "Y\n", " yes \n", "YES"] {
            assert!(ask_share(true, || yes.to_string()), "{yes:?}");
        }
    }

    #[test]
    fn ask_defaults_to_no() {
        for no in ["", "\n", "n", "yep"] {
            assert!(!ask_share(true, || no.to_string()), "{no:?}");
        }
    }

    #[test]
    fn save_prompt_needs_a_tty_and_a_name() {
        assert_eq!(ask_name(false, || panic!("must not read stdin")), None);
        assert_eq!(ask_name(true, || " \n".to_string()), None);
        assert_eq!(ask_name(true, || " bob \n".to_string()), Some("bob".into()));
    }

    #[test]
    fn confirm_fingerprint_needs_explicit_yes() {
        assert!(!confirm_fingerprint(false, || panic!(
            "must not read stdin"
        )));
        for yes in ["y", "Y", "yes", "YES", " yes \n"] {
            assert!(confirm_fingerprint(true, || yes.to_string()), "{yes:?}");
        }
        for no in ["", "\n", "n", "no", "maybe"] {
            assert!(!confirm_fingerprint(true, || no.to_string()), "{no:?}");
        }
    }

    #[test]
    fn name_is_not_asked_unless_fingerprint_confirmed() {
        let name = || -> String { panic!("must not ask for a name") };
        assert_eq!(choose_contact_name(true, || "n".into(), name), None);
        assert_eq!(choose_contact_name(true, String::new, name), None);
        assert_eq!(choose_contact_name(false, || "y".into(), name), None);
        assert_eq!(
            choose_contact_name(true, || "y".into(), || "bob\n".into()),
            Some("bob".into())
        );
    }

    #[test]
    fn by_code_hint_says_check_is_optional() {
        assert!(fingerprint_hint(true).contains("optional"));
        assert!(!fingerprint_hint(false).contains("optional"));
        assert!(fingerprint_hint(false).contains("keyp identity show"));
    }

    #[test]
    fn share_identity_conflicts_with_connect() {
        let args = [
            "keyp",
            "recv",
            "--connect",
            "127.0.0.1:1",
            "--share-identity",
        ];
        assert!(Cli::try_parse_from(args).is_err());
    }

    #[test]
    fn share_flags_conflict() {
        let both = [
            "keyp",
            "recv",
            "kp_x",
            "--share-identity",
            "--no-share-identity",
        ];
        assert!(Cli::try_parse_from(both).is_err());
        let parse = |flag| match Cli::try_parse_from(["keyp", "recv", "kp_x", flag]) {
            Ok(Cli {
                command:
                    Command::Recv {
                        share_identity,
                        no_share_identity,
                        ..
                    },
            }) => share_override(share_identity, no_share_identity),
            _ => panic!("recv must parse"),
        };
        assert_eq!(parse("--share-identity"), Some(ShareOverride::Share));
        assert_eq!(parse("--no-share-identity"), Some(ShareOverride::Decline));
        assert_eq!(parse("--yes"), None);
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
