//! The `keyp` command-line entry point: `keygen`, `send`, `recv`, `doctor`, `trust`, `config`.
//!
//! A terminal frontend over [`keyp_cli::session`]: it prints the session's events, draws the
//! progress bar, asks before accepting an offer, and maps outcomes to exit codes. End-to-end
//! behaviour is covered by the integration tests; building blocks are unit-tested in their crates.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use clap::{Parser, Subcommand};
use keyp_cli::display_safe;
use keyp_cli::identity_store::load_or_generate;
use keyp_cli::session::{self, SessionError, TransferEvent};
use keyp_core::{prepare, staging_dir, CoreError, Offer, ReceiveResult, SendOutcome, Source};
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
            // May quote a peer-supplied name (e.g. a destination that already exists).
            CliError::Usage(m) => format!("usage: {}", display_safe(m)),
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
        } => match (connect, ticket) {
            (Some(addr), _) => recv_direct(addr, &out, yes).await,
            (None, Some(input)) => recv(&input, &out, yes, strict).await,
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

// ---- running a session -------------------------------------------------------------------------

/// Run `session` to completion, handing each of its events to `show` as it arrives.
async fn drive<T>(
    session: impl std::future::Future<Output = std::result::Result<T, SessionError>>,
    mut events: UnboundedReceiver<TransferEvent>,
    mut show: impl FnMut(TransferEvent),
) -> std::result::Result<T, CliError> {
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
    result.map_err(CliError::from)
}

/// The progress bar, created when the bytes start to flow, and the latest path label.
#[derive(Default)]
struct Bar {
    bar: Option<indicatif::ProgressBar>,
    path: Option<&'static str>,
}

impl Bar {
    /// Show transferred/total, speed, ETA, and the path label.
    fn start(&mut self, total: u64) {
        let pb = indicatif::ProgressBar::new(total);
        pb.set_style(
            indicatif::ProgressStyle::with_template(
                "{bar:30} {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
            )
            .expect("valid template")
            .progress_chars("=>-"),
        );
        if let Some(label) = self.path {
            pb.set_message(label);
        }
        self.bar = Some(pb);
    }

    fn set_path(&mut self, direct: bool) {
        let label = if direct {
            "path: direct"
        } else {
            "path: relayed"
        };
        self.path = Some(label);
        if let Some(pb) = &self.bar {
            pb.set_message(label);
        }
    }

    fn set_position(&self, n: u64) {
        if let Some(pb) = &self.bar {
            pb.set_position(n);
        }
    }

    fn finish(&self) {
        if let Some(pb) = &self.bar {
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
            let mut view = Sending::new(total, "waiting for the receiver to connect...");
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
}

impl Sending {
    fn new(total: u64, waiting: &'static str) -> Self {
        Self {
            total,
            waiting,
            bar: Bar::default(),
        }
    }

    fn show(&mut self, event: TransferEvent) {
        match event {
            TransferEvent::Listening { addr, fingerprint } => {
                println!("listening on {addr}");
                println!("your fingerprint: {fingerprint}");
            }
            TransferEvent::Key(key) => println!("key: {key}"),
            TransferEvent::Code(code) => {
                println!("code: {code}");
                println!("on the other machine: keyp recv {code}");
            }
            TransferEvent::WaitingForReceiver => println!("{}", self.waiting),
            TransferEvent::PeerAuthenticated => {
                println!("receiver authenticated; transferring...")
            }
            TransferEvent::Connected => self.bar.start(self.total),
            TransferEvent::Path { direct } => self.bar.set_path(direct),
            TransferEvent::Progress(n) => self.bar.set_position(n),
            TransferEvent::PeerFingerprint(_) => {}
        }
    }

    fn finish(&self, outcome: SendOutcome) -> std::result::Result<(), CliError> {
        match outcome {
            SendOutcome::Completed => {
                self.bar.finish();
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

    let view = Receiving::default();
    let decide = view.decider(out, yes, sender_label, record_fp);
    let (events, rx) = unbounded_channel();
    let session = session::receive(&info, out, decide, view.on_outcome(), events);
    let result = drive(session, rx, |e| view.show(e)).await;
    view.report(result)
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
            TransferEvent::PeerFingerprint(Some(fp)) => println!("sender fingerprint: {fp}"),
            TransferEvent::PeerFingerprint(None) => {
                println!("warning: sender presented no certificate")
            }
            TransferEvent::Path { direct } => self.bar.lock().unwrap().set_path(direct),
            TransferEvent::Progress(n) => self.bar.lock().unwrap().set_position(n),
            TransferEvent::Listening { .. }
            | TransferEvent::Key(_)
            | TransferEvent::Code(_)
            | TransferEvent::WaitingForReceiver
            | TransferEvent::PeerAuthenticated => {}
        }
    }

    /// Print how the receive ended (`None`: it failed), once. Called as soon as the outcome is
    /// known, before the session waits for the sender's close.
    fn announce(&self, outcome: Option<&ReceiveResult>) {
        if self.announced.swap(true, Ordering::SeqCst) {
            return;
        }
        // After a failure, say what is left on disk and how to use it.
        if !matches!(outcome, Some(ReceiveResult::Completed { .. })) {
            let staged = self.staged.lock().unwrap().take();
            if let Some(dir) = staged.filter(|dir| dir.join("data").is_dir()) {
                eprintln!(
                    "partial data kept in {} for a day; run the transfer again with the same --out to resume",
                    display_safe(&dir.display().to_string())
                );
            }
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
        result: std::result::Result<ReceiveResult, CliError>,
    ) -> std::result::Result<(), CliError> {
        self.announce(result.as_ref().ok());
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
        assert_eq!(CliError::from(SessionError::NotFound).code(), 6);
        assert_eq!(CliError::from(SessionError::Cancelled).code(), 3);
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
        let e = failed.report(Err(CliError::Network(anyhow::anyhow!("x"))));
        assert_eq!(e.unwrap_err().code(), 3);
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
