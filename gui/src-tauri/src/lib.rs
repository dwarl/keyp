//! keyp desktop app: a Tauri shell over [`keyp_cli::session`].
//!
//! The window sends by short code and receives by code or `kp_` key. Each transfer reports to the
//! page over a [`Channel`]; an incoming offer waits for the page's [`answer`]. Identity, config
//! and trust store are the same files the `keyp` CLI uses.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keyp_cli::config::{Config, ShareIdentity, TrustMode};
use keyp_cli::contact;
use keyp_cli::display_safe;
use keyp_cli::session::{self, SessionError, TransferEvent};
use keyp_cli::trust::{self, Gate, TrustStore};
use keyp_core::{prepare_with_progress, staging_dir, CoreError, Offer, ReceiveResult, SendOutcome};
use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::State;
use tokio::sync::{mpsc, oneshot};

/// How long an incoming offer waits for the user, matching the CLI prompt.
const PROMPT_WAIT: Duration = Duration::from_secs(600);
/// Progress is forwarded to the page at most this often.
const PROGRESS_EVERY: Duration = Duration::from_millis(80);
/// How many entries of an offer or a result are sent to the page.
const LISTED: usize = 60;

/// What the page is told while a transfer runs.
#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum UiEvent {
    /// Sending: `done` of `total` bytes are hashed.
    Hashing {
        done: u64,
        total: u64,
    },
    /// Sending: everything is hashed and ready.
    Prepared {
        files: usize,
        bytes: u64,
        skipped: usize,
    },
    /// Sending: the code to read out to the receiver.
    Code {
        code: String,
    },
    Waiting,
    /// Sending: the receiver proved it knows the code.
    PeerAuthenticated,
    /// Sending: the receiver proved the per-send secret.
    ReceiverAuthenticated,
    /// The peer connection is up.
    Connected,
    /// Receiving: what the sender offers; answer with [`answer`].
    Offer {
        entries: Vec<Entry>,
        more: usize,
        files: usize,
        total: u64,
        present: u64,
        sender: String,
        new_sender: bool,
        /// Full lowercase hex, for saving the sender as a contact.
        sender_fingerprint: String,
        /// The sender's contact name, if it has one.
        sender_name: Option<String>,
    },
    Path {
        direct: bool,
    },
    Progress {
        done: u64,
    },
    /// Receiving, after the files arrived: share our identity with this sender? Answer with
    /// [`answer_share`].
    ShareQuestion {
        sender: String,
        sender_fingerprint: String,
        sender_name: Option<String>,
    },
    /// Sending: the files are delivered; waiting for the receiver's identity answer.
    Delivered,
    /// Sending: who the receiver proved to be, if it shared; `name` when already a contact.
    Recipient {
        fingerprint: Option<String>,
        name: Option<String>,
    },
    /// Receiving: we agreed to share, but the sender no longer waited.
    ShareNotDelivered,
    /// Receiving: our identity was delivered to the sender.
    ShareDelivered,
}

#[derive(Clone, Serialize)]
struct Entry {
    name: String,
    size: u64,
}

/// A failed or interrupted transfer, by kind so the page can word it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    kind: &'static str,
    message: String,
    /// Receiving: where partial data was kept for a resume.
    partial: Option<String>,
}

impl Failure {
    fn new(kind: &'static str, message: impl Into<String>) -> Self {
        Failure {
            kind,
            // May quote a peer-supplied name.
            message: display_safe(&message.into()),
            partial: None,
        }
    }
}

impl From<SessionError> for Failure {
    fn from(e: SessionError) -> Self {
        match e {
            SessionError::Usage(m) => Failure::new("usage", m),
            SessionError::Network(e) => Failure::new("network", format!("{e:#}")),
            SessionError::NotFound => Failure::new(
                "notFound",
                "This code or key is unknown or has expired. Ask the sender for a new one.",
            ),
            SessionError::Cancelled => {
                Failure::new("peerCancelled", "The other side cancelled the transfer.")
            }
            SessionError::ReceiverNotAuthenticated => {
                Failure::new("receiverNotAuthenticated", e.to_string())
            }
            SessionError::Explained(m) => Failure::new("explained", m),
            e @ SessionError::ConnectionLost { .. } => {
                Failure::new("connectionLost", e.to_string())
            }
            SessionError::Other(e) => Failure::new("other", format!("{e:#}")),
        }
    }
}

impl From<CoreError> for Failure {
    fn from(e: CoreError) -> Self {
        SessionError::from(e).into()
    }
}

impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Self {
        Failure::new("other", format!("{e:#}"))
    }
}

type Result<T> = std::result::Result<T, Failure>;

/// The one transfer that may run at a time.
#[derive(Default)]
struct Transfer {
    /// Fires to abandon the running transfer.
    cancel: Mutex<Option<oneshot::Sender<()>>>,
    /// The incoming offer waiting for the page's answer.
    prompt: Arc<Prompt>,
    /// The post-transfer "share your identity?" question.
    share_prompt: Arc<Prompt>,
}

/// An offer shown to the user. The session blocks on it, so a cancel has to end the wait itself:
/// dropping the transfer cannot happen while the decision blocks.
#[derive(Default)]
struct Prompt {
    answer: Mutex<Option<std_mpsc::Sender<bool>>>,
    cancelled: AtomicBool,
}

impl Prompt {
    /// Call `show`, then wait up to `wait` for [`Prompt::answer`]. A cancel at any point, even
    /// before the offer is shown, ends the wait with `false`.
    fn ask(&self, show: impl FnOnce(), wait: Duration) -> bool {
        let (tx, rx) = std_mpsc::channel();
        *self.answer.lock().unwrap() = Some(tx);
        // A cancel that ran before the sender was stored found nothing to answer; it set the flag.
        if self.cancelled.load(Ordering::SeqCst) {
            self.answer.lock().unwrap().take();
            return false;
        }
        show();
        // The connection keeps being driven by other workers while this one waits.
        let accepted = tokio::task::block_in_place(|| rx.recv_timeout(wait)).unwrap_or(false);
        self.answer.lock().unwrap().take();
        accepted
    }

    fn answer(&self, accept: bool) {
        if let Some(tx) = self.answer.lock().unwrap().take() {
            let _ = tx.send(accept);
        }
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.answer(false);
    }
}

impl Transfer {
    fn is_running(&self) -> bool {
        let cancel = self.cancel.lock().unwrap();
        cancel.as_ref().is_some_and(|tx| !tx.is_closed())
    }

    fn begin(&self) -> Result<oneshot::Receiver<()>> {
        let mut cancel = self.cancel.lock().unwrap();
        if cancel.as_ref().is_some_and(|tx| !tx.is_closed()) {
            return Err(Failure::new("busy", "A transfer is already running."));
        }
        self.prompt.cancelled.store(false, Ordering::SeqCst);
        self.share_prompt.cancelled.store(false, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        *cancel = Some(tx);
        Ok(rx)
    }

    /// Run `work` until it ends or the transfer is cancelled.
    async fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        let cancelled = self.begin()?;
        let result = tokio::select! {
            result = work => result,
            _ = cancelled => Err(Failure::new("cancelled", "Cancelled.")),
        };
        self.cancel.lock().unwrap().take();
        result
    }

    fn answer(&self, accept: bool) {
        self.prompt.answer(accept);
    }

    fn cancel(&self) {
        // Unblock a pending offer first: the transfer cannot be dropped while it waits on the answer.
        self.prompt.cancel();
        self.share_prompt.cancel();
        if let Some(tx) = self.cancel.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
}

// ---- sending ----------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Sent {
    files: usize,
    bytes: u64,
}

/// Hash `paths` and send them to whoever enters the code this hands out.
#[tauri::command]
async fn send(
    paths: Vec<PathBuf>,
    events: Channel<UiEvent>,
    transfer: State<'_, Transfer>,
) -> Result<Sent> {
    send_by_code(paths, &events, &transfer).await
}

async fn send_by_code(
    paths: Vec<PathBuf>,
    events: &Channel<UiEvent>,
    transfer: &Transfer,
) -> Result<Sent> {
    transfer
        .run(async {
            let mut last: Option<Instant> = None;
            let source = prepare_with_progress(&paths, |done, total| {
                if done == total || last.is_none_or(|t| t.elapsed() >= PROGRESS_EVERY) {
                    last = Some(Instant::now());
                    let _ = events.send(UiEvent::Hashing { done, total });
                }
            })
            .await?;
            let offer = source.offer();
            let (files, bytes) = (offer.files.len(), offer.total_size());
            let _ = events.send(UiEvent::Prepared {
                files,
                bytes,
                skipped: source.skipped().len(),
            });
            let config = load_config()?;
            let (tx, rx) = mpsc::unbounded_channel();
            match forward(session::send_by_code(&source, &config, tx), rx, events).await? {
                SendOutcome::Completed => Ok(Sent { files, bytes }),
                SendOutcome::Declined => {
                    Err(Failure::new("declined", "The receiver declined the files."))
                }
            }
        })
        .await
}

// ---- receiving --------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Received {
    files: usize,
    bytes: u64,
    /// The first [`LISTED`] top-level items saved.
    items: Vec<ReceivedItem>,
    /// How many more items were saved than are listed.
    more: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ReceivedItem {
    /// Where it is on disk, for `reveal`.
    path: String,
    /// For display only.
    name: String,
    is_dir: bool,
}

fn received_items(paths: &[PathBuf]) -> Vec<ReceivedItem> {
    paths
        .iter()
        .take(LISTED)
        .map(|p| ReceivedItem {
            path: p.display().to_string(),
            name: display_safe(&p.file_name().unwrap_or_default().to_string_lossy()),
            is_dir: p.is_dir(),
        })
        .collect()
}

/// Find the sender behind a code or `kp_` key, vet it against the trust store, then receive
/// into `out_dir` once the page accepts the offer.
#[tauri::command]
async fn receive(
    input: String,
    out_dir: PathBuf,
    events: Channel<UiEvent>,
    transfer: State<'_, Transfer>,
) -> Result<Received> {
    receive_into(&input, &out_dir, &events, &transfer).await
}

async fn receive_into(
    input: &str,
    out_dir: &Path,
    events: &Channel<UiEvent>,
    transfer: &Transfer,
) -> Result<Received> {
    // Before the lookup: a short code is used up by it.
    std::fs::create_dir_all(out_dir)
        .map_err(|e| Failure::new("usage", format!("Cannot use that folder: {e}")))?;
    let prompt = transfer.prompt.clone();
    let share_prompt = transfer.share_prompt.clone();
    let staged = Arc::new(Mutex::new(None::<PathBuf>));
    let accepted_into = staged.clone();
    let result = transfer
        .run(async {
            let input = input.trim();
            let config = load_config()?;
            let info = if input.starts_with("kp_") {
                session::locate_by_key(input, &config).await?
            } else {
                session::locate_by_code(input, &config).await?
            };

            let dir = keyp_cli::paths::config_dir()?;
            let store = TrustStore::load(&dir)?;
            let fingerprint = info.id_fingerprint;
            let sender_fingerprint = trust::hex(&fingerprint);
            let sender_name = store
                .get(&fingerprint)
                .and_then(|c| c.name.as_deref())
                .map(display_safe);
            let (sender, new_sender) = match trust::gate(&store, &fingerprint, config.trust_mode) {
                Gate::Refuse { .. } => {
                    return Err(Failure::new(
                        "untrusted",
                        format!(
                            "This sender is not in your trusted list (fingerprint {}). \
                             Turn off “Only known senders” in Settings to accept new senders.",
                            &trust::hex(&fingerprint)[..16]
                        ),
                    ))
                }
                Gate::Proceed { label, record } => (label, record),
            };

            let ui = events.clone();
            let share_ui = events.clone();
            let share_dir = dir.clone();
            let share_label = sender.clone();
            let (share_fp, share_name) = (sender_fingerprint.clone(), sender_name.clone());
            let decide = move |offer: &Offer, present: u64| {
                let show = || {
                    let _ = ui.send(UiEvent::Offer {
                        entries: entries(offer),
                        more: offer.files.len().saturating_sub(LISTED),
                        files: offer.files.len(),
                        total: offer.total_size(),
                        present,
                        sender: display_safe(&sender),
                        new_sender,
                        sender_fingerprint: sender_fingerprint.clone(),
                        sender_name: sender_name.clone(),
                    });
                };
                let accepted = prompt.ask(show, PROMPT_WAIT);
                if accepted {
                    *accepted_into.lock().unwrap() = Some(staging_dir(out_dir, offer));
                    if new_sender {
                        // Best-effort, like the CLI: a trust store write must not fail the transfer.
                        let _ = remember_sender(&dir, fingerprint);
                    }
                }
                accepted
            };

            let (tx, rx) = mpsc::unbounded_channel();
            let share_setting = config.share_identity;
            let share = move |sender_fp: &[u8; 32]| {
                // An unreadable store counts as empty: the question is asked, nothing is revealed.
                let store = TrustStore::load(&share_dir).unwrap_or_default();
                contact::should_share(share_setting, None, &store, sender_fp, || {
                    let show = || {
                        let _ = share_ui.send(UiEvent::ShareQuestion {
                            sender: display_safe(&share_label),
                            sender_fingerprint: share_fp.clone(),
                            sender_name: share_name.clone(),
                        });
                    };
                    share_prompt.ask(show, contact::PROMPT_WAIT)
                })
            };
            let session = session::receive(&info, out_dir, decide, share, |_| {}, tx);
            match forward(session, rx, events).await? {
                ReceiveResult::Rejected => Err(Failure::new("declined", "Declined.")),
                ReceiveResult::Completed { offer, paths } => Ok(Received {
                    files: offer.files.len(),
                    bytes: offer.total_size(),
                    items: received_items(&paths),
                    more: paths.len().saturating_sub(LISTED),
                }),
                ReceiveResult::HashMismatch { name, .. } => Err(Failure::new(
                    "mismatch",
                    format!("“{name}” arrived damaged (hash mismatch) and was discarded."),
                )),
            }
        })
        .await;
    result.map_err(|mut failure| {
        // As the CLI says: what is left on disk, so the user knows a retry resumes.
        let staged = staged.lock().unwrap().take();
        failure.partial = staged
            .filter(|dir| dir.join("data").is_dir())
            .map(|dir| display_safe(&dir.display().to_string()));
        failure
    })
}

/// Accept or decline the offer the page is showing.
#[tauri::command]
fn answer(accept: bool, transfer: State<'_, Transfer>) {
    transfer.answer(accept);
}

/// Answer the "share your identity?" question shown after a completed receive.
#[tauri::command]
fn answer_share(share: bool, transfer: State<'_, Transfer>) {
    transfer.share_prompt.answer(share);
}

/// Abandon the running transfer. Partial received data stays for a resume.
#[tauri::command]
fn cancel(transfer: State<'_, Transfer>) {
    transfer.cancel();
}

fn entries(offer: &Offer) -> Vec<Entry> {
    offer
        .files
        .iter()
        .take(LISTED)
        .map(|f| Entry {
            name: display_safe(&f.name),
            size: f.size,
        })
        .collect()
}

fn remember_sender(dir: &Path, fingerprint: [u8; 32]) -> anyhow::Result<()> {
    let mut store = TrustStore::load(dir)?;
    if store.record_tofu(
        fingerprint,
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    ) {
        store.save(dir)?;
    }
    Ok(())
}

/// Run `session`, passing its events on to the page; progress is throttled.
async fn forward<T>(
    session: impl Future<Output = std::result::Result<T, SessionError>>,
    mut events: mpsc::UnboundedReceiver<TransferEvent>,
    ui: &Channel<UiEvent>,
) -> Result<T> {
    let mut progress = Throttle::default();
    tokio::pin!(session);
    let result = loop {
        tokio::select! {
            result = &mut session => break result,
            Some(event) = events.recv() => pass_on(event, ui, &mut progress),
        }
    };
    while let Ok(event) = events.try_recv() {
        pass_on(event, ui, &mut progress);
    }
    progress.flush(ui);
    Ok(result?)
}

fn pass_on(event: TransferEvent, ui: &Channel<UiEvent>, progress: &mut Throttle) {
    let event = match event {
        TransferEvent::Progress(done) => return progress.offer(done, ui),
        TransferEvent::Code(code) => UiEvent::Code { code },
        TransferEvent::WaitingForReceiver => UiEvent::Waiting,
        TransferEvent::PeerAuthenticated => UiEvent::PeerAuthenticated,
        TransferEvent::ReceiverAuthenticated => UiEvent::ReceiverAuthenticated,
        TransferEvent::Connected => UiEvent::Connected,
        TransferEvent::Path { direct } => UiEvent::Path { direct },
        TransferEvent::Delivered => UiEvent::Delivered,
        TransferEvent::Recipient(fp) => recipient_event(fp),
        TransferEvent::IdentityNotDelivered => UiEvent::ShareNotDelivered,
        TransferEvent::IdentityShared => UiEvent::ShareDelivered,
        // The app neither sends by key nor uses direct mode.
        TransferEvent::Key(_)
        | TransferEvent::Listening { .. }
        | TransferEvent::PeerFingerprint(_) => return,
    };
    let _ = ui.send(event);
}

fn recipient_event(fp: Option<[u8; 32]>) -> UiEvent {
    let name = fp.and_then(|fp| {
        let dir = keyp_cli::paths::config_dir().ok()?;
        let store = TrustStore::load(&dir).ok()?;
        let name = store.get(&fp)?.name.clone()?;
        Some(display_safe(&name))
    });
    UiEvent::Recipient {
        fingerprint: fp.map(|fp| trust::hex(&fp)),
        name,
    }
}

#[derive(Default)]
struct Throttle {
    last: Option<Instant>,
    pending: Option<u64>,
}

impl Throttle {
    fn offer(&mut self, done: u64, ui: &Channel<UiEvent>) {
        if self.last.is_some_and(|t| t.elapsed() < PROGRESS_EVERY) {
            self.pending = Some(done);
            return;
        }
        self.last = Some(Instant::now());
        self.pending = None;
        let _ = ui.send(UiEvent::Progress { done });
    }

    fn flush(&mut self, ui: &Channel<UiEvent>) {
        if let Some(done) = self.pending.take() {
            let _ = ui.send(UiEvent::Progress { done });
        }
    }
}

// ---- what was dropped -------------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    path: String,
    name: String,
    is_dir: bool,
    files: u64,
    bytes: u64,
}

/// Name, size and file count of dropped or picked paths, without hashing them. Anything that is
/// neither a regular file nor a directory is left out, as `send` would skip it.
#[tauri::command]
async fn inspect(paths: Vec<PathBuf>) -> Vec<Item> {
    tauri::async_runtime::spawn_blocking(move || {
        paths
            .into_iter()
            .filter_map(|path| {
                let meta = std::fs::symlink_metadata(&path).ok()?;
                let (files, bytes) = if meta.is_file() {
                    (1, meta.len())
                } else if meta.is_dir() {
                    tally(&path)
                } else {
                    return None;
                };
                Some(Item {
                    name: display_safe(&path.file_name()?.to_string_lossy()),
                    path: path.to_string_lossy().into_owned(),
                    is_dir: meta.is_dir(),
                    files,
                    bytes,
                })
            })
            .collect()
    })
    .await
    .unwrap_or_default()
}

fn tally(dir: &Path) -> (u64, u64) {
    let Ok(read) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    read.flatten()
        .fold((0, 0), |(files, bytes), entry| match entry.file_type() {
            Ok(t) if t.is_file() => (files + 1, bytes + entry.metadata().map_or(0, |m| m.len())),
            Ok(t) if t.is_dir() => {
                let (f, b) = tally(&entry.path());
                (files + f, bytes + b)
            }
            _ => (files, bytes),
        })
}

// ---- settings ---------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    relay_url: String,
    discovery_url: String,
    strict: bool,
    #[serde(default)]
    share_identity: ShareIdentity,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SettingsView {
    /// What `config.toml` holds, which is what Save writes back.
    settings: Settings,
    /// A `KEYP_*` variable overrides what is saved.
    env_override: bool,
    /// Both endpoints are known, from the environment or the file.
    ready: bool,
    fingerprint: String,
    download_dir: String,
}

impl Settings {
    fn from_file(config: &Config) -> Self {
        Settings {
            relay_url: config.relay_url.clone().unwrap_or_default(),
            discovery_url: config.discovery_url.clone().unwrap_or_default(),
            strict: config.trust_mode == TrustMode::Strict,
            share_identity: config.share_identity,
        }
    }

    fn to_config(&self) -> Config {
        let non_empty = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
        Config {
            relay_url: non_empty(&self.relay_url),
            discovery_url: non_empty(&self.discovery_url),
            trust_mode: if self.strict {
                TrustMode::Strict
            } else {
                TrustMode::Tofu
            },
            share_identity: self.share_identity,
        }
    }
}

/// The `config.toml` shape `keyp_cli::config::Config` reads.
#[derive(Serialize)]
struct ConfigFile<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery_url: Option<&'a str>,
    trust_mode: &'static str,
    share_identity: ShareIdentity,
}

#[tauri::command]
fn get_settings() -> Result<SettingsView> {
    let config = load_config()?;
    let env_set = |name| std::env::var(name).is_ok_and(|v| !v.is_empty());
    let ready = |url: anyhow::Result<String>| url.is_ok_and(|u| !u.trim().is_empty());
    Ok(SettingsView {
        settings: Settings::from_file(&config),
        env_override: env_set("KEYP_RELAY_URL") || env_set("KEYP_DISCOVERY_URL"),
        ready: ready(config.relay_url()) && ready(config.discovery_url()),
        fingerprint: keyp_cli::identity_store::load_or_generate()?.fingerprint(),
        download_dir: download_dir().display().to_string(),
    })
}

#[tauri::command]
fn save_settings(settings: Settings) -> Result<()> {
    let config = settings.to_config();
    let file = ConfigFile {
        relay_url: config.relay_url.as_deref(),
        discovery_url: config.discovery_url.as_deref(),
        trust_mode: if settings.strict { "strict" } else { "tofu" },
        share_identity: config.share_identity,
    };
    let text = toml::to_string(&file).map_err(anyhow::Error::from)?;
    let dir = keyp_cli::paths::config_dir()?;
    std::fs::create_dir_all(&dir).map_err(anyhow::Error::from)?;
    std::fs::write(dir.join("config.toml"), text).map_err(anyhow::Error::from)?;
    Ok(())
}

// ---- contacts and identity --------------------------------------------------------------------

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ContactView {
    /// Lowercase hex.
    fingerprint: String,
    name: Option<String>,
    first_seen: u64,
}

fn contact_views(store: &TrustStore) -> Vec<ContactView> {
    store
        .list()
        .iter()
        .map(|c| ContactView {
            fingerprint: trust::hex(&c.fingerprint),
            name: c.name.as_deref().map(display_safe),
            first_seen: c.first_seen,
        })
        .collect()
}

fn load_store() -> Result<(PathBuf, TrustStore)> {
    let dir = keyp_cli::paths::config_dir()?;
    let store = TrustStore::load(&dir)?;
    Ok((dir, store))
}

#[tauri::command]
fn list_contacts() -> Result<Vec<ContactView>> {
    Ok(contact_views(&load_store()?.1))
}

/// Name a sender; the only way the app writes a contact on the sending side.
#[tauri::command]
fn save_contact(name: String, fingerprint: String) -> Result<()> {
    let name = name.trim();
    if name.is_empty() {
        return Err(Failure::new("usage", "Enter a name."));
    }
    let fp = trust::parse_fingerprint(&fingerprint)
        .map_err(|e| Failure::new("usage", format!("{e:#}")))?;
    let (dir, mut store) = load_store()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    store
        .add(name, fp, now)
        .map_err(|e| Failure::new("usage", format!("{e:#}")))?;
    store.save(&dir)?;
    Ok(())
}

/// Remove by name or hex fingerprint.
#[tauri::command]
fn remove_contact(key: String) -> Result<()> {
    let (dir, mut store) = load_store()?;
    if !store.remove(&key)? {
        return Err(Failure::new("usage", "No such contact."));
    }
    store.save(&dir)?;
    Ok(())
}

#[tauri::command]
fn export_identity(path: PathBuf) -> Result<()> {
    keyp_cli::identity_store::export_to(&path)?;
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ImportView {
    old: Option<String>,
    new: String,
    /// Where the replaced identity was kept.
    backup: Option<String>,
}

#[tauri::command]
fn import_identity(
    path: PathBuf,
    force: bool,
    transfer: State<'_, Transfer>,
) -> Result<ImportView> {
    import_identity_checked(&path, force, &transfer)
}

/// Swapping the identity under a running transfer would split it across two identities.
fn import_identity_checked(path: &Path, force: bool, transfer: &Transfer) -> Result<ImportView> {
    if transfer.is_running() {
        return Err(Failure::new(
            "busy",
            "A transfer is running. Import the identity when it ends.",
        ));
    }
    let done = keyp_cli::identity_store::import_from(path, force)?;
    Ok(ImportView {
        old: done.old.map(|fp| trust::hex(&fp)),
        new: trust::hex(&done.new),
        backup: done.backup.map(|p| display_safe(&p.display().to_string())),
    })
}

#[derive(Serialize)]
struct CheckView {
    name: &'static str,
    ok: bool,
    detail: String,
}

/// Run the `keyp doctor` endpoint checks against the settings on screen, without saving them.
/// As for a transfer, a `KEYP_*` variable wins over them.
#[tauri::command]
async fn check_connection(settings: Settings) -> Vec<CheckView> {
    use keyp_cli::doctor::Status;
    keyp_cli::doctor::run_for(settings.to_config(), "settings")
        .await
        .checks
        .into_iter()
        .filter(|c| !matches!(c.status, Status::Skip(_)))
        .map(|c| match c.status {
            Status::Fail(reason) => CheckView {
                name: c.name,
                ok: false,
                detail: reason,
            },
            _ => CheckView {
                name: c.name,
                ok: true,
                detail: c.detail,
            },
        })
        .collect()
}

/// Show a received file or folder in the file manager.
#[tauri::command]
fn reveal(path: PathBuf) -> Result<()> {
    tauri_plugin_opener::reveal_item_in_dir(path).map_err(|e| Failure::new("other", e.to_string()))
}

fn load_config() -> Result<Config> {
    let dir = keyp_cli::paths::config_dir()?;
    Config::load(&dir).map_err(|e| Failure::new("config", format!("{e:#}")))
}

fn download_dir() -> PathBuf {
    directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(Path::to_path_buf))
        .or_else(|| directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(Transfer::default())
        .invoke_handler(tauri::generate_handler![
            send,
            receive,
            answer,
            answer_share,
            cancel,
            list_contacts,
            save_contact,
            remove_contact,
            export_identity,
            import_identity,
            inspect,
            get_settings,
            save_settings,
            check_connection,
            reveal
        ])
        .run(tauri::generate_context!())
        .expect("error while running keyp");
}

#[cfg(test)]
mod tests {
    use super::*;
    use tauri::ipc::InvokeResponseBody;

    /// Tests that set process-wide environment variables run one at a time.
    static ENV: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// The first event of `kind` the page saw.
    fn first_of(events: &Mutex<Vec<serde_json::Value>>, kind: &str) -> Option<serde_json::Value> {
        let seen = events.lock().unwrap();
        seen.iter().find(|e| e["type"] == kind).cloned()
    }

    #[test]
    fn receiver_not_authenticated_maps_to_kind() {
        let f = Failure::from(SessionError::ReceiverNotAuthenticated);
        assert_eq!(f.kind, "receiverNotAuthenticated");
        assert_eq!(
            f.message,
            "another device (or a keyp older than 0.4) tried to receive this and failed \
             authentication; nothing was sent. \
             Run send again for a new key/code."
        );
    }

    #[test]
    fn explained_errors_keep_their_copy() {
        for msg in [
            "the sender rejected this connection (wrong or outdated key/code)",
            "could not reach the sender \u{2014} it may be offline, or the connection was taken by another device; ask for a new key/code",
            "the other side runs an older keyp (protocol 2); both sides need keyp 0.4 or newer",
        ] {
            let f = Failure::from(SessionError::Explained(msg.into()));
            assert_eq!(f.kind, "explained");
            assert_eq!(f.message, msg);
        }
        let old = Failure::from(CoreError::IncompatibleVersion(2));
        assert_eq!(old.kind, "explained");
        assert!(old.message.contains("older keyp"));
    }

    #[test]
    fn connection_lost_has_its_own_kind_and_message() {
        let f = Failure::from(SessionError::ConnectionLost { sending: false });
        assert_eq!(f.kind, "connectionLost");
        assert!(f
            .message
            .starts_with("the connection to the other side was lost"));
    }

    #[test]
    fn save_settings_keeps_share_identity() {
        let _env = ENV.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("KEYP_CONFIG_DIR", dir.path());
        for want in [
            ShareIdentity::Never,
            ShareIdentity::Contacts,
            ShareIdentity::Ask,
        ] {
            save_settings(Settings {
                relay_url: "r:1".into(),
                discovery_url: "d:2".into(),
                strict: true,
                share_identity: want,
            })
            .unwrap();
            let config = Config::load(dir.path()).unwrap();
            assert_eq!(config.share_identity, want);
            assert_eq!(Settings::from_file(&config).share_identity, want);
            assert_eq!(config.trust_mode, TrustMode::Strict);
        }
    }

    #[test]
    fn contact_view_lists_named_and_unnamed() {
        let _env = ENV.blocking_lock();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("KEYP_CONFIG_DIR", dir.path());
        let mut store = TrustStore::default();
        store.record_tofu([1; 32], 5);
        store.add("alice", [2; 32], 9).unwrap();
        store.save(dir.path()).unwrap();

        let views = list_contacts().unwrap();
        assert_eq!(views.len(), 2);
        assert_eq!(views[0].fingerprint, trust::hex(&[1; 32]));
        assert_eq!(views[0].name, None);
        assert_eq!(views[0].first_seen, 5);
        assert_eq!(views[1].name.as_deref(), Some("alice"));

        save_contact("bob".into(), trust::hex(&[1; 32])).unwrap();
        assert!(save_contact("alice".into(), trust::hex(&[3; 32])).is_err());
        assert!(save_contact(" ".into(), trust::hex(&[3; 32])).is_err());
        assert_eq!(list_contacts().unwrap()[0].name.as_deref(), Some("bob"));
        remove_contact("bob".into()).unwrap();
        assert_eq!(list_contacts().unwrap().len(), 1);
        assert!(remove_contact("bob".into()).is_err());
    }

    #[test]
    fn import_refused_while_busy() {
        let transfer = Transfer::default();
        let _running = transfer.begin().unwrap();
        let err = import_identity_checked(Path::new("/nonexistent"), true, &transfer).unwrap_err();
        assert_eq!(err.kind, "busy");
    }

    /// A page stand-in: collects events as JSON and hands each to `react`.
    fn page(
        react: impl Fn(&serde_json::Value) + Send + Sync + 'static,
    ) -> (Channel<UiEvent>, Arc<Mutex<Vec<serde_json::Value>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let channel = Channel::new(move |body| {
            if let InvokeResponseBody::Json(json) = body {
                let event: serde_json::Value = serde_json::from_str(&json).unwrap();
                react(&event);
                log.lock().unwrap().push(event);
            }
            Ok(())
        });
        (channel, seen)
    }

    fn types(events: &Mutex<Vec<serde_json::Value>>) -> Vec<String> {
        let mut types: Vec<String> = events
            .lock()
            .unwrap()
            .iter()
            .map(|e| e["type"].as_str().unwrap().to_string())
            .collect();
        types.dedup();
        types
    }

    /// Send by code in the background; returns the send task and the code once it is out.
    async fn start_send(
        paths: Vec<PathBuf>,
    ) -> (
        tokio::task::JoinHandle<Result<Sent>>,
        String,
        Arc<Transfer>,
        Arc<Mutex<Vec<serde_json::Value>>>,
    ) {
        let (code_tx, code_rx) = std_mpsc::channel();
        let (events, seen) = page(move |e| {
            if e["type"] == "code" {
                let _ = code_tx.send(e["code"].as_str().unwrap().to_string());
            }
        });
        let transfer = Arc::new(Transfer::default());
        let t = transfer.clone();
        let task = tokio::spawn(async move { send_by_code(paths, &events, &t).await });
        let code =
            tokio::task::spawn_blocking(move || code_rx.recv_timeout(Duration::from_secs(20)))
                .await
                .unwrap()
                .expect("the sender printed no code");
        (task, code, transfer, seen)
    }

    #[test]
    fn a_cancel_before_the_offer_is_shown_ends_the_wait() {
        let prompt = Prompt::default();
        prompt.cancel();
        let started = Instant::now();
        let mut shown = false;

        let accepted = prompt.ask(|| shown = true, Duration::from_secs(5));

        assert!(!accepted && !shown);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(prompt.answer.lock().unwrap().is_none());
    }

    #[test]
    fn an_answer_ends_the_wait() {
        let prompt = Arc::new(Prompt::default());
        let answering = prompt.clone();
        assert!(prompt.ask(move || answering.answer(true), Duration::from_secs(5)));
    }

    #[test]
    fn peer_names_are_shown_without_control_or_bidi_characters() {
        let offer = Offer {
            files: vec![file_entry("photo\u{202E}gpj.exe"), file_entry("a\x1b[2Jb")],
            dirs: Vec::new(),
        };
        let names: Vec<String> = entries(&offer).into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["photogpj.exe", "a[2Jb"]);
        assert_eq!(
            offer.files[0].name, "photo\u{202E}gpj.exe",
            "the offer itself is untouched"
        );
    }

    fn file_entry(name: &str) -> keyp_wire::FileEntry {
        keyp_wire::FileEntry {
            name: name.into(),
            size: 1,
            hash: [0; 32],
        }
    }

    #[test]
    fn settings_come_from_the_file_and_blank_fields_are_unset() {
        let config = Config {
            relay_url: Some("file-relay:1".into()),
            ..Config::default()
        };
        let settings = Settings::from_file(&config);
        assert_eq!(settings.relay_url, "file-relay:1");
        assert_eq!(settings.discovery_url, "");
        let back = settings.to_config();
        assert_eq!(back.relay_url.as_deref(), Some("file-relay:1"));
        assert_eq!(back.discovery_url, None);
    }

    // One test, because the endpoints and config dir are process-wide environment variables.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_window_backend_sends_receives_declines_and_cancels() {
        let _env = ENV.lock().await;
        let relay_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_socket.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = keyp_relay_server::run(relay_socket).await;
        });
        let identity = keyp_identity::Identity::generate().unwrap();
        let discovery =
            keyp_transport::Server::bind_public("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let discovery_addr = discovery.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = keyp_discovery_server::run(discovery).await;
        });

        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("KEYP_CONFIG_DIR", dir.path().join("config"));
        std::env::set_var("KEYP_RELAY_URL", relay_addr.to_string());
        std::env::set_var("KEYP_DISCOVERY_URL", discovery_addr.to_string());

        // Settings show the file's own values; Check does not write them.
        let config_dir = dir.path().join("config");
        std::fs::create_dir_all(&config_dir).unwrap();
        let file = "relay_url = \"file-relay:1\"\ndiscovery_url = \"file-discovery:2\"\n";
        std::fs::write(config_dir.join("config.toml"), file).unwrap();
        let view = get_settings().unwrap();
        assert_eq!(view.settings.relay_url, "file-relay:1");
        assert_eq!(view.settings.discovery_url, "file-discovery:2");
        assert!(view.env_override && view.ready);
        let checks = check_connection(Settings {
            relay_url: "typed-relay:3".into(),
            discovery_url: String::new(),
            strict: true,
            share_identity: ShareIdentity::Ask,
        })
        .await;
        assert!(checks.iter().any(|c| c.name == "relay reachable" && c.ok));
        assert_eq!(
            std::fs::read_to_string(config_dir.join("config.toml")).unwrap(),
            file,
            "Check must not save"
        );

        let folder = dir.path().join("src/album");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        std::fs::write(folder.join("a.txt"), b"hello").unwrap();
        std::fs::write(folder.join("sub/b.bin"), vec![7u8; 300_000]).unwrap();
        let single = dir.path().join("src/note.md");
        std::fs::write(&single, b"# note").unwrap();
        let big = dir.path().join("src/big.bin");
        std::fs::write(&big, vec![9u8; 48 * 1024 * 1024]).unwrap();

        // 1. Accepted: a folder and a file arrive intact.
        let (send, code, _, sent_events) = start_send(vec![folder.clone(), single.clone()]).await;
        let receiver = Arc::new(Transfer::default());
        let answering = receiver.clone();
        let (events, recv_events) = page(move |e| {
            if e["type"] == "offer" {
                assert_eq!(e["files"], 3);
                assert_eq!(e["newSender"], true);
                answering.answer(true);
            } else if e["type"] == "shareQuestion" {
                answering.share_prompt.answer(true);
            }
        });
        let out = dir.path().join("out1");
        let received = receive_into(&code, &out, &events, &receiver).await.unwrap();
        let sent = send.await.unwrap().unwrap();
        assert_eq!((received.files, sent.files), (3, 3));
        assert_eq!(received.bytes, 300_000 + 5 + 6);
        assert_eq!(
            std::fs::read(out.join("album/sub/b.bin")).unwrap(),
            vec![7u8; 300_000]
        );
        assert_eq!(std::fs::read(out.join("note.md")).unwrap(), b"# note");
        let listed: Vec<(&str, bool)> = received
            .items
            .iter()
            .map(|i| (i.name.as_str(), i.is_dir))
            .collect();
        assert_eq!(listed, [("album", true), ("note.md", false)]);
        assert_eq!(received.more, 0);
        let sent_types = types(&sent_events);
        let hashed = sent_events
            .lock()
            .unwrap()
            .iter()
            .rfind(|e| e["type"] == "hashing")
            .map(|e| (e["done"].as_u64().unwrap(), e["total"].as_u64().unwrap()));
        assert_eq!(hashed, Some((300_011, 300_011)));
        for t in [
            "hashing",
            "prepared",
            "code",
            "waiting",
            "peerAuthenticated",
            "connected",
            "progress",
        ] {
            assert!(
                sent_types.contains(&t.to_string()),
                "sender missing {t}: {sent_types:?}"
            );
        }
        let recv_types = types(&recv_events);
        for t in ["connected", "offer", "progress"] {
            assert!(
                recv_types.contains(&t.to_string()),
                "receiver missing {t}: {recv_types:?}"
            );
        }
        let last = recv_events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|e| e["type"] == "progress")
            .cloned();
        assert_eq!(
            last.unwrap()["done"],
            300_011,
            "the final progress is flushed"
        );

        // Agreeing to the share question proves our identity to the sender.
        assert!(sent_types.contains(&"delivered".to_string()));
        let recipient = first_of(&sent_events, "recipient").expect("sender saw the recipient");
        assert_eq!(
            recipient["fingerprint"],
            keyp_cli::identity_store::load_or_generate()
                .unwrap()
                .fingerprint()
        );
        assert!(first_of(&recv_events, "shareQuestion").is_some());

        // 2. Declined: the sender is told, nothing is written; the sender is now known.
        let (send, code, _, _) = start_send(vec![single.clone()]).await;
        let receiver = Arc::new(Transfer::default());
        let answering = receiver.clone();
        let (events, _) = page(move |e| {
            if e["type"] == "offer" {
                assert_eq!(e["newSender"], false, "accepted senders are remembered");
                answering.answer(false);
            }
        });
        let out = dir.path().join("out2");
        let declined = receive_into(&code, &out, &events, &receiver)
            .await
            .unwrap_err();
        assert_eq!(declined.kind, "declined");
        assert_eq!(send.await.unwrap().unwrap_err().kind, "declined");
        assert!(!out.join("note.md").exists());

        // 3. Cancelled while waiting for a receiver.
        let (send, _code, sender, _) = start_send(vec![single.clone()]).await;
        // Only one transfer at a time.
        let (busy_events, _) = page(|_| {});
        let busy = send_by_code(vec![single.clone()], &busy_events, &sender)
            .await
            .unwrap_err();
        assert_eq!(busy.kind, "busy");
        sender.cancel();
        let cancelled = tokio::time::timeout(Duration::from_secs(5), send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.unwrap_err().kind, "cancelled");

        // 4. Cancelled while the offer is on screen: the blocked decision is released.
        let (send, code, _, _) = start_send(vec![single.clone()]).await;
        let receiver = Arc::new(Transfer::default());
        let cancelling = receiver.clone();
        let (events, _) = page(move |e| {
            if e["type"] == "offer" {
                let r = cancelling.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(200));
                    r.cancel();
                });
            }
        });
        let out = dir.path().join("out4");
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            receive_into(&code, &out, &events, &receiver),
        )
        .await
        .expect("cancel must release a pending offer");
        assert!(matches!(result.unwrap_err().kind, "cancelled" | "declined"));
        let _ = tokio::time::timeout(Duration::from_secs(15), send).await;

        // 5. An unusable folder is refused before the code is used up.
        let (send, code, _, sent_events) = start_send(vec![single.clone()]).await;
        let (events, _) = page(|_| {});
        let blocked = dir.path().join("src/note.md/inside");
        let refused = receive_into(&code, &blocked, &events, &Transfer::default())
            .await
            .unwrap_err();
        assert_eq!(refused.kind, "usage");
        let receiver = Arc::new(Transfer::default());
        let answering = receiver.clone();
        let (events, _) = page(move |e| {
            if e["type"] == "offer" {
                answering.answer(true);
            } else if e["type"] == "shareQuestion" {
                answering.share_prompt.answer(false);
            }
        });
        let out = dir.path().join("out5");
        receive_into(&code, &out, &events, &receiver)
            .await
            .expect("the code still works");
        send.await.unwrap().unwrap();
        // Declining reveals nothing: the sender sees an empty recipient.
        let recipient = first_of(&sent_events, "recipient").expect("sender saw an answer");
        assert!(recipient["fingerprint"].is_null() && recipient["name"].is_null());

        // 5b. Cancelled while the share question is on screen: the blocked answer is released.
        let (send, code, _, _) = start_send(vec![single.clone()]).await;
        let receiver = Arc::new(Transfer::default());
        let handle = receiver.clone();
        let (events, _) = page(move |e| {
            if e["type"] == "offer" {
                handle.answer(true);
            } else if e["type"] == "shareQuestion" {
                let r = handle.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(200));
                    r.cancel();
                });
            }
        });
        let out = dir.path().join("out5b");
        let started = Instant::now();
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            receive_into(&code, &out, &events, &receiver),
        )
        .await
        .expect("cancel must release a pending share question");
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = tokio::time::timeout(Duration::from_secs(15), send).await;

        // 6. Cancelled mid-transfer: the sender is told it was a cancel, the partial data stays.
        let (send, code, _, _) = start_send(vec![big.clone()]).await;
        let receiver = Arc::new(Transfer::default());
        let handle = receiver.clone();
        let (events, _) = page(move |e| {
            if e["type"] == "offer" {
                handle.answer(true);
            } else if e["type"] == "progress" && e["done"].as_u64() > Some(0) {
                handle.cancel();
            }
        });
        let out = dir.path().join("out6");
        let cancelled = tokio::time::timeout(
            Duration::from_secs(20),
            receive_into(&code, &out, &events, &receiver),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(cancelled.kind, "cancelled");
        let partial = cancelled.partial.expect("partial data is reported");
        assert!(Path::new(&partial).join("data").is_dir());
        let sender_saw = tokio::time::timeout(Duration::from_secs(10), send)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(sender_saw.kind, "peerCancelled");

        // 7. `never`: no question is asked and nothing is revealed.
        save_settings(Settings {
            relay_url: String::new(),
            discovery_url: String::new(),
            strict: false,
            share_identity: ShareIdentity::Never,
        })
        .unwrap();
        let (send, code, _, sent_events) = start_send(vec![single.clone()]).await;
        let receiver = Arc::new(Transfer::default());
        let answering = receiver.clone();
        let (events, recv_events) = page(move |e| {
            if e["type"] == "offer" {
                answering.answer(true);
            }
        });
        let out = dir.path().join("out8");
        receive_into(&code, &out, &events, &receiver).await.unwrap();
        send.await.unwrap().unwrap();
        assert!(first_of(&recv_events, "shareQuestion").is_none());
        let recipient = first_of(&sent_events, "recipient").expect("sender saw an answer");
        assert!(recipient["fingerprint"].is_null());
    }
}
