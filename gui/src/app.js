// keyp window: send by short code, receive by code or kp_ key, contacts, settings.
// Everything a peer controls (file names, labels, messages) goes into the page as text, never HTML.

// Paths never cross from the page to Rust: Rust's own pickers and drop handler hold them, and the
// page names a selected or received item by its opaque id.
const { invoke, Channel } = window.__TAURI__.core;
const { getCurrentWebview } = window.__TAURI__.webview;
const { listen } = window.__TAURI__.event;

const CODE_TTL_MS = 10 * 60 * 1000;
const GRID_TILES = 12;

// ---- icons (static, trusted markup) ------------------------------------------------------------

const ICONS = {
  gear: '<path d="M12 15.2a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4Z"/><path d="M19.4 13.5a7.7 7.7 0 0 0 0-3l2-1.6-2-3.4-2.4 1a7.6 7.6 0 0 0-2.6-1.5L14 2.5h-4l-.4 2.5A7.6 7.6 0 0 0 7 6.5l-2.4-1-2 3.4 2 1.6a7.7 7.7 0 0 0 0 3l-2 1.6 2 3.4 2.4-1a7.6 7.6 0 0 0 2.6 1.5l.4 2.5h4l.4-2.5a7.6 7.6 0 0 0 2.6-1.5l2.4 1 2-3.4-2-1.6Z"/>',
  back: '<path d="M14.5 5.5 8 12l6.5 6.5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  up: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
  check: '<path d="M5 12.5 10 17.5 19 7"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2.5"/><path d="M16 8V6.5A2.5 2.5 0 0 0 13.5 4h-7A2.5 2.5 0 0 0 4 6.5v7A2.5 2.5 0 0 0 6.5 16H8"/>',
  folder: '<path d="M3.5 7.5A2 2 0 0 1 5.5 5.5h4l2 2h7a2 2 0 0 1 2 2v7.5a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2Z"/>',
  file: '<path d="M7 3.5h7l4.5 4.5v12.5H7Z"/><path d="M14 3.5V8h4.5"/>',
  speed: '<path d="M4.5 16a8 8 0 1 1 15 0"/><path d="M12 14l4-5"/>',
  clock: '<circle cx="12" cy="12" r="8"/><path d="M12 7.5V12l3 2"/>',
  spinner: '<path d="M12 3.5a8.5 8.5 0 1 0 8.5 8.5"/>',
  shield: '<path d="M12 3.5 5 6v5.5c0 4.2 3 7.6 7 9 4-1.4 7-4.8 7-9V6Z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
};

function icon(name, cls) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.9');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.innerHTML = ICONS[name];
  if (cls) svg.setAttribute('class', cls);
  return svg;
}

// ---- tiny DOM helper -------------------------------------------------------------------------

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'style') Object.assign(el.style, v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

// ---- formatting --------------------------------------------------------------------------------

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do {
    n /= 1024;
    i++;
  } while (n >= 1024 && i < units.length - 1);
  return `${n >= 100 ? n.toFixed(0) : n.toFixed(1)} ${units[i]}`;
}

function fmtDuration(s) {
  if (!isFinite(s) || s < 0) return '—';
  s = Math.round(s);
  const m = Math.floor(s / 60);
  if (m >= 60) return `${Math.floor(m / 60)}h ${m % 60}m`;
  return `${m}:${String(s % 60).padStart(2, '0')}`;
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function basename(p) {
  const parts = p.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || p;
}

const KINDS = [
  [/^(png|jpe?g|gif|heic|webp|svg|bmp|tiff?|raw|psd)$/, 'blue'],
  [/^(mp4|mov|mkv|avi|webm|m4v)$/, 'red'],
  [/^(mp3|wav|flac|m4a|aac|ogg|aiff?)$/, 'pink'],
  [/^(zip|rar|7z|tar|gz|tgz|bz2|xz|dmg|iso|pkg)$/, 'amber'],
  [/^(pdf|docx?|txt|md|rtf|pages|key|pptx?|xlsx?|csv|numbers|epub)$/, 'green'],
  [/^(rs|js|ts|py|go|c|h|cpp|java|kt|swift|json|toml|ya?ml|html|css|sh|env|sql)$/, 'purple'],
];

function extOf(name) {
  const dot = name.lastIndexOf('.');
  return dot >= 0 && dot < name.length - 1 ? name.slice(dot + 1).toLowerCase() : '';
}

function tintOf(ext) {
  for (const [re, tint] of KINDS) if (re.test(ext)) return tint;
  return 'gray';
}

// ---- state -------------------------------------------------------------------------------------

const state = {
  mode: 'send', // 'send' | 'receive' | 'contacts' | 'settings'
  back: 'send',
  dragging: false,
  settings: null,
  settingsBanner: false,
  settingsError: null,
  checks: null,
  outDirName: null, // the folder picked for receiving; the default download folder when null
  send: freshSend(),
  recv: freshRecv(),
  contacts: freshContacts(),
};

function freshSend(items = []) {
  return {
    phase: 'idle',
    items,
    code: null,
    codeAt: 0,
    total: 0,
    files: 0,
    hashing: null, // { done, total } while preparing
    xfer: null,
    error: null,
    addError: null, // why the last pick or drop was refused
    delivered: false,
    receiverAuthed: false,
    rejectedPeer: null, // note to show once a peer failed the proof and was evicted
    recipient: undefined, // set by the 'recipient' event: { fingerprint, name, transferId }
    save: freshSave(),
  };
}

function freshRecv(input = '') {
  return {
    phase: 'idle',
    input,
    offer: null,
    connected: false,
    xfer: null,
    result: null,
    error: null,
    notice: null,
    shareQ: null, // { name, fingerprint } while the share question is on screen
    shareAnswer: null,
    shareNotDelivered: false,
    shareDelivered: false,
    save: freshSave(),
  };
}

function freshSave() {
  return { name: '', saved: null, skipped: false, error: null };
}

function freshContacts() {
  return {
    list: [],
    renaming: null, // fingerprint being renamed
    renameText: '',
    add: { name: '', fingerprint: '' },
    confirm: null, // { text, run } awaiting an explicit yes
    msg: null,
    error: null,
  };
}

function freshTransfer(total, done = 0) {
  return { total, done, path: null, meter: newMeter(performance.now(), done) };
}

function serverReady() {
  return Boolean(state.settings?.ready);
}

function busy() {
  const busySend = !['idle', 'done', 'error'].includes(state.send.phase);
  const busyRecv = !['idle', 'done', 'error'].includes(state.recv.phase);
  return busySend || busyRecv;
}

// ---- sending -----------------------------------------------------------------------------------

/// Leave a finished or failed send for a new selection; false while a transfer runs.
function readyToAdd() {
  if (state.send.phase === 'idle') return true;
  if (busy()) return false;
  state.send = freshSend(state.send.phase === 'done' ? [] : state.send.items);
  return true;
}

/// Show the selection Rust holds after a pick or a drop.
function showSelection(items) {
  if (!readyToAdd()) return;
  state.send.items = items;
  state.send.addError = null;
  showAddResult();
}

function showAddError(e) {
  if (!readyToAdd()) return;
  state.send.addError = errorText(e);
  showAddResult();
}

function showAddResult() {
  if (state.mode === 'settings') return; // seen on going back
  if (state.mode !== 'send') switchMode('send');
  else render();
}

async function pick(directory) {
  closeMenu();
  try {
    showSelection(await invoke('pick_send', { directory }));
  } catch (e) {
    showAddError(e);
  }
}

async function startSend() {
  if (!serverReady()) return openSettings(true);
  const s = state.send;
  s.phase = 'preparing';
  s.error = null;
  s.hashing = null;
  render();
  const events = new Channel();
  events.onmessage = onSendEvent;
  try {
    await invoke('send', { events });
    s.phase = 'done';
  } catch (e) {
    // Dismissing the post-delivery wait still leaves a delivered transfer.
    if (e?.kind === 'cancelled') s.phase = s.delivered ? 'done' : 'idle';
    else {
      s.phase = 'error';
      s.error = e;
    }
  }
  render();
}

function onSendEvent(ev) {
  const s = state.send;
  switch (ev.type) {
    case 'hashing':
      s.hashing = { done: ev.done, total: ev.total };
      return updateHashing(s.hashing);
    case 'prepared':
      s.total = ev.bytes;
      s.files = ev.files;
      break;
    case 'code':
      s.code = ev.code;
      s.codeAt = Date.now();
      s.phase = 'waiting';
      break;
    case 'peerAuthenticated':
      s.phase = 'connecting';
      break;
    case 'receiverAuthenticated':
      s.receiverAuthed = true;
      break;
    case 'rejectedPeer':
      s.rejectedPeer = ev.note;
      break;
    case 'connected':
      s.phase = 'transfer';
      s.xfer = freshTransfer(s.total);
      break;
    case 'path':
      if (s.xfer) s.xfer.path = ev.kind;
      return updateTransfer(s.xfer);
    case 'progress':
      if (s.xfer) track(s.xfer, ev.done);
      return updateTransfer(s.xfer);
    case 'delivered':
      s.delivered = true;
      s.phase = 'delivered';
      break;
    case 'recipient':
      s.recipient = { fingerprint: ev.fingerprint, name: ev.name, transferId: ev.transferId };
      break;
    default:
      return;
  }
  render();
}

// ---- receiving ---------------------------------------------------------------------------------

async function startReceive() {
  const r = state.recv;
  const input = r.input.trim().toLowerCase().replace(/\s+/g, '-');
  if (!input) return;
  if (!serverReady()) return openSettings(true);
  state.recv = freshRecv(r.input);
  state.recv.phase = 'connecting';
  render();
  const events = new Channel();
  events.onmessage = onRecvEvent;
  try {
    state.recv.result = await invoke('receive', { input, events });
    state.recv.phase = 'done';
  } catch (e) {
    if (e?.kind === 'cancelled' || e?.kind === 'declined') {
      state.recv = freshRecv(input);
      state.recv.notice = partialText(e);
    } else {
      state.recv.phase = 'error';
      state.recv.error = e;
    }
  }
  render();
}

function partialText(e, shown) {
  if (shown && e?.kind === 'connectionLost') return e.partial ? `Partial data kept in ${e.partial}` : null;
  return e?.partial
    ? `Partial data kept in ${e.partial} for a day. Receive again into the same folder to resume.`
    : null;
}

function onRecvEvent(ev) {
  const r = state.recv;
  switch (ev.type) {
    case 'connected':
      r.connected = true;
      break;
    case 'offer':
      r.offer = ev;
      r.phase = 'offer';
      break;
    case 'path':
      if (r.xfer) r.xfer.path = ev.kind;
      else r.path = ev.kind;
      return updateTransfer(r.xfer);
    case 'progress':
      if (r.xfer) track(r.xfer, ev.done);
      return updateTransfer(r.xfer);
    case 'shareQuestion':
      // May arrive before the last progress update; the transfer view picks up where it left off.
      r.shareQ = { name: ev.senderName, fingerprint: ev.senderFingerprint };
      break;
    case 'shareNotDelivered':
      r.shareNotDelivered = true;
      break;
    case 'shareDelivered':
      r.shareDelivered = true;
      break;
    default:
      return;
  }
  render();
}

async function answerShare(share) {
  const r = state.recv;
  r.shareQ = null;
  r.shareAnswer = share;
  render();
  await invoke('answer_share', { share });
}

async function saveSender(r) {
  const save = r.save;
  try {
    await invoke('save_contact_from_transfer', { transferId: r.offer.transferId, name: save.name });
    save.saved = save.name.trim();
    save.error = null;
  } catch (e) {
    save.error = errorText(e);
  }
  render();
}

async function answer(accept) {
  const r = state.recv;
  if (accept) {
    r.phase = 'transfer';
    r.xfer = freshTransfer(r.offer.total, r.offer.present);
    r.xfer.path = r.path ?? null;
    render();
  }
  await invoke('answer', { accept });
}

async function chooseOutDir() {
  const name = await invoke('pick_out_dir');
  if (name) {
    state.outDirName = name;
    render();
  }
}

// ---- progress ----------------------------------------------------------------------------------

const RATE_TAU_MS = 10000;
const RATE_WARMUP_MS = 3000;
const STATS_REFRESH_MS = 1000;

function newMeter(now, done) {
  return { based: false, start: now, t: now, done, rate: null, shownAt: -Infinity, shown: null };
}

/// Exponential moving average of the transfer rate (bytes/s); hidden during warm-up.
function track(x, done) {
  const now = performance.now();
  const m = x.meter;
  x.done = done;
  if (!m.based) {
    // First event only sets the baseline (a resumed transfer starts at its offset, not 0).
    Object.assign(m, { based: true, start: now, t: now, done });
    return;
  }
  const dt = now - m.t;
  if (dt > 0 && done >= m.done) {
    const inst = ((done - m.done) * 1000) / dt;
    const alpha = 1 - Math.exp(-dt / RATE_TAU_MS);
    m.rate = m.rate === null ? inst : m.rate + alpha * (inst - m.rate);
    m.t = now;
    m.done = done;
  }
}

/// Smoothed speed and ETA, recomputed at most once per second.
function statsOf(x) {
  const m = x.meter;
  const now = performance.now();
  if (now - m.shownAt >= STATS_REFRESH_MS) {
    m.shownAt = now;
    const ready = m.rate !== null && m.t - m.start >= RATE_WARMUP_MS;
    m.shown = ready
      ? { speed: m.rate, eta: m.rate > 0 ? (x.total - x.done) / m.rate : null }
      : null;
  }
  return m.shown;
}

function hashingText(x) {
  if (!x || !x.total) return 'Hashing files…';
  const pct = Math.floor(Math.min(100, (x.done / x.total) * 100));
  return `Hashing files… ${pct}% · ${fmtBytes(x.done)} of ${fmtBytes(x.total)}`;
}

function updateHashing(x) {
  const el = document.getElementById('hash-status');
  if (el) el.replaceChildren(hashingText(x));
}

/// Update a running transfer view in place, so the bar can animate between frames.
function updateTransfer(x) {
  if (!x || !document.getElementById('xfer-bar')) return;
  const pct = x.total ? Math.min(100, (x.done / x.total) * 100) : 100;
  const stats = statsOf(x);
  document.getElementById('xfer-pct').textContent = `${Math.floor(pct)}%`;
  document.getElementById('xfer-bar').style.width = `${pct}%`;
  document.getElementById('xfer-done').textContent = `${fmtBytes(x.done)} of ${fmtBytes(x.total)}`;
  document.getElementById('xfer-speed').textContent = stats && stats.speed > 0 ? `${fmtBytes(stats.speed)}/s` : '—';
  document.getElementById('xfer-eta').textContent =
    stats && stats.eta !== null ? fmtDuration(stats.eta) : '—';
  const path = document.getElementById('xfer-path');
  path.replaceChildren(...pathPill(x.path).childNodes);
  path.className = pathPill(x.path).className;
}

function pathPill(path) {
  if (path === 'lan') return h('span', { class: 'pill green' }, icon('link'), h('span', {}, 'Direct · LAN'));
  if (path === 'internet') return h('span', { class: 'pill green' }, icon('link'), h('span', {}, 'Direct · Internet'));
  if (path === 'relay') return h('span', { class: 'pill blue' }, icon('link'), h('span', {}, 'Via relay'));
  return h('span', { class: 'pill' }, h('span', {}, 'Connecting…'));
}

function transferView(label, x) {
  return [
    h(
      'div',
      { class: 'hero' },
      h('div', { class: 'hero-label' }, label),
      h('div', { class: 'hero-value', id: 'xfer-pct' }, '0%'),
      h('div', { class: 'pill-row' }, h('span', { id: 'xfer-path', class: 'pill' })),
    ),
    h('div', { class: 'bar' }, h('div', { id: 'xfer-bar' })),
    h(
      'div',
      { class: 'stats' },
      stat('speed', 'Speed', h('span', { id: 'xfer-speed' }, '—')),
      stat('clock', 'Time left', h('span', { id: 'xfer-eta' }, '—')),
    ),
    h('div', { class: 'note', id: 'xfer-done' }),
  ];
}

function stat(iconName, label, value) {
  return h(
    'div',
    { class: 'stat' },
    h('div', { class: 'stat-icon' }, icon(iconName)),
    h('div', { class: 'stat-label' }, label),
    h('div', { class: 'stat-value' }, value),
  );
}

// ---- tiles -------------------------------------------------------------------------------------

/// Names arrive display-safe from the backend (no control or bidi characters).
function itemTile(item, opts = {}) {
  const ext = item.isDir ? '' : extOf(item.name);
  const tint = item.isDir ? 'teal' : tintOf(ext);
  return h(
    'div',
    {
      class: `tile ${tint}${opts.onClick ? ' clickable' : ''}`,
      title: item.title || item.name,
      onClick: opts.onClick,
    },
    item.isDir
      ? h('div', { class: 'badge count' }, icon('folder'), item.files ? String(item.files) : null)
      : h('div', { class: 'badge' }, ext ? ext.slice(0, 4).toUpperCase() : icon('file')),
    h('div', {}, h('div', { class: 'tile-name' }, item.name), h('div', { class: 'tile-size' }, item.sizeLabel)),
    opts.onRemove &&
      h(
        'button',
        {
          class: 'remove',
          title: 'Remove',
          onClick: (e) => {
            e.stopPropagation();
            opts.onRemove();
          },
        },
        icon('close'),
      ),
  );
}

function grid(tiles, { dim, hint, more = 0 } = {}) {
  const shown = tiles.slice(0, more || tiles.length > GRID_TILES ? GRID_TILES - 1 : GRID_TILES);
  const extra = tiles.length - shown.length + more;
  const cells = [...shown];
  if (extra > 0) cells.push(h('div', { class: 'tile more' }, `+${extra}`));
  const blanks = cells.length ? (4 - (cells.length % 4)) % 4 : GRID_TILES;
  for (let i = 0; i < blanks; i++) cells.push(h('div', { class: 'tile empty' }));
  return h(
    'div',
    { class: 'grid-wrap' },
    h('div', { class: `grid${dim ? ' dim' : ''}` }, cells),
    hint && h('div', { class: 'grid-hint' }, hint),
  );
}

function sendTiles(removable) {
  return state.send.items.map((item) =>
    itemTile(
      { ...item, sizeLabel: fmtBytes(item.bytes) },
      removable
        ? {
            onRemove: async () => {
              state.send.items = await invoke('selection_remove', { id: item.id });
              render();
            },
          }
        : {},
    ),
  );
}

/// Offer entries grouped by their top-level name: a folder becomes one tile.
function offerTiles(offer) {
  const groups = new Map();
  for (const e of offer.entries) {
    const [top, ...rest] = e.name.split('/');
    const g = groups.get(top) || { name: top, isDir: rest.length > 0, files: 0, bytes: 0 };
    g.files += 1;
    g.bytes += e.size;
    g.isDir ||= rest.length > 0;
    groups.set(top, g);
  }
  return [...groups.values()].map((g) => itemTile({ ...g, sizeLabel: fmtBytes(g.bytes) }));
}

// ---- views -------------------------------------------------------------------------------------

function hero(label, value, pills, valueClass = '') {
  return h(
    'div',
    { class: 'hero' },
    h('div', { class: 'hero-label' }, label),
    h('div', { class: `hero-value ${valueClass}` }, value),
    h('div', { class: 'pill-row' }, pills),
  );
}

function pill(tint, text, iconName, spin) {
  return h('span', { class: `pill ${tint}` }, iconName && icon(iconName, spin ? 'spin' : ''), h('span', {}, text));
}

function errorText(e) {
  if (!e) return '';
  switch (e.kind) {
    case 'network':
      return `Couldn't reach the server or the other side. ${e.message}`;
    case 'connectionLost':
      return e.message;
    case 'declined':
      return 'The receiver declined the files.';
    default:
      return e.message || String(e);
  }
}

function addButton() {
  return h(
    'div',
    { class: 'menu-anchor' },
    h('button', { class: 'btn', onClick: toggleMenu }, icon('plus', 'plus'), 'Add'),
    h(
      'div',
      { class: 'menu', id: 'add-menu' },
      h('button', { onClick: () => pick(false) }, icon('file'), 'Files…'),
      h('button', { onClick: () => pick(true) }, icon('folder'), 'Folder…'),
    ),
  );
}

function viewSend() {
  const s = state.send;
  const totalBytes = s.items.reduce((n, i) => n + i.bytes, 0);
  const totalFiles = s.items.reduce((n, i) => n + i.files, 0);
  const cancel = h('button', { class: 'btn', onClick: () => invoke('cancel') }, 'Cancel');

  const addError = s.addError && h('div', { class: 'note error' }, s.addError);

  switch (s.phase) {
    case 'idle':
      if (!s.items.length) {
        return {
          body: [
            hero('Nothing selected yet', '0 B', pill('', 'Drop files or folders'), 'dim'),
            grid([], {
              hint: [icon('up'), 'Drop files or folders here', h('small', {}, 'They are sent end-to-end encrypted')],
            }),
            addError,
          ],
          actions: [addButton()],
        };
      }
      return {
        body: [
          hero(
            `${plural(s.items.length, 'item')} · ${plural(totalFiles, 'file')}`,
            fmtBytes(totalBytes),
            pill('green', 'Ready to send'),
          ),
          grid(sendTiles(true)),
          addError,
        ],
        actions: [
          addButton(),
          h('button', { class: 'btn primary', onClick: startSend }, icon('up'), 'Send'),
        ],
      };
    case 'preparing':
      return {
        body: [
          hero(
            'Preparing',
            fmtBytes(totalBytes),
            h('span', { class: 'pill amber' }, icon('spinner', 'spin'), h('span', { id: 'hash-status' }, hashingText(s.hashing))),
          ),
          grid(sendTiles(false), { dim: true }),
        ],
        actions: [cancel],
      };
    case 'waiting':
    case 'connecting': {
      const waiting = s.phase === 'waiting';
      return {
        body: [
          hero(
            'Tell the receiver this code',
            s.code,
            [
              waiting
                ? h('span', { class: 'pill blue' }, icon('spinner', 'spin'), h('span', { id: 'countdown' }, countdownText()))
                : pill('green', s.receiverAuthed ? 'Receiver authenticated' : 'Receiver joined', 'shield'),
              h('button', { class: 'pill', onClick: copyCode, id: 'copy-btn' }, icon('copy'), h('span', {}, 'Copy')),
            ],
            'code',
          ),
          grid(sendTiles(false), { dim: true }),
          h('div', { class: 'note' }, 'On the other device: open keyp → Receive, or run ', h('b', { class: 'nowrap' }, `keyp recv ${s.code}`)),
          s.rejectedPeer && h('div', { class: 'note' }, s.rejectedPeer),
        ],
        actions: [cancel],
      };
    }
    case 'transfer':
      return {
        body: [...transferView('Sending', s.xfer), grid(sendTiles(false), { dim: true })],
        actions: [cancel],
        after: () => updateTransfer(s.xfer),
      };
    case 'delivered':
      return {
        body: [
          hero('Delivered', fmtBytes(s.total), pill('blue', 'Delivered — waiting for the recipient…', 'spinner', true)),
          grid(sendTiles(false), { dim: true }),
        ],
        actions: [h('button', { class: 'btn', onClick: () => invoke('cancel') }, 'Dismiss')],
      };
    case 'done':
      return {
        body: [
          hero(`Sent ${plural(s.files, 'file')}`, fmtBytes(s.total), pill('green', 'Delivered and verified', 'check')),
          grid(sendTiles(false)),
          recipientNote(s),
        ],
        actions: [
          h(
            'button',
            {
              class: 'btn',
              onClick: async () => {
                await invoke('selection_clear');
                state.send = freshSend();
                render();
              },
            },
            icon('plus', 'plus'),
            'Send more',
          ),
        ],
      };
    case 'error':
      return {
        body: [
          hero('Not sent', fmtBytes(totalBytes), pill('red', 'Failed', 'close'), 'dim'),
          h('div', { class: 'note error' }, errorText(s.error)),
          grid(sendTiles(false), { dim: true }),
        ],
        actions: [
          h(
            'button',
            {
              class: 'btn',
              onClick: () => {
                state.send = freshSend(s.items);
                render();
              },
            },
            'Back',
          ),
          h('button', { class: 'btn primary', onClick: startSend }, 'Try again'),
        ],
      };
  }
}

function nameForm(save, placeholder, onSave, onSkip, saveLabel = 'Save') {
  const input = h('input', {
    class: 'text-input',
    placeholder,
    value: save.name,
    spellcheck: 'false',
    autocomplete: 'off',
    onInput: (e) => {
      save.name = e.target.value;
      document.getElementById('save-btn').disabled = !save.name.trim();
    },
    onKeydown: (e) => e.key === 'Enter' && save.name.trim() && onSave(),
  });
  return h(
    'div',
    { class: 'inline-form' },
    input,
    h('button', { class: 'btn small primary', id: 'save-btn', onClick: onSave, disabled: !save.name.trim() }, saveLabel),
    onSkip && h('button', { class: 'btn small', onClick: onSkip }, 'Skip'),
  );
}

/// 64 hex chars as 16 groups of 4 (display only; stored fingerprints stay ungrouped).
function groupFingerprint(hex) {
  return (hex.match(/.{1,4}/g) || []).join(' ');
}

/// What the sender learns about the recipient after delivery (text only: names come from disk).
function recipientNote(s) {
  const r = s.recipient;
  if (!r) return null;
  if (r.name) return h('div', { class: 'note' }, `received by ${r.name}`);
  if (!r.fingerprint) return h('div', { class: 'note' }, 'Recipient did not share their identity');
  if (s.save.saved) return h('div', { class: 'note' }, `Saved as ${s.save.saved}`);
  if (s.save.skipped) return h('div', { class: 'note' }, 'Recipient shared their identity');
  return h(
    'div',
    { class: 'note-block' },
    h('div', { class: 'note' }, 'Recipient shared their identity'),
    h('div', { class: 'mono' }, groupFingerprint(r.fingerprint)),
    h(
      'div',
      { class: 'note' },
      `Ask the recipient to open Settings (or run \`keyp identity show\`) and compare.${
        s.code ? ' The code already proved who received it; this check is optional.' : ''
      }`,
    ),
    nameForm(
      s.save,
      'Name this contact',
      async () => {
        try {
          await invoke('save_contact_from_transfer', { transferId: r.transferId, name: s.save.name });
          s.save.saved = s.save.name.trim();
        } catch (e) {
          s.save.error = errorText(e);
        }
        render();
      },
      () => {
        s.save.skipped = true;
        render();
      },
      'Matches — save',
    ),
    s.save.error && h('div', { class: 'note error' }, s.save.error),
  );
}

function senderSaveForm(r) {
  if (r.offer?.senderName) return null;
  if (r.save.saved) return h('div', { class: 'note' }, `Saved sender as ${r.save.saved}`);
  return h(
    'div',
    { class: 'note-block' },
    h('div', { class: 'note' }, 'Save sender as contact'),
    nameForm(r.save, 'Name', () => saveSender(r)),
    r.save.error && h('div', { class: 'note error' }, r.save.error),
  );
}

function viewReceive() {
  const r = state.recv;
  const cancel = h('button', { class: 'btn', onClick: () => invoke('cancel') }, 'Cancel');
  const folder = state.outDirName || basename(state.settings?.downloadDir || 'Downloads');

  switch (r.phase) {
    case 'idle': {
      const input = h('input', {
        class: `code-input${r.input.startsWith('kp_') ? ' long' : ''}`,
        placeholder: '7-guitar-revenge',
        value: r.input,
        spellcheck: 'false',
        autocomplete: 'off',
        autocapitalize: 'off',
        onInput: (e) => {
          r.input = e.target.value;
          e.target.classList.toggle('long', r.input.trim().startsWith('kp_'));
          document.getElementById('recv-btn').disabled = !r.input.trim();
        },
        onKeydown: (e) => e.key === 'Enter' && startReceive(),
      });
      queueMicrotask(() => input.focus());
      return {
        body: [
          h(
            'div',
            { class: 'hero' },
            h('div', { class: 'hero-label' }, 'Enter the code from the sender'),
            input,
            h(
              'div',
              { class: 'pill-row' },
              h('button', { class: 'pill', onClick: chooseOutDir, title: state.outDirName ? null : state.settings?.downloadDir }, icon('down'), h('span', {}, `Save to ${folder}`)),
            ),
          ),
          grid([], { hint: [icon('down'), 'Incoming files appear here', h('small', {}, 'A kp_… key works too')] }),
          r.notice && h('div', { class: 'note' }, r.notice),
        ],
        actions: [
          h(
            'button',
            { class: 'btn primary', id: 'recv-btn', onClick: startReceive, disabled: !r.input.trim() },
            icon('down'),
            'Receive',
          ),
        ],
      };
    }
    case 'connecting':
      return {
        body: [
          hero(
            r.connected ? 'Connected to the sender' : 'Looking for the sender',
            r.input.trim(),
            pill('blue', r.connected ? 'Waiting for the offer…' : 'Connecting…', 'spinner', true),
            r.input.trim().startsWith('kp_') ? 'dim' : 'code',
          ),
          grid([], { dim: true }),
        ],
        actions: [cancel],
      };
    case 'offer': {
      const o = r.offer;
      return {
        body: [
          hero(
            `${plural(o.files, 'file')} offered`,
            fmtBytes(o.total),
            o.newSender ? pill('amber', `New sender · ${senderTail(o.sender)}`, 'shield') : pill('green', capitalize(o.sender), 'shield'),
          ),
          grid(offerTiles(o), { more: o.more }),
          o.present > 0 && h('div', { class: 'note' }, `Resuming: ${fmtBytes(o.present)} already here.`),
          h('div', { class: 'note' }, `Saving to ${folder}`),
        ],
        actions: [
          h('button', { class: 'btn', onClick: () => answer(false) }, 'Decline'),
          h('button', { class: 'btn primary', onClick: () => answer(true) }, icon('check'), 'Accept'),
        ],
      };
    }
    case 'transfer':
      if (r.shareQ) {
        queueMicrotask(() => document.getElementById('share-no')?.focus());
        return {
          body: [
            hero('Files received', fmtBytes(r.offer.total), pill('green', 'Verified', 'check')),
            h('div', { class: 'question' }, `Show your identity to ${r.shareQ.name || `${r.shareQ.fingerprint.slice(0, 16)}…`} so they can save you?`),
            senderSaveForm(r),
          ],
          actions: [
            h('button', { class: 'btn', id: 'share-no', onClick: () => answerShare(false) }, 'No'),
            h('button', { class: 'btn primary', onClick: () => answerShare(true) }, 'Yes'),
          ],
        };
      }
      return {
        body: [...transferView('Receiving', r.xfer), grid(offerTiles(r.offer), { dim: true, more: r.offer.more })],
        actions: [cancel],
        after: () => updateTransfer(r.xfer),
      };
    case 'done': {
      const res = r.result;
      const tiles = res.items.map((item) =>
        itemTile({ name: item.name, isDir: item.isDir, sizeLabel: '' }, { onClick: () => invoke('reveal', { id: item.id }) }),
      );
      return {
        body: [
          hero(`Received ${plural(res.files, 'file')}`, fmtBytes(res.bytes), pill('green', 'Verified', 'check')),
          grid(tiles, { more: res.more }),
          h('div', { class: 'note' }, `Saved to ${folder}. Click a tile to show it.`),
          res.more > 0 && h('div', { class: 'note' }, `…and ${res.more} more not shown.`),
          r.shareDelivered && h('div', { class: 'note' }, 'Your identity was shared.'),
          r.shareNotDelivered && h('div', { class: 'note' }, 'The sender did not wait for your identity.'),
          senderSaveForm(r),
        ],
        actions: [
          h('button', { class: 'btn', onClick: () => res.items[0] && invoke('reveal', { id: res.items[0].id }) }, icon('folder'), 'Show in Finder'),
          h(
            'button',
            {
              class: 'btn primary',
              onClick: () => {
                state.recv = freshRecv();
                render();
              },
            },
            'Done',
          ),
        ],
      };
    }
    case 'error':
      return {
        body: [
          hero('Not received', r.input.trim(), pill('red', 'Failed', 'close'), 'dim'),
          h('div', { class: 'note error' }, errorText(r.error)),
          partialText(r.error, true) && h('div', { class: 'note' }, partialText(r.error, true)),
          grid([], { dim: true }),
        ],
        actions: [
          h(
            'button',
            {
              class: 'btn primary',
              onClick: () => {
                state.recv = freshRecv(r.input);
                render();
              },
            },
            'Back',
          ),
        ],
      };
  }
}

function senderTail(label) {
  const m = /fingerprint ([0-9a-f]+)/.exec(label);
  return m ? m[1].slice(0, 8) : 'unverified';
}

function capitalize(s) {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function viewSettings() {
  const view = state.settings;
  const s = view.settings;
  const field = (label, key, placeholder) =>
    h(
      'div',
      { class: 'field' },
      h('label', {}, label),
      h('input', {
        value: s[key],
        placeholder,
        spellcheck: 'false',
        autocomplete: 'off',
        onInput: (e) => (s[key] = e.target.value.trim()),
      }),
    );
  const strict = h('button', {
    class: `switch${s.strict ? ' on' : ''}`,
    'aria-label': 'Only known senders',
    onClick: (e) => {
      s.strict = !s.strict;
      e.currentTarget.classList.toggle('on', s.strict);
    },
  });

  const choice = (value, label) =>
    h(
      'button',
      {
        class: `choice${s.shareIdentity === value ? ' on' : ''}`,
        role: 'radio',
        'aria-checked': String(s.shareIdentity === value),
        onClick: (e) => {
          s.shareIdentity = value;
          for (const b of e.currentTarget.parentNode.children) {
            const on = b === e.currentTarget;
            b.classList.toggle('on', on);
            b.setAttribute('aria-checked', String(on));
          }
        },
      },
      h('span', { class: 'radio' }),
      h('span', {}, label),
    );

  return {
    body: [
      state.settingsBanner && h('div', { class: 'banner' }, 'Set your keyp server to start sending and receiving.'),
      state.settingsError && h('div', { class: 'note error' }, state.settingsError),
      h('div', { class: 'section-title' }, 'Server'),
      h(
        'div',
        { class: 'card' },
        field('Relay', 'relayUrl', view.builtinRelay || 'host:7824'),
        field('Discovery', 'discoveryUrl', view.builtinDiscovery || 'host:8443'),
      ),
      (view.builtinRelay || view.builtinDiscovery) &&
        h('div', { class: 'note' }, 'Leave a field blank to use the built-in keyp server shown in it.'),
      view.envOverride && h('div', { class: 'note' }, 'KEYP_RELAY_URL / KEYP_DISCOVERY_URL are set and take precedence.'),
      state.checks &&
        h(
          'div',
          { class: 'checks' },
          state.checks === 'running'
            ? h('div', { class: 'check' }, icon('spinner', 'spin'), 'Checking…')
            : state.checks.map((c) =>
                h('div', { class: 'check' }, h('span', { class: `dot${c.ok ? '' : ' fail'}` }), h('span', {}, c.name), h('span', { class: 'detail' }, c.detail)),
              ),
        ),
      h('div', { class: 'section-title' }, 'Receiving'),
      h(
        'div',
        { class: 'card' },
        h(
          'div',
          { class: 'field' },
          h('div', { class: 'grow' }, 'Only known senders', h('small', {}, 'Refuse senders you have not received from before')),
          strict,
        ),
      ),
      h('div', { class: 'section-title' }, 'After a transfer, show my identity to the sender'),
      h(
        'div',
        { class: 'card', role: 'radiogroup' },
        choice('ask', 'Ask'),
        choice('never', 'Never'),
        choice('contacts', 'Automatically to named contacts'),
      ),
      h('div', { class: 'section-title' }, 'This device'),
      h(
        'div',
        { class: 'card' },
        h('div', { class: 'field' }, h('div', { class: 'grow' }, 'Fingerprint', h('div', { class: 'mono' }, groupFingerprint(view.fingerprint)))),
      ),
    ],
    actions: [
      h('button', { class: 'btn', onClick: checkConnection }, icon('link'), 'Check'),
      h('button', { class: 'btn primary', onClick: saveSettings }, icon('check'), 'Save'),
    ],
  };
}

// ---- contacts ----------------------------------------------------------------------------------

async function loadContacts() {
  const c = state.contacts;
  try {
    c.list = await invoke('list_contacts');
  } catch (e) {
    c.error = errorText(e);
  }
}

/// Run a contacts action, then refresh the list; failures show in the view.
async function contactsAct(fn, msg) {
  const c = state.contacts;
  c.error = null;
  c.msg = null;
  try {
    await fn();
    if (msg !== undefined) c.msg = msg;
  } catch (e) {
    c.error = errorText(e);
  }
  await loadContacts();
  render();
}

function ask(text, run) {
  state.contacts.confirm = { text, run };
  render();
}

function exportIdentity() {
  contactsAct(async () => {
    if (!(await invoke('pick_export_path'))) throw { message: 'Export cancelled.' };
    try {
      await invoke('export_identity');
    } catch (e) {
      if (/exists/i.test(String(e?.message ?? e))) {
        throw { message: 'A file with that name already exists — choose a new name.' };
      }
      throw e;
    }
  }, 'Identity exported.');
}

function importIdentity() {
  contactsAct(async () => {
    if (!(await invoke('pick_import_path'))) throw { message: 'Import cancelled.' };
    await runImport(false);
  });
}

/// Import the file picked last; `force` replaces a different identity.
async function runImport(force) {
  const c = state.contacts;
  try {
    await invoke('import_identity', { force });
    c.msg = 'Restart the app to use the imported identity.';
  } catch (e) {
    if (e?.kind === 'busy') throw { message: 'Finish the transfer first.' };
    if (!force && /identity differs/.test(e?.message || '')) {
      ask('This replaces your current identity. The current one is backed up. Continue?', async () => {
        await contactsAct(() => runImport(true));
      });
      return;
    }
    throw e;
  }
}

function viewContacts() {
  const c = state.contacts;
  const shortFp = (fp) => `${fp.slice(0, 16)}…`;

  const row = (contact) => {
    const key = contact.fingerprint;
    const renaming = c.renaming === key;
    return h(
      'div',
      { class: 'field contact' },
      h(
        'div',
        { class: 'grow' },
        renaming
          ? h('input', {
              class: 'text-input',
              value: c.renameText,
              placeholder: 'Name',
              spellcheck: 'false',
              onInput: (e) => (c.renameText = e.target.value),
              onKeydown: (e) => {
                if (e.key === 'Enter') renameContact(contact);
                if (e.key === 'Escape') {
                  c.renaming = null;
                  render();
                }
              },
            })
          : h('div', { class: 'contact-name' }, contact.name || 'Unnamed'),
        h('small', { class: 'mono-small', title: key }, `${shortFp(key)} · first seen ${new Date(contact.firstSeen * 1000).toLocaleDateString()}`),
      ),
      renaming
        ? [
            h('button', { class: 'btn small primary', onClick: () => renameContact(contact) }, 'Save'),
            h('button', { class: 'btn small', onClick: () => { c.renaming = null; render(); } }, 'Cancel'),
          ]
        : [
            h('button', { class: 'btn small', onClick: () => { c.renaming = key; c.renameText = contact.name || ''; render(); } }, 'Rename'),
            h('button', { class: 'btn small', onClick: () => ask(`Delete ${contact.name || 'this contact'}?`, () => contactsAct(() => invoke('remove_contact', { key }))) }, 'Delete'),
          ],
    );
  };

  const addName = h('input', {
    class: 'text-input',
    placeholder: 'Name',
    value: c.add.name,
    spellcheck: 'false',
    onInput: (e) => (c.add.name = e.target.value),
  });
  const addFp = h('input', {
    class: 'text-input',
    placeholder: 'Fingerprint (64 hex characters)',
    value: c.add.fingerprint,
    spellcheck: 'false',
    autocomplete: 'off',
    onInput: (e) => (c.add.fingerprint = e.target.value),
  });

  return {
    body: [
      c.confirm &&
        h(
          'div',
          { class: 'note-block' },
          h('div', { class: 'note' }, c.confirm.text),
          h(
            'div',
            { class: 'inline-form' },
            h('button', { class: 'btn small', onClick: () => { c.confirm = null; render(); } }, 'Cancel'),
            h('button', { class: 'btn small primary', onClick: () => { const run = c.confirm.run; c.confirm = null; run(); } }, 'Confirm'),
          ),
        ),
      c.error && h('div', { class: 'note error' }, c.error),
      c.msg && h('div', { class: 'note' }, c.msg),
      h('div', { class: 'section-title' }, 'Contacts'),
      c.list.length
        ? h('div', { class: 'card' }, c.list.map(row))
        : h('div', { class: 'note' }, 'No contacts yet.'),
      h('div', { class: 'section-title' }, 'Add by fingerprint'),
      h(
        'div',
        { class: 'card' },
        h('div', { class: 'field' }, addName),
        h('div', { class: 'field' }, addFp),
        h(
          'div',
          { class: 'field' },
          h('div', { class: 'grow' }),
          h(
            'button',
            {
              class: 'btn small primary',
              onClick: () =>
                contactsAct(async () => {
                  await invoke('save_contact', { name: c.add.name, fingerprint: c.add.fingerprint });
                  c.add = { name: '', fingerprint: '' };
                }),
            },
            'Add',
          ),
        ),
      ),
      h('div', { class: 'section-title' }, 'Identity'),
      h('div', { class: 'note warn' }, 'This file is your secret key. Keep it private.'),
    ],
    actions: [
      h('button', { class: 'btn', onClick: copyFingerprint }, icon('copy'), 'Copy my fingerprint'),
      h('button', { class: 'btn', onClick: exportIdentity }, icon('up'), 'Export identity…'),
      h('button', { class: 'btn', onClick: importIdentity }, icon('down'), 'Import identity…'),
    ],
  };
}

function renameContact(contact) {
  const c = state.contacts;
  const name = c.renameText;
  c.renaming = null;
  contactsAct(async () => {
    await invoke('save_contact', { name, fingerprint: contact.fingerprint });
  });
}

async function copyFingerprint() {
  try {
    await navigator.clipboard.writeText(state.settings.fingerprint);
    state.contacts.msg = 'Fingerprint copied.';
    state.contacts.error = null;
    render();
  } catch {
    // Clipboard refused: the fingerprint is shown in Settings.
  }
}

// ---- settings ----------------------------------------------------------------------------------

async function loadSettings() {
  state.settings = await invoke('get_settings');
}

function openSettings(banner = false) {
  if (state.mode !== 'settings') state.back = state.mode;
  state.settingsBanner = banner;
  state.settingsError = null;
  state.checks = null;
  state.mode = 'settings';
  render();
}

async function saveSettings() {
  try {
    await invoke('save_settings', { settings: state.settings.settings });
  } catch (e) {
    state.settingsError = errorText(e);
    return render();
  }
  state.settingsError = null;
  await loadSettings();
  state.mode = state.back;
  render();
}

/// Check the values on screen without saving them; only Save writes config.toml.
async function checkConnection() {
  state.checks = 'running';
  render();
  state.checks = await invoke('check_connection', { settings: state.settings.settings });
  render();
}

// ---- chrome ------------------------------------------------------------------------------------

async function switchMode(mode) {
  state.mode = mode;
  if (mode === 'contacts') {
    state.contacts.error = null;
    state.contacts.msg = null;
    state.contacts.confirm = null;
    await loadContacts();
  }
  render();
}

function toggleMenu(e) {
  e.stopPropagation();
  document.getElementById('add-menu')?.classList.toggle('open');
}

function closeMenu() {
  document.getElementById('add-menu')?.classList.remove('open');
}

function countdownText() {
  const left = Math.max(0, CODE_TTL_MS - (Date.now() - state.send.codeAt));
  return `Waiting · ${fmtDuration(left / 1000)}`;
}

async function copyCode() {
  try {
    await navigator.clipboard.writeText(state.send.code);
    const btn = document.getElementById('copy-btn');
    btn?.replaceChildren(icon('check'), h('span', {}, 'Copied'));
  } catch {
    // Clipboard refused: the code is selectable text anyway.
  }
}

function render() {
  const settings = state.mode === 'settings';
  document.body.classList.toggle('in-settings', settings);
  for (const btn of document.querySelectorAll('.mode-btn')) {
    btn.classList.toggle('active', btn.dataset.mode === state.mode);
  }
  const title = document.getElementById('title');
  title.replaceChildren(
    h('button', { class: 'icon-btn', onClick: () => switchMode(state.back), title: 'Back' }, icon('back')),
    'Settings',
  );
  document.getElementById('settings-btn').style.visibility = settings ? 'hidden' : 'visible';

  const view = settings
    ? viewSettings()
    : state.mode === 'send'
      ? viewSend()
      : state.mode === 'contacts'
        ? viewContacts()
        : viewReceive();
  document.getElementById('content').replaceChildren(...view.body.flat().filter(Boolean));
  document.getElementById('actions').replaceChildren(...view.actions);
  view.after?.();
}

// ---- start -------------------------------------------------------------------------------------

function wireChrome() {
  document.getElementById('settings-btn').append(icon('gear'));
  document.getElementById('settings-btn').addEventListener('click', () => openSettings(false));
  document.getElementById('drop-veil-icon').append(icon('plus'));
  for (const btn of document.querySelectorAll('.mode-btn')) {
    btn.addEventListener('click', () => switchMode(btn.dataset.mode));
  }
  document.addEventListener('click', closeMenu);

  // Only the veil: Rust adds what was dropped and reports it below.
  getCurrentWebview().onDragDropEvent((event) => {
    const { type } = event.payload;
    const accepting = state.mode !== 'settings' && !busy();
    if (type === 'enter' || type === 'over') document.body.classList.toggle('dragging', accepting);
    else document.body.classList.remove('dragging');
  });
  listen('selection-changed', (event) => showSelection(event.payload));
  listen('selection-refused', (event) => showAddError({ message: event.payload }));

  setInterval(() => {
    const el = document.getElementById('countdown');
    if (el && state.send.phase === 'waiting') el.textContent = countdownText();
  }, 1000);
}

async function start() {
  wireChrome();
  try {
    await loadSettings();
  } catch (e) {
    state.settings = {
      settings: { relayUrl: '', discoveryUrl: '', strict: false, shareIdentity: 'ask' },
      envOverride: false,
      ready: false,
      fingerprint: '',
      downloadDir: '',
    };
    console.error(e);
  }
  if (!serverReady()) openSettings(true);
  else render();
}

start();
