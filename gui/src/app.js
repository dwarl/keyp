// keyp window: send by short code, receive by code or kp_ key, settings.
// Everything a peer controls (file names, labels, messages) goes into the page as text, never HTML.

const { invoke, Channel } = window.__TAURI__.core;
const { getCurrentWebview } = window.__TAURI__.webview;
const dialog = window.__TAURI__.dialog;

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
  mode: 'send', // 'send' | 'receive' | 'settings'
  back: 'send',
  dragging: false,
  settings: null,
  settingsBanner: false,
  checks: null,
  send: freshSend(),
  recv: freshRecv(),
};

function freshSend(items = []) {
  return { phase: 'idle', items, code: null, codeAt: 0, total: 0, files: 0, xfer: null, error: null };
}

function freshRecv(input = '') {
  return { phase: 'idle', input, offer: null, connected: false, xfer: null, result: null, error: null, notice: null };
}

function freshTransfer(total, done = 0) {
  return { total, done, direct: null, samples: [[performance.now(), done]] };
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

async function addPaths(paths) {
  if (!paths?.length) return;
  if (state.send.phase !== 'idle') {
    if (busy()) return;
    state.send = freshSend(state.send.phase === 'done' ? [] : state.send.items);
  }
  const found = await invoke('inspect', { paths });
  const known = new Set(state.send.items.map((i) => i.path));
  for (const item of found) if (!known.has(item.path)) state.send.items.push(item);
  if (state.mode !== 'send') switchMode('send');
  else render();
}

async function pick(directory) {
  closeMenu();
  const chosen = await dialog.open({ multiple: !directory, directory });
  if (chosen) addPaths(Array.isArray(chosen) ? chosen : [chosen]);
}

async function startSend() {
  if (!serverReady()) return openSettings(true);
  const s = state.send;
  s.phase = 'preparing';
  s.error = null;
  render();
  const events = new Channel();
  events.onmessage = onSendEvent;
  try {
    await invoke('send', { paths: s.items.map((i) => i.path), events });
    s.phase = 'done';
  } catch (e) {
    if (e?.kind === 'cancelled') s.phase = 'idle';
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
    case 'connected':
      s.phase = 'transfer';
      s.xfer = freshTransfer(s.total);
      break;
    case 'path':
      if (s.xfer) s.xfer.direct = ev.direct;
      return updateTransfer(s.xfer);
    case 'progress':
      if (s.xfer) track(s.xfer, ev.done);
      return updateTransfer(s.xfer);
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
    state.recv.result = await invoke('receive', {
      input,
      outDir: state.settings.downloadDir,
      events,
    });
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

function partialText(e) {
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
      if (r.xfer) r.xfer.direct = ev.direct;
      else r.direct = ev.direct;
      return updateTransfer(r.xfer);
    case 'progress':
      if (r.xfer) track(r.xfer, ev.done);
      return updateTransfer(r.xfer);
    default:
      return;
  }
  render();
}

async function answer(accept) {
  const r = state.recv;
  if (accept) {
    r.phase = 'transfer';
    r.xfer = freshTransfer(r.offer.total, r.offer.present);
    r.xfer.direct = r.direct ?? null;
    render();
  }
  await invoke('answer', { accept });
}

async function chooseOutDir() {
  const dir = await dialog.open({ directory: true, defaultPath: state.settings.downloadDir });
  if (dir) {
    state.settings.downloadDir = dir;
    render();
  }
}

// ---- progress ----------------------------------------------------------------------------------

function track(x, done) {
  const now = performance.now();
  x.done = done;
  x.samples.push([now, done]);
  while (x.samples.length > 2 && now - x.samples[0][0] > 3000) x.samples.shift();
}

function speedOf(x) {
  const [t0, d0] = x.samples[0];
  const [t1, d1] = x.samples[x.samples.length - 1];
  return t1 > t0 ? ((d1 - d0) * 1000) / (t1 - t0) : 0;
}

/// Update a running transfer view in place, so the bar can animate between frames.
function updateTransfer(x) {
  if (!x || !document.getElementById('xfer-bar')) return;
  const pct = x.total ? Math.min(100, (x.done / x.total) * 100) : 100;
  const speed = speedOf(x);
  document.getElementById('xfer-pct').textContent = `${Math.floor(pct)}%`;
  document.getElementById('xfer-bar').style.width = `${pct}%`;
  document.getElementById('xfer-done').textContent = `${fmtBytes(x.done)} of ${fmtBytes(x.total)}`;
  document.getElementById('xfer-speed').textContent = speed > 0 ? `${fmtBytes(speed)}/s` : '—';
  document.getElementById('xfer-eta').textContent =
    speed > 0 ? fmtDuration((x.total - x.done) / speed) : '—';
  const path = document.getElementById('xfer-path');
  path.replaceChildren(...pathPill(x.direct).childNodes);
  path.className = pathPill(x.direct).className;
}

function pathPill(direct) {
  if (direct === true) return h('span', { class: 'pill green' }, icon('link'), h('span', {}, 'Direct'));
  if (direct === false) return h('span', { class: 'pill blue' }, icon('link'), h('span', {}, 'Via relay'));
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
  return state.send.items.map((item, i) =>
    itemTile(
      { ...item, sizeLabel: fmtBytes(item.bytes) },
      removable
        ? {
            onRemove: () => {
              state.send.items.splice(i, 1);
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

  switch (s.phase) {
    case 'idle':
      if (!s.items.length) {
        return {
          body: [
            hero('Nothing selected yet', '0 B', pill('', 'Drop files or folders'), 'dim'),
            grid([], {
              hint: [icon('up'), 'Drop files or folders here', h('small', {}, 'They are sent end-to-end encrypted')],
            }),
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
        ],
        actions: [
          addButton(),
          h('button', { class: 'btn primary', onClick: startSend }, icon('up'), 'Send'),
        ],
      };
    case 'preparing':
      return {
        body: [
          hero('Preparing', fmtBytes(totalBytes), pill('amber', 'Hashing files…', 'spinner', true)),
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
                : pill('green', 'Receiver joined', 'shield'),
              h('button', { class: 'pill', onClick: copyCode, id: 'copy-btn' }, icon('copy'), h('span', {}, 'Copy')),
            ],
            'code',
          ),
          grid(sendTiles(false), { dim: true }),
          h('div', { class: 'note' }, 'On the other device: open keyp → Receive, or run ', h('b', { class: 'nowrap' }, `keyp recv ${s.code}`)),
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
    case 'done':
      return {
        body: [
          hero(`Sent ${plural(s.files, 'file')}`, fmtBytes(s.total), pill('green', 'Delivered and verified', 'check')),
          grid(sendTiles(false)),
        ],
        actions: [
          h(
            'button',
            {
              class: 'btn',
              onClick: () => {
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

function viewReceive() {
  const r = state.recv;
  const cancel = h('button', { class: 'btn', onClick: () => invoke('cancel') }, 'Cancel');
  const folder = basename(state.settings?.downloadDir || 'Downloads');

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
              h('button', { class: 'pill', onClick: chooseOutDir, title: state.settings?.downloadDir }, icon('down'), h('span', {}, `Save to ${folder}`)),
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
      return {
        body: [...transferView('Receiving', r.xfer), grid(offerTiles(r.offer), { dim: true, more: r.offer.more })],
        actions: [cancel],
        after: () => updateTransfer(r.xfer),
      };
    case 'done': {
      const res = r.result;
      const tiles = res.items.map((item) =>
        itemTile({ name: item.name, isDir: item.isDir, sizeLabel: '' }, { onClick: () => invoke('reveal', { path: item.path }) }),
      );
      return {
        body: [
          hero(`Received ${plural(res.files, 'file')}`, fmtBytes(res.bytes), pill('green', 'Verified', 'check')),
          grid(tiles, { more: res.more }),
          h('div', { class: 'note' }, `Saved to ${folder}. Click a tile to show it.`),
          res.more > 0 && h('div', { class: 'note' }, `…and ${res.more} more not shown.`),
        ],
        actions: [
          h('button', { class: 'btn', onClick: () => res.items[0] && invoke('reveal', { path: res.items[0].path }) }, icon('folder'), 'Show in Finder'),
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
          partialText(r.error) && h('div', { class: 'note' }, partialText(r.error)),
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

  return {
    body: [
      state.settingsBanner && h('div', { class: 'banner' }, 'Set your keyp server to start sending and receiving.'),
      h('div', { class: 'section-title' }, 'Server'),
      h('div', { class: 'card' }, field('Relay', 'relayUrl', 'host:7824'), field('Discovery', 'discoveryUrl', 'host:8443')),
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
      h('div', { class: 'section-title' }, 'This device'),
      h(
        'div',
        { class: 'card' },
        h('div', { class: 'field' }, h('div', { class: 'grow' }, 'Fingerprint', h('div', { class: 'mono' }, view.fingerprint))),
      ),
    ],
    actions: [
      h('button', { class: 'btn', onClick: checkConnection }, icon('link'), 'Check'),
      h('button', { class: 'btn primary', onClick: saveSettings }, icon('check'), 'Save'),
    ],
  };
}

// ---- settings ----------------------------------------------------------------------------------

async function loadSettings() {
  const downloadDir = state.settings?.downloadDir;
  state.settings = await invoke('get_settings');
  if (downloadDir) state.settings.downloadDir = downloadDir;
}

function openSettings(banner = false) {
  if (state.mode !== 'settings') state.back = state.mode;
  state.settingsBanner = banner;
  state.checks = null;
  state.mode = 'settings';
  render();
}

async function saveSettings() {
  await invoke('save_settings', { settings: state.settings.settings });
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

function switchMode(mode) {
  state.mode = mode;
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

  const view = settings ? viewSettings() : state.mode === 'send' ? viewSend() : viewReceive();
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

  getCurrentWebview().onDragDropEvent((event) => {
    const { type, paths } = event.payload;
    const accepting = state.mode !== 'settings' && !busy();
    if (type === 'enter' || type === 'over') document.body.classList.toggle('dragging', accepting);
    else if (type === 'leave') document.body.classList.remove('dragging');
    else if (type === 'drop') {
      document.body.classList.remove('dragging');
      if (accepting) addPaths(paths);
    }
  });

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
      settings: { relayUrl: '', discoveryUrl: '', strict: false },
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
