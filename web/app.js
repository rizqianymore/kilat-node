'use strict';

/* ------------------------------------------------------------------------- */
/* Small utilities                                                           */
/* ------------------------------------------------------------------------- */

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => Array.from(el.querySelectorAll(sel));
const REFRESH_MS = 5000;

const state = { status: null, supply: null, peers: [], blocks: [], mempool: [] };
let refreshTimer = null;
let renderToken = 0;

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}

function short(value, head = 10, tail = 6) {
  const s = String(value ?? '');
  if (s.length <= head + tail + 1) return s;
  return s.slice(0, head) + '…' + s.slice(-tail);
}

function shortAddr(addr) {
  return short(addr, 9, 7);
}

function shortHash(hash) {
  return short(hash, 8, 8);
}

function fmtAmount(base) {
  const b = BigInt(base ?? 0);
  const negative = b < 0n;
  const s = (negative ? -b : b).toString().padStart(9, '0');
  const whole = s.slice(0, -8).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return (negative ? '-' : '') + whole + '.' + s.slice(-8);
}

function fmtTime(ts) {
  if (!ts) return '—';
  return new Date(Number(ts) * 1000).toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit'
  });
}

function ago(ts) {
  if (!ts) return '—';
  const diff = Date.now() / 1000 - Number(ts);
  if (diff < 0) return 'in ' + human(diff * -1);
  return human(diff) + ' ago';
}

function human(seconds) {
  const s = Math.floor(seconds);
  if (s < 60) return s + 's';
  const m = Math.floor(s / 60);
  if (m < 60) return m + 'm';
  const h = Math.floor(m / 60);
  if (h < 48) return h + 'h';
  return Math.floor(h / 24) + 'd';
}

function copyButton(value, label = 'Copy', extra = '') {
  return `<button type="button" class="btn btn-outline-secondary copy-btn align-baseline ${extra}" data-copy="${esc(value)}">${esc(label)}</button>`;
}

/* ------------------------------------------------------------------------- */
/* Hashing (WebCrypto with a pure-JS SHA-256 fallback for non-secure origins) */
/* ------------------------------------------------------------------------- */

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function sha256Sync(input) {
  const bytes = Uint8Array.from(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4, h5, h6, h7].forEach((word, i) => ov.setUint32(i * 4, word, false));
  return out;
}

async function sha256(input) {
  if (globalThis.crypto && globalThis.crypto.subtle) {
    return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', input));
  }
  return sha256Sync(input);
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const clean = String(hex).trim().replace(/^0x/, '');
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) throw new Error('invalid hex');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function u64le(value) {
  let v = BigInt(value ?? 0);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

function concatBytes(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

/** Canonical transaction hash, matching chain-core's CanonicalTx field order. */
async function txHashHex(tx) {
  const canonical = {
    chain_id: tx.chain_id,
    from: tx.from,
    to: tx.to,
    amount: tx.amount,
    fee: tx.fee,
    nonce: tx.nonce,
    timestamp: tx.timestamp,
    unlock_time: tx.unlock_time ?? 0,
    sig_scheme: tx.sig_scheme,
    pq_pubkey: tx.pq_pubkey ?? null,
    multisig: tx.multisig
      ? { threshold: tx.multisig.threshold, approvers: tx.multisig.approvers }
      : null
  };
  return bytesToHex(await sha256(new TextEncoder().encode(JSON.stringify(canonical))));
}

/** RFC 6962 inclusion proof verification (leaf 0x00, node 0x01). */
async function verifyStateProof(rootHex, proof) {
  const enc = new TextEncoder();
  let node = await sha256(concatBytes(
    new Uint8Array([0]),
    enc.encode(proof.address),
    u64le(proof.balance),
    u64le(proof.nonce)
  ));
  const steps = [];
  let index = Number(proof.leaf_index);
  for (const sibling of proof.siblings || []) {
    if (sibling) {
      const sib = hexToBytes(sibling);
      const left = index % 2 === 0 ? node : sib;
      const right = index % 2 === 0 ? sib : node;
      node = await sha256(concatBytes(new Uint8Array([1]), left, right));
      steps.push({ index, direction: index % 2 === 0 ? 'right' : 'left', sibling });
    } else {
      steps.push({ index, direction: 'promoted', sibling: null });
    }
    index = Math.floor(index / 2);
  }
  const computed = bytesToHex(node);
  return { ok: computed.toLowerCase() === String(rootHex).toLowerCase(), computed, steps };
}

/* ------------------------------------------------------------------------- */
/* HTTP + notifications                                                      */
/* ------------------------------------------------------------------------- */

async function api(path) {
  const res = await fetch(path, { headers: { accept: 'application/json' } });
  if (!res.ok) {
    let message = res.statusText;
    try {
      const text = await res.text();
      try { message = JSON.parse(text).error || JSON.parse(text).message || text; }
      catch { message = text; }
    } catch { /* ignore */ }
    const err = new Error(message || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

function setNet(ok, chainId) {
  const dot = $('#netDot');
  const name = $('#netName');
  dot.classList.toggle('live', ok);
  dot.classList.toggle('offline', !ok);
  name.textContent = ok ? (chainId || 'connected') : 'node unreachable';
  if (ok) $('#netBadge').title = 'Node connection: live';
}

function toast(message, kind = 'secondary') {
  const el = document.createElement('div');
  el.className = `toast align-items-center text-bg-${kind} border-0`;
  el.innerHTML = `<div class="d-flex"><div class="toast-body">${esc(message)}</div>` +
    '<button type="button" class="btn-close btn-close-white me-2 m-auto" data-bs-dismiss="toast" aria-label="Close"></button></div>';
  $('#toastArea').appendChild(el);
  const instance = new bootstrap.Toast(el, { delay: 2600 });
  instance.show();
  el.addEventListener('hidden.bs.toast', () => el.remove());
}

document.addEventListener('click', (event) => {
  const button = event.target.closest('.copy-btn');
  if (!button) return;
  event.preventDefault();
  const value = button.dataset.copy || '';
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(value)
      .then(() => toast('Copied to clipboard', 'success'))
      .catch(() => toast('Could not copy', 'danger'));
  } else {
    toast('Clipboard unavailable', 'warning');
  }
});

/* ------------------------------------------------------------------------- */
/* Rendering helpers                                                         */
/* ------------------------------------------------------------------------- */

function loading(message = 'Loading…') {
  return `<div class="card klt-card"><div class="card-body klt-empty">
    <div class="spinner-border spinner-border-sm text-warning me-2" role="status"></div>${esc(message)}
  </div></div>`;
}

function emptyState(message) {
  return `<div class="klt-empty">${esc(message)}</div>`;
}

function statCard(icon, label, value, hint) {
  return `<div class="card klt-card h-100"><div class="card-body klt-stat d-flex gap-3 align-items-start">
    <div class="klt-stat-icon">${esc(icon)}</div>
    <div class="min-w-0">
      <div class="label">${esc(label)}</div>
      <div class="value">${value}</div>
      <div class="hint">${hint || ''}</div>
    </div>
  </div></div>`;
}

function card(title, body, extraClass = '') {
  return `<div class="card klt-card ${extraClass}">
    <div class="card-header d-flex justify-content-between align-items-center gap-2">
      <span>${esc(title)}</span>
    </div>
    <div class="card-body p-0">${body}</div>
  </div>`;
}

function txFlags(tx, now = Date.now() / 1000) {
  const flags = [];
  if ((tx.sig_scheme || '').includes('hybrid')) flags.push('<span class="klt-pill info">PQ</span>');
  if (tx.multisig) {
    flags.push(`<span class="klt-pill">${esc(tx.multisig.threshold)}-of-${esc(tx.multisig.approvers.length)}</span>`);
  }
  if (tx.unlock_time) {
    const locked = Number(tx.unlock_time) > now;
    flags.push(`<span class="klt-pill ${locked ? 'warn' : ''}">${locked ? 'Locked' : 'Unlocked'}</span>`);
  }
  return flags.join(' ');
}

function txAmount(tx) {
  return `<span class="mono">${fmtAmount(tx.amount)}</span> <span class="text-secondary">KLT</span>`;
}

function txRow(entry) {
  const tx = entry.tx;
  return `<tr>
    <td class="mono">${entry.hash ? `<a class="klt-link" href="#/tx/${esc(entry.hash)}" title="${esc(entry.hash)}">${shortHash(entry.hash)}</a>` : '—'}</td>
    <td>
      <a class="klt-link mono" href="#/address/${esc(tx.from)}" title="${esc(tx.from)}">${shortAddr(tx.from)}</a>
      <span class="text-secondary px-1">→</span>
      <a class="klt-link mono" href="#/address/${esc(tx.to)}" title="${esc(tx.to)}">${shortAddr(tx.to)}</a>
    </td>
    <td class="text-end">${txAmount(tx)}</td>
    <td class="text-end mono text-secondary">${fmtAmount(tx.fee)}</td>
    <td>${txFlags(tx)}</td>
    <td>${entry.height !== undefined ? `<a class="klt-link" href="#/block/${entry.height}">#${entry.height}</a>` : '<span class="klt-pill warn">pending</span>'}</td>
  </tr>`;
}

function txTable(entries, emptyMessage = 'No transactions yet') {
  if (!entries.length) return emptyState(emptyMessage);
  return `<div class="table-responsive"><table class="table klt-table align-middle">
    <thead><tr>
      <th>Tx hash</th><th>From → To</th><th class="text-end">Amount</th>
      <th class="text-end">Fee</th><th>Flags</th><th>Block</th>
    </tr></thead>
    <tbody>${entries.map(txRow).join('')}</tbody>
  </table></div>`;
}

function blockTable(blocks) {
  if (!blocks.length) return emptyState('No blocks yet');
  const rows = blocks.slice().sort((a, b) => b.header.height - a.header.height).map((block) => {
    const h = block.header;
    return `<tr>
      <td><a class="klt-link fw-semibold" href="#/block/${h.height}">#${h.height}</a></td>
      <td class="mono"><a class="klt-link" href="#/block/${h.height}" title="${esc(block.hash)}">${shortHash(block.hash)}</a></td>
      <td>${block.transactions.length}</td>
      <td class="text-secondary">${ago(h.timestamp)}</td>
      <td class="mono"><a class="klt-link" href="#/address/${esc(h.proposer)}" title="${esc(h.proposer)}">${shortAddr(h.proposer)}</a></td>
    </tr>`;
  }).join('');
  return `<div class="table-responsive"><table class="table klt-table align-middle">
    <thead><tr><th>Height</th><th>Hash</th><th>Txs</th><th>Age</th><th>Proposer</th></tr></thead>
    <tbody>${rows}</tbody>
  </table></div>`;
}

async function collectTxEntries(blocks, limit) {
  const entries = [];
  const sorted = blocks.slice().sort((a, b) => b.header.height - a.header.height);
  for (const block of sorted) {
    for (const tx of block.transactions) {
      if (entries.length >= limit) return entries;
      entries.push({ tx, height: block.header.height, hash: await txHashHex(tx) });
    }
  }
  return entries;
}

/* ------------------------------------------------------------------------- */
/* Views                                                                     */
/* ------------------------------------------------------------------------- */

async function renderDashboard(token) {
  const view = $('#view');
  view.innerHTML = loading('Loading chain state…');
  const [status, supply, peers, blocks, mempool] = await Promise.all([
    api('/status'), api('/supply'), api('/peers'), api('/blocks?limit=20'), api('/mempool')
  ]);
  const entries = await collectTxEntries(blocks, 10);
  if (token !== renderToken) return;

  Object.assign(state, { status, supply, peers, blocks, mempool });
  setNet(true, status.chain_id);

  const tip = blocks.reduce((m, b) => Math.max(m, b.header.height), 0);
  const tipBlock = blocks.find((b) => b.header.height === tip);
  const mempoolPreview = mempool.length
    ? `<div class="table-responsive"><table class="table klt-table align-middle">
        <thead><tr><th>Hash</th><th>From → To</th><th class="text-end">Amount</th><th>Flags</th></tr></thead>
        <tbody>${mempool.slice(0, 5).map((tx) => `<tr>
          <td class="mono text-secondary">—</td>
          <td><span class="mono">${shortAddr(tx.from)}</span> <span class="text-secondary">→</span> <span class="mono">${shortAddr(tx.to)}</span></td>
          <td class="text-end">${txAmount(tx)}</td>
          <td>${txFlags(tx)}</td>
        </tr>`).join('')}</tbody>
      </table></div>`
    : emptyState('Mempool is empty');

  view.innerHTML = `
    <div class="row g-3 mb-4">
      <div class="col-6 col-lg-3">${statCard('⛓', 'Block height', `#${tip}`, tipBlock ? `latest block ${ago(tipBlock.header.timestamp)}` : '')}</div>
      <div class="col-6 col-lg-3">${statCard('◈', 'Circulating', `${fmtAmount(supply.circulating_supply)} <span class="fs-6 text-secondary">KLT</span>`, `max ${fmtAmount(supply.max_supply)}`)}</div>
      <div class="col-6 col-lg-3">${statCard('⇄', 'Mempool', `${mempool.length}`, 'pending transactions')}</div>
      <div class="col-6 col-lg-3">${statCard('⌁', 'Peers', `${peers.length}`, `${esc(status.node_id)}`)}</div>
    </div>

    <div class="row g-4">
      <div class="col-xl-8">
        <div class="mb-3 d-flex justify-content-between align-items-end">
          <h2 class="h5 mb-0">Latest blocks</h2>
          <a class="klt-link small" href="#/blocks">View all →</a>
        </div>
        ${card('', blockTable(blocks))}
      </div>
      <div class="col-xl-4">
        <div class="mb-3"><h2 class="h5 mb-0">Chain</h2></div>
        <div class="card klt-card mb-4"><div class="card-body">
          <div class="klt-kv">
            <div class="k">Chain ID</div><div class="v"><span class="klt-pill info">${esc(status.chain_id)}</span></div>
            <div class="k">Node</div><div class="v mono">${esc(status.node_id)}</div>
            <div class="k">Genesis</div><div class="v mono">${shortHash(status.genesis_hash)} ${copyButton(status.genesis_hash)}</div>
            <div class="k">Validator</div><div class="v mono"><a class="klt-link" href="#/address/${esc(status.validator_address)}">${shortAddr(status.validator_address)}</a></div>
            <div class="k">Next proposer</div><div class="v mono"><a class="klt-link" href="#/address/${esc(status.next_proposer)}">${shortAddr(status.next_proposer)}</a></div>
            <div class="k">API key</div><div class="v">${status.rpc_requires_api_key ? '<span class="klt-pill warn">required for /mine</span>' : '<span class="klt-pill ok">open</span>'}</div>
          </div>
          <hr class="border-secondary my-3">
          <div class="label text-secondary small text-uppercase mb-1">Authenticated state root</div>
          <div class="mono klt-hex small">${esc(status.state_root)}</div>
          <div class="mt-2">${copyButton(status.state_root)}</div>
        </div></div>
        <div class="mb-3 d-flex justify-content-between align-items-end">
          <h2 class="h5 mb-0">Mempool</h2>
          <a class="klt-link small" href="#/mempool">All pending →</a>
        </div>
        ${card('', mempoolPreview)}
      </div>
    </div>

    <div class="mt-4">
      <div class="mb-3 d-flex justify-content-between align-items-end">
        <h2 class="h5 mb-0">Latest transactions</h2>
        <span class="text-secondary small">${entries.length} shown from the last ${Math.min(blocks.length, 20)} blocks</span>
      </div>
      ${card('', txTable(entries, 'No transactions in recent blocks'))}
    </div>`;

  startRefresh(() => renderDashboard(++renderToken));
}

async function renderBlocks(token, query) {
  const view = $('#view');
  view.innerHTML = loading('Loading blocks…');
  const limit = Math.min(Math.max(Number(query.get('limit')) || 25, 5), 200);
  const blocks = await api(`/blocks?limit=${limit}`);
  if (token !== renderToken) return;
  state.blocks = blocks;

  view.innerHTML = `
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-3 mb-3">
      <div>
        <h1 class="h3 mb-1">Blocks</h1>
        <div class="text-secondary small">Newest first · last ${limit} blocks</div>
      </div>
      <div class="d-flex align-items-center gap-2">
        <label class="text-secondary small" for="limitSelect">Show</label>
        <select id="limitSelect" class="form-select form-select-sm klt-input" style="width:auto">
          ${[25, 50, 100, 200].map((n) => `<option value="${n}" ${n === limit ? 'selected' : ''}>${n}</option>`).join('')}
        </select>
      </div>
    </div>
    ${card('', blockTable(blocks))}`;

  $('#limitSelect').addEventListener('change', (event) => {
    location.hash = `#/blocks?limit=${event.target.value}`;
  });
}

async function renderBlock(token, height) {
  const view = $('#view');
  view.innerHTML = loading(`Loading block #${esc(height)}…`);
  let block;
  let tipStatus = null;
  try {
    [block, tipStatus] = await Promise.all([
      api(`/blocks/${height}`),
      api('/status').catch(() => null)
    ]);
  } catch (err) {
    if (err.status === 404) {
      view.innerHTML = notFound(`Block #${esc(height)} was not found.`);
      return;
    }
    throw err;
  }
  const entries = [];
  for (const tx of block.transactions) {
    entries.push({ tx, height: block.header.height, hash: await txHashHex(tx) });
  }
  if (token !== renderToken) return;

  const h = block.header;
  view.innerHTML = `
    <div class="d-flex flex-wrap justify-content-between align-items-end gap-3 mb-3">
      <div>
        <a class="klt-link small" href="#/blocks">← Blocks</a>
        <h1 class="h3 mt-1 mb-0">Block <span class="text-warning">#${h.height}</span></h1>
      </div>
      <div class="d-flex gap-2">
        ${h.height > 0 ? `<a class="btn btn-sm btn-outline-secondary" href="#/block/${h.height - 1}">← ${h.height - 1}</a>` : ''}
        ${h.height < (tipStatus?.tip_height ?? h.height) ? `<a class="btn btn-sm btn-outline-secondary" href="#/block/${h.height + 1}">${h.height + 1} →</a>` : ''}
      </div>
    </div>

    <div class="card klt-card mb-4">
      <div class="card-body">
        <div class="row g-4">
          <div class="col-lg-7">
            <div class="klt-kv">
              <div class="k">Hash</div><div class="v mono">${esc(block.hash)} ${copyButton(block.hash)}</div>
              <div class="k">Previous</div><div class="v mono">${h.height > 0 ? `<a class="klt-link" href="#/block/${h.height - 1}">${esc(h.prev_hash)}</a>` : esc(h.prev_hash)} ${copyButton(h.prev_hash)}</div>
              <div class="k">Timestamp</div><div class="v">${fmtTime(h.timestamp)} <span class="text-secondary">· ${ago(h.timestamp)}</span></div>
              <div class="k">Proposer</div><div class="v mono"><a class="klt-link" href="#/address/${esc(h.proposer)}">${esc(h.proposer)}</a></div>
            </div>
          </div>
          <div class="col-lg-5">
            <div class="klt-kv">
              <div class="k">Transactions</div><div class="v">${block.transactions.length}</div>
              <div class="k">Signature</div><div class="v mono">${block.signature ? `${shortHash(block.signature)} ${copyButton(block.signature)}` : '<span class="klt-pill">genesis</span>'}</div>
              <div class="k">Tx root</div><div class="v mono">${shortHash(h.tx_root)} ${copyButton(h.tx_root)}</div>
              <div class="k">State root</div><div class="v mono">${shortHash(h.state_root)} ${copyButton(h.state_root)}</div>
            </div>
          </div>
        </div>
        <hr class="border-secondary my-3">
        <div class="small text-secondary text-uppercase mb-1">State root (authenticated post-state)</div>
        <div class="mono klt-hex small">${esc(h.state_root)}</div>
        <div class="small text-secondary mt-2">This commitment covers the whole account table after this block, including the block subsidy. <a class="klt-link" href="#/verify">Verify an account →</a></div>
      </div>
    </div>

    <h2 class="h5 mb-3">Transactions <span class="badge text-bg-secondary">${block.transactions.length}</span></h2>
    ${card('', txTable(entries, 'This block has no transactions'))}`;
}

async function renderTx(token, hash) {
  const view = $('#view');
  view.innerHTML = loading('Loading transaction…');
  let info;
  try {
    info = await api(`/tx/${hash}`);
  } catch (err) {
    if (err.status === 404) {
      view.innerHTML = notFound('Transaction not found. It may not exist or may have been dropped.');
      return;
    }
    throw err;
  }
  if (token !== renderToken) return;
  const tx = info.transaction;
  const confirmed = info.block_height !== null && info.block_height !== undefined;

  view.innerHTML = `
    <div class="mb-3">
      <h1 class="h3 mb-2">Transaction</h1>
      <div class="mono small klt-hex">${esc(info.tx_hash)} ${copyButton(info.tx_hash)}</div>
    </div>

    <div class="row g-4 mb-4">
      <div class="col-lg-8">
        <div class="card klt-card h-100"><div class="card-body">
          <div class="klt-kv">
            <div class="k">Status</div><div class="v">${confirmed ? `<span class="klt-pill ok">confirmed in <a class="klt-link" href="#/block/${info.block_height}">block #${info.block_height}</a></span>` : info.status === 'pending' ? '<span class="klt-pill warn">pending in mempool</span>' : `<span class="klt-pill bad">${esc(info.status)}</span>`}</div>
            <div class="k">From</div><div class="v mono"><a class="klt-link" href="#/address/${esc(tx.from)}">${esc(tx.from)}</a></div>
            <div class="k">To</div><div class="v mono"><a class="klt-link" href="#/address/${esc(tx.to)}">${esc(tx.to)}</a></div>
            <div class="k">Amount</div><div class="v">${txAmount(tx)}</div>
            <div class="k">Fee</div><div class="v mono">${fmtAmount(tx.fee)} KLT</div>
            <div class="k">Nonce</div><div class="v mono">${esc(tx.nonce)}</div>
            <div class="k">Timestamp</div><div class="v">${fmtTime(tx.timestamp)} <span class="text-secondary">· ${ago(tx.timestamp)}</span></div>
            <div class="k">Signature scheme</div><div class="v">${esc(tx.sig_scheme)} ${txFlags(tx)}</div>
            <div class="k">Time lock</div><div class="v">${tx.unlock_time ? `not includable before ${fmtTime(tx.unlock_time)}` : '<span class="text-secondary">none</span>'}</div>
            <div class="k">Multisig</div><div class="v">${tx.multisig ? `${esc(tx.multisig.threshold)} of ${esc(tx.multisig.approvers.length)} approvers · ${esc((tx.approvals || []).length)} signatures` : '<span class="text-secondary">none</span>'}</div>
          </div>
        </div></div>
      </div>
      <div class="col-lg-4">
        <div class="card klt-card h-100"><div class="card-body">
          <div class="text-secondary small text-uppercase mb-2">Commitments</div>
          <div class="klt-kv">
            <div class="k">Tx hash</div><div class="v mono">${shortHash(info.tx_hash)} ${copyButton(info.tx_hash)}</div>
            <div class="k">Ed25519</div><div class="v mono">${shortHash(tx.signature)} ${copyButton(tx.signature)}</div>
            <div class="k">PQ public key</div><div class="v mono">${tx.pq_pubkey ? `${shortHash(tx.pq_pubkey)} ${copyButton(tx.pq_pubkey)}` : '<span class="text-secondary">absent</span>'}</div>
            <div class="k">PQ signature</div><div class="v mono">${tx.pq_signature ? `${shortHash(tx.pq_signature)} ${copyButton(tx.pq_signature)}` : '<span class="text-secondary">absent</span>'}</div>
          </div>
          <div class="small text-secondary mt-3">The hash is SHA-256 over the canonical payload, so it commits to the signature scheme, PQ key, lock, and approver set.</div>
        </div></div>
      </div>
    </div>

    <h2 class="h5 mb-3">Raw transaction</h2>
    <pre class="klt-json mono">${esc(JSON.stringify(tx, null, 2))}</pre>`;
}

async function renderAddress(token, address) {
  const view = $('#view');
  view.innerHTML = loading('Loading account…');
  const [balance, history] = await Promise.all([
    api(`/balance/${encodeURIComponent(address)}`),
    api(`/address/${encodeURIComponent(address)}/txs?limit=50`).catch(() => [])
  ]);
  let proof = null;
  let proofError = null;
  try {
    proof = await api(`/proof/${encodeURIComponent(address)}`);
  } catch (err) {
    if (err.status !== 404) proofError = err;
  }

  let verdict = null;
  if (proof) {
    try {
      const [rootCheck, computed] = await Promise.all([
        api(`/blocks/${proof.height}`),
        verifyStateProof(proof.state_root, proof.proof)
      ]);
      const headerRoot = rootCheck.header.state_root;
      verdict = {
        ...computed,
        headerRoot,
        rootMatchesHeader: headerRoot.toLowerCase() === proof.state_root.toLowerCase()
      };
    } catch (err) {
      verdict = { ok: false, computed: '', error: err.message };
    }
  }

  const entries = [];
  for (const item of history) {
    entries.push({ tx: item.transaction, height: item.block_height, hash: item.tx_hash });
  }
  if (token !== renderToken) return;

  const proofCard = !proof
    ? `<div class="card klt-card h-100"><div class="card-body">
        <div class="text-secondary small text-uppercase mb-2">State proof</div>
        <p class="mb-1">${proofError ? esc(proofError.message) : 'This account has no entry in the state tree.'}</p>
        <p class="small text-secondary mb-0">By protocol its balance is <span class="mono">0.00000000</span> KLT; there is nothing to prove until it receives funds.</p>
      </div></div>`
    : `<div class="card klt-card h-100"><div class="card-body">
      <div class="text-secondary small text-uppercase mb-2">State proof</div>
      <div class="klt-verify-banner ${verdict && verdict.ok && verdict.rootMatchesHeader ? 'ok' : 'bad'} mb-3">
        <div class="fw-semibold">${verdict && verdict.ok && verdict.rootMatchesHeader ? '✓ Verified against block header' : '✕ Verification failed'}</div>
        <div class="small ${verdict && verdict.ok && verdict.rootMatchesHeader ? 'text-success' : 'text-danger'}">
          ${verdict && verdict.error ? esc(verdict.error) : verdict && verdict.rootMatchesHeader ? `Proof reproduced the state root committed in block #${proof.height}.` : 'Proof does not reproduce the header state root.'}
        </div>
      </div>
      <div class="klt-kv">
        <div class="k">Block</div><div class="v"><a class="klt-link" href="#/block/${proof.height}">#${proof.height}</a></div>
        <div class="k">Leaf index</div><div class="v mono">${esc(proof.proof.leaf_index)}</div>
        <div class="k">Siblings</div><div class="v mono">${esc((proof.proof.siblings || []).length)} levels</div>
        <div class="k">Balance in leaf</div><div class="v mono">${fmtAmount(proof.balance)} KLT</div>
        <div class="k">Nonce in leaf</div><div class="v mono">${esc(proof.nonce)}</div>
        <div class="k">Root</div><div class="v mono">${shortHash(proof.state_root)} ${copyButton(proof.state_root)}</div>
      </div>
      <div class="small text-secondary mt-3">Verification uses RFC 6962 hashing (0x00 leaf, 0x01 node) and runs locally in your browser.</div>
      <div class="mt-2"><a class="btn btn-sm btn-outline-secondary" href="#/verify?address=${encodeURIComponent(proof.address)}">Open verifier</a></div>
    </div></div>`;

  view.innerHTML = `
    <div class="row g-3 mb-4">
      <div class="col-md-4">${statCard('◎', 'Balance', `${fmtAmount(balance.balance)} <span class="fs-6 text-secondary">KLT</span>`, `${esc(balance.balance)} base units`)}</div>
      <div class="col-md-4">${statCard('↯', 'Nonce', `${esc(balance.nonce)}`, 'next expected transaction nonce')}</div>
      <div class="col-md-4">${statCard('⇄', 'Transactions', `${entries.length}`, 'in the last 500 blocks')}</div>
    </div>

    <div class="mb-3">
      <h1 class="h4 mb-1">Account</h1>
      <div class="mono small klt-hex">${esc(balance.address)} ${copyButton(balance.address)}</div>
    </div>

    <div class="row g-4">
      <div class="col-lg-7">${card('Transaction history', txTable(entries, 'No transactions for this account in the queried window'))}</div>
      <div class="col-lg-5">${proofCard}</div>
    </div>`;
}

async function renderMempool(token) {
  const view = $('#view');
  view.innerHTML = loading('Loading mempool…');
  const mempool = await api('/mempool');
  const entries = [];
  for (const tx of mempool) entries.push({ tx, hash: await txHashHex(tx) });
  if (token !== renderToken) return;
  state.mempool = mempool;

  const now = Date.now() / 1000;
  view.innerHTML = `
    <div class="d-flex flex-wrap justify-content-between align-items-end gap-3 mb-3">
      <div>
        <h1 class="h3 mb-1">Mempool</h1>
        <div class="text-secondary small">${mempool.length} pending · auto-refresh every ${REFRESH_MS / 1000}s</div>
      </div>
      <button class="btn btn-sm btn-outline-secondary" id="refreshMempool">Refresh</button>
    </div>
    ${card('', txTable(entries, 'Mempool is empty — every valid transaction has been included'))}`;

  $('#refreshMempool').addEventListener('click', () => renderMempool(++renderToken));
  startRefresh(() => renderMempool(++renderToken));
}

async function renderVerify(token, query) {
  const view = $('#view');
  const address = query.get('address') || '';
  view.innerHTML = `
    <div class="row g-4">
      <div class="col-lg-5">
        <h1 class="h3 mb-1">Verify a state proof</h1>
        <p class="text-secondary">A light-client check: fetch an account's Merkle inclusion proof and recompute the state root locally. No node trust required beyond the header root you choose.</p>
        <form id="verifyForm" class="card klt-card"><div class="card-body">
          <div class="mb-3">
            <label class="form-label" for="vAddress">Account address</label>
            <input class="form-control mono klt-input" id="vAddress" value="${esc(address)}" placeholder="klt1…" required>
          </div>
          <div class="mb-3">
            <label class="form-label" for="vRoot">State root <span class="text-secondary">(optional)</span></label>
            <input class="form-control mono klt-input" id="vRoot" placeholder="64-character hex; fetched from the header if blank">
          </div>
          <div class="mb-3">
            <label class="form-label" for="vProof">Proof JSON <span class="text-secondary">(optional)</span></label>
            <textarea class="form-control mono klt-input" id="vProof" rows="5" placeholder='Paste {"address":…,"balance":…,"proof":{…}} to verify an external proof'></textarea>
          </div>
          <button class="btn btn-warning fw-semibold" type="submit">Verify</button>
        </form>
      </div>
      <div class="col-lg-7"><div id="verifyResult">${emptyState('Enter an address to fetch and verify its proof.')}</div></div>
    </div>`;

  $('#verifyForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const result = $('#verifyResult');
    result.innerHTML = loading('Verifying…');
    try {
      const addr = $('#vAddress').value.trim();
      const rootInput = $('#vRoot').value.trim();
      const proofInput = $('#vProof').value.trim();
      let proof;
      let root;
      let height = null;

      if (proofInput) {
        const parsed = JSON.parse(proofInput);
        proof = parsed.proof || parsed;
        root = rootInput || parsed.state_root || '';
        height = parsed.height ?? null;
        if (!root) throw new Error('A state root is required when verifying pasted proof JSON.');
      } else {
        const fetched = await api(`/proof/${encodeURIComponent(addr)}`);
        proof = fetched.proof;
        height = fetched.height;
        root = rootInput || fetched.state_root;
        if (!rootInput) {
          const block = await api(`/blocks/${fetched.height}`);
          if (block.header.state_root.toLowerCase() !== fetched.state_root.toLowerCase()) {
            throw new Error('This node reports a state root that does not match its own block header.');
          }
        }
      }

      const verdict = await verifyStateProof(root, proof);
      result.innerHTML = `
        <div class="klt-verify-banner ${verdict.ok ? 'ok' : 'bad'} mb-3">
          <div class="fw-semibold fs-5">${verdict.ok ? '✓ Proof valid' : '✕ Proof invalid'}</div>
          <div class="small mt-1">${verdict.ok
            ? 'The leaf, siblings and root are consistent.'
            : 'The recomputed root does not match the supplied state root.'}</div>
        </div>
        <div class="card klt-card"><div class="card-body">
          <div class="klt-kv">
            <div class="k">Address</div><div class="v mono">${esc(proof.address)}</div>
            <div class="k">Balance</div><div class="v mono">${fmtAmount(proof.balance)} KLT</div>
            <div class="k">Nonce</div><div class="v mono">${esc(proof.nonce)}</div>
            ${height !== null ? `<div class="k">Block</div><div class="v"><a class="klt-link" href="#/block/${height}">#${height}</a></div>` : ''}
            <div class="k">Leaf index</div><div class="v mono">${esc(proof.leaf_index)}</div>
            <div class="k">Expected</div><div class="v mono klt-hex">${esc(root)}</div>
            <div class="k">Computed</div><div class="v mono ${verdict.ok ? 'text-success' : 'text-danger'}">${esc(verdict.computed)}</div>
          </div>
          <hr class="border-secondary my-3">
          <div class="text-secondary small text-uppercase mb-2">Proof path</div>
          <div class="table-responsive"><table class="table klt-table table-sm">
            <thead><tr><th>Level</th><th>Index</th><th>Direction</th><th>Sibling</th></tr></thead>
            <tbody>${verdict.steps.map((step, i) => `<tr>
              <td>${i}</td><td class="mono">${step.index}</td>
              <td>${step.direction === 'promoted' ? '<span class="klt-pill">promoted</span>' : esc(step.direction)}</td>
              <td class="mono">${step.sibling ? shortHash(step.sibling) : '—'}</td>
            </tr>`).join('')}</tbody>
          </table></div>
        </div></div>`;
    } catch (err) {
      result.innerHTML = `<div class="alert alert-danger">${esc(err.message)}</div>`;
    }
  });

  if (address) $('#verifyForm').requestSubmit();
}

function notFound(message) {
  return `<div class="card klt-card"><div class="card-body klt-empty">
    <div class="display-6 mb-2">∅</div>
    <p class="mb-3">${esc(message)}</p>
    <a class="btn btn-outline-secondary" href="#/">Back to dashboard</a>
  </div></div>`;
}

/* ------------------------------------------------------------------------- */
/* Router                                                                    */
/* ------------------------------------------------------------------------- */

function parseRoute() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [pathPart, queryPart] = raw.split('?');
  return {
    parts: pathPart.split('/').filter(Boolean),
    query: new URLSearchParams(queryPart || '')
  };
}

function stopRefresh() {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
}

function startRefresh(fn) {
  stopRefresh();
  refreshTimer = setInterval(() => {
    if (document.hidden) return;
    fn().catch((err) => {
      if (err instanceof TypeError) setNet(false);
    });
  }, REFRESH_MS);
}

function setActiveNav(name) {
  $$('.navbar .nav-link').forEach((link) => {
    link.classList.toggle('active', link.dataset.nav === name);
  });
}

function setTitle(text) {
  document.title = text ? `${text} · Kilat Explorer` : 'Kilat Explorer';
}

async function route() {
  stopRefresh();
  const token = ++renderToken;
  const { parts, query } = parseRoute();
  const section = parts[0] || '';
  const isDashboard = section === '';
  $('#hero').classList.toggle('d-none', !isDashboard);
  $('#alert').classList.add('d-none');

  if (isDashboard) { setTitle(''); setActiveNav('dashboard'); await renderDashboard(token); }
  else if (section === 'blocks') { setTitle('Blocks'); setActiveNav('blocks'); await renderBlocks(token, query); }
  else if (section === 'block' && parts[1]) { setTitle(`Block #${parts[1]}`); setActiveNav('blocks'); await renderBlock(token, parts[1]); }
  else if (section === 'tx' && parts[1]) { setTitle('Transaction'); setActiveNav(''); await renderTx(token, parts[1]); }
  else if (section === 'address' && parts[1]) { setTitle('Account'); setActiveNav(''); await renderAddress(token, parts[1]); }
  else if (section === 'mempool') { setTitle('Mempool'); setActiveNav('mempool'); await renderMempool(token); }
  else if (section === 'verify') { setTitle('Verify proof'); setActiveNav('verify'); await renderVerify(token, query); }
  else { setTitle('Not found'); setActiveNav(''); $('#view').innerHTML = notFound('Unknown page.'); }
}

function handleError(err) {
  const alert = $('#alert');
  alert.className = 'alert alert-danger';
  alert.textContent = err && err.message ? err.message : 'Unexpected error';
  if (err instanceof TypeError || /Failed to fetch|NetworkError/.test(String(err))) {
    setNet(false);
    alert.textContent = 'Cannot reach the node RPC. Is the node running and CORS/proxy configured?';
  }
}

async function go() {
  try { await route(); }
  catch (err) { handleError(err); }
}

window.addEventListener('hashchange', go);
window.addEventListener('DOMContentLoaded', () => {
  const stored = localStorage.getItem('klt-theme');
  if (stored === 'light' || stored === 'dark') document.documentElement.dataset.bsTheme = stored;
  updateThemeIcon();

  $('#themeToggle').addEventListener('click', () => {
    const current = document.documentElement.dataset.bsTheme === 'light' ? 'light' : 'dark';
    const next = current === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.bsTheme = next;
    localStorage.setItem('klt-theme', next);
    updateThemeIcon();
  });

  $('#searchForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const q = $('#searchInput').value.trim();
    if (!q) return;
    if (/^[0-9]+$/.test(q)) { location.hash = `#/block/${q}`; return; }
    if (/^klt[01]/i.test(q)) { location.hash = `#/address/${encodeURIComponent(q)}`; return; }
    if (/^(0x)?[0-9a-fA-F]{64}$/.test(q)) {
      try {
        await api(`/tx/${q}`);
        location.hash = `#/tx/${q}`;
        return;
      } catch (err) {
        if (err.status === 404) { location.hash = `#/address/${q}`; return; }
        handleError(err);
        return;
      }
    }
    toast('Enter a block height, tx hash, or account address', 'warning');
  });

  go();
});

function updateThemeIcon() {
  const light = document.documentElement.dataset.bsTheme === 'light';
  $('#themeIcon').textContent = light ? '☀' : '☾';
}
