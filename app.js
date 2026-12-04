/*
 * سِرّ — Sirr: end-to-end encrypted messaging & calling PWA
 * ===========================================================
 * Security model
 *  • Identity: an ECDSA P-256 key pair generated on the device. The private key is a
 *    NON-EXTRACTABLE CryptoKey kept in IndexedDB: script can use it, but nobody can read it out.
 *  • Address: your ID is "s" + base32(SHA-256(public key))[0..20] (100 bits). It is self-certifying:
 *    a peer proves ownership of an ID by presenting the matching public key and a signature.
 *    The signaling server therefore cannot impersonate anyone.
 *  • Session: each connection runs a signed ephemeral ECDH (P-256) handshake → HKDF-SHA-256 →
 *    two AES-256-GCM keys (one per direction). New keys per session = forward secrecy.
 *  • Messages: AES-GCM with random 96-bit IV; sender, recipient and a strictly increasing
 *    sequence number are bound as AAD → no tampering, reflection or replay.
 *  • Calls: WebRTC media is DTLS-SRTP encrypted. Each side sends its DTLS certificate fingerprint
 *    over the authenticated channel and compares it with the one in the SDP it received, which
 *    detects a man-in-the-middle at the signaling layer.
 *  • At rest: message bodies are encrypted in IndexedDB with a non-extractable local AES key.
 *  • Safety numbers let two people confirm keys in person (60 digits, same on both sides).
 *  • Strict CSP, no third-party scripts, all text rendered via escaping/textContent.
 */
'use strict';
{
  const CFG = window.SIRR_CONFIG;
  const PeerCtor = window.Peer || (window.peerjs && window.peerjs.Peer);
  const $ = (s, r = document) => r.querySelector(s);
  const te = new TextEncoder(), td = new TextDecoder();
  const subtle = crypto.subtle;

  /* ---------- small utils ---------- */
  const b64 = (buf) => { const a = buf instanceof Uint8Array ? buf : new Uint8Array(buf); let s = ''; for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode.apply(null, a.subarray(i, i + 0x8000)); return btoa(s); };
  const ub64 = (s) => { const bin = atob(String(s)); const a = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; };
  const cat = (...p) => { const n = p.reduce((x, y) => x + y.length, 0); const o = new Uint8Array(n); let k = 0; for (const x of p) { o.set(x, k); k += x.length; } return o; };
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const sha = async (d) => new Uint8Array(await subtle.digest('SHA-256', d));
  const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
  const uid = () => b64(rnd(12)).replace(/[+/=]/g, '').slice(0, 16);
  const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
  const base32 = (bytes) => { let bits = 0, v = 0, o = ''; for (const b of bytes) { v = (v << 8) | b; bits += 8; while (bits >= 5) { o += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } v &= (1 << bits) - 1; } if (bits) o += B32[(v << (5 - bits)) & 31]; return o; };
  const idFromPub = async (raw) => 's' + base32(await sha(raw)).slice(0, 20);
  const ID_RE = /^s[a-z2-7]{20}$/;
  const fmtId = (id) => id.match(/.{1,7}/g).join('-');
  const parseId = (input) => {
    let s = String(input || '').trim();
    const m = s.match(/[#&?]add=([a-z2-7-]+)/i); if (m) s = m[1];
    s = s.toLowerCase().replace(/[^a-z2-7]/g, '');
    if (s.length === 20) s = 's' + s;
    return ID_RE.test(s) ? s : null;
  };
  const initials = (n) => { const w = String(n || '؟').trim().split(/\s+/); return ((w[0] || '؟')[0] + (w[1] ? w[1][0] : '')).toUpperCase(); };
  const colorOf = (id) => 'c' + (parseInt(id.slice(1, 3), 36) % 8);
  const clamp = (s, n) => String(s ?? '').slice(0, n);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const fmtSize = (n) => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(0) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
  const pad = (n) => String(n).padStart(2, '0');
  const fmtDur = (s) => (s >= 3600 ? Math.floor(s / 3600) + ':' : '') + pad(Math.floor(s / 60) % 60) + ':' + pad(s % 60);
  const tFmt = new Intl.DateTimeFormat('ar', { hour: 'numeric', minute: '2-digit' });
  const dFmt = new Intl.DateTimeFormat('ar', { weekday: 'long', day: 'numeric', month: 'long' });
  const sFmt = new Intl.DateTimeFormat('ar', { day: 'numeric', month: 'short' });
  const dayKey = (ts) => { const d = new Date(ts); return d.getFullYear() + '-' + d.getMonth() + '-' + d.getDate(); };
  const dayLabel = (ts) => { const k = dayKey(ts); if (k === dayKey(Date.now())) return 'اليوم'; if (k === dayKey(Date.now() - 864e5)) return 'أمس'; return dFmt.format(ts); };
  const shortTime = (ts) => dayKey(ts) === dayKey(Date.now()) ? tFmt.format(ts) : dayKey(ts) === dayKey(Date.now() - 864e5) ? 'أمس' : sFmt.format(ts);
  const TTL_OPTS = [[0, 'إيقاف'], [300, '5 دقائق'], [3600, 'ساعة'], [86400, 'يوم'], [604800, 'أسبوع']];
  const ttlLabel = (v) => (TTL_OPTS.find((o) => o[0] === v) || [0, 'إيقاف'])[1];

  /* ---------- IndexedDB ---------- */
  const DB = {
    db: null,
    open() {
      return new Promise((res, rej) => {
        const r = indexedDB.open('sirr', 1);
        r.onupgradeneeded = () => {
          const d = r.result;
          d.createObjectStore('kv');
          d.createObjectStore('contacts', { keyPath: 'id' });
          d.createObjectStore('messages', { keyPath: 'mid' }).createIndex('cid', 'cid');
        };
        r.onsuccess = () => { this.db = r.result; res(); };
        r.onerror = () => rej(r.error);
      });
    },
    run(store, mode, fn) {
      return new Promise((res, rej) => {
        const t = this.db.transaction(store, mode); let out;
        const q = fn(t.objectStore(store)); if (q) q.onsuccess = () => { out = q.result; };
        t.oncomplete = () => res(out); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
      });
    },
    get: (s, k) => DB.run(s, 'readonly', (o) => o.get(k)),
    put: (s, v, k) => DB.run(s, 'readwrite', (o) => (k === undefined ? o.put(v) : o.put(v, k))),
    del: (s, k) => DB.run(s, 'readwrite', (o) => o.delete(k)),
    all: (s) => DB.run(s, 'readonly', (o) => o.getAll()),
    byCid: (cid) => DB.run('messages', 'readonly', (o) => o.index('cid').getAll(cid)),
    delCid: (cid) => DB.run('messages', 'readwrite', (o) => { const r = o.index('cid').openKeyCursor(IDBKeyRange.only(cid)); r.onsuccess = () => { const c = r.result; if (c) { o.delete(c.primaryKey); c.continue(); } }; })
  };

  /* ---------- state ---------- */
  const S = {
    me: null, lk: null, peer: null, net: 'connecting',
    contacts: new Map(), previews: new Map(), sessions: new Map(),
    active: null, view: [], urls: [], typingTimer: 0, lastTyping: 0,
    call: null, incoming: null, facing: 'user', settings: { notify: false, preview: false },
    ice: [], turn: false, reason: new Map()
  };

  /* ---------- local at-rest encryption ---------- */
  const seal = async (obj) => { const iv = rnd(12); const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, S.lk, te.encode(JSON.stringify(obj))); return { iv: b64(iv), ct: b64(ct) }; };
  const unseal = async (box) => JSON.parse(td.decode(await subtle.decrypt({ name: 'AES-GCM', iv: ub64(box.iv) }, S.lk, ub64(box.ct))));

  /* ---------- identity ---------- */
  async function createIdentity(name) {
    const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const raw = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
    const id = await idFromPub(raw);
    const me = { id, name: clamp(name, 40), pub: b64(raw), priv: kp.privateKey, created: Date.now() };
    await DB.put('kv', me, 'me');
    return me;
  }
  async function localKey() {
    let k = await DB.get('kv', 'lk');
    if (!k) { k = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']); await DB.put('kv', k, 'lk'); }
    return k;
  }
  async function safetyNumber(pubA, pubB) {
    const [x, y] = [pubA, pubB].sort();
    const h1 = await sha(cat(te.encode('sirr-safety-v1'), ub64(x), ub64(y)));
    const h2 = await sha(cat(h1, ub64(x), ub64(y)));
    const h = cat(h1, h2); const out = [];
    for (let i = 0; i < 12; i++) { let n = 0; for (let j = 0; j < 5; j++) n = n * 256 + h[i * 5 + j]; out.push(String(n % 100000).padStart(5, '0')); }
    return out;
  }

  /* ---------- secure session over a PeerJS DataConnection ---------- */
  class Session {
    constructor(conn, outgoing) {
      this.conn = conn; this.peer = conn.peer; this.out = outgoing; this.ready = false;
      this.sseq = 0; this.rseq = -1; this.sq = Promise.resolve(); this.rq = Promise.resolve();
      this.dead = false; this.born = Date.now(); this.lastRx = Date.now();
    }
    async start() {
      this.eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
      this.ephRaw = new Uint8Array(await subtle.exportKey('raw', this.eph.publicKey));
      const msg = cat(te.encode(`sirr-hs1|${S.me.id}|${this.peer}|`), this.ephRaw);
      const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, S.me.priv, msg);
      this.conn.send({ t: 'hello', v: 1, pub: S.me.pub, eph: b64(this.ephRaw), name: S.me.name, sig: b64(sig) });
    }
    async hello(m) {
      if (!this.started) this.started = this.start();
      await this.started;
      if (this.ready) return;
      const pubRaw = ub64(m.pub);
      if (await idFromPub(pubRaw) !== this.peer) throw new Error('identity mismatch');
      const vk = await subtle.importKey('raw', pubRaw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      const eph = ub64(m.eph);
      const ok = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, vk, ub64(m.sig), cat(te.encode(`sirr-hs1|${this.peer}|${S.me.id}|`), eph));
      if (!ok) throw new Error('bad signature');
      const theirEph = await subtle.importKey('raw', eph, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const shared = await subtle.deriveBits({ name: 'ECDH', public: theirEph }, this.eph.privateKey, 256);
      const ikm = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
      const iAmA = S.me.id < this.peer; const [a, b] = iAmA ? [S.me.id, this.peer] : [this.peer, S.me.id];
      const salt = await sha(iAmA ? cat(this.ephRaw, eph) : cat(eph, this.ephRaw));
      const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(`sirr-v1|${a}|${b}`) }, ikm, 512));
      const kA = okm.slice(0, 32), kB = okm.slice(32); okm.fill(0);
      this.tx = await subtle.importKey('raw', iAmA ? kA : kB, 'AES-GCM', false, ['encrypt']);
      this.rx = await subtle.importKey('raw', iAmA ? kB : kA, 'AES-GCM', false, ['decrypt']);
      kA.fill(0); kB.fill(0);
      this.peerPub = m.pub; this.peerName = clamp(m.name, 40).trim() || 'مجهول';
      this.ready = true;
      onSessionReady(this);
    }
    send(obj) {
      if (!this.ready || this.dead) return Promise.resolve(false);
      this.sq = this.sq.then(async () => {
        const s = this.sseq++; const iv = rnd(12);
        const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(`${S.me.id}>${this.peer}|${s}`) }, this.tx, te.encode(JSON.stringify(obj)));
        this.conn.send({ t: 'e', s, iv: b64(iv), ct: b64(ct) });
        return true;
      }).catch(() => false);
      return this.sq;
    }
    recv(m) {
      this.rq = this.rq.then(async () => {
        if (!this.ready || !Number.isSafeInteger(m.s) || m.s <= this.rseq) return;
        const pt = await subtle.decrypt({ name: 'AES-GCM', iv: ub64(m.iv), additionalData: te.encode(`${this.peer}>${S.me.id}|${m.s}`) }, this.rx, ub64(m.ct));
        this.rseq = m.s;
        await onInner(this, JSON.parse(td.decode(pt)));
      }).catch((e) => console.warn('[sirr] dropped message', e && e.message));
    }
  }

  function attach(conn, outgoing) {
    const id = conn.peer;
    if (!ID_RE.test(id) || id === S.me.id) { try { conn.close(); } catch {} return; }
    const c = S.contacts.get(id);
    if (c && c.blocked) { try { conn.close(); } catch {} return; }
    const prev = S.sessions.get(id);
    if (prev && !outgoing && !prev.ready && prev.out && S.me.id < id) { try { conn.close(); } catch {} return; } // simultaneous connect: smaller ID's link wins
    const s = new Session(conn, outgoing);
    S.sessions.set(id, s);
    if (prev) { prev.dead = true; try { prev.conn.close(); } catch {} }
    const begin = () => { if (!s.started) s.started = s.start().catch(() => kill(s)); };
    if (conn.open) begin(); else conn.on('open', begin);
    conn.on('data', (m) => {
      s.lastRx = Date.now();
      if (!m || typeof m !== 'object') return;
      if (m.t === 'hello' && typeof m.pub === 'string' && typeof m.eph === 'string' && typeof m.sig === 'string') s.hello(m).catch((e) => { console.warn('[sirr] handshake failed', e.message); kill(s); });
      else if (m.t === 'e' && typeof m.ct === 'string' && typeof m.iv === 'string') s.recv(m);
    });
    conn.on('close', () => kill(s));
    conn.on('error', () => kill(s));
    let tries = 0;
    const watch = () => {
      const pc = conn.peerConnection;
      if (!pc) { if (++tries < 20 && !s.dead) setTimeout(watch, 250); return; }
      pc.addEventListener('iceconnectionstatechange', () => {
        if (pc.iceConnectionState === 'failed' && !s.ready) { S.reason.set(id, 'ice'); kill(s); }
      });
    };
    watch();
    setTimeout(() => { if (!s.ready && !s.dead) { if (!S.reason.has(id)) S.reason.set(id, 'ice'); kill(s); } }, 20000);
    if (S.active === id) renderHeader();
  }
  function kill(s) {
    if (s.dead && S.sessions.get(s.peer) !== s) return;
    s.dead = true; try { s.conn.close(); } catch {}
    if (S.sessions.get(s.peer) === s) {
      S.sessions.delete(s.peer);
      if (S.call && S.call.id === s.peer && S.call.state !== 'live') endCall('lost');
      renderList(); if (S.active === s.peer) renderHeader();
    }
  }
  function connectTo(id) {
    if (!S.peer || S.peer.disconnected || S.peer.destroyed) return;
    const c = S.contacts.get(id); if (!c || c.blocked) return;
    const cur = S.sessions.get(id); if (cur && !cur.dead) return;
    attach(S.peer.connect(id, { reliable: true }), true);
  }
  // Heartbeat: detect a vanished peer in ~25 s instead of waiting for ICE timeouts.
  setInterval(() => {
    const now = Date.now();
    for (const s of S.sessions.values()) {
      if (!s.ready || s.dead) continue;
      if (now - s.lastRx > 25000) { kill(s); continue; }
      try { s.conn.send({ t: 'p' }); } catch { kill(s); }
    }
  }, 8000);
  const connectAll = () => { for (const id of S.contacts.keys()) connectTo(id); };
  const online = (id) => { const s = S.sessions.get(id); return !!(s && s.ready && !s.dead); };

  async function onSessionReady(s) {
    S.reason.delete(s.peer);
    let c = S.contacts.get(s.peer);
    if (!c) {
      c = { id: s.peer, name: s.peerName, pub: s.peerPub, verified: false, request: true, blocked: false, ttl: 0, ts: Date.now(), unread: 0 };
      S.contacts.set(c.id, c);
    } else {
      c.pub = s.peerPub;
      if (!c.named && c.name !== s.peerName) c.name = s.peerName;
    }
    await DB.put('contacts', c);
    // flush outbox
    const pending = (await DB.byCid(c.id)).filter((m) => m.out && m.st === 'pending').sort((a, b) => a.ts - b.ts);
    for (const rec of pending) {
      const body = await unseal(rec.box);
      if (await s.send({ k: rec.kind, id: rec.id, ts: rec.ts, ttl: rec.ttl || 0, ...body })) await setStatus(rec, 'sent');
    }
    renderList();
    if (S.active === c.id) { renderHeader(); markRead(c.id); }
  }

  /* ---------- incoming protocol messages ---------- */
  async function onInner(s, m) {
    if (!m || typeof m.k !== 'string') return;
    const cid = s.peer; const c = S.contacts.get(cid); if (!c || c.blocked) return;
    switch (m.k) {
      case 'msg': case 'file': {
        const id = clamp(m.id, 32); if (!id) return;
        const mid = cid + ':' + id;
        if (!(await DB.get('messages', mid))) {
          let body;
          if (m.k === 'msg') { if (typeof m.text !== 'string' || !m.text.trim()) return; body = { text: clamp(m.text, CFG.limits.textChars) }; }
          else {
            if (typeof m.data !== 'string' || m.data.length > CFG.limits.fileBytes * 1.4) return;
            body = { name: clamp(m.name, 120) || 'ملف', mime: clamp(m.mime, 80), size: +m.size || 0, data: m.data, cap: clamp(m.cap, 1000) };
          }
          const ttl = TTL_OPTS.some((o) => o[0] === m.ttl) ? m.ttl : 0;
          const ts = Math.min(Number(m.ts) || Date.now(), Date.now() + 60000);
          const rec = { mid, cid, id, ts, out: false, kind: m.k, st: 'recv', ttl, exp: ttl ? Date.now() + ttl * 1000 : 0, box: await seal(body) };
          await DB.put('messages', rec);
          const visible = S.active === cid && !document.hidden;
          c.ts = Math.max(c.ts, ts); if (!visible) c.unread = (c.unread || 0) + 1;
          await DB.put('contacts', c);
          S.previews.set(cid, preview(rec, body));
          if (S.active === cid) { appendMsg({ ...rec, body }); hideTyping(); }
          if (visible) markRead(cid); else notify(c, m.k === 'msg' ? body.text : 'ملف: ' + body.name);
          renderList();
        }
        s.send({ k: 'ack', id });
        break;
      }
      case 'ack': await bumpStatus(cid, [m.id], 'dlv'); break;
      case 'read': if (Array.isArray(m.ids)) await bumpStatus(cid, m.ids.slice(0, 500), 'read'); break;
      case 'typing': if (S.active === cid) showTyping(); break;
      case 'ttl': {
        const v = TTL_OPTS.some((o) => o[0] === m.v) ? m.v : 0;
        if (c.ttl !== v) { c.ttl = v; await DB.put('contacts', c); await logSys(cid, v ? 'فُعّلت الرسائل المختفية: ' + ttlLabel(v) : 'أُوقفت الرسائل المختفية', 'timer'); }
        break;
      }
      case 'call-fp': if (S.call && S.call.id === cid) { S.call.peerFp = String(m.fp || ''); checkFp(); } break;
      case 'call-end':
        if (S.incoming && S.incoming.mc.peer === cid) { stopIncoming(); logCall(cid, false, 0, true); }
        else if (S.call && S.call.id === cid) endCall(m.r === 'declined' ? 'declined' : 'remote');
        break;
    }
  }

  /* ---------- message store helpers ---------- */
  const STATUS_RANK = { pending: 0, sent: 1, dlv: 2, read: 3 };
  async function setStatus(rec, st) {
    rec.st = st; await DB.put('messages', rec);
    const el = document.querySelector(`[data-mid="${CSS.escape(rec.mid)}"] .st`); if (el) el.innerHTML = statusIcon(st);
  }
  async function bumpStatus(cid, ids, st) {
    for (const raw of ids) {
      const rec = await DB.get('messages', cid + ':' + clamp(raw, 32));
      if (rec && rec.out && STATUS_RANK[st] > (STATUS_RANK[rec.st] ?? 0)) await setStatus(rec, st);
    }
  }
  function preview(rec, body) {
    if (rec.kind === 'sys') return body.text;
    if (rec.kind === 'file') return (rec.out ? 'أنت: ' : '') + (/^image\//.test(body.mime) ? 'صورة' : 'ملف: ' + body.name);
    return (rec.out ? 'أنت: ' : '') + body.text.replace(/\s+/g, ' ').slice(0, 80);
  }
  async function logSys(cid, text, icon, miss) {
    const id = uid(); const rec = { mid: cid + ':' + id, cid, id, ts: Date.now(), out: false, kind: 'sys', st: 'recv', ttl: 0, exp: 0, icon, miss: !!miss, box: await seal({ text }) };
    await DB.put('messages', rec);
    S.previews.set(cid, text);
    if (S.active === cid) appendMsg({ ...rec, body: { text } });
    renderList();
  }
  function logCall(cid, video, secs, missed) {
    const kind = video ? 'مكالمة فيديو' : 'مكالمة صوتية';
    logSys(cid, missed ? kind + ' فائتة' : secs ? kind + ' · ' + fmtDur(secs) : kind + ' لم تكتمل', video ? 'video' : 'phone', missed);
  }

  /* ---------- sending ---------- */
  async function sendBody(kind, body) {
    const cid = S.active; const c = S.contacts.get(cid); if (!c) return;
    if (c.request) { c.request = false; await DB.put('contacts', c); renderHeader(); }
    const id = uid(); const ts = Date.now();
    const rec = { mid: cid + ':' + id, cid, id, ts, out: true, kind, st: 'pending', ttl: c.ttl || 0, exp: c.ttl ? ts + c.ttl * 1000 : 0, box: await seal(body) };
    await DB.put('messages', rec);
    c.ts = ts; await DB.put('contacts', c);
    S.previews.set(cid, preview(rec, body));
    appendMsg({ ...rec, body }, true);
    renderList();
    const s = S.sessions.get(cid);
    if (s && s.ready) { if (await s.send({ k: kind, id, ts, ttl: rec.ttl, ...body })) await setStatus(rec, 'sent'); }
    else connectTo(cid);
  }
  async function sendText() {
    const ta = $('#txt'); const text = ta.value.replace(/^\s+|\s+$/g, '');
    if (!text) return;
    ta.value = ''; autosize(); ta.focus(); S.lastTyping = 0;
    await sendBody('msg', { text: clamp(text, CFG.limits.textChars) });
  }
  async function sendFile(file) {
    if (!file) return;
    let blob = file, mime = file.type || 'application/octet-stream', name = file.name || 'file';
    if (/^image\/(jpeg|png|webp)$/.test(mime)) {
      try { blob = await shrinkImage(file); mime = 'image/jpeg'; name = name.replace(/\.\w+$/, '') + '.jpg'; } catch {}
    }
    if (blob.size > CFG.limits.fileBytes) { toast('الحد الأقصى لحجم الملف ' + fmtSize(CFG.limits.fileBytes)); return; }
    const data = b64(await blob.arrayBuffer());
    await sendBody('file', { name: clamp(name, 120), mime, size: blob.size, data });
  }
  async function shrinkImage(file) {
    const bmp = await createImageBitmap(file);
    const k = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
    const cv = document.createElement('canvas'); cv.width = Math.round(bmp.width * k); cv.height = Math.round(bmp.height * k);
    cv.getContext('2d').drawImage(bmp, 0, 0, cv.width, cv.height); bmp.close && bmp.close();
    return await new Promise((r, j) => cv.toBlob((b) => (b ? r(b) : j()), 'image/jpeg', 0.85));
  }
  async function markRead(cid) {
    const c = S.contacts.get(cid); if (!c) return;
    if (c.unread) { c.unread = 0; await DB.put('contacts', c); renderList(); }
    const s = S.sessions.get(cid); if (!s || !s.ready || c.request) return;
    const unseen = (await DB.byCid(cid)).filter((m) => !m.out && m.kind !== 'sys' && !m.rr);
    if (!unseen.length) return;
    if (await s.send({ k: 'read', ids: unseen.map((m) => m.id) })) for (const m of unseen) { m.rr = 1; await DB.put('messages', m); }
  }

  /* ---------- rendering: list ---------- */
  function renderList() {
    const q = $('#q').value.trim().toLowerCase();
    const list = [...S.contacts.values()].filter((c) => !q || c.name.toLowerCase().includes(q) || c.id.includes(q)).sort((a, b) => b.ts - a.ts);
    $('#noChats').hidden = S.contacts.size > 0;
    $('#chats').innerHTML = list.map((c) => {
      const pv = S.previews.get(c.id) || (c.request ? 'طلب مراسلة جديد' : 'بدأت محادثة مشفّرة');
      return `<li><button class="ci" type="button" data-id="${esc(c.id)}" aria-current="${S.active === c.id}">
        <span class="av ${colorOf(c.id)}${online(c.id) ? ' on' : ''}">${esc(initials(c.name))}</span>
        <span class="ci-m"><span class="ci-r"><b>${esc(c.name)}</b><time>${c.ts ? esc(shortTime(c.ts)) : ''}</time></span>
        <span class="ci-r"><span class="ci-p${c.unread ? ' em' : ''}">${esc(pv)}</span>${c.blocked ? '<span class="tag">محظور</span>' : c.request ? '<span class="tag">جديد</span>' : c.unread ? `<span class="unr">${c.unread > 99 ? '99+' : c.unread}</span>` : ''}</span></span>
      </button></li>`;
    }).join('');
  }
  function renderMe() {
    const av = $('#meAv'); av.textContent = initials(S.me.name); av.className = 'av av-sm ' + colorOf(S.me.id);
    $('#meName').textContent = S.me.name;
  }
  function setNet(st) {
    S.net = st; const el = $('#netState');
    el.className = 'net' + (st === 'online' ? ' ok' : st === 'connecting' ? '' : ' bad');
    if (S.active) setTimeout(renderHeader);
    el.textContent = st === 'online' ? 'متصل · مشفّر' : st === 'connecting' ? 'جارٍ الاتصال…' : st === 'dup' ? 'مفتوح في نافذة أخرى' : 'غير متصل بالشبكة';
  }

  /* ---------- rendering: conversation ---------- */
  function statusIcon(st) {
    if (st === 'pending') return '<span class="tm" title="بانتظار الاتصال"><svg><use href="#i-clock"/></svg></span>';
    if (st === 'sent') return '<svg aria-label="أُرسلت"><use href="#i-check"/></svg>';
    return `<svg viewBox="0 0 28 24" class="${st === 'read' ? 'rd' : ''}" aria-label="${st === 'read' ? 'قُرئت' : 'وصلت'}"><use href="#i-checks"/></svg>`;
  }
  const linkify = (t) => esc(t).replace(/\bhttps?:\/\/[^\s<]+[^\s<.,:;"')\]!?]/g, (u) => `<a href="${u}" target="_blank" rel="noopener noreferrer nofollow">${u}</a>`);
  const SAFE_IMG = /^image\/(jpeg|png|webp|gif)$/;
  function msgHTML(m, prev) {
    let h = '';
    if (!prev || dayKey(prev.ts) !== dayKey(m.ts)) h += `<div class="day">${esc(dayLabel(m.ts))}</div>`;
    if (m.kind === 'sys') return h + `<div class="sys${m.miss ? ' miss' : ''}" data-mid="${esc(m.mid)}"><svg><use href="#i-${m.icon === 'video' ? 'video' : m.icon === 'timer' ? 'timer' : 'phone'}"/></svg>${esc(m.body.text)} · ${esc(tFmt.format(m.ts))}</div>`;
    const tail = !prev || prev.kind === 'sys' || prev.out !== m.out || m.ts - prev.ts > 300000 || dayKey(prev.ts) !== dayKey(m.ts);
    let inner = '';
    if (m.kind === 'msg') inner = `<p>${linkify(m.body.text)}</p>`;
    else {
      const b = m.body; let url = '';
      try { const bytes = ub64(b.data); url = URL.createObjectURL(new Blob([bytes], { type: SAFE_IMG.test(b.mime) ? b.mime : 'application/octet-stream' })); S.urls.push(url); } catch {}
      inner = SAFE_IMG.test(b.mime) && url
        ? `<img class="img" src="${url}" alt="${esc(b.name)}" data-full="${url}" loading="lazy">`
        : `<a class="fileb" href="${url}" download="${esc(b.name)}"><span class="fi"><svg><use href="#i-dl"/></svg></span><span><b>${esc(b.name)}</b><small>${esc(fmtSize(b.size))}</small></span></a>`;
    }
    const ttl = m.ttl ? '<svg aria-label="رسالة مختفية"><use href="#i-timer"/></svg>' : '';
    return h + `<div class="b${m.out ? ' o' : ''}${tail ? ' tail' : ''}" data-mid="${esc(m.mid)}">${inner}<span class="meta">${ttl}<time>${esc(tFmt.format(m.ts))}</time>${m.out ? `<span class="st">${statusIcon(m.st)}</span>` : ''}</span></div>`;
  }
  async function openChat(id, push = true) {
    const c = S.contacts.get(id); if (!c) return;
    S.urls.forEach((u) => URL.revokeObjectURL(u)); S.urls = [];
    S.active = id; hideTyping();
    $('#welcome').hidden = true; $('#conv').hidden = false; $('#app').classList.add('open');
    if (push && matchMedia('(max-width:860px)').matches) history.pushState({ chat: id }, '');
    renderHeader();
    const recs = (await DB.byCid(id)).sort((a, b) => a.ts - b.ts).slice(-400);
    const view = [];
    for (const r of recs) { try { view.push({ ...r, body: await unseal(r.box) }); } catch {} }
    if (S.active !== id) return;
    S.view = view;
    const note = `<div class="e2e-note"><svg><use href="#i-lock"/></svg><span>الرسائل والمكالمات في هذه المحادثة مشفّرة من طرف إلى طرف. لا يستطيع أحد غيركما قراءتها أو سماعها، ولا حتى خادم الإشارة.</span></div>`;
    $('#msgs').innerHTML = note + view.map((m, i) => msgHTML(m, view[i - 1])).join('');
    scrollBottom(false);
    renderList(); markRead(id); connectTo(id);
    if (!matchMedia('(pointer:coarse)').matches) $('#txt').focus();
  }
  function closeChat() {
    S.active = null; $('#app').classList.remove('open');
    setTimeout(() => { if (!S.active) { $('#conv').hidden = true; $('#welcome').hidden = false; } }, 260);
    renderList();
  }
  function renderHeader() {
    const c = S.contacts.get(S.active); if (!c) return;
    const av = $('#pAv'); av.className = 'av ' + colorOf(c.id) + (online(c.id) ? ' on' : ''); av.textContent = initials(c.name);
    $('#pName').textContent = c.name;
    const st = $('#pState');
    st.className = online(c.id) ? 'on' : '';
    const pend = S.sessions.get(c.id); const why = S.reason.get(c.id);
    st.textContent = c.blocked ? 'محظور' : online(c.id) ? 'متصل الآن · مشفّر'
      : pend && !pend.dead ? 'جارٍ إنشاء قناة مشفّرة…'
      : S.net !== 'online' ? 'أنت غير متصل بالشبكة'
      : why === 'ice' ? (S.turn ? 'تعذّر الاتصال · سنعيد المحاولة' : 'تعذّر الاتصال المباشر · يلزم خادم ترحيل')
      : 'غير متصل الآن · تُرسل الرسائل عند اتصاله';
    const sh = $('#shieldIco'); sh.classList.toggle('ok', !!c.verified); sh.firstElementChild.setAttribute('href', c.verified ? '#i-shield-ok' : '#i-shield');
    $('#reqBar').hidden = !c.request || c.blocked;
    $('#composer').hidden = !!c.blocked;
    $('#audioCall').disabled = $('#videoCall').disabled = !!c.blocked;
  }
  function appendMsg(m, mine) {
    const box = $('#msgs');
    const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 140;
    const prev = S.view[S.view.length - 1]; S.view.push(m);
    box.insertAdjacentHTML('beforeend', msgHTML(m, prev));
    if (mine || nearBottom) scrollBottom(true);
  }
  const scrollBottom = (smooth) => { const b = $('#msgs'); b.style.scrollBehavior = smooth ? 'smooth' : 'auto'; b.scrollTop = b.scrollHeight; };
  function showTyping() { $('#typing').hidden = false; clearTimeout(S.typingTimer); S.typingTimer = setTimeout(hideTyping, 4000); }
  function hideTyping() { $('#typing').hidden = true; clearTimeout(S.typingTimer); }
  function autosize() { const t = $('#txt'); t.style.height = 'auto'; t.style.height = Math.min(t.scrollHeight, 160) + 'px'; }

  /* ---------- disappearing messages ---------- */
  async function purge() {
    const now = Date.now(); let changed = false;
    for (const m of await DB.all('messages')) {
      if (m.exp && m.exp <= now) {
        await DB.del('messages', m.mid); changed = true;
        const el = document.querySelector(`[data-mid="${CSS.escape(m.mid)}"]`); if (el) el.remove();
        S.view = S.view.filter((v) => v.mid !== m.mid);
        if (m.out && m.st === 'pending') continue;
      }
    }
    if (changed) { await loadPreviews(); renderList(); }
  }
  async function loadPreviews() {
    const latest = new Map();
    for (const m of await DB.all('messages')) { const p = latest.get(m.cid); if (!p || m.ts > p.ts) latest.set(m.cid, m); }
    S.previews.clear();
    for (const [cid, m] of latest) { try { S.previews.set(cid, preview(m, await unseal(m.box))); } catch {} }
  }

  /* ---------- notifications ---------- */
  async function notify(c, text) {
    if (!S.settings.notify || !('Notification' in window) || Notification.permission !== 'granted' || !document.hidden) return;
    const body = S.settings.preview ? String(text).slice(0, 120) : 'رسالة مشفّرة جديدة';
    try { const reg = await navigator.serviceWorker?.getRegistration(); if (reg) reg.showNotification(c.name, { body, tag: c.id, icon: 'icons/icon-192.png', badge: 'icons/icon-192.png' }); else new Notification(c.name, { body, tag: c.id }); } catch {}
  }

  /* ---------- sounds (generated, no files) ---------- */
  const Sound = {
    ctx: null, timer: 0,
    unlock() { try { if (!this.ctx) this.ctx = new (window.AudioContext || window.webkitAudioContext)(); if (this.ctx.state === 'suspended') this.ctx.resume(); } catch {} },
    tone(freqs, dur, at = 0, vol = 0.12) {
      if (!this.ctx) return; const t = this.ctx.currentTime + at; const g = this.ctx.createGain();
      g.gain.setValueAtTime(0, t); g.gain.linearRampToValueAtTime(vol, t + 0.02); g.gain.setValueAtTime(vol, t + dur - 0.05); g.gain.linearRampToValueAtTime(0, t + dur);
      g.connect(this.ctx.destination);
      for (const f of freqs) { const o = this.ctx.createOscillator(); o.type = 'sine'; o.frequency.value = f; o.connect(g); o.start(t); o.stop(t + dur); }
    },
    ring() { this.stop(); const p = () => { this.tone([523, 659], 0.35, 0, 0.14); this.tone([587, 784], 0.35, 0.45, 0.14); if (navigator.vibrate) navigator.vibrate([350, 150, 350]); }; p(); this.timer = setInterval(p, 2600); },
    ringback() { this.stop(); const p = () => this.tone([440, 480], 1.6, 0, 0.07); p(); this.timer = setInterval(p, 4000); },
    stop() { clearInterval(this.timer); this.timer = 0; if (navigator.vibrate) navigator.vibrate(0); },
    beep() { this.tone([480, 620], 0.18, 0, 0.08); this.tone([620], 0.25, 0.22, 0.08); }
  };

  /* ---------- calls ---------- */
  const getMedia = (video) => navigator.mediaDevices.getUserMedia({
    audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    video: video ? { facingMode: S.facing, width: { ideal: 1280 }, height: { ideal: 720 } } : false
  });
  const fpOf = (sdp) => { const m = /a=fingerprint:(\S+) ([0-9A-Fa-f:]+)/.exec(sdp || ''); return m ? (m[1] + ' ' + m[2]).toUpperCase() : ''; };

  async function startCall(video) {
    Sound.unlock();
    const id = S.active; const c = S.contacts.get(id);
    if (!c || c.blocked || S.call) return;
    if (!online(id)) { toast(c.name + ' غير متصل الآن. حاول عندما يظهر "متصل".'); connectTo(id); return; }
    if (!navigator.mediaDevices?.getUserMedia) { toast('هذا المتصفح لا يدعم المكالمات. افتح التطبيق عبر HTTPS.'); return; }
    let stream; try { stream = await getMedia(video); } catch { toast(video ? 'تعذّر الوصول إلى الكاميرا أو الميكروفون' : 'تعذّر الوصول إلى الميكروفون'); return; }
    if (c.request) { c.request = false; await DB.put('contacts', c); renderHeader(); }
    const mc = S.peer.call(id, stream, { metadata: { v: video ? 1 : 0 } });
    setupCall(mc, stream, video, true);
  }
  function onIncomingCall(mc) {
    const c = S.contacts.get(mc.peer);
    if (!c || c.blocked || c.request || S.call || S.incoming || !online(mc.peer)) { try { mc.close(); } catch {} if (c && !c.blocked && S.call) logCall(mc.peer, mc.metadata?.v === 1, 0, true); return; }
    const video = mc.metadata?.v === 1;
    S.incoming = { mc, video, timer: setTimeout(() => { stopIncoming(); logCall(mc.peer, video, 0, true); try { mc.close(); } catch {} }, CFG.limits.ringSeconds * 1000) };
    const av = $('#inAv'); av.className = 'av av-xl ' + colorOf(c.id); av.textContent = initials(c.name);
    $('#inName').textContent = c.name;
    $('#inKind').textContent = video ? 'مكالمة فيديو واردة…' : 'مكالمة صوتية واردة…';
    $('#incoming').hidden = false;
    Sound.unlock(); Sound.ring();
    notify(c, video ? 'مكالمة فيديو واردة' : 'مكالمة صوتية واردة');
    mc.on('close', () => { if (S.incoming && S.incoming.mc === mc) { stopIncoming(); logCall(mc.peer, video, 0, true); } });
  }
  function stopIncoming() { if (!S.incoming) return; clearTimeout(S.incoming.timer); S.incoming = null; $('#incoming').hidden = true; Sound.stop(); }
  async function acceptCall() {
    const inc = S.incoming; if (!inc) return; stopIncoming();
    let stream; try { stream = await getMedia(inc.video); }
    catch { try { stream = await getMedia(false); inc.video = false; toast('تعذّرت الكاميرا — المكالمة صوتية فقط'); } catch { toast('تعذّر الوصول إلى الميكروفون'); declineCall(inc); return; } }
    inc.mc.answer(stream);
    setupCall(inc.mc, stream, inc.video, false);
  }
  function declineCall(inc = S.incoming) {
    if (!inc) return; const id = inc.mc.peer;
    stopIncoming(); S.sessions.get(id)?.send({ k: 'call-end', r: 'declined' });
    try { inc.mc.close(); } catch {}
    logCall(id, inc.video, 0, true);
  }
  function setupCall(mc, local, video, out) {
    const c = S.contacts.get(mc.peer);
    S.call = { mc, id: mc.peer, local, video, out, state: out ? 'ringing' : 'connecting', t0: 0, peerFp: '', verified: null, tick: 0, ringTimer: 0 };
    const v = $('#callv'); v.hidden = false; v.classList.toggle('with-cam', video); v.classList.remove('has-video');
    const av = $('#cAv'); av.className = 'av av-xl ' + colorOf(c.id); av.textContent = initials(c.name);
    $('#cName').textContent = c.name;
    $('#lv').srcObject = video ? local : null; $('#lv').classList.toggle('env', S.facing === 'environment');
    setBadge('wait');
    $('#cMute').setAttribute('aria-pressed', 'false'); $('#cMute').firstElementChild.firstElementChild.setAttribute('href', '#i-mic');
    $('#cCam').setAttribute('aria-pressed', 'false'); $('#cCam').firstElementChild.firstElementChild.setAttribute('href', '#i-video');
    $('#cCam').disabled = $('#cFlip').disabled = !video;
    setCallState(out ? 'يرنّ…' : 'جارٍ الاتصال…');
    if (out) { Sound.ringback(); S.call.ringTimer = setTimeout(() => { if (S.call && S.call.state !== 'live') { S.sessions.get(mc.peer)?.send({ k: 'call-end', r: 'timeout' }); endCall('noanswer'); } }, CFG.limits.ringSeconds * 1000); }
    mc.on('stream', (remote) => {
      if (!S.call || S.call.mc !== mc || S.call.state === 'live') return;
      Sound.stop(); clearTimeout(S.call.ringTimer);
      S.call.state = 'live'; S.call.t0 = Date.now();
      const hasVid = remote.getVideoTracks().length > 0;
      if (hasVid) { $('#rv').srcObject = remote; v.classList.add('has-video'); $('#ra').srcObject = null; }
      else { $('#ra').srcObject = remote; }
      $('#rv').play?.().catch(() => {}); $('#ra').play?.().catch(() => {});
      const tick = () => { if (S.call) setCallState(fmtDur(Math.floor((Date.now() - S.call.t0) / 1000))); };
      tick(); S.call.tick = setInterval(tick, 1000);
      sendFp(); setTimeout(() => { if (S.call && S.call.mc === mc && S.call.verified === null) setBadge('unverified'); }, 10000);
    });
    mc.on('close', () => { if (S.call && S.call.mc === mc) endCall('remote'); });
    mc.on('error', () => { if (S.call && S.call.mc === mc) endCall('error'); });
    const pc = mc.peerConnection;
    if (pc) pc.addEventListener('connectionstatechange', () => { if (pc.connectionState === 'failed' && S.call && S.call.mc === mc) endCall('error'); });
  }
  function sendFp(tries = 0) {
    const call = S.call; const pc = call?.mc.peerConnection; if (!pc) return;
    // On the answering side the remote stream can arrive before our answer is set: wait for it.
    if (!pc.localDescription || !fpOf(pc.localDescription.sdp)) { if (tries < 40) setTimeout(() => { if (S.call === call) sendFp(tries + 1); }, 150); return; }
    S.sessions.get(S.call.id)?.send({ k: 'call-fp', fp: fpOf(pc.localDescription.sdp) });
    checkFp();
  }
  function checkFp() {
    const call = S.call; if (!call || !call.peerFp || call.state !== 'live') return;
    const remote = fpOf(call.mc.peerConnection?.remoteDescription?.sdp);
    if (!remote) return;
    if (remote === call.peerFp) { call.verified = true; setBadge('ok'); }
    else { call.verified = false; setBadge('bad'); toast('تحذير: بصمة التشفير لا تطابق. أُنهيت المكالمة لحمايتك.'); setTimeout(() => endCall('mitm'), 1200); }
  }
  function setBadge(state) {
    const b = $('#cBadge'); b.className = 'badge' + (state === 'ok' ? ' ok' : state === 'bad' ? ' bad' : '');
    b.lastElementChild.textContent = state === 'ok' ? 'مشفّرة وموثّقة من طرف إلى طرف' : state === 'bad' ? 'تعذّر توثيق التشفير' : state === 'unverified' ? 'مشفّرة · لم يكتمل التوثيق' : 'جارٍ التحقق من التشفير…';
    b.firstElementChild.firstElementChild.setAttribute('href', state === 'ok' ? '#i-shield-ok' : '#i-lock');
  }
  const setCallState = (t) => { $('#cState').textContent = t; };
  function endCall(reason) {
    const call = S.call; if (!call) return; S.call = null;
    Sound.stop(); clearInterval(call.tick); clearTimeout(call.ringTimer);
    if (reason === 'local') S.sessions.get(call.id)?.send({ k: 'call-end', r: 'hangup' });
    try { call.mc.close(); } catch {}
    call.local.getTracks().forEach((t) => t.stop());
    $('#rv').srcObject = null; $('#lv').srcObject = null; $('#ra').srcObject = null;
    $('#callv').hidden = true;
    const secs = call.t0 ? Math.round((Date.now() - call.t0) / 1000) : 0;
    if (call.out || secs) logCall(call.id, call.video, secs, false);
    const msg = { declined: 'رُفضت المكالمة', noanswer: 'لا يوجد رد', error: 'انقطع الاتصال', lost: 'انقطع الاتصال' }[reason];
    if (msg) toast(msg); else if (secs) Sound.beep();
  }
  function toggleMute() {
    if (!S.call) return; const tr = S.call.local.getAudioTracks()[0]; if (!tr) return;
    tr.enabled = !tr.enabled; const b = $('#cMute');
    b.setAttribute('aria-pressed', String(!tr.enabled)); b.firstElementChild.firstElementChild.setAttribute('href', tr.enabled ? '#i-mic' : '#i-mic-off');
  }
  function toggleCam() {
    if (!S.call || !S.call.video) return; const tr = S.call.local.getVideoTracks()[0]; if (!tr) return;
    tr.enabled = !tr.enabled; const b = $('#cCam');
    b.setAttribute('aria-pressed', String(!tr.enabled)); b.firstElementChild.firstElementChild.setAttribute('href', tr.enabled ? '#i-video' : '#i-cam-off');
    $('#callv').classList.toggle('with-cam', tr.enabled);
  }
  async function flipCam() {
    const call = S.call; if (!call || !call.video) return;
    const next = S.facing === 'user' ? 'environment' : 'user';
    try {
      const ns = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { exact: next } } });
      const nt = ns.getVideoTracks()[0]; const old = call.local.getVideoTracks()[0];
      const sender = call.mc.peerConnection.getSenders().find((s) => s.track && s.track.kind === 'video');
      if (sender) await sender.replaceTrack(nt);
      if (old) { call.local.removeTrack(old); old.stop(); }
      call.local.addTrack(nt); S.facing = next;
      $('#lv').srcObject = call.local; $('#lv').classList.toggle('env', next === 'environment');
    } catch { toast('لا توجد كاميرا أخرى على هذا الجهاز'); }
  }
  function dragPip() {
    const el = $('#lv'); let sx = 0, sy = 0, ox = 0, oy = 0, on = false;
    el.addEventListener('pointerdown', (e) => { on = true; sx = e.clientX; sy = e.clientY; el.setPointerCapture(e.pointerId); });
    el.addEventListener('pointermove', (e) => { if (!on) return; el.style.translate = `${ox + e.clientX - sx}px ${oy + e.clientY - sy}px`; });
    el.addEventListener('pointerup', (e) => { if (!on) return; on = false; ox += e.clientX - sx; oy += e.clientY - sy; });
  }

  /* ---------- sheets ---------- */
  let sheetClose = null;
  function openSheet(title, html, onClose) {
    $('#sheetT').textContent = title; $('#sheetB').innerHTML = html; $('#sheet').hidden = false; sheetClose = onClose || null;
    setTimeout(() => { const f = $('#sheetB').querySelector('input:not([type=checkbox]),button'); if (f && !matchMedia('(pointer:coarse)').matches) f.focus(); }, 50);
  }
  function closeSheet() { $('#sheet').hidden = true; $('#sheetB').innerHTML = ''; if (sheetClose) sheetClose(); sheetClose = null; }
  const inviteLink = () => location.origin + location.pathname + '#add=' + S.me.id + '&n=' + encodeURIComponent(S.me.name);
  function qrImg(text) { try { const q = window.qrcode(0, 'M'); q.addData(text); q.make(); return q.createDataURL(6, 2); } catch { return ''; } }
  async function copy(text, okMsg) { try { await navigator.clipboard.writeText(text); toast(okMsg || 'نُسخ'); } catch { toast('تعذّر النسخ — انسخه يدوياً'); } }

  function sheetAdd() {
    const link = inviteLink();
    openSheet('محادثة جديدة', `
      <button class="btn btn-primary btn-lg" type="button" data-act="scan"><svg><use href="#i-scan"/></svg><span>امسح رمز صديقك</span></button>
      <div class="hr"></div>
      <div class="sec big-id"><h3>أو دع صديقك يمسح رمزك</h3><img class="qr" src="${qrImg(link)}" alt="رمز QR لرابط دعوتك"><span class="note">امسح الرمز بكاميرا جوال صديقك، أو أرسل له الرابط.</span></div>
      <div class="sec"><h3>رابط دعوتك</h3><div class="idbox"><code>${esc(link)}</code></div>
        <div class="row"><button class="btn btn-primary" type="button" data-act="share"><svg><use href="#i-share"/></svg><span>مشاركة الرابط</span></button><button class="btn btn-ghost" type="button" data-act="copy-link"><svg><use href="#i-copy"/></svg><span>نسخ</span></button></div></div>
      <div class="hr"></div>
      <form class="sec" id="addForm" novalidate><h3>أضِف صديقاً برابطه أو معرّفه</h3>
        <input class="inp" id="addId" placeholder="الصق الرابط أو المعرّف" autocomplete="off" autocapitalize="off" spellcheck="false" dir="ltr">
        <input class="inp" id="addName" placeholder="الاسم (اختياري)" maxlength="40">
        <button class="btn btn-primary btn-lg" type="submit"><svg><use href="#i-plus"/></svg><span>بدء المحادثة</span></button></form>`);
    $('#addForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const id = parseId($('#addId').value);
      if (!id) { toast('المعرّف غير صحيح'); $('#addId').focus(); return; }
      if (id === S.me.id) { toast('هذا معرّفك أنت'); return; }
      await addContact(id, $('#addName').value); closeSheet(); openChat(id);
    });
  }
  async function addContact(id, name) {
    let c = S.contacts.get(id);
    const nm = clamp(String(name || '').trim(), 40);
    if (!c) { c = { id, name: nm || 'صديق جديد', named: !!nm, pub: '', verified: false, request: false, blocked: false, ttl: 0, ts: Date.now(), unread: 0 }; S.contacts.set(id, c); }
    else { c.request = false; if (nm) { c.name = nm; c.named = true; } }
    await DB.put('contacts', c); renderList(); connectTo(id);
    return c;
  }

  async function sheetInfo() {
    const c = S.contacts.get(S.active); if (!c) return;
    const sn = c.pub ? await safetyNumber(S.me.pub, c.pub) : null;
    openSheet('الأمان والتفاصيل', `
      <div class="sec big-id"><span class="av av-xl ${colorOf(c.id)}">${esc(initials(c.name))}</span><b>${esc(c.name)}</b></div>
      <form class="sec" id="renForm" novalidate><h3>الاسم في جهاتك</h3><div class="row"><input class="inp" id="renIn" maxlength="40" value="${esc(c.name)}"><button class="btn btn-ghost" type="submit">حفظ</button></div></form>
      <div class="sec"><h3>رقم الأمان</h3>
        ${sn ? `<div class="safety" aria-label="رقم الأمان">${sn.map((g) => `<span>${g}</span>`).join('')}</div>
        <p class="note">قارِن هذا الرقم مع ${esc(c.name)} وجهاً لوجه أو عبر مكالمة فيديو. إذا تطابق على الجهازين فلا أحد يتوسّط محادثتكما.</p>
        <div class="vstate${c.verified ? ' ok' : ''}"><svg><use href="#i-${c.verified ? 'shield-ok' : 'shield'}"/></svg><span>${c.verified ? 'تم التحقق من هذه الجهة.' : 'لم يتم التحقق بعد.'}</span></div>
        <button class="btn ${c.verified ? 'btn-ghost' : 'btn-primary'}" type="button" data-act="verify">${c.verified ? 'إلغاء التحقق' : 'تطابق الرقم — وثّق الجهة'}</button>`
        : `<p class="note">سيظهر رقم الأمان بعد أول اتصال مشفّر مع هذه الجهة.</p>`}
      </div>
      <div class="sec"><h3>الرسائل المختفية</h3><div class="opts">${TTL_OPTS.map(([v, l]) => `<button class="opt" type="button" data-ttl="${v}" aria-pressed="${(c.ttl || 0) === v}">${l}</button>`).join('')}</div>
        <p class="note">تُحذف الرسائل الجديدة تلقائياً من الجهازين بعد المدة المختارة.</p></div>
      <div class="sec"><h3>المعرّف</h3><div class="idbox"><code>${esc(fmtId(c.id))}</code><button class="ib" type="button" data-act="copy-peer" aria-label="نسخ"><svg><use href="#i-copy"/></svg></button></div></div>
      <div class="hr"></div>
      <div class="row"><button class="btn btn-ghost danger" type="button" data-act="block"><svg><use href="#i-block"/></svg><span>${c.blocked ? 'إلغاء الحظر' : 'حظر'}</span></button><button class="btn btn-ghost danger" type="button" data-act="delete"><svg><use href="#i-trash"/></svg><span>حذف المحادثة</span></button></div>`);
    $('#renForm').addEventListener('submit', async (e) => { e.preventDefault(); const v = $('#renIn').value.trim(); if (!v) return; c.name = clamp(v, 40); c.named = true; await DB.put('contacts', c); renderList(); renderHeader(); toast('تم الحفظ'); });
  }

  function sheetSettings() {
    openSheet('الإعدادات', `
      <div class="sec big-id"><span class="av av-xl ${colorOf(S.me.id)}">${esc(initials(S.me.name))}</span><b>${esc(S.me.name)}</b></div>
      <form class="sec" id="meForm" novalidate><h3>اسمك</h3><div class="row"><input class="inp" id="meIn" maxlength="40" value="${esc(S.me.name)}"><button class="btn btn-ghost" type="submit">حفظ</button></div><p class="note">يتحدّث عند أصدقائك في الاتصال القادم.</p></form>
      <div class="sec"><h3>معرّفك</h3><div class="idbox"><code>${esc(fmtId(S.me.id))}</code><button class="ib" type="button" data-act="copy-link" aria-label="نسخ رابط الدعوة"><svg><use href="#i-copy"/></svg></button></div></div>
      <div class="sec"><h3>الإشعارات</h3>
        <label class="sw"><span><b>إشعارات الرسائل والمكالمات</b><small>عندما يكون التطبيق في الخلفية</small></span><input type="checkbox" id="stNotify" ${S.settings.notify ? 'checked' : ''}></label>
        <label class="sw"><span><b>إظهار نص الرسالة في الإشعار</b><small>مُطفأ افتراضياً حفاظاً على الخصوصية</small></span><input type="checkbox" id="stPrev" ${S.settings.preview ? 'checked' : ''}></label></div>
      <div class="sec"><h3>الشبكة</h3><ul class="facts">
        <li><b>خادم الإشارة:</b> ${S.net === 'online' ? 'متصل' : 'غير متصل'} (${esc(CFG.signaling.host)})</li>
        <li><b>خادم الترحيل TURN:</b> ${S.turn ? 'مفعّل — الاتصال يعبر أي شبكة' : 'غير مفعّل — قد يفشل الاتصال بين بعض الشبكات'}</li></ul></div>
      <div class="sec"><h3>كيف نحميك</h3><ul class="facts">
        <li><b>تشفير طرفي:</b> ECDH P-256 مع مفاتيح جديدة لكل جلسة، ثم AES-256-GCM لكل رسالة.</li>
        <li><b>هوية لا تُنتحل:</b> معرّفك بصمة SHA-256 لمفتاحك العام، وكل جلسة موقّعة بمفتاحك الخاص.</li>
        <li><b>مكالمات موثّقة:</b> تُطابَق بصمة DTLS عبر القناة المشفّرة لكشف أي وسيط.</li>
        <li><b>بلا خوادم للبيانات:</b> الرسائل تنتقل مباشرة بين الجهازين وتُحفظ مشفّرة عليهما فقط.</li>
        <li><b>المفتاح الخاص غير قابل للتصدير:</b> حتى هذا التطبيق لا يستطيع قراءته.</li></ul></div>
      <div class="hr"></div>
      <div class="sec"><h3>منطقة الخطر</h3><p class="note">يحذف هويتك وكل المحادثات من هذا الجهاز نهائياً. لا يمكن التراجع.</p>
        <button class="btn btn-ghost danger" type="button" data-act="wipe"><svg><use href="#i-trash"/></svg><span>مسح كل البيانات</span></button></div>`);
    $('#meForm').addEventListener('submit', async (e) => { e.preventDefault(); const v = $('#meIn').value.trim(); if (!v) return; S.me.name = clamp(v, 40); await DB.put('kv', S.me, 'me'); renderMe(); toast('تم الحفظ'); for (const s of S.sessions.values()) { try { s.conn.close(); } catch {} } setTimeout(connectAll, 800); });
    $('#stNotify').addEventListener('change', async (e) => {
      if (e.target.checked && 'Notification' in window && Notification.permission !== 'granted') {
        const p = await Notification.requestPermission().catch(() => 'denied');
        if (p !== 'granted') { e.target.checked = false; toast('لم يُسمح بالإشعارات من المتصفح'); }
      }
      S.settings.notify = e.target.checked; DB.put('kv', S.settings, 'settings');
    });
    $('#stPrev').addEventListener('change', (e) => { S.settings.preview = e.target.checked; DB.put('kv', S.settings, 'settings'); });
  }
  function confirmSheet(title, text, okLabel, onOk) {
    openSheet(title, `<p class="note">${esc(text)}</p><div class="row"><button class="btn btn-ghost" type="button" data-act="close">إلغاء</button><button class="btn btn-primary" type="button" id="cfOk">${esc(okLabel)}</button></div>`);
    $('#cfOk').addEventListener('click', async () => { closeSheet(); await onOk(); });
  }

  async function sheetAction(act, el) {
    const c = S.contacts.get(S.active);
    switch (act) {
      case 'close': closeSheet(); break;
      case 'scan': openScanner(); break;
      case 'copy-link': copy(inviteLink(), 'نُسخ رابط الدعوة'); break;
      case 'copy-peer': if (c) copy(c.id, 'نُسخ المعرّف'); break;
      case 'share':
        if (navigator.share) { try { await navigator.share({ title: 'سِرّ', text: 'لنتحدث على سِرّ — رسائل ومكالمات مشفّرة:', url: inviteLink() }); } catch {} }
        else copy(inviteLink(), 'نُسخ رابط الدعوة — أرسله لصديقك');
        break;
      case 'verify': if (c) { c.verified = !c.verified; await DB.put('contacts', c); renderHeader(); sheetInfo(); toast(c.verified ? 'تم توثيق الجهة' : 'أُلغي التوثيق'); } break;
      case 'block':
        if (!c) break;
        c.blocked = !c.blocked; if (c.blocked) c.request = false; await DB.put('contacts', c);
        if (c.blocked) { const s = S.sessions.get(c.id); if (s) kill(s); } else connectTo(c.id);
        renderHeader(); renderList(); closeSheet(); toast(c.blocked ? 'تم الحظر' : 'أُلغي الحظر');
        break;
      case 'delete':
        if (!c) break;
        confirmSheet('حذف المحادثة؟', `ستُحذف الرسائل مع ${c.name} من هذا الجهاز فقط.`, 'حذف', async () => {
          await DB.delCid(c.id); await DB.del('contacts', c.id); S.contacts.delete(c.id); S.previews.delete(c.id);
          const s = S.sessions.get(c.id); if (s) kill(s);
          if (history.state && history.state.chat) history.back(); else closeChat();
          renderList(); toast('حُذفت المحادثة');
        });
        break;
      case 'wipe':
        confirmSheet('مسح كل البيانات؟', 'ستفقد هويتك وكل محادثاتك على هذا الجهاز. لا يمكن استعادتها.', 'مسح نهائي', async () => {
          try { S.peer && S.peer.destroy(); } catch {}
          DB.db.close(); await new Promise((r) => { const q = indexedDB.deleteDatabase('sirr'); q.onsuccess = q.onerror = q.onblocked = r; });
          try { for (const k of await caches.keys()) await caches.delete(k); } catch {}
          location.replace(location.pathname);
        });
        break;
    }
    if (el && el.dataset.ttl !== undefined && c) {
      const v = +el.dataset.ttl; if (c.ttl === v) return;
      c.ttl = v; await DB.put('contacts', c);
      S.sessions.get(c.id)?.send({ k: 'ttl', v });
      await logSys(c.id, v ? 'فعّلتَ الرسائل المختفية: ' + ttlLabel(v) : 'أوقفتَ الرسائل المختفية', 'timer');
      document.querySelectorAll('[data-ttl]').forEach((b) => b.setAttribute('aria-pressed', String(+b.dataset.ttl === v)));
    }
  }

  /* ---------- in-app QR scanner ----------
     Uses the native BarcodeDetector where available (Android Chrome), otherwise loads
     the bundled jsQR decoder on demand. Frames never leave the device. */
  const Scan = { stream: null, timer: 0, det: null, busy: false, cv: null, cx: null };
  const loadScript = (src) => new Promise((res, rej) => { const el = document.createElement('script'); el.src = src; el.onload = res; el.onerror = rej; document.head.appendChild(el); });
  function parseInvite(text) {
    const id = parseId(text); if (!id) return null;
    let name = ''; const m = /[#&?]n=([^&#\s]+)/.exec(String(text));
    if (m) { try { name = clamp(decodeURIComponent(m[1]), 40); } catch {} }
    return { id, name };
  }
  async function openScanner() {
    closeSheet();
    if (!navigator.mediaDevices?.getUserMedia) { toast('الكاميرا غير متاحة في هذا المتصفح'); return; }
    if (S.call || Scan.stream) return;
    const ov = $('#scan'); ov.hidden = false; ov.classList.remove('hit');
    $('#scanHint').textContent = 'وجّه الكاميرا نحو رمز QR في جوال صديقك';
    try { Scan.stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } }, audio: false }); }
    catch { closeScanner(); toast('لم يُسمح باستخدام الكاميرا. فعّلها من إعدادات المتصفح.'); return; }
    if ($('#scan').hidden) { closeScanner(); return; }
    const v = $('#scanV'); v.srcObject = Scan.stream; v.play().catch(() => {});
    if (!Scan.det && 'BarcodeDetector' in window) {
      try { const f = await window.BarcodeDetector.getSupportedFormats(); if (f.includes('qr_code')) Scan.det = new window.BarcodeDetector({ formats: ['qr_code'] }); } catch {}
    }
    if (!Scan.det && !window.jsQR) { try { await loadScript('vendor/jsQR.js'); } catch {} }
    if (!Scan.det && !window.jsQR) { closeScanner(); toast('تعذّر تشغيل الماسح'); return; }
    scanTick();
  }
  async function scanTick() {
    if (!Scan.stream) return;
    const v = $('#scanV');
    if (v.readyState >= 2 && v.videoWidth && !Scan.busy) {
      Scan.busy = true;
      try {
        let text = null;
        if (Scan.det) { const r = await Scan.det.detect(v); if (r && r[0]) text = r[0].rawValue; }
        else {
          if (!Scan.cv) { Scan.cv = document.createElement('canvas'); Scan.cx = Scan.cv.getContext('2d', { willReadFrequently: true }); }
          const k = Math.min(1, 720 / Math.max(v.videoWidth, v.videoHeight));
          const w = Scan.cv.width = Math.round(v.videoWidth * k), h = Scan.cv.height = Math.round(v.videoHeight * k);
          Scan.cx.drawImage(v, 0, 0, w, h);
          const r = window.jsQR(Scan.cx.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: 'attemptBoth' });
          if (r) text = r.data;
        }
        if (text) {
          const inv = parseInvite(text);
          if (inv) { await onScanned(inv); return; }
          $('#scanHint').textContent = 'هذا الرمز ليس رابط دعوة من سِرّ';
        }
      } catch {}
      Scan.busy = false;
    }
    Scan.timer = setTimeout(scanTick, 160);
  }
  async function onScanned(inv) {
    $('#scan').classList.add('hit'); if (navigator.vibrate) navigator.vibrate(60);
    await sleep(250); closeScanner();
    if (inv.id === S.me.id) { toast('هذا رمزك أنت'); return; }
    const isNew = !S.contacts.has(inv.id);
    await addContact(inv.id, inv.name);
    openChat(inv.id);
    toast(isNew ? 'أُضيف ' + (inv.name || 'صديقك') + ' — جارٍ إنشاء قناة مشفّرة' : 'هذه الجهة موجودة لديك');
  }
  function closeScanner() {
    clearTimeout(Scan.timer); Scan.busy = false;
    if (Scan.stream) { Scan.stream.getTracks().forEach((t) => t.stop()); Scan.stream = null; }
    $('#scanV').srcObject = null; $('#scan').hidden = true;
  }

  /* ---------- toast ---------- */
  let toastT = 0;
  function toast(t) { const el = $('#toast'); el.textContent = t; el.classList.add('show'); clearTimeout(toastT); toastT = setTimeout(() => el.classList.remove('show'), 2800); }

  /* ---------- networking ---------- */
  // Fetch short-lived TURN credentials (if configured); cache them for offline start-up.
  async function loadIce() {
    S.ice = CFG.iceServers.slice(); S.turn = CFG.iceServers.some((x) => [].concat(x.urls).some((u) => /^turns?:/.test(String(u))));
    const url = CFG.turn && CFG.turn.credentialsUrl; if (!url) return;
    let list = null;
    try {
      const ac = new AbortController(); const t = setTimeout(() => ac.abort(), 5000);
      const r = await fetch(url, { signal: ac.signal, cache: 'no-store', referrerPolicy: 'no-referrer' }); clearTimeout(t);
      const j = await r.json(); if (Array.isArray(j) && j.length) { list = j; DB.put('kv', { ts: Date.now(), list }, 'ice'); }
    } catch {}
    if (!list) { const c = await DB.get('kv', 'ice').catch(() => null); if (c && Date.now() - c.ts < 864e5) list = c.list; }
    if (list) {
      const ok = list.filter((x) => x && x.urls && [].concat(x.urls).every((u) => /^(stun|turns?):/.test(String(u))));
      S.ice = S.ice.concat(ok); S.turn = S.turn || ok.some((x) => [].concat(x.urls).some((u) => /^turns?:/.test(String(u))));
    }
  }
  function initPeer() {
    const sg = CFG.signaling;
    const p = new PeerCtor(S.me.id, { host: sg.host, port: sg.port, path: sg.path, secure: sg.secure, key: sg.key, debug: 0, config: { iceServers: S.ice, sdpSemantics: 'unified-plan' } });
    S.peer = p; setNet('connecting');
    p.on('open', () => { setNet('online'); connectAll(); });
    p.on('connection', (conn) => attach(conn, false));
    p.on('call', onIncomingCall);
    p.on('disconnected', () => { setNet('offline'); setTimeout(() => { if (!p.destroyed && p.disconnected) { try { p.reconnect(); } catch {} } }, 3000); });
    p.on('error', (e) => {
      if (e.type === 'peer-unavailable') { const m = /s[a-z2-7]{20}/.exec(String(e.message)); if (m) { S.reason.set(m[0], 'away'); const s = S.sessions.get(m[0]); if (s && !s.ready) kill(s); } }
      else if (e.type === 'unavailable-id') { setNet('dup'); p.destroy(); setTimeout(initPeer, 8000); }
      else if (['network', 'server-error', 'socket-error', 'socket-closed'].includes(e.type)) { setNet('offline'); if (p.destroyed) setTimeout(initPeer, 5000); }
    });
  }

  /* ---------- wiring ---------- */
  function wire() {
    document.addEventListener('pointerdown', () => Sound.unlock(), { passive: true });
    $('#chats').addEventListener('click', (e) => { const b = e.target.closest('.ci'); if (b) openChat(b.dataset.id); });
    $('#q').addEventListener('input', renderList);
    $('#addBtn').addEventListener('click', sheetAdd);
    $('#scanBtn').addEventListener('click', openScanner);
    $('#scanX').addEventListener('click', closeScanner);
    $('#inviteBtn').addEventListener('click', sheetAdd);
    $('#setBtn').addEventListener('click', sheetSettings);
    $('#meBtn').addEventListener('click', sheetSettings);
    $('#backBtn').addEventListener('click', () => { if (history.state && history.state.chat) history.back(); else closeChat(); });
    window.addEventListener('popstate', () => { if (!$('#sheet').hidden) { closeSheet(); return; } if (S.active) closeChat(); });
    $('#peerBtn').addEventListener('click', sheetInfo);
    $('#infoBtn').addEventListener('click', sheetInfo);
    $('#audioCall').addEventListener('click', () => startCall(false));
    $('#videoCall').addEventListener('click', () => startCall(true));
    $('#reqOk').addEventListener('click', async () => { const c = S.contacts.get(S.active); if (!c) return; c.request = false; await DB.put('contacts', c); renderHeader(); renderList(); markRead(c.id); toast('أُضيفت إلى جهاتك'); });
    $('#reqBlock').addEventListener('click', () => sheetAction('block'));
    $('#composer').addEventListener('submit', (e) => { e.preventDefault(); sendText(); });
    const ta = $('#txt');
    ta.addEventListener('input', () => {
      autosize();
      const now = Date.now();
      if (ta.value.trim() && now - S.lastTyping > 2500) { S.lastTyping = now; const c = S.contacts.get(S.active); if (c && !c.request) S.sessions.get(S.active)?.send({ k: 'typing' }); }
    });
    ta.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !matchMedia('(pointer:coarse)').matches) { e.preventDefault(); sendText(); } });
    $('#fileIn').addEventListener('change', (e) => { const f = e.target.files[0]; e.target.value = ''; sendFile(f); });
    $('#msgs').addEventListener('click', (e) => { const img = e.target.closest('img.img'); if (img) openSheet('صورة', `<img class="lightbox" src="${esc(img.dataset.full)}" alt="">`); });
    $('#sheetX').addEventListener('click', closeSheet);
    $('#sheet').addEventListener('click', (e) => { if (e.target === e.currentTarget) closeSheet(); const b = e.target.closest('[data-act],[data-ttl]'); if (b) sheetAction(b.dataset.act, b); });
    document.addEventListener('keydown', (e) => { if (e.key !== 'Escape') return; if (!$('#scan').hidden) closeScanner(); else if (!$('#sheet').hidden) closeSheet(); });
    $('#inYes').addEventListener('click', acceptCall);
    $('#inNo').addEventListener('click', () => declineCall());
    $('#cEnd').addEventListener('click', () => endCall('local'));
    $('#cMute').addEventListener('click', toggleMute);
    $('#cCam').addEventListener('click', toggleCam);
    $('#cFlip').addEventListener('click', flipCam);
    dragPip();
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) { if (Scan.stream) closeScanner(); return; }
      if (S.active) markRead(S.active);
      if (S.peer && S.peer.disconnected && !S.peer.destroyed) { try { S.peer.reconnect(); } catch {} }
      connectAll();
    });
    window.addEventListener('online', () => { if (S.peer && S.peer.disconnected) { try { S.peer.reconnect(); } catch {} } });
    window.addEventListener('pagehide', () => { try { S.peer && S.peer.disconnect(); } catch {} });
  }

  async function handleInvite() {
    if (!location.hash.startsWith('#add=')) return null;
    const p = new URLSearchParams(location.hash.slice(1));
    history.replaceState(null, '', location.pathname + location.search);
    const id = parseId(p.get('add'));
    return id ? { id, name: clamp(p.get('n') || '', 40) } : null;
  }

  async function enterApp(invite) {
    $('#onboard').hidden = true; $('#app').hidden = false;
    renderMe(); renderList(); wire(); await loadIce(); initPeer();
    setInterval(() => { if (S.net === 'online') connectAll(); else if (S.peer && S.peer.disconnected && !S.peer.destroyed) { try { S.peer.reconnect(); } catch {} } }, 40000);
    setInterval(purge, 15000); purge();
    const useInvite = async (inv) => { if (inv && inv.id !== S.me.id) { await addContact(inv.id, inv.name); openChat(inv.id); toast('أُضيف ' + (inv.name || 'صديقك') + ' — جارٍ إنشاء قناة مشفّرة'); } };
    window.addEventListener('hashchange', async () => useInvite(await handleInvite()));
    await useInvite(invite);
  }

  async function boot() {
    if (!window.isSecureContext || !crypto.subtle) { $('#boot').innerHTML = '<p>يجب فتح التطبيق عبر HTTPS لتعمل أدوات التشفير.</p>'; return; }
    if (!PeerCtor) { $('#boot').innerHTML = '<p>تعذّر تحميل مكتبة الاتصال.</p>'; return; }
    try { await DB.open(); } catch { $('#boot').innerHTML = '<p>المتصفح يمنع التخزين المحلي (الوضع الخاص؟). افتح التطبيق في نافذة عادية.</p>'; return; }
    S.lk = await localKey();
    S.settings = Object.assign(S.settings, await DB.get('kv', 'settings') || {});
    const invite = await handleInvite();
    S.me = await DB.get('kv', 'me');
    for (const c of await DB.all('contacts')) S.contacts.set(c.id, c);
    await loadPreviews();
    if ('serviceWorker' in navigator) {
      const hadController = !!navigator.serviceWorker.controller; let reloading = false;
      navigator.serviceWorker.addEventListener('controllerchange', () => {
        if (!hadController || reloading) return;
        const apply = () => { if (S.call || S.incoming || Scan.stream) return setTimeout(apply, 5000); reloading = true; location.reload(); };
        apply();
      });
      navigator.serviceWorker.register('sw.js').then((r) => r.update()).catch(() => {});
    }
    if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
    $('#boot').hidden = true;
    if (S.me) return enterApp(invite);
    $('#onboard').hidden = false;
    $('#obForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = $('#obName').value.trim();
      if (!name) { $('#obName').focus(); toast('اكتب اسماً يعرفك به أصدقاؤك'); return; }
      const btn = $('#obGo'); btn.disabled = true; btn.lastElementChild.textContent = 'جارٍ توليد المفاتيح…';
      await sleep(350);
      S.me = await createIdentity(name);
      enterApp(invite);
    });
  }
  boot();
}
