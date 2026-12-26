require('dotenv').config({ path: require('path').join(__dirname, '.env') });
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const { Server } = require('socket.io');
const morgan = require('morgan');

// ---------- Settings ----------
const norm = (n) => String(n || '').replace(/\D/g, '').slice(-10);

const profiles = [null, null];   // { name, bio, avatar } — all encrypted blobs
const USERS = [
  { number: norm(process.env.USER1_NUMBER), pin: String(process.env.USER1_PASSWORD || '').trim() },
  { number: norm(process.env.USER2_NUMBER), pin: String(process.env.USER2_PASSWORD || '').trim() },
];
if (USERS.some((u) => u.number.length !== 10 || u.pin.length < 4) || USERS[0].number === USERS[1].number) {
  console.error('Check the settings: two different 10-digit numbers and passwords of 4+ characters.');
  process.exit(1);
}

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';
const MAX_FAILS = Number(process.env.MAX_FAILS ?? 5);
const DEBUG_LOGIN = process.env.DEBUG_LOGIN === '1';

let ICE = [{ urls: 'stun:stun.l.google.com:19302' }];
try { ICE = JSON.parse(fs.readFileSync(__dirname + '/ice.json', 'utf8')); } catch {}
try { if (process.env.ICE_JSON) ICE = JSON.parse(process.env.ICE_JSON); } catch {}

// ---------- State (RAM only) ----------
const TTL = 30 * 60 * 1000;
const MAX = 200;
const BUDGET = 8 * 1024 * 1024;
const MAX_ONE = 2_800_000;
const MIN_BLOB = 88;        // encrypted blob minimum base64 length
let messages = [];
const online = new Map();
const inCall = new Set();
const callReady = new Set();
const fails = new Map();
const names = [null, null];
let callMode = null;

// ---------- Helpers ----------
const hash = (s) => crypto.createHash('sha256').update(String(s || '')).digest();
const same = (a, b) => crypto.timingSafeEqual(hash(a), hash(b));
const mask = (n) => '•••• ' + n.slice(-4);
const to = (slot, ev, d) => online.get(slot)?.emit(ev, d);
const both = (ev, d) => online.forEach((s) => s.emit(ev, d));
const live = () => { const t = Date.now(); messages = messages.filter((m) => m.exp > t); return messages; };
const stamp = () => new Date().toLocaleTimeString();
const tail = (n) => '••••' + String(n).slice(-4);
const callState = () => ({ count: inCall.size, mode: inCall.size ? callMode : null });
const isBlob = (s, max = MAX_ONE) =>
  typeof s === 'string' && s.length >= MIN_BLOB && s.length <= max && /^[A-Za-z0-9+/=]+$/.test(s);

const realIp = (s) =>
  TRUST_PROXY
    ? (s.handshake.headers['x-forwarded-for'] || '').split(',')[0].trim() || s.handshake.address
    : s.handshake.address;

// ---------- Startup ----------
console.log('E2E mode: the server only relays encrypted data.');
if (DEBUG_LOGIN) {
  console.log('DEBUG_LOGIN is ON. Expected logins:');
  USERS.forEach((u, i) => console.log(`  user ${i + 1}: number=${u.number} password=${u.pin}`));
} else {
  console.log('Loaded users:', USERS.map((u) => tail(u.number) + ' (password length ' + u.pin.length + ')').join(', '));
}
console.log('ICE servers:', ICE.map((i) => i.urls).join(', '));

// ---------- HTTP server ----------
const MIME = { '.html': 'text/html', '.js': 'application/javascript', '.css': 'text/css',
               '.json': 'application/json', '.png': 'image/png', '.svg': 'image/svg+xml' };
const PUBLIC_DIR = path.join(__dirname, 'public');

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, time: new Date().toISOString() }));
  }
  const urlPath = req.url.split('?')[0];
  let file = path.join(PUBLIC_DIR, urlPath === '/' ? 'index.html' : urlPath);
  if (!file.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
    res.end(data);
  });
});

const logger = morgan('dev');
server.prependListener('request', (req, res) => logger(req, res, () => {}));
server.on('upgrade', (req) => console.log(stamp(), 'WebSocket upgrade', req.url.split('?')[0]));

const io = new Server(server, { maxHttpBufferSize: 3e6 });
io.engine.on('connection_error', (err) => console.log(stamp(), 'connection_error:', err.code, err.message));

// ---------- Login check ----------
io.use((socket, next) => {
  const ip = realIp(socket);
  const a = socket.handshake.auth || {};
  const gotNumber = norm(a.number);
  const gotPin = String(a.pin || '');
  const nkey = 'n:' + gotNumber;
  const now = Date.now();

  if (DEBUG_LOGIN) console.log(stamp(), `login attempt from ${ip}  number=${gotNumber}  password=${gotPin}`);
  else console.log(stamp(), 'login attempt from', ip, 'number', tail(gotNumber));

  if (MAX_FAILS > 0 && [ip, nkey].some((k) => (fails.get(k)?.until || 0) > now)) {
    console.log(stamp(), 'BLOCKED', ip);
    return next(new Error('Blocked for 5 minutes'));
  }

  const slot = USERS.findIndex((u) => u.number === gotNumber);
  const numberOk = slot >= 0;
  const passOk = numberOk && same(gotPin, USERS[slot].pin);

  if (!numberOk || !passOk) {
    if (MAX_FAILS > 0) {
      for (const k of [ip, nkey]) {
        const x = fails.get(k) || { n: 0, until: 0 };
        if (++x.n >= MAX_FAILS) { x.until = now + 5 * 60 * 1000; x.n = 0; }
        fails.set(k, x);
      }
    }
    console.log(stamp(), 'login FAILED:', !numberOk ? 'number not in the allowed list' : 'password does not match');
    return next(new Error('Wrong number or PIN'));
  }

  fails.delete(ip);
  fails.delete(nkey);
  socket.data = { slot };
  next();
});

// ---------- Auto-delete old messages ----------
setInterval(() => {
  const before = messages.map((m) => m.id);
  const keep = live().map((m) => m.id);
  const gone = before.filter((id) => !keep.includes(id));
  if (gone.length) both('gone', gone);
}, 10000);

// ---------- Connections ----------
io.on('connection', (socket) => {
  const { slot } = socket.data;
  const peer = 1 - slot;
  console.log(stamp(), 'logged in:', tail(USERS[slot].number));

  const old = online.get(slot);
  if (old) { old.data.replaced = true; old.disconnect(true); }
  online.set(slot, socket);

  socket.emit('welcome', {
    slot,
    me: mask(USERS[slot].number),
    peer: mask(USERS[peer].number),
    peerName: names[peer],
     peerProfile: profiles[peer],   
    peerOnline: online.has(peer),
    history: live(),
    iceServers: ICE,
    call: callState(),
  });
  to(peer, 'presence', { online: true });

  // ----- Chat -----
  socket.on('chat', (d, replyTo) => {
    if (!isBlob(d)) return;
    const now = Date.now();
    const msg = {
      id: crypto.randomUUID(),
      from: slot,
      ts: now,
      exp: now + TTL,
      d,
      replyTo: typeof replyTo === 'string' && replyTo.length < 64 ? replyTo : null,
    };
    messages.push(msg);

    const dropped = [];
    let total = messages.reduce((a, m) => a + m.d.length, 0);
    while (messages.length > 1 && (messages.length > MAX || total > BUDGET)) {
      const m = messages.shift();
      total -= m.d.length;
      dropped.push(m.id);
    }
    both('chat', msg);
    if (dropped.length) both('gone', dropped);
  });

  socket.on('edit', (id, d) => {
    if (typeof id !== 'string' || !isBlob(d)) return;
    const m = messages.find((x) => x.id === id && x.from === slot);
    if (!m) return;
    m.d = d;
    m.edited = true;
    m.ts = Date.now();
    both('edited', m);
  });

  socket.on('delete', (id) => {
    if (typeof id !== 'string') return;
    const i = messages.findIndex((x) => x.id === id);
    if (i < 0) return;
    messages.splice(i, 1);
    both('gone', [id]);
  });

  socket.on('delete:all', () => {
    const ids = messages.map((m) => m.id);
    messages = [];
    console.log(stamp(), 'delete:all by', tail(USERS[slot].number), '->', ids.length, 'messages');
    both('chat:cleared', { by: slot, ids });
  });

  socket.on('typing', (v) => to(peer, 'typing', !!v));

  // ----- Display name -----
  socket.on('name:set', (n) => {
  if (!isBlob(n, 600)) return;
  names[slot] = n;
  if (!profiles[slot]) profiles[slot] = {};
  profiles[slot].name = n;
  to(peer, 'peer:name', n);
});

socket.on('profile:set', (p) => {
  if (!p || typeof p !== 'object') return;
  const cur = profiles[slot] || {};
  if (p.name !== undefined) {
    cur.name = isBlob(p.name, 600) ? p.name : null;
  }
  if (p.bio !== undefined) {
    cur.bio = isBlob(p.bio, 2000) ? p.bio : null;
  }
  if (p.avatar !== undefined) {
    cur.avatar = isBlob(p.avatar, 2_800_000) ? p.avatar : null;
  }
  profiles[slot] = cur;
  to(peer, 'peer:profile', cur);
});


  // ----- Calls -----
  const sendCall = () => both('call:state', callState());

  socket.on('call:join', (d) => {
    if (!online.has(peer)) return;
    if (inCall.size === 0) callMode = d && d.mode === 'audio' ? 'audio' : 'video';
    inCall.add(slot);
    console.log(stamp(), 'call:join', tail(USERS[slot].number), callMode);
    to(peer, 'peer-joined');
    sendCall();
  });

  socket.on('call:ready', () => {
    callReady.add(slot);
    if (callReady.size === 2) {
      both('call:go', { mode: callMode, offererSlot: 0 });
      callReady.clear();
    }
  });

  const leaveCall = () => {
    if (inCall.delete(slot)) {
      callReady.delete(slot);
      console.log(stamp(), 'call:leave', tail(USERS[slot].number));
      to(peer, 'peer-left');
      sendCall();
    }
  };
  socket.on('call:leave', leaveCall);

  socket.on('signal', (d) => {
    if (!d || !isBlob(d.e, 64000)) return;
    to(peer, 'signal', { e: d.e });
  });

  // ----- Disconnect -----
  socket.on('disconnect', () => {
    if (socket.data.replaced) return;
    console.log(stamp(), 'left:', tail(USERS[slot].number));
    if (online.get(slot) === socket) online.delete(slot);
    leaveCall();
    to(peer, 'presence', { online: false });
    to(peer, 'typing', false);
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Server on ${HOST}:${PORT}`);
  console.log(`Health check: http://localhost:${PORT}/health`);
});