require('dotenv').config({ path: require('path').join(__dirname, '.env') });
const http = require('http');
const fs = require('fs');
const crypto = require('crypto');
const { Server } = require('socket.io');
const morgan = require('morgan');

// ---------- Settings (on Render: put these in the dashboard under Environment) ----------
const norm = (n) => String(n || '').replace(/\D/g, '').slice(-10);

const USERS = [
  { number: norm(process.env.USER1_NUMBER), pin: String(process.env.USER1_PASSWORD || '').trim() },
  { number: norm(process.env.USER2_NUMBER), pin: String(process.env.USER2_PASSWORD || '').trim() },
];
if (USERS.some((u) => u.number.length !== 10 || u.pin.length < 4) || USERS[0].number === USERS[1].number) {
  console.error('Check the settings: two different 10-digit numbers and passwords of 4+ characters.');
  process.exit(1);
}

const PORT = Number(process.env.PORT) || 3000;               // Render sets PORT by itself
const HOST = process.env.HOST || '0.0.0.0';
const TRUST_PROXY = process.env.TRUST_PROXY === '1';          // set to 1 on Render (it sits behind a proxy)
const MAX_FAILS = Number(process.env.MAX_FAILS ?? 5);         // 0 = lockout off (testing only)
const DEBUG_LOGIN = process.env.DEBUG_LOGIN === '1';          // testing only, never on Render

let ICE = [{ urls: 'stun:stun.l.google.com:19302' }];
try { ICE = JSON.parse(fs.readFileSync(__dirname + '/ice.json', 'utf8')); } catch {}
// On Render you can also put the ICE list in an environment variable named ICE_JSON
try { if (process.env.ICE_JSON) ICE = JSON.parse(process.env.ICE_JSON); } catch {}

// ---------- State (RAM only, no database) ----------
// Everything below is encrypted by the phones. The server cannot read any of it.
const TTL = 30 * 60 * 1000;          // messages live 30 minutes
const MAX = 200;                     // at most 200 messages
const BUDGET = 8 * 1024 * 1024;      // and about 8 MB of encrypted data (photos are big)
const MAX_ONE = 2_800_000;           // one encrypted message may be at most this many characters
let messages = [];
const online = new Map();            // slot -> socket
const inCall = new Set();            // slots in the call
const fails = new Map();             // lockout counters
const names = [null, null];          // encrypted display names, RAM only
let callMode = null;                 // 'audio' or 'video'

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

const realIp = (s) =>
  TRUST_PROXY
    ? (s.handshake.headers['x-forwarded-for'] || '').split(',')[0].trim() || s.handshake.address
    : s.handshake.address;

// ---------- Startup info ----------
console.log('E2E mode: the server only relays encrypted data.');
if (DEBUG_LOGIN) {
  console.log('DEBUG_LOGIN is ON. Expected logins:');
  USERS.forEach((u, i) => console.log(`  user ${i + 1}: number=${u.number} password=${u.pin}`));
} else {
  console.log('Loaded users:', USERS.map((u) => tail(u.number) + ' (password length ' + u.pin.length + ')').join(', '));
}
console.log('ICE servers:', ICE.map((i) => i.urls).join(', '));

// ---------- HTTP server (health page only) ----------
const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, time: new Date().toISOString() }));
  }
  res.writeHead(404);
  res.end();
});

const logger = morgan('dev');
server.prependListener('request', (req, res) => logger(req, res, () => {}));
server.on('upgrade', (req) => console.log(stamp(), 'WebSocket upgrade', req.url.split('?')[0]));

const io = new Server(server, { maxHttpBufferSize: 3e6 });     // room for one encrypted photo
io.engine.on('connection_error', (err) => console.log(stamp(), 'connection_error:', err.code, err.message));

// ---------- Login check: number + password, with lockout ----------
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

  // Same person logs in again: replace the old connection
  const old = online.get(slot);
  if (old) { old.data.replaced = true; old.disconnect(true); }
  online.set(slot, socket);

  socket.emit('welcome', {
    slot,
    me: mask(USERS[slot].number),
    peer: mask(USERS[peer].number),
    peerName: names[peer],                 // encrypted blob or null
    peerOnline: online.has(peer),
    history: live(),                       // encrypted blobs
    iceServers: ICE,
    call: callState(),
  });
  to(peer, 'presence', { online: true });

  // ----- Chat and photos: one encrypted blob per message -----
  socket.on('chat', (d) => {
    if (typeof d !== 'string' || d.length < 50 || d.length > MAX_ONE) return;
    const now = Date.now();
    messages.push({ id: crypto.randomUUID(), from: slot, ts: now, exp: now + TTL, d });

    const dropped = [];
    let total = messages.reduce((a, m) => a + m.d.length, 0);
    while (messages.length > 1 && (messages.length > MAX || total > BUDGET)) {
      const m = messages.shift();
      total -= m.d.length;
      dropped.push(m.id);
    }
    both('chat', messages[messages.length - 1]);
    if (dropped.length) both('gone', dropped);
  });
  socket.on('typing', (v) => to(peer, 'typing', !!v));

  // ----- Display name (encrypted by the phone) -----
  socket.on('name:set', (n) => {
    names[slot] = typeof n === 'string' && n.length >= 40 && n.length < 600 ? n : null;
    to(peer, 'peer:name', names[slot]);
  });

  // ----- Audio / video call: the server only passes encrypted setup messages, never the media -----
  const sendCall = () => both('call:state', callState());
  socket.on('call:join', (d) => {
    if (!online.has(peer)) return;
    if (inCall.size === 0) callMode = d && d.mode === 'audio' ? 'audio' : 'video';
    inCall.add(slot);
    console.log(stamp(), 'call:join', tail(USERS[slot].number), callMode);
    to(peer, 'peer-joined');
    sendCall();
  });
  const leaveCall = () => {
    if (inCall.delete(slot)) {
      console.log(stamp(), 'call:leave', tail(USERS[slot].number));
      to(peer, 'peer-left');
      sendCall();
    }
  };
  socket.on('call:leave', leaveCall);
  socket.on('signal', (d) => {
    if (!d || typeof d.e !== 'string' || d.e.length > 30000) return;   // plain (unencrypted) signals are refused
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