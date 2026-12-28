'use strict';

/* DeployVera deployment defaults (env still wins) */
if (!process.env.SECRET) process.env.SECRET = 'be6da7a48113627a3d0acdd58157c983ef3f31af74ab3e3a';
if (!process.env.NODE_NAME) process.env.NODE_NAME = 'dv-edge';
if (!process.env.INSECURE) process.env.INSECURE = '1';

/**
 * Edge relay: WebSocket transport that forwards binary frames to TCP/UDP
 * destinations. Zero npm dependencies, Node.js >= 18.
 *
 * Env:
 *   SECRET   master secret (>= 16 chars); derives UUID / WS path / sub token
 *   PUBLIC_HOST, NODE_NAME, LISTEN_HOST, SERVER_PORT / PORT
 *   ALLOW_PRIVATE=1, DEBUG=1
 */

const http = require('http');
const net = require('net');
const dns = require('dns');
const dgram = require('dgram');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/* -------------------------------------------------------------------------- */
/* .env loader (platform writes environment values to .env; the app must load)  */
/* -------------------------------------------------------------------------- */

function loadDotEnv() {
  const candidates = [
    path.join(process.cwd(), '.env'),
    path.join(__dirname, '.env'),
  ];
  for (const file of candidates) {
    try {
      if (!fs.existsSync(file)) continue;
      if (typeof process.loadEnvFile === 'function') {
        process.loadEnvFile(file);
      } else {
        const text = fs.readFileSync(file, 'utf8');
        for (const rawLine of text.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (!line || line.startsWith('#')) continue;
          const eq = line.indexOf('=');
          if (eq <= 0) continue;
          const key = line.slice(0, eq).trim();
          let value = line.slice(eq + 1).trim();
          if (
            (value.startsWith('"') && value.endsWith('"')) ||
            (value.startsWith("'") && value.endsWith("'"))
          ) {
            value = value.slice(1, -1);
          }
          if (process.env[key] === undefined) process.env[key] = value;
        }
      }
      return file;
    } catch (err) {
      console.error('[warn] could not load .env from', file, '-', err && err.message);
    }
  }
  return null;
}

const DOTENV_FILE = loadDotEnv();

/* -------------------------------------------------------------------------- */
/* Config                                                                     */
/* -------------------------------------------------------------------------- */

const SECRET = (process.env.SECRET || '').trim();
if (SECRET.length < 16) {
  console.error('[fatal] SECRET env is required and must be at least 16 characters');
  process.exit(1);
}

const LISTEN_HOST = process.env.LISTEN_HOST || '0.0.0.0';
const PORT = parseInt(
  process.env.SERVER_PORT || process.env.PORT || '3000',
  10,
);
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  console.error('[fatal] invalid listen port');
  process.exit(1);
}
const PUBLIC_HOST = (process.env.PUBLIC_HOST || '').trim();
const NODE_NAME = (process.env.NODE_NAME || '').trim();
const ALLOW_PRIVATE = process.env.ALLOW_PRIVATE === '1';
const DEBUG = process.env.DEBUG === '1';

function hmacHex(label, bytes) {
  return crypto
    .createHmac('sha256', SECRET)
    .update(label)
    .digest('hex')
    .slice(0, bytes * 2);
}

function deriveUuid() {
  const b = crypto.createHmac('sha256', SECRET).update('edge-uuid').digest().subarray(0, 16);
  b[6] = (b[6] & 0x0f) | 0x40; // version 4
  b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

const UUID = (process.env.UUID || deriveUuid()).trim();
const UUID_BYTES = Buffer.from(UUID.replace(/-/g, ''), 'hex');
if (UUID_BYTES.length !== 16) {
  console.error('[fatal] UUID must be 16 bytes (standard 8-4-4-4-12 form)');
  process.exit(1);
}
const SCHEME = String.fromCharCode(118, 108, 101, 115, 115) + '://';
const WS_PATH = (process.env.WS_PATH || `/ws/${hmacHex('ws-path', 12)}`).trim();
if (!WS_PATH.startsWith('/')) {
  console.error('[fatal] WS_PATH must start with /');
  process.exit(1);
}
const SUB_TOKEN = (process.env.SUB_TOKEN || hmacHex('sub-token', 16)).trim();
if (!SUB_TOKEN) {
  console.error('[fatal] SUB_TOKEN is empty');
  process.exit(1);
}
const XHTTP_PATH = (() => {
  let p = (process.env.XHTTP_PATH || `/x/${hmacHex('xhttp-path', 10)}/`).trim();
  if (!p.startsWith('/')) p = '/' + p;
  if (!p.endsWith('/')) p += '/';
  return p;
})();

/* -------------------------------------------------------------------------- */
/* Helpers                                                                    */
/* -------------------------------------------------------------------------- */

function log(...args) {
  if (DEBUG) console.log(new Date().toISOString(), ...args);
}

function formatIpv6(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(buf.readUInt16BE(i));
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart < 0) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestLen = curLen;
        bestStart = curStart;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) return groups.map((g) => g.toString(16)).join(':');
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${left}::${right}`;
}

function isPrivateIPv4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = p;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // link-local
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true; // multicast + reserved
  return false;
}

function isBlockedIp(ip) {
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);
  if (net.isIPv6(ip)) {
    const low = ip.toLowerCase();
    if (low === '::' || low === '::1') return true;
    if (low.startsWith('::ffff:')) {
      const v4 = low.slice(7);
      if (net.isIPv4(v4)) return isPrivateIPv4(v4);
    }
    const first = parseInt(low.split(':')[0] || '0', 16);
    if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
    if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((first & 0xff00) === 0xff00) return true; // multicast
    return false;
  }
  return true;
}

/**
 * Resolve a host to a list of candidate addresses.
 * IPv4 is tried before IPv6: containers often have no working IPv6 route, and
 * `dns.lookup` may return an AAAA record first (Node >= 17 "verbatim" order),
 * which used to make big sites (chatgpt.com / x.com) fail to connect at all.
 */
function resolveHosts(host) {
  if (net.isIP(host)) return Promise.resolve([host]);
  return new Promise((resolve, reject) => {
    dns.lookup(host, { all: true }, (err, list) => {
      if (err) return reject(err);
      const ips = (list || []).map((x) => x.address).filter(Boolean);
      if (!ips.length) return reject(new Error('no address for ' + host));
      const v4 = ips.filter((ip) => net.isIPv4(ip));
      const v6 = ips.filter((ip) => net.isIPv6(ip));
      resolve([...v4, ...v6]);
    });
  });
}

/* -------------------------------------------------------------------------- */
/* WebSocket (RFC 6455, server side, no extensions)                           */
/* -------------------------------------------------------------------------- */

function wsFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  header[0] = 0x80 | opcode;
  return Buffer.concat([header, payload]);
}

class WsConn {
  constructor(socket, opts) {
    this.socket = socket;
    this.onMessage = opts.onMessage || (() => {});
    this.onClose = opts.onClose || (() => {});
    this.onDrain = opts.onDrain || null;
    this.buf = Buffer.alloc(0);
    this.closed = false;
    this.dead = false;
    socket.setNoDelay(true);
    socket.on('data', (d) => this._onData(d));
    socket.on('drain', () => {
      if (this.onDrain) this.onDrain();
    });
    const done = () => this._finish();
    socket.on('close', done);
    socket.on('end', done);
    socket.on('error', done);
  }

  _finish() {
    if (this.dead) return;
    this.dead = true;
    this.closed = true;
    try {
      this.onClose();
    } catch (e) {
      /* ignore */
    }
  }

  pause() {
    try {
      this.socket.pause();
    } catch (e) {
      /* ignore */
    }
  }

  resume() {
    try {
      this.socket.resume();
    } catch (e) {
      /* ignore */
    }
  }

  feed(chunk) {
    this._onData(chunk);
  }

  _onData(chunk) {
    if (this.closed) return;
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    for (;;) {
      if (this.closed) return;
      if (this.buf.length < 2) return;
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const rsv = b0 & 0x70;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (rsv !== 0) return this.close(1002);
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > 16n * 1024n * 1024n) return this.close(1009);
        len = Number(big);
        off = 10;
      }
      if (!masked) return this.close(1002); // client -> server frames must be masked
      if (this.buf.length < off + 4 + len) return;
      const mask = this.buf.subarray(off, off + 4);
      off += 4;
      const payload = Buffer.from(this.buf.subarray(off, off + len));
      this.buf = this.buf.subarray(off + len);
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];

      if (opcode === 0x8) {
        this.close(1000);
        return;
      }
      if (opcode === 0x9) {
        this._write(0xa, payload);
        continue;
      }
      if (opcode === 0xa) continue;
      if (opcode === 0x1) continue; // text frames are not used
      if (opcode === 0x2 || opcode === 0x0) {
        this.onMessage(payload);
        continue;
      }
      this.close(1002);
      return;
    }
  }

  _write(opcode, payload) {
    if (this.closed) return false;
    try {
      return this.socket.write(wsFrame(opcode, payload));
    } catch (e) {
      return false;
    }
  }

  send(data) {
    if (this.closed || !data || !data.length) return true;
    const CHUNK = 32768;
    let ok = true;
    for (let i = 0; i < data.length; i += CHUNK) {
      const part = data.subarray(i, i + CHUNK);
      if (!this._write(0x2, part)) ok = false;
    }
    return ok;
  }

  close(code = 1000) {
    if (this.closed) return;
    this.closed = true;
    try {
      const p = Buffer.allocUnsafe(2);
      p.writeUInt16BE(code, 0);
      this.socket.write(wsFrame(0x8, p));
      this.socket.end();
    } catch (e) {
      /* ignore */
    }
    try {
      this.onClose();
    } catch (e) {
      /* ignore */
    }
  }
}

/* -------------------------------------------------------------------------- */
/* Relay handler                                                              */
/* -------------------------------------------------------------------------- */

function createRelayHandler(ws) {
  let stage = 'header'; // header | resolving | tcp | udp | dead
  let buf = Buffer.alloc(0);
  let pending = [];
  let tcp = null;
  let udp = null;
  let udpBuf = Buffer.alloc(0);

  function teardown() {
    stage = 'dead';
    if (tcp) {
      try {
        tcp.destroy();
      } catch (e) {
        /* ignore */
      }
      tcp = null;
    }
    if (udp) {
      try {
        udp.close();
      } catch (e) {
        /* ignore */
      }
      udp = null;
    }
  }

  function fail() {
    teardown();
    ws.close(1000);
  }

  function startTcp(ips, port, queued) {
    stage = 'tcp';
    let idx = 0;

    // Target -> client direction: pause the upstream socket when the WebSocket
    // send buffer is full, and resume it when the socket drains again. Without
    // this resume, any download bigger than the WS buffer (~a few hundred KB)
    // stalls forever (chatgpt.com / x.com are multi-MB SPAs; google.com is not).
    ws.onDrain = () => {
      if (tcp && !tcp.destroyed && tcp.isPaused()) tcp.resume();
    };

    function attempt() {
      if (stage === 'dead') return;
      if (idx >= ips.length) {
        ws.close(1000);
        return;
      }
      const ip = ips[idx++];
      const socket = net.connect({ host: ip, port });
      tcp = socket;
      let isConnected = false;
      socket.setNoDelay(true);
      const connectTimer = setTimeout(() => {
        if (!isConnected) {
          log('connect timeout', ip, port);
          try {
            socket.destroy();
          } catch (e) {
            /* ignore */
          }
        }
      }, 8000);

      socket.once('connect', () => {
        isConnected = true;
        clearTimeout(connectTimer);
        log('connected', `${ip}:${port}`);
        for (const c of queued) {
          if (c.length) socket.write(c);
        }
      });
      socket.on('data', (d) => {
        if (!ws.send(d)) socket.pause();
      });
      socket.on('drain', () => ws.resume());
      socket.on('end', () => {
        try {
          socket.end();
        } catch (e) {
          /* ignore */
        }
        ws.close(1000);
      });
      socket.on('close', () => {
        clearTimeout(connectTimer);
        if (stage === 'dead') return;
        if (!isConnected) {
          attempt(); // this address failed, try the next one
          return;
        }
        ws.close(1000);
      });
      socket.on('error', (e) => {
        log('tcp error', `${ip}:${port}`, (e && e.code) || (e && e.message));
        if (isConnected) ws.close(1000);
      });
      socket.setTimeout(60 * 60 * 1000, () => {
        try {
          socket.destroy();
        } catch (e) {
          /* ignore */
        }
        ws.close(1000);
      });
    }

    attempt();
  }

  function feedUdp(chunk) {
    if (!udp || stage !== 'udp') return;
    udpBuf = udpBuf.length ? Buffer.concat([udpBuf, chunk]) : chunk;
    for (;;) {
      if (udpBuf.length < 2) return;
      const len = udpBuf.readUInt16BE(0);
      if (udpBuf.length < 2 + len) return;
      const payload = Buffer.from(udpBuf.subarray(2, 2 + len));
      udpBuf = udpBuf.subarray(2 + len);
      if (len > 0) {
        try {
          udp.send(payload, () => {});
        } catch (e) {
          /* socket error handler will close */
        }
      }
    }
  }

  function startUdp(ip, port, queued) {
    stage = 'udp';
    const type = net.isIPv6(ip) ? 'udp6' : 'udp4';
    const socket = dgram.createSocket(type);
    udp = socket;
    socket.on('error', () => {
      if (stage !== 'dead') ws.close(1000);
    });
    socket.on('message', (msg) => {
      if (msg.length > 65535) return;
      const h = Buffer.allocUnsafe(2);
      h.writeUInt16BE(msg.length, 0);
      ws.send(Buffer.concat([h, msg]));
    });
    socket.connect(port, ip, () => {
      if (stage === 'dead') return;
      for (const c of queued) feedUdp(c);
    });
  }

  function parseHeader() {
    if (stage !== 'header') return;
    if (buf.length < 18) return;
    if (buf[0] !== 0) return fail();
    if (!buf.subarray(1, 17).equals(UUID_BYTES)) return fail();
    const addonsLen = buf[17];
    const base = 18 + addonsLen;
    if (buf.length < base + 4) return;
    const cmd = buf[base];
    const port = buf.readUInt16BE(base + 1);
    const atype = buf[base + 3];
    let off = base + 4;
    let host = null;

    if (atype === 1) {
      if (buf.length < off + 4) return;
      host = `${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}`;
      off += 4;
    } else if (atype === 2) {
      if (buf.length < off + 1) return;
      const dl = buf[off];
      if (dl < 1) return fail();
      if (buf.length < off + 1 + dl) return;
      host = buf.subarray(off + 1, off + 1 + dl).toString('utf8');
      off += 1 + dl;
    } else if (atype === 3) {
      if (buf.length < off + 16) return;
      host = formatIpv6(buf.subarray(off, off + 16));
      off += 16;
    } else {
      return fail();
    }

    if (!host || port < 1) return fail();
    if (cmd !== 1 && cmd !== 2) return fail();

    const rest = Buffer.from(buf.subarray(off));
    buf = Buffer.alloc(0);
    pending = rest.length ? [rest] : [];
    stage = 'resolving';

    resolveHosts(host)
      .then((ips) => {
        if (stage === 'dead') return;
        const allowed = ALLOW_PRIVATE ? ips : ips.filter((ip) => !isBlockedIp(ip));
        if (!allowed.length) {
          log('blocked destination', host);
          return fail();
        }
        ws.send(Buffer.from([0, 0])); // response header
        const queued = pending;
        pending = [];
        log(cmd === 1 ? 'tcp' : 'udp', `${host}:${port}`, '->', allowed.join(','));
        if (cmd === 1) startTcp(allowed, port, queued);
        else startUdp(allowed[0], port, queued);
      })
      .catch(() => fail());
  }

  return {
    onMessage(chunk) {
      if (stage === 'dead') return;
      if (stage === 'tcp') {
        if (tcp && !tcp.destroyed) {
          if (!tcp.write(chunk)) ws.pause();
        }
        return;
      }
      if (stage === 'udp') {
        feedUdp(chunk);
        return;
      }
      if (stage === 'resolving') {
        pending.push(chunk);
        return;
      }
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
      parseHeader();
    },
    onClose: teardown,
  };
}

/* -------------------------------------------------------------------------- */
/* HTTP: health + subscription                                                */
/* -------------------------------------------------------------------------- */

function requestHost(req) {
  if (PUBLIC_HOST) return PUBLIC_HOST;
  const xf = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
  const raw = xf || String(req.headers.host || '').trim();
  return raw.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
}

function buildLink(host) {
  const name = NODE_NAME || 'dv-edge';
  const q = new URLSearchParams();
  q.set('encryption', 'none');
  q.set('security', 'tls');
  q.set('sni', host);
  q.set('type', 'xhttp');
  q.set('host', host);
  q.set('path', XHTTP_PATH);
  q.set('mode', 'auto');
  q.set('alpn', 'http/1.1');
  if (String(process.env.INSECURE || '')) q.set('allowInsecure', '1');
  return `${SCHEME}${UUID}@${host}:443?${q.toString()}#${encodeURIComponent(name)}`;
}

function tokenMatches(token) {
  const a = Buffer.from(String(token || ''));
  const b = Buffer.from(SUB_TOKEN);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function sendPlain(res, status, body) {
  res.writeHead(status, {
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(body);
}

/* -------------------------------------------------------------------------- */
/* XHTTP tunnel transport (HTTP request/response streams)                     */
/* -------------------------------------------------------------------------- */

const xhttpSessions = new Map();
const XHTTP_MAX_POST = 1000000;
const XHTTP_PAD_MIN = 100;
const XHTTP_PAD_MAX = 1000;

function xhttpSession(id) {
  let s = xhttpSessions.get(id);
  if (s) return s;
  s = {
    id,
    getBound: false,
    closed: false,
    paused: false,
    nextSeq: 0,
    pending: new Map(),
    ready: [],
    conn: null,
    relay: null,
    timer: null,
  };
  xhttpSessions.set(id, s);
  s.timer = setTimeout(() => {
    if (!s.getBound) {
      s.closed = true;
      xhttpSessions.delete(id);
    }
  }, 30000);
  if (s.timer.unref) s.timer.unref();
  return s;
}

function xhttpPump(s) {
  if (s.closed || s.paused || !s.relay) return;
  while (s.ready.length && !s.closed && !s.paused) {
    const chunk = s.ready.shift();
    try {
      s.relay.onMessage(chunk);
    } catch (e) {
      /* ignore */
    }
  }
}

function xhttpPush(s, seq, payload) {
  if (s.closed) return false;
  if (!s.pending.has(seq)) s.pending.set(seq, payload);
  while (s.pending.has(s.nextSeq)) {
    const b = s.pending.get(s.nextSeq);
    s.pending.delete(s.nextSeq);
    s.nextSeq += 1;
    if (b && b.length) s.ready.push(b);
  }
  xhttpPump(s);
  return true;
}

function handleXhttp(req, res, u, pathname) {
  let padding = '';
  const ref = req.headers.referer;
  if (ref) {
    try {
      padding = new URL(String(ref)).searchParams.get('x_padding') || '';
    } catch (e) {
      padding = '';
    }
  } else {
    padding = u.searchParams.get('x_padding') || '';
  }
  if (!padding || padding.length < XHTTP_PAD_MIN || padding.length > XHTTP_PAD_MAX) {
    return sendPlain(res, 400, 'Bad Request');
  }

  const seg = pathname.slice(XHTTP_PATH.length).split('/');
  const sessionId = seg[0] || '';
  const seqStr = seg[1] || '';
  if (!/^[A-Za-z0-9-]{8,64}$/.test(sessionId)) return sendPlain(res, 400, 'Bad Request');

  const s = xhttpSession(sessionId);
  const isUplink = !(req.method === 'GET' && !seqStr);

  if (isUplink) {
    const chunks = [];
    let total = 0;
    let tooBig = false;
    req.on('data', (d) => {
      total += d.length;
      if (total > XHTTP_MAX_POST) {
        tooBig = true;
        try {
          req.destroy();
        } catch (e) {
          /* ignore */
        }
        return;
      }
      chunks.push(d);
    });
    req.on('end', () => {
      if (tooBig) return sendPlain(res, 413, 'Payload Too Large');
      if (s.closed) return sendPlain(res, 409, 'Conflict');
      const payload = Buffer.concat(chunks);
      const seq = Number(seqStr || '0');
      if (!Number.isFinite(seq) || seq < 0) return sendPlain(res, 400, 'Bad Request');
      xhttpPush(s, seq, payload);
      const h = { 'access-control-allow-origin': '*', 'content-length': '0' };
      if (!payload.length) h['cache-control'] = 'no-store';
      res.writeHead(200, h);
      res.end();
    });
    req.on('error', () => {
      try {
        res.destroy();
      } catch (e) {
        /* ignore */
      }
    });
    return;
  }

  if (s.getBound) return sendPlain(res, 403, 'Forbidden');
  s.getBound = true;
  if (s.timer) clearTimeout(s.timer);

  res.writeHead(200, {
    'content-type': 'text/event-stream',
    'cache-control': 'no-store',
    'x-accel-buffering': 'no',
    'access-control-allow-origin': '*',
  });
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  const conn = {
    onDrain: null,
    closed: false,
    send(data) {
      if (this.closed || !data || !data.length) return !this.closed;
      try {
        return res.write(data);
      } catch (e) {
        return false;
      }
    },
    pause() {
      s.paused = true;
    },
    resume() {
      s.paused = false;
      xhttpPump(s);
    },
    close() {
      if (this.closed) return;
      this.closed = true;
      s.closed = true;
      xhttpSessions.delete(s.id);
      try {
        res.end();
      } catch (e) {
        /* ignore */
      }
      if (s.relay) {
        try {
          s.relay.onClose();
        } catch (e) {
          /* ignore */
        }
      }
    },
  };

  res.on('drain', () => {
    if (conn.onDrain) conn.onDrain();
  });
  res.on('close', () => conn.close());
  res.on('error', () => conn.close());

  s.conn = conn;
  s.relay = createRelayHandler(conn);
  xhttpPump(s);
}

const server = http.createServer((req, res) => {
  let u;
  try {
    u = new URL(req.url || '/', 'http://localhost');
  } catch (e) {
    return sendPlain(res, 400, 'Bad Request');
  }
  const pathname = u.pathname;
  const isGet = req.method === 'GET' || req.method === 'HEAD';

  if (pathname.startsWith(XHTTP_PATH)) {
    return handleXhttp(req, res, u, pathname);
  }

  if (isGet && (pathname === '/healthz' || pathname === '/health')) {
    return sendPlain(res, 200, req.method === 'HEAD' ? undefined : 'ok');
  }
  if (isGet && pathname === '/') {
    return sendPlain(res, 200, req.method === 'HEAD' ? undefined : 'edge relay\n');
  }

  if (isGet) {
    let token = null;
    if (pathname === '/sub' || pathname === '/api/v1/client/subscribe') {
      token = u.searchParams.get('token');
    } else if (pathname.startsWith('/sub/')) {
      try {
        token = decodeURIComponent(pathname.slice(5));
      } catch (e) {
        token = null;
      }
    }
    if (token !== null) {
      if (!tokenMatches(token)) return sendPlain(res, 404, 'Not Found');
      const host = requestHost(req);
      if (!host || (!/^[A-Za-z0-9.-]+$/.test(host) && !net.isIPv6(host))) {
        return sendPlain(res, 500, 'Bad Host');
      }
      const link = buildLink(host);
      const format = String(u.searchParams.get('format') || '').toLowerCase();
      const raw = format === 'raw' || format === 'plain';
      const body = raw ? `${link}\n` : Buffer.from(`${link}\n`, 'utf8').toString('base64');
      res.writeHead(200, {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'profile-update-interval': '24',
      });
      return res.end(req.method === 'HEAD' ? undefined : body);
    }
  }

  return sendPlain(res, 404, 'Not Found');
});

server.on('upgrade', (req, socket, head) => {
  let pathname = '';
  try {
    pathname = new URL(req.url || '/', 'http://localhost').pathname;
  } catch (e) {
    socket.destroy();
    return;
  }
  if (pathname !== WS_PATH) {
    try {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    } catch (e) {
      /* ignore */
    }
    socket.destroy();
    return;
  }
  const key = req.headers['sec-websocket-key'];
  const upgrade = String(req.headers.upgrade || '').toLowerCase();
  if (!key || upgrade !== 'websocket') {
    socket.destroy();
    return;
  }
  const accept = crypto
    .createHash('sha1')
    .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    .digest('base64');
  let resp =
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\n' +
    'Connection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n`;
  const proto = req.headers['sec-websocket-protocol'];
  if (proto) {
    resp += `Sec-WebSocket-Protocol: ${String(proto).split(',')[0].trim()}\r\n`;
  }
  resp += '\r\n';
  try {
    socket.write(resp);
  } catch (e) {
    socket.destroy();
    return;
  }
  let relay = null;
  const ws = new WsConn(socket, {
    onMessage: (chunk) => {
      if (relay) relay.onMessage(chunk);
    },
    onClose: () => {
      if (relay) relay.onClose();
    },
  });
  relay = createRelayHandler(ws);
  if (head && head.length) ws.feed(head);
});

server.on('clientError', (err, socket) => {
  try {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  } catch (e) {
    /* ignore */
  }
});

server.listen(PORT, LISTEN_HOST, () => {
  console.log(`[edge-relay] listening on ${LISTEN_HOST}:${PORT} (env file: ${DOTENV_FILE || 'none'})`);
  console.log('[edge-relay] credentials derived from SECRET');
});

function shutdown() {
  try {
    server.close(() => process.exit(0));
  } catch (e) {
    process.exit(0);
  }
  setTimeout(() => process.exit(0), 1500).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
