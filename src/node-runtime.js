// Pure Node.js runtime adapter for Docker, VPS, Render, Railway, Fly.io, and Vercel:
//   - `nodeConnect({ hostname, port })` matching Cloudflare `cloudflare:sockets` Socket API
//   - RFC 6455 WebSocket upgrade server matching Cloudflare `WebSocketPair`
//   - Optional persistent JSON disk KV store (`DATA_DIR` / `KV_FILE`)
//   - Node IncomingMessage <-> Web Fetch Request/Response bridge
import net from 'node:net';
import dgram from 'node:dgram';
import dns from 'node:dns';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export function nodeConnect({ hostname, port }) {
  const cleanHost = String(hostname || '').replace(/^\[|\]$/g, '').trim();
  const socket = net.createConnection({
    host: cleanHost,
    port: Number(port),
    noDelay: true,
    autoSelectFamily: true,
    autoSelectFamilyAttemptTimeout: 300,
  });
  let isOpened = false;
  let settleOpened;
  let rejectOpened;

  const opened = new Promise((resolve, reject) => {
    settleOpened = resolve;
    rejectOpened = reject;
  });

  socket.once('connect', () => {
    try {
      socket.setNoDelay(true);
      socket.setKeepAlive(true, 15000);
    } catch {
      // ignore socket option errors on virtual descriptors
    }
    isOpened = true;
    settleOpened();
  });

  socket.once('error', (err) => {
    if (!isOpened) {
      rejectOpened(err);
    }
  });

  const readable = new ReadableStream({
    start(controller) {
      let closed = false;
      const safeClose = () => {
        if (closed) return;
        closed = true;
        try {
          controller.close();
        } catch {
          // already closed
        }
      };

      socket.on('data', (chunk) => {
        if (closed) return;
        try {
          controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
          if (controller.desiredSize !== null && controller.desiredSize <= 0) {
            socket.pause();
          }
        } catch {
          // stream cancelled
        }
      });
      socket.once('end', safeClose);
      socket.once('close', safeClose);
      socket.on('error', (err) => {
        if (closed) return;
        closed = true;
        try {
          controller.error(err);
        } catch {
          // ignore
        }
      });
    },
    pull() {
      if (!socket.destroyed) socket.resume();
    },
    cancel() {
      if (!socket.destroyed) socket.destroy();
    },
  });

  const writable = new WritableStream({
    write(chunk) {
      return new Promise((resolve, reject) => {
        if (socket.destroyed) {
          reject(new Error('Socket destroyed'));
          return;
        }
        let settled = false;
        const cleanup = () => {
          socket.off('drain', onDrain);
          socket.off('close', onClose);
          socket.off('error', onError);
        };
        const onDrain = () => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve();
        };
        const onClose = () => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(new Error('Socket closed before drain'));
        };
        const onError = (err) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        };

        const buf = chunk instanceof Uint8Array ? chunk : Buffer.from(chunk);
        const ok = socket.write(buf, (err) => {
          if (err && !settled) {
            settled = true;
            cleanup();
            reject(err);
          }
        });
        if (ok) {
          settled = true;
          resolve();
        } else {
          socket.once('drain', onDrain);
          socket.once('close', onClose);
          socket.once('error', onError);
        }
      });
    },
    close() {
      if (!socket.destroyed) socket.end();
    },
    abort() {
      if (!socket.destroyed) socket.destroy();
    },
  });

  return {
    opened,
    readable,
    writable,
    close() {
      if (!socket.destroyed) socket.destroy();
    },
  };
}

export function nodeUdpConnect({ hostname, port }) {
  const targetPort = Number(port);
  let udp = null;
  let closed = false;
  let controllerRef = null;
  let settleOpened;
  let rejectOpened;

  const opened = new Promise((resolve, reject) => {
    settleOpened = resolve;
    rejectOpened = reject;
  });

  const readable = new ReadableStream({
    start(controller) {
      controllerRef = controller;
    },
    cancel() {
      closed = true;
      if (udp) {
        try {
          udp.close();
        } catch {
          // ignore
        }
      }
    },
  });

  const writable = new WritableStream({
    async write(chunk) {
      await opened;
      if (closed || !udp) throw new Error('UDP socket closed');
      const buf = chunk instanceof Uint8Array ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength) : Buffer.from(chunk);
      await new Promise((resolve, reject) => {
        udp.send(buf, (err) => {
          if (err) reject(err);
          else resolve();
        });
      });
    },
    close() {
      closed = true;
      if (udp) {
        try {
          udp.close();
        } catch {
          // ignore
        }
      }
    },
    abort() {
      closed = true;
      if (udp) {
        try {
          udp.close();
        } catch {
          // ignore
        }
      }
    },
  });

  (async () => {
    try {
      let targetIp = String(hostname || '').replace(/^\[|\]$/g, '');
      let family = net.isIP(targetIp);
      if (!family) {
        const records = await dns.promises.lookup(targetIp, { all: true });
        const chosen = records.find((r) => r.family === 4) || records[0];
        if (!chosen) throw new Error(`DNS lookup failed for ${targetIp}`);
        targetIp = chosen.address;
        family = chosen.family;
      }
      if (closed) return;

      udp = dgram.createSocket(family === 6 ? 'udp6' : 'udp4');
      udp.on('message', (msg) => {
        if (closed || !controllerRef) return;
        try {
          controllerRef.enqueue(new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength));
        } catch {
          // stream cancelled
        }
      });
      udp.once('close', () => {
        closed = true;
        if (controllerRef) {
          try {
            controllerRef.close();
          } catch {
            // already closed
          }
        }
      });
      udp.on('error', (err) => {
        if (!udp) return;
        rejectOpened(err);
        if (controllerRef && !closed) {
          closed = true;
          try {
            controllerRef.error(err);
          } catch {
            // ignore
          }
        }
      });
      udp.connect(targetPort, targetIp, () => {
        settleOpened();
      });
    } catch (err) {
      closed = true;
      rejectOpened(err);
    }
  })();

  return {
    opened,
    readable,
    writable,
    close() {
      closed = true;
      if (udp) {
        try {
          udp.close();
        } catch {
          // ignore
        }
      }
    },
  };
}

function buildWsFrame(opcode, dataBytes) {
  const payload = dataBytes instanceof Uint8Array ? dataBytes : Buffer.from(dataBytes || '');
  const len = payload.length;
  let headerLen = 2;
  if (len >= 126 && len <= 65535) headerLen += 2;
  else if (len > 65535) headerLen += 8;

  const frame = Buffer.allocUnsafe(headerLen + len);
  frame[0] = 0x80 | (opcode & 0x0f);
  if (len < 126) {
    frame[1] = len;
  } else if (len <= 65535) {
    frame[1] = 126;
    frame.writeUInt16BE(len, 2);
  } else {
    frame[1] = 127;
    frame.writeBigUInt64BE(BigInt(len), 2);
  }
  Buffer.from(payload.buffer, payload.byteOffset, payload.byteLength).copy(frame, headerLen);
  return frame;
}

export function createNodeWebSocketBridge(req, rawSocket, head = Buffer.alloc(0)) {
  const listeners = { message: new Set(), close: new Set(), error: new Set() };
  let readyState = 1; // OPEN
  let rxBuf = head && head.length ? Buffer.from(head) : Buffer.alloc(0);
  let fragChunks = [];
  let fragOpcode = 0;

  const emit = (type, evt) => {
    for (const fn of listeners[type]) {
      try {
        fn(evt);
      } catch (err) {
        console.error('Node WS listener error:', err);
      }
    }
  };

  const serverSocket = {
    get readyState() {
      return readyState;
    },
    accept() {
      // Handshake completes via startPump(responseHeaders)
    },
    addEventListener(type, fn) {
      if (listeners[type]) listeners[type].add(fn);
    },
    removeEventListener(type, fn) {
      if (listeners[type]) listeners[type].delete(fn);
    },
    send(data) {
      if (readyState !== 1 || rawSocket.destroyed || !rawSocket.writable) return;
      if (typeof data === 'string') {
        rawSocket.write(buildWsFrame(0x1, Buffer.from(data, 'utf8')));
      } else if (data instanceof ArrayBuffer) {
        rawSocket.write(buildWsFrame(0x2, new Uint8Array(data)));
      } else if (ArrayBuffer.isView(data)) {
        rawSocket.write(buildWsFrame(0x2, new Uint8Array(data.buffer, data.byteOffset, data.byteLength)));
      }
    },
    close(code = 1000) {
      if (readyState === 3) return;
      readyState = 3;
      try {
        if (!rawSocket.destroyed && rawSocket.writable) {
          const closePayload = Buffer.alloc(2);
          closePayload.writeUInt16BE(code, 0);
          rawSocket.write(buildWsFrame(0x8, closePayload));
          rawSocket.end();
        } else if (!rawSocket.destroyed) {
          rawSocket.destroy();
        }
      } catch {
        // ignore
      }
      emit('close', { code });
    },
  };

  function parseFrames() {
    while (rxBuf.length >= 2) {
      const b0 = rxBuf[0];
      const b1 = rxBuf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (payloadLen === 126) {
        if (rxBuf.length < 4) return;
        payloadLen = rxBuf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (rxBuf.length < 10) return;
        payloadLen = Number(rxBuf.readBigUInt64BE(2));
        offset = 10;
      }

      if (payloadLen > 16 * 1024 * 1024) {
        serverSocket.close(1009);
        return;
      }

      const maskLen = masked ? 4 : 0;
      if (rxBuf.length < offset + maskLen + payloadLen) return;

      const maskKey = masked ? rxBuf.subarray(offset, offset + 4) : null;
      offset += maskLen;
      const payload = Buffer.from(rxBuf.subarray(offset, offset + payloadLen));
      rxBuf = rxBuf.subarray(offset + payloadLen);

      if (masked && maskKey) {
        for (let i = 0; i < payload.length; i++) {
          payload[i] ^= maskKey[i & 3];
        }
      }

      if (opcode === 0x8) {
        serverSocket.close(1000);
        return;
      }
      if (opcode === 0x9) {
        if (readyState === 1 && !rawSocket.destroyed && rawSocket.writable) {
          rawSocket.write(buildWsFrame(0xA, payload));
        }
        continue;
      }
      if (opcode === 0xA) continue;

      if (opcode === 0x0) {
        fragChunks.push(payload);
        if (!fin) continue;
        const full = Buffer.concat(fragChunks);
        const origOpcode = fragOpcode;
        fragChunks = [];
        fragOpcode = 0;
        const out = origOpcode === 0x1 ? full.toString('utf8') : new Uint8Array(full);
        emit('message', { data: out });
      } else if (!fin) {
        fragOpcode = opcode;
        fragChunks = [payload];
      } else {
        const out = opcode === 0x1 ? payload.toString('utf8') : new Uint8Array(payload);
        emit('message', { data: out });
      }
    }
  }

  function startUpgrade(responseHeaders = new Headers()) {
    const wsKey = req.headers['sec-websocket-key'];
    if (!wsKey) {
      rawSocket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      rawSocket.destroy();
      return;
    }
    const accept = crypto
      .createHash('sha1')
      .update(`${wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64');

    const lines = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
    ];
    const proto = responseHeaders.get('Sec-WebSocket-Protocol');
    if (proto) lines.push(`Sec-WebSocket-Protocol: ${proto}`);
    lines.push('', '');
    rawSocket.write(lines.join('\r\n'));

    rawSocket.on('data', (chunk) => {
      rxBuf = rxBuf.length ? Buffer.concat([rxBuf, chunk]) : Buffer.from(chunk);
      parseFrames();
    });
    rawSocket.once('end', () => {
      serverSocket.close(1000);
    });
    rawSocket.once('close', () => {
      if (readyState !== 3) {
        readyState = 3;
        emit('close', { code: 1006 });
      }
    });
    rawSocket.on('error', (err) => {
      emit('error', err);
    });
    if (rxBuf.length) parseFrames();
  }

  return {
    createWebSocketPair: () => [{}, serverSocket],
    onServerReady: ({ responseHeaders }) => startUpgrade(responseHeaders),
  };
}

export function createDiskKv(filePath) {
  let cache = null;
  let writeQueue = Promise.resolve();

  async function ensureLoaded() {
    if (cache) return cache;
    try {
      const raw = await fs.readFile(filePath, 'utf8');
      cache = JSON.parse(raw);
      if (!cache || typeof cache !== 'object') cache = {};
    } catch {
      cache = {};
    }
    return cache;
  }

  return {
    async get(key) {
      const store = await ensureLoaded();
      return Object.prototype.hasOwnProperty.call(store, key) ? store[key] : null;
    },
    async put(key, value) {
      const task = writeQueue.then(async () => {
        const store = await ensureLoaded();
        store[key] = String(value);
        await fs.mkdir(path.dirname(filePath), { recursive: true });
        const tmp = `${filePath}.tmp`;
        await fs.writeFile(tmp, JSON.stringify(store, null, 2), { mode: 0o600 });
        await fs.rename(tmp, filePath);
      });
      writeQueue = task.catch(() => {});
      return task;
    },
  };
}

export function resolveRequestProto(req) {
  const xfp = req?.headers?.['x-forwarded-proto'];
  if (xfp) {
    const val = String(Array.isArray(xfp) ? xfp[0] : xfp).split(',')[0].trim().toLowerCase();
    if (val === 'https' || val === 'wss') return 'https';
    if (val === 'http' || val === 'ws') return 'http';
  }
  const cfVisitor = req?.headers?.['cf-visitor'];
  if (cfVisitor) {
    try {
      const parsed = JSON.parse(String(cfVisitor));
      if (parsed?.scheme === 'https' || parsed?.scheme === 'http') return parsed.scheme;
    } catch {
      if (/https/i.test(String(cfVisitor))) return 'https';
    }
  }
  const forwarded = req?.headers?.forwarded;
  if (forwarded) {
    const m = String(forwarded).match(/(?:^|[;,\s])proto=(https?)/i);
    if (m) return m[1].toLowerCase();
  }
  return req?.socket?.encrypted ? 'https' : 'http';
}

export async function nodeRequestToWeb(req) {
  const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost';
  const proto = resolveRequestProto(req);
  const fullUrl = `${proto}://${host}${req.url || '/'}`;

  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers || {})) {
    if (v === undefined) continue;
    if (Array.isArray(v)) {
      for (const item of v) headers.append(k, item);
    } else {
      headers.set(k, String(v));
    }
  }

  let body;
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    if (chunks.length) {
      body = Buffer.concat(chunks);
    } else if (req.body !== undefined && req.body !== null) {
      if (typeof req.body === 'string' || Buffer.isBuffer(req.body)) {
        body = req.body;
      } else {
        const ct = String(req.headers?.['content-type'] || '');
        if (ct.includes('application/x-www-form-urlencoded')) {
          body = new URLSearchParams(req.body).toString();
        } else {
          body = JSON.stringify(req.body);
        }
      }
    }
  }

  return new Request(fullUrl, {
    method: req.method || 'GET',
    headers,
    body,
  });
}

export async function sendWebResponseToNode(res, webRes) {
  const headers = {};
  const setCookies = typeof webRes.headers.getSetCookie === 'function' ? webRes.headers.getSetCookie() : [];
  for (const [k, v] of webRes.headers.entries()) {
    if (k.toLowerCase() === 'set-cookie') continue;
    headers[k] = v;
  }
  if (setCookies.length) {
    headers['set-cookie'] = setCookies;
  }
  res.writeHead(webRes.status, headers);
  const buf = Buffer.from(await webRes.arrayBuffer());
  res.end(buf);
}

export function createNodeVpsWgHost() {
  const sanitizeIface = (iface) => {
    const clean = String(iface || 'wg0').trim();
    return /^wg[0-9a-z_-]{0,12}$/i.test(clean) ? clean : 'wg0';
  };

  return {
    async detectPublicIp() {
      const probes = [
        async () => {
          const res = await fetch('https://1.1.1.1/cdn-cgi/trace', { signal: AbortSignal.timeout(2500) });
          if (!res.ok) return '';
          const text = await res.text();
          const m = text.match(/^ip=(.+)$/m);
          return m ? m[1].trim() : '';
        },
        async () => {
          const res = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(2500) });
          if (!res.ok) return '';
          return (await res.text()).trim();
        },
      ];
      for (const probe of probes) {
        try {
          const ip = await probe();
          if (ip && net.isIP(ip)) return ip;
        } catch {
          // try next probe
        }
      }
      return '';
    },

    async probeKernelInterface(iface = 'wg0') {
      const cleanIface = sanitizeIface(iface);
      const base = {
        runtime: 'node',
        wgCliAvailable: false,
        wgInterfaceUp: false,
        iface: cleanIface,
        listenPort: null,
        publicKey: '',
      };
      try {
        const { stdout } = await execFileAsync('wg', ['show', cleanIface], { timeout: 2000 });
        const pubMatch = stdout.match(/public key:\s*([A-Za-z0-9+/=]{42,44})/i);
        const portMatch = stdout.match(/listening port:\s*(\d{1,5})/i);
        const parsedPort = portMatch ? Number(portMatch[1]) : null;
        return {
          ...base,
          wgCliAvailable: true,
          wgInterfaceUp: Boolean(pubMatch),
          listenPort: Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535 ? parsedPort : null,
          publicKey: pubMatch ? pubMatch[1].trim() : '',
        };
      } catch (err) {
        return {
          ...base,
          wgCliAvailable: err?.code !== 'ENOENT',
        };
      }
    },

    async authorizePeer({ iface = 'wg0', publicKey, presharedKey = '', allowedIps = '' } = {}) {
      const cleanIface = sanitizeIface(iface);
      const cleanPub = String(publicKey || '').trim();
      const cleanIps = String(allowedIps || '').trim();
      if (!/^[A-Za-z0-9+/]{42,44}=$/.test(cleanPub)) {
        return { kernelApplied: false, detail: 'invalid client publicKey' };
      }
      if (!/^[0-9a-fA-F:.,/\s]{3,128}$/.test(cleanIps)) {
        return { kernelApplied: false, detail: 'invalid allowedIps' };
      }

      let pskFile = '';
      try {
        const args = ['set', cleanIface, 'peer', cleanPub];
        const cleanPsk = String(presharedKey || '').trim();
        if (cleanPsk && /^[A-Za-z0-9+/]{42,44}=$/.test(cleanPsk)) {
          const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'bjh-psk-'));
          pskFile = path.join(tmpDir, 'psk');
          await fs.writeFile(pskFile, `${cleanPsk}\n`, { mode: 0o600 });
          args.push('preshared-key', pskFile);
        }
        args.push('allowed-ips', cleanIps.replace(/\s+/g, ''));
        await execFileAsync('wg', args, { timeout: 3000 });
        return { kernelApplied: true, detail: `wg set ${cleanIface} ok` };
      } catch (err) {
        return { kernelApplied: false, detail: String(err?.message || err) };
      } finally {
        if (pskFile) {
          await fs.rm(path.dirname(pskFile), { recursive: true, force: true }).catch(() => {});
        }
      }
    },
  };
}

