import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import dgram from 'node:dgram';
import {
  nodeConnect,
  nodeUdpConnect,
  createDiskKv,
  createNodeWebSocketBridge,
  nodeRequestToWeb,
  resolveRequestProto,
  sendWebResponseToNode,
} from '../src/node-runtime.js';
import { createApp } from '../src/app.js';
import { resolveBindHost, resolveListenPort, resolveWritableKvPath } from '../server.mjs';

const UUID = 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10';

test('resolveRequestProto honors proxy headers including cf-visitor, x-forwarded-proto, and wss', () => {
  assert.equal(resolveRequestProto({ headers: { 'x-forwarded-proto': 'https' }, socket: {} }), 'https');
  assert.equal(resolveRequestProto({ headers: { 'x-forwarded-proto': 'wss' }, socket: {} }), 'https');
  assert.equal(resolveRequestProto({ headers: { 'x-forwarded-proto': 'ws' }, socket: {} }), 'http');
  assert.equal(resolveRequestProto({ headers: { 'cf-visitor': '{"scheme":"https"}' }, socket: {} }), 'https');
  assert.equal(resolveRequestProto({ headers: { forwarded: 'for=1.2.3.4;proto=https' }, socket: {} }), 'https');
  assert.equal(resolveRequestProto({ headers: {}, socket: { encrypted: false } }), 'http');
  assert.equal(resolveRequestProto({ headers: {}, socket: { encrypted: true } }), 'https');
});

test('server.mjs safely normalizes PaaS HOST/PORT and falls back when DATA_DIR is unwritable', async () => {
  assert.equal(resolveBindHost('beijihu-pod-xyz123', ''), '0.0.0.0');
  assert.equal(resolveBindHost('127.0.0.1', ''), '127.0.0.1');
  assert.equal(resolveBindHost('container-id', '::'), '::');
  assert.equal(resolveListenPort('8787'), 8787);
  assert.equal(resolveListenPort('bad-port'), 8787);

  const tmpFallback = await fs.mkdtemp(path.join(os.tmpdir(), 'beijihu-fb-'));
  try {
    const resolved = resolveWritableKvPath({
      dataDir: '/proc/1/cannot-create-beijihu',
      fallbackDir: tmpFallback,
    });
    assert.equal(resolved, path.join(tmpFallback, 'kv.json'));
  } finally {
    await fs.rm(tmpFallback, { recursive: true, force: true });
  }
});

test('nodeConnect bridges TCP reads and writes cleanly against a live TCP server', async () => {
  const tcpServer = net.createServer((sock) => {
    sock.on('data', (chunk) => sock.write(chunk));
  });
  await new Promise((resolve) => tcpServer.listen(0, '127.0.0.1', resolve));
  const { port } = tcpServer.address();

  const client = nodeConnect({ hostname: '127.0.0.1', port });
  try {
    await client.opened;
    const writer = client.writable.getWriter();
    await writer.write(new TextEncoder().encode('ping-node-connect'));
    const reader = client.readable.getReader();
    const { value } = await reader.read();
    assert.equal(new TextDecoder().decode(value), 'ping-node-connect');
    reader.releaseLock();
    writer.releaseLock();
  } finally {
    client.close();
    await new Promise((resolve) => tcpServer.close(resolve));
  }
});

test('createDiskKv persists values atomically across reads and restarts', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'beijihu-kv-'));
  const kvFile = path.join(dir, 'kv.json');
  try {
    const kv1 = createDiskKv(kvFile);
    assert.equal(await kv1.get('missing'), null);
    await kv1.put('domain', 'edge.example.com');
    await kv1.put('proxyIP', 'proxyip.cmliussss.net');

    const kv2 = createDiskKv(kvFile);
    assert.equal(await kv2.get('domain'), 'edge.example.com');
    assert.equal(await kv2.get('proxyIP'), 'proxyip.cmliussss.net');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('createApp + Node HTTP/WebSocket bridge authenticates, serves nodes, and tunnels VLESS over WS', async () => {
  const targetHttp = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('DOCKER_TARGET_OK');
  });
  await new Promise((resolve) => targetHttp.listen(0, '127.0.0.1', resolve));
  const targetPort = targetHttp.address().port;

  const { handleFetch } = createApp({ connect: nodeConnect, udpConnect: nodeUdpConnect, platform: 'docker' });
  const env = { UUID, PASSWORD: 'test-docker-pass', PREFERRED_IPS: 'direct' };

  const proxyServer = http.createServer(async (req, res) => {
    const webReq = await nodeRequestToWeb(req);
    const webRes = await handleFetch(webReq, env);
    await sendWebResponseToNode(res, webRes);
  });
  proxyServer.on('upgrade', async (req, socket, head) => {
    const host = req.headers.host || '127.0.0.1';
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
    }
    const webReq = new Request(`http://${host}${req.url}`, { method: 'GET', headers });
    const bridge = createNodeWebSocketBridge(req, socket, head);
    const res = await handleFetch(webReq, env, bridge);
    if (res && typeof res.status === 'number' && res.status !== 101) {
      socket.write(`HTTP/1.1 ${res.status} Forbidden\r\nConnection: close\r\n\r\n`);
      socket.destroy();
    }
  });

  await new Promise((resolve) => proxyServer.listen(0, '127.0.0.1', resolve));
  const proxyPort = proxyServer.address().port;

  try {
    // 1. Login and check /api/nodes
    const loginRes = await fetch(`http://127.0.0.1:${proxyPort}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'password=test-docker-pass',
      redirect: 'manual',
    });
    assert.equal(loginRes.status, 302);
    const cookie = loginRes.headers.get('set-cookie').split(';')[0];

    const nodesRes = await fetch(`http://127.0.0.1:${proxyPort}/api/nodes`, {
      headers: { cookie },
    });
    assert.equal(nodesRes.status, 200);
    const nodesData = await nodesRes.json();
    assert.equal(nodesData.platform, 'docker');
    assert.equal(nodesData.shadowsocks.length, 12);
    assert.equal(nodesData.builtinProxyIPs.length, 10);

    // 2. Real VLESS WebSocket tunnel to local HTTP server
    const idBytes = UUID.replace(/-/g, '').match(/.{2}/g).map((h) => parseInt(h, 16));
    const hostBytes = Buffer.from('127.0.0.1');
    const httpPayload = Buffer.from(`GET / HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\nConnection: close\r\n\r\n`);
    const vlessPkt = Buffer.concat([
      Buffer.from([0]),
      Buffer.from(idBytes),
      Buffer.from([0, 1, (targetPort >> 8) & 0xff, targetPort & 0xff, 2, hostBytes.length]),
      hostBytes,
      httpPayload,
    ]);

    const replyText = await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: proxyPort });
      const wsKey = crypto.randomBytes(16).toString('base64');
      let upgraded = false;
      let buf = Buffer.alloc(0);
      const chunks = [];
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error('WS timeout'));
      }, 4000);

      sock.on('connect', () => {
        sock.write(
          `GET /?ed=2560 HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
        );
      });
      sock.on('data', (data) => {
        buf = Buffer.concat([buf, data]);
        if (!upgraded) {
          const idx = buf.indexOf('\r\n\r\n');
          if (idx === -1) return;
          assert.match(buf.subarray(0, idx).toString('utf8'), /101 Switching Protocols/);
          buf = buf.subarray(idx + 4);
          upgraded = true;
          // Send masked binary WS frame
          const mask = crypto.randomBytes(4);
          const hdr =
            vlessPkt.length < 126
              ? Buffer.from([0x82, 0x80 | vlessPkt.length])
              : Buffer.from([0x82, 0x80 | 126, (vlessPkt.length >> 8) & 0xff, vlessPkt.length & 0xff]);
          const masked = Buffer.from(vlessPkt);
          for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i & 3];
          sock.write(Buffer.concat([hdr, mask, masked]));
        }
        while (buf.length >= 2) {
          const opcode = buf[0] & 0x0f;
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) {
            if (buf.length < 4) break;
            len = buf.readUInt16BE(2);
            off = 4;
          }
          if (buf.length < off + len) break;
          const payload = buf.subarray(off, off + len);
          buf = buf.subarray(off + len);
          if (opcode === 0x2) {
            chunks.push(payload);
            const all = Buffer.concat(chunks);
            if (all.toString('utf8').includes('DOCKER_TARGET_OK')) {
              clearTimeout(timer);
              sock.destroy();
              resolve(all.subarray(2).toString('utf8'));
              return;
            }
          }
        }
      });
      sock.on('error', (e) => {
        clearTimeout(timer);
        reject(e);
      });
    });
    assert.match(replyText, /DOCKER_TARGET_OK/);

    // 3. Real VLESS UDP-over-WSS tunnel to local UDP server (WireGuard-style non-53 datagram relay)
    const udpEcho = dgram.createSocket('udp4');
    udpEcho.on('message', (msg, rinfo) => {
      udpEcho.send(Buffer.concat([Buffer.from('WG_ACK:'), msg]), rinfo.port, rinfo.address);
    });
    await new Promise((resolve) => udpEcho.bind(0, '127.0.0.1', resolve));
    const udpPort = udpEcho.address().port;

    try {
      const dgPayload = Buffer.from('WG_HANDSHAKE_INIT');
      const vlessUdpPkt = Buffer.concat([
        Buffer.from([0]),
        Buffer.from(idBytes),
        Buffer.from([0, 2, (udpPort >> 8) & 0xff, udpPort & 0xff, 1, 127, 0, 0, 1]),
        Buffer.from([(dgPayload.length >> 8) & 0xff, dgPayload.length & 0xff]),
        dgPayload,
      ]);

      const udpReply = await new Promise((resolve, reject) => {
        const sock = net.createConnection({ host: '127.0.0.1', port: proxyPort });
        const wsKey = crypto.randomBytes(16).toString('base64');
        let upgraded = false;
        let buf = Buffer.alloc(0);
        const timer = setTimeout(() => {
          sock.destroy();
          reject(new Error('UDP WS timeout'));
        }, 4000);

        sock.on('connect', () => {
          sock.write(
            `GET /?ed=2560 HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
          );
        });
        sock.on('data', (data) => {
          buf = Buffer.concat([buf, data]);
          if (!upgraded) {
            const idx = buf.indexOf('\r\n\r\n');
            if (idx === -1) return;
            buf = buf.subarray(idx + 4);
            upgraded = true;
            const mask = crypto.randomBytes(4);
            const hdr = Buffer.from([0x82, 0x80 | vlessUdpPkt.length]);
            const masked = Buffer.from(vlessUdpPkt);
            for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i & 3];
            sock.write(Buffer.concat([hdr, mask, masked]));
          }
          while (buf.length >= 2) {
            const opcode = buf[0] & 0x0f;
            const len = buf[1] & 0x7f;
            if (buf.length < 2 + len) break;
            const payload = buf.subarray(2, 2 + len);
            buf = buf.subarray(2 + len);
            if (opcode === 0x2) {
              clearTimeout(timer);
              sock.destroy();
              resolve(payload.subarray(4).toString('utf8'));
              return;
            }
          }
        });
        sock.on('error', (e) => {
          clearTimeout(timer);
          reject(e);
        });
      });
      assert.equal(udpReply, 'WG_ACK:WG_HANDSHAKE_INIT');
    } finally {
      await new Promise((resolve) => udpEcho.close(resolve));
    }
  } finally {
    proxyServer.closeAllConnections?.();
    targetHttp.closeAllConnections?.();
    await new Promise((resolve) => proxyServer.close(resolve));
    await new Promise((resolve) => targetHttp.close(resolve));
  }
});

test('nodeConnect strips IPv6 square brackets and createNodeWebSocketBridge ignores writes after socket destruction', async () => {
  // Bracketed IPv6 literal normalization test against ::1 if host supports IPv6 loopback
  const ipv6Server = net.createServer((sock) => {
    sock.on('data', (chunk) => sock.write(chunk));
  });
  let ipv6Bound = false;
  try {
    await new Promise((resolve, reject) => {
      ipv6Server.once('error', reject);
      ipv6Server.listen(0, '::1', resolve);
    });
    ipv6Bound = true;
  } catch {
    // Environment may disable ::1; still verify bridge closed-socket safety below
  }

  if (ipv6Bound) {
    const { port } = ipv6Server.address();
    const client = nodeConnect({ hostname: '[::1]', port });
    try {
      await client.opened;
      const writer = client.writable.getWriter();
      await writer.write(new TextEncoder().encode('v6-ok'));
      const reader = client.readable.getReader();
      const { value } = await reader.read();
      assert.equal(new TextDecoder().decode(value), 'v6-ok');
      reader.releaseLock();
      writer.releaseLock();
    } finally {
      client.close();
      await new Promise((resolve) => ipv6Server.close(resolve));
    }
  } else {
    ipv6Server.close();
  }

  // Verify send() and close() on a destroyed bridge socket do not throw
  const fakeSocket = new net.Socket();
  fakeSocket.destroy();
  const bridge = createNodeWebSocketBridge(
    { headers: { 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==' } },
    fakeSocket,
    Buffer.alloc(0),
  );
  const [, serverSocket] = bridge.createWebSocketPair();
  assert.doesNotThrow(() => serverSocket.send(new Uint8Array([1, 2, 3])));
  assert.doesNotThrow(() => serverSocket.close(1000));
});

