import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { createApp } from '../src/app.js';
import {
  nodeConnect,
  nodeUdpConnect,
  createNodeWebSocketBridge,
  nodeRequestToWeb,
  sendWebResponseToNode,
} from '../src/node-runtime.js';
import { evpBytesToKey } from '../src/vless-core.js';

const UUID = 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10';

function createMemoryKv() {
  const store = new Map();
  return {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, String(value));
    },
  };
}

test('GET /healthz responds 200 OK even before UUID and PASSWORD are configured', async () => {
  const { handleFetch } = createApp({ connect: nodeConnect, udpConnect: nodeUdpConnect, platform: 'docker' });
  const res = await handleFetch(new Request('http://container.local:8787/healthz'), {});
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.platform, 'docker');
  assert.equal(body.configured, false);
  assert.equal(body.udpRelaySupported, true);
});

test('non-Cloudflare platforms auto-direct TCP endpoints instead of emitting 104.16.x.x Cloudflare IPs', async () => {
  const { handleFetch } = createApp({ connect: nodeConnect, udpConnect: nodeUdpConnect, platform: 'docker' });
  const env = { UUID, PASSWORD: 'pass' };

  const subRes = await handleFetch(new Request(`https://app.cloady.io/sub/${UUID}?type=all&count=10`), env);
  assert.equal(subRes.status, 200);
  const links = Buffer.from(await subRes.text(), 'base64')
    .toString('utf8')
    .trim()
    .split('\n');
  assert.ok(links.length >= 20);
  assert.ok(links[0].includes('@app.cloady.io:443?'));
  assert.ok(!links[0].includes('104.16.123.96'));
});

test('Cloudflare platform gates VPS WireGuard auto-hosting cleanly while Node/Docker hosts 1-click registration & redacts private key', async () => {
  const cfApp = createApp({ connect: async () => ({}), udpConnect: null, platform: 'cloudflare' });
  const cfEnv = { UUID, PASSWORD: 'pass' };
  const cfLogin = await cfApp.handleFetch(
    new Request('https://demo.workers.dev/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'password=pass',
    }),
    cfEnv,
  );
  const cfCookie = cfLogin.headers.get('set-cookie').split(';')[0];
  const cfInit = await cfApp.handleFetch(
    new Request('https://demo.workers.dev/api/vps-wg', {
      method: 'POST',
      headers: { cookie: cfCookie, origin: 'https://demo.workers.dev', 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'init-server' }),
    }),
    cfEnv,
  );
  assert.equal(cfInit.status, 400);

  const kv = createMemoryKv();
  const dockerApp = createApp({
    connect: nodeConnect,
    udpConnect: nodeUdpConnect,
    platform: 'docker',
    vpsWgHost: {
      detectPublicIp: async () => '203.0.113.88',
      probeKernelInterface: async () => ({
        runtime: 'node',
        wgCliAvailable: false,
        wgInterfaceUp: false,
        iface: 'wg0',
        listenPort: null,
        publicKey: '',
      }),
    },
  });
  const dockerEnv = { UUID, PASSWORD: 'pass', KV: kv };
  const dLogin = await dockerApp.handleFetch(
    new Request('https://vps.example.com/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'password=pass',
    }),
    dockerEnv,
  );
  const dCookie = dLogin.headers.get('set-cookie').split(';')[0];

  const capsRes = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', { headers: { cookie: dCookie } }),
    dockerEnv,
  );
  const caps = await capsRes.json();
  assert.equal(caps.ok, true);
  assert.equal(caps.supported, true);
  assert.equal(caps.suggestedEndpoint, '203.0.113.88:51820');

  const initRes = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', {
      method: 'POST',
      headers: { cookie: dCookie, origin: 'https://vps.example.com', 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'init-server' }),
    }),
    dockerEnv,
  );
  const initData = await initRes.json();
  assert.equal(initData.ok, true);
  assert.match(initData.serverConf, /\[Interface\]/);
  assert.match(initData.publicKey, /^[A-Za-z0-9+/]{42,44}=$/);

  const peer1Res = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', {
      method: 'POST',
      headers: { cookie: dCookie, origin: 'https://vps.example.com', 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'register', wssTunnel: true, usePsk: true }),
    }),
    dockerEnv,
  );
  const peer1 = await peer1Res.json();
  assert.equal(peer1.ok, true);
  assert.equal(peer1.kind, 'vps-wg');
  assert.equal(peer1.v4, '10.66.66.2/32');
  assert.equal(peer1.confFileName, 'bjh-vps-2.conf');
  assert.ok(peer1.presharedKey);
  assert.match(peer1.conf, /PresharedKey = /);
  assert.match(peer1.serverPeerSnippet, /AllowedIPs = 10\.66\.66\.2\/32/);
  const singbox = JSON.parse(peer1.singbox);
  const karing = JSON.parse(peer1.karing);
  const nekobox = JSON.parse(peer1.nekobox);
  const v2rayng = JSON.parse(peer1.v2rayng);
  assert.equal(singbox.endpoints[0].detour, '北极狐-VPS-WSS-TLS13-443');
  assert.equal(karing.inbounds.length, 2);
  assert.equal(nekobox.outbounds[0].type, 'wireguard');
  assert.equal(v2rayng.outbounds[0].protocol, 'wireguard');

  const peer2Res = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', {
      method: 'POST',
      headers: { cookie: dCookie, origin: 'https://vps.example.com', 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'register', wssTunnel: true, usePsk: true }),
    }),
    dockerEnv,
  );
  const peer2 = await peer2Res.json();
  assert.equal(peer2.v4, '10.66.66.3/32');

  const afterCaps = await (
    await dockerApp.handleFetch(new Request('https://vps.example.com/api/vps-wg', { headers: { cookie: dCookie } }), dockerEnv)
  ).json();
  assert.equal(afterCaps.config.registeredCount, 2);
  assert.equal(afterCaps.config.privateKey, undefined);
  assert.equal(afterCaps.config.hasServerPrivateKey, true);
});

function hkdfSha1(ikm, salt, info, len) {
  const prk = crypto.createHmac('sha1', salt).update(ikm).digest();
  let t = Buffer.alloc(0);
  const out = [];
  let counter = 1;
  while (Buffer.concat(out).length < len) {
    t = crypto.createHmac('sha1', prk).update(Buffer.concat([t, info, Buffer.from([counter++])])).digest();
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, len);
}

function ssNonce(counter) {
  const n = Buffer.alloc(12, 0);
  n.writeUInt32LE(counter, 0);
  return n;
}

function ssSealChunk(subkey, counter, plaintext) {
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(plaintext.length, 0);
  const c1 = crypto.createCipheriv('aes-128-gcm', subkey, ssNonce(counter));
  const encLen = Buffer.concat([c1.update(lenBuf), c1.final(), c1.getAuthTag()]);
  const c2 = crypto.createCipheriv('aes-128-gcm', subkey, ssNonce(counter + 1));
  const encPay = Buffer.concat([c2.update(plaintext), c2.final(), c2.getAuthTag()]);
  return Buffer.concat([encLen, encPay]);
}

test('createApp + Node HTTP/WebSocket bridge tunnels Shadowsocks AEAD over WS end-to-end', async () => {
  const targetHttp = http.createServer((req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('SS_TARGET_TRUE_CONN_OK');
  });
  await new Promise((resolve) => targetHttp.listen(0, '127.0.0.1', resolve));
  const targetPort = targetHttp.address().port;

  const { handleFetch } = createApp({ connect: nodeConnect, udpConnect: nodeUdpConnect, platform: 'docker' });
  const env = { UUID, PASSWORD: 'pass' };

  const proxyServer = http.createServer(async (req, res) => {
    const webReq = await nodeRequestToWeb(req);
    const webRes = await handleFetch(webReq, env);
    await sendWebResponseToNode(res, webRes);
  });
  proxyServer.on('upgrade', async (req, socket, head) => {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
    }
    const webReq = new Request(`http://${req.headers.host || '127.0.0.1'}${req.url}`, { method: 'GET', headers });
    const bridge = createNodeWebSocketBridge(req, socket, head);
    await handleFetch(webReq, env, bridge);
  });
  await new Promise((resolve) => proxyServer.listen(0, '127.0.0.1', resolve));
  const proxyPort = proxyServer.address().port;

  try {
    const masterKey = Buffer.from(evpBytesToKey(UUID, 16));
    const reqSalt = crypto.randomBytes(16);
    const encSubkey = hkdfSha1(masterKey, reqSalt, Buffer.from('ss-subkey'), 16);
    const hostBytes = Buffer.from('127.0.0.1');
    const addrHdr = Buffer.concat([
      Buffer.from([0x03, hostBytes.length]),
      hostBytes,
      Buffer.from([(targetPort >> 8) & 0xff, targetPort & 0xff]),
    ]);
    const httpGet = Buffer.from(`GET / HTTP/1.1\r\nHost: 127.0.0.1:${targetPort}\r\nConnection: close\r\n\r\n`);
    const ssPkt = Buffer.concat([reqSalt, ssSealChunk(encSubkey, 0, Buffer.concat([addrHdr, httpGet]))]);

    const decryptedText = await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: proxyPort });
      const wsKey = crypto.randomBytes(16).toString('base64');
      let upgraded = false;
      let buf = Buffer.alloc(0);
      let respChunks = Buffer.alloc(0);
      let respSubkey = null;
      let respCounter = 0;
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error('Shadowsocks WS timeout'));
      }, 4000);

      sock.on('connect', () => {
        sock.write(
          `GET / HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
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
          const hdr = Buffer.from([0x82, 0x80 | 126, (ssPkt.length >> 8) & 0xff, ssPkt.length & 0xff]);
          const masked = Buffer.from(ssPkt);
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
            respChunks = Buffer.concat([respChunks, payload]);
            if (!respSubkey && respChunks.length >= 16) {
              const salt = respChunks.subarray(0, 16);
              respChunks = respChunks.subarray(16);
              respSubkey = hkdfSha1(masterKey, salt, Buffer.from('ss-subkey'), 16);
            }
            if (respSubkey && respChunks.length >= 18) {
              const decLen = crypto.createDecipheriv('aes-128-gcm', respSubkey, ssNonce(respCounter));
              decLen.setAuthTag(respChunks.subarray(2, 18));
              const ptLen = Buffer.concat([decLen.update(respChunks.subarray(0, 2)), decLen.final()]).readUInt16BE(0);
              if (respChunks.length >= 18 + ptLen + 16) {
                const decPay = crypto.createDecipheriv('aes-128-gcm', respSubkey, ssNonce(respCounter + 1));
                decPay.setAuthTag(respChunks.subarray(18 + ptLen, 18 + ptLen + 16));
                const plain = Buffer.concat([
                  decPay.update(respChunks.subarray(18, 18 + ptLen)),
                  decPay.final(),
                ]).toString('utf8');
                clearTimeout(timer);
                sock.destroy();
                resolve(plain);
                return;
              }
            }
          }
        }
      });
      sock.on('error', (e) => {
        clearTimeout(timer);
        reject(e);
      });
    });

    assert.match(decryptedText, /SS_TARGET_TRUE_CONN_OK/);
  } finally {
    proxyServer.closeAllConnections?.();
    targetHttp.closeAllConnections?.();
    await new Promise((resolve) => proxyServer.close(resolve));
    await new Promise((resolve) => targetHttp.close(resolve));
  }
});

test('docker-compose files declare explicit named volumes with driver: local (preventing cloady.io services.beijihu.volumes.0 errors)', async () => {
  const compose = await fs.readFile('docker-compose.yml', 'utf8');
  const imageCompose = await fs.readFile('docker-compose.image.yml', 'utf8');
  const caddyCompose = await fs.readFile('docker-compose.caddy.yml', 'utf8');
  const dockerfile = await fs.readFile('Dockerfile', 'utf8');
  const workflow = await fs.readFile('.github/workflows/docker-publish.yml', 'utf8');

  for (const yaml of [compose, imageCompose, caddyCompose]) {
    assert.match(yaml, /-\s*beijihu_data:\/data/);
    assert.match(yaml, /volumes:\s*\n[\s\S]*?beijihu_data:\s*\n\s+driver:\s*local/);
    assert.doesNotMatch(yaml, /\.\/data:\/data/);
    assert.doesNotMatch(yaml, /^\s*container_name:/m);
  }
  assert.doesNotMatch(imageCompose, /^\s*build:\s*\./m);
  assert.match(imageCompose, /^\s*image:\s*ghcr\.io\/757926525\/beijihu:latest$/m);
  assert.match(dockerfile, /COPY server\.mjs \.\//);
  assert.match(dockerfile, /COPY src \.\/src/);
  assert.match(dockerfile, /chmod -R 0777 \/data \/app\/data/);
  assert.match(workflow, /provenance:\s*false/);
  assert.match(workflow, /sbom:\s*false/);
  assert.match(workflow, /read:packages/);
  assert.match(workflow, /has_dockerhub == 'true'/);
  assert.match(workflow, /github\.event_name == 'workflow_dispatch'/);
  assert.match(workflow, /github\.repository/);
});

