import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseProxyList,
  parseUpstreamProxy,
  maskUpstreamProxy,
  ipv4ToNat64,
  decodeEarlyData,
  processVlessHeader,
  processTrojanHeader,
  detectAndProcessProxyHeader,
  detectProxyProtocol,
  probeShadowsocksHeader,
  buildShadowsocksKeySpecs,
  md5Bytes,
  evpBytesToKey,
  sha224Hex,
  buildDialPlan,
  isCloudflareIp,
  isKnownCloudflareTargetHost,
  createResilientTcpBridge,
  handleUdpDns,
  handleTrojanUdpDns,
  probeTrueConnection,
} from '../src/vless-core.js';
import { createProxyRuntime } from '../src/proxy-handler.js';
import { createApp } from '../src/app.js';

const UUID = 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10';

function buildVlessPacket(uuid, host, port, payloadText = '') {
  const id = uuid.replace(/-/g, '').match(/.{2}/g).map((h) => parseInt(h, 16));
  const hostBytes = new TextEncoder().encode(host);
  const payload = new TextEncoder().encode(payloadText);
  const packet = new Uint8Array(1 + 16 + 1 + 1 + 2 + 1 + 1 + hostBytes.length + payload.length);
  let i = 0;
  packet[i++] = 0;
  packet.set(id, i);
  i += 16;
  packet[i++] = 0;
  packet[i++] = 1; // TCP
  packet[i++] = (port >> 8) & 0xff;
  packet[i++] = port & 0xff;
  packet[i++] = 2; // Domain
  packet[i++] = hostBytes.length;
  packet.set(hostBytes, i);
  i += hostBytes.length;
  packet.set(payload, i);
  return packet;
}

test('parseProxyList supports host, host:port, [ipv6]:port, and deduplicates', () => {
  const list = parseProxyList('1.2.3.4, 5.6.7.8:8443\n[2606:4700::1]:443;1.2.3.4');
  assert.deepEqual(list, [
    { host: '1.2.3.4', port: null },
    { host: '5.6.7.8', port: 8443 },
    { host: '2606:4700::1', port: 443 },
  ]);
});

test('parseUpstreamProxy parses socks5 and http URLs and masks credentials', () => {
  const s5 = parseUpstreamProxy('user:secret@198.51.100.10:1080');
  assert.deepEqual(s5, {
    type: 'socks5',
    host: '198.51.100.10',
    port: 1080,
    username: 'user',
    password: 'secret',
  });
  assert.equal(maskUpstreamProxy('http://alice:pw@198.51.100.20:8080'), 'http://***@198.51.100.20:8080');
});

test('ipv4ToNat64 synthesizes valid IPv6 address', () => {
  assert.equal(ipv4ToNat64('1.1.1.1', '2602:fc59:b0:64::'), '2602:fc59:b0:64::101:101');
});

test('decodeEarlyData rejects standard WS subprotocol strings and accepts VLESS packets', () => {
  assert.equal(decodeEarlyData('chat'), null);
  assert.equal(decodeEarlyData('vless'), null);
  const pkt = buildVlessPacket(UUID, 'example.com', 80, 'GET /');
  const b64url = Buffer.from(pkt).toString('base64url');
  const decoded = decodeEarlyData(b64url);
  assert.ok(decoded instanceof Uint8Array);
  assert.equal(decoded[0], 0);
});

test('processVlessHeader accepts Uint8Array slice with non-zero byteOffset', () => {
  const pkt = buildVlessPacket(UUID, 'example.com', 443, 'hello');
  const padded = new Uint8Array(pkt.length + 10);
  padded.set(pkt, 5);
  const view = padded.subarray(5, 5 + pkt.length);
  const parsed = processVlessHeader(view, UUID);
  assert.equal(parsed.hasError, false);
  assert.equal(parsed.remoteAddress, 'example.com');
  assert.equal(parsed.remotePort, 443);
  assert.equal(new TextDecoder().decode(view.subarray(parsed.payloadIndex)), 'hello');
});

test('buildDialPlan orders direct, ProxyIPs, upstream proxy, and NAT64', () => {
  const plan = buildDialPlan({
    targetHost: 'example.com',
    targetPort: 443,
    proxyIP: '203.0.113.5:8443, 203.0.113.6',
    upstreamProxy: 'socks5://198.51.100.1:1080',
    socks5Relay: false,
    nat64: 'true',
  });
  assert.deepEqual(
    plan.map((c) => [c.kind, c.host || c.proxy?.host, c.port || c.proxy?.port]),
    [
      ['direct', 'example.com', 443],
      ['proxyip', '203.0.113.5', 8443],
      ['proxyip', '203.0.113.6', 443],
      ['upstream', '198.51.100.1', 1080],
      ['nat64', 'example.com', 443],
    ],
  );
});

test('createResilientTcpBridge fails over to ProxyIP when direct socket closes with 0 bytes', async () => {
  const attempts = [];
  const writtenByTarget = [];
  const sentToWs = [];

  const mockServer = {
    readyState: 1,
    send(data) {
      sentToWs.push(new Uint8Array(data));
    },
    close() {},
  };

  function makeMockSocket(hostname, port, responseBytes) {
    let closed = false;
    const written = [];
    writtenByTarget.push({ hostname, port, written });
    return {
      opened: Promise.resolve(),
      writable: new WritableStream({
        write(chunk) {
          written.push(new Uint8Array(chunk));
        },
      }),
      readable: new ReadableStream({
        start(controller) {
          setTimeout(() => {
            if (responseBytes) controller.enqueue(responseBytes);
            controller.close();
          }, 5);
        },
      }),
      close() {
        closed = true;
      },
      get isClosed() {
        return closed;
      },
    };
  }

  const bridge = await createResilientTcpBridge({
    connectFn: ({ hostname, port }) => {
      attempts.push(`${hostname}:${port}`);
      if (hostname === 'cf-blocked.example') {
        // Opens successfully, then closes with 0 bytes (simulates Cloudflare IP drop)
        return makeMockSocket(hostname, port, null);
      }
      return makeMockSocket(hostname, port, new TextEncoder().encode('HTTP/1.1 200 OK\r\n\r\n'));
    },
    server: mockServer,
    targetHost: 'cf-blocked.example',
    targetPort: 80,
    initialPayload: new TextEncoder().encode('GET / HTTP/1.1\r\n\r\n'),
    version: new Uint8Array([0]),
    proxyIP: '203.0.113.99:8080',
    dialTimeoutMs: 1000,
  });

  assert.ok(bridge);
  for (let w = 0; w < 30 && sentToWs.length === 0; w++) {
    await new Promise((r) => setTimeout(r, 10));
  }

  assert.deepEqual(attempts, ['cf-blocked.example:80', '203.0.113.99:8080']);
  assert.equal(writtenByTarget.length, 2);
  assert.equal(new TextDecoder().decode(writtenByTarget[1].written[0]), 'GET / HTTP/1.1\r\n\r\n');
  assert.ok(sentToWs.length >= 1);
  // First 2 bytes are VLESS response header [0, 0], followed by HTTP response
  assert.equal(sentToWs[0][0], 0);
  assert.equal(sentToWs[0][1], 0);
  assert.match(new TextDecoder().decode(sentToWs[0].slice(2)), /^HTTP\/1\.1 200 OK/);
});

test('buildDialPlan prioritizes regional landing IP and supports strictRegion isolation', () => {
  const flexible = buildDialPlan({
    targetHost: 'ifconfig.me',
    targetPort: 443,
    regionUpstreamProxy: 'socks5://user:pass@198.51.100.50:1080',
    regionProxyIP: '203.0.113.44:443',
    proxyIP: '198.51.100.99:443',
    strictRegion: false,
  });
  assert.deepEqual(
    flexible.map((c) => [c.kind, c.scope || 'global', c.host || c.proxy?.host]),
    [
      ['upstream', 'region', '198.51.100.50'],
      ['proxyip', 'region', '203.0.113.44'],
      ['direct', 'global', 'ifconfig.me'],
      ['proxyip', 'global', '198.51.100.99'],
    ],
  );

  const strict = buildDialPlan({
    targetHost: 'ifconfig.me',
    targetPort: 443,
    regionUpstreamProxy: 'socks5://user:pass@198.51.100.50:1080',
    proxyIP: '198.51.100.99:443',
    strictRegion: true,
  });
  assert.deepEqual(
    strict.map((c) => [c.kind, c.scope]),
    [['upstream', 'region']],
  );
});

test('handleUdpDns emits VLESS 2-byte response header only on the first DNS response of a UDP stream', async () => {
  const sent = [];
  const mockServer = {
    readyState: 1,
    send(buf) {
      sent.push(new Uint8Array(buf));
    },
  };

  function makeUdpChunk(dnsPayload) {
    const out = new Uint8Array(2 + dnsPayload.length);
    out[0] = (dnsPayload.length >> 8) & 0xff;
    out[1] = dnsPayload.length & 0xff;
    out.set(dnsPayload, 2);
    return out;
  }

  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: true,
    async arrayBuffer() {
      return Uint8Array.from([0x12, 0x34, 0x81, 0x80]).buffer;
    },
  });

  try {
    const firstHeaderSent = await handleUdpDns(
      mockServer,
      makeUdpChunk(Uint8Array.from([0x12, 0x34, 0x01, 0x00])),
      new Uint8Array([0]),
      ['https://1.1.1.1/dns-query'],
      false,
    );
    assert.equal(firstHeaderSent, true);
    assert.equal(sent.length, 1);
    // First packet: [0, 0] + [0, 4] + 4-byte answer = 8 bytes
    assert.deepEqual([...sent[0].slice(0, 4)], [0, 0, 0, 4]);

    const secondHeaderSent = await handleUdpDns(
      mockServer,
      makeUdpChunk(Uint8Array.from([0x56, 0x78, 0x01, 0x00])),
      new Uint8Array([0]),
      ['https://1.1.1.1/dns-query'],
      firstHeaderSent,
    );
    assert.equal(secondHeaderSent, true);
    assert.equal(sent.length, 2);
    // Subsequent packet: [0, 4] + 4-byte answer = 6 bytes (no [0, 0] VLESS header repeated)
    assert.deepEqual([...sent[1].slice(0, 2)], [0, 4]);
    assert.equal(sent[1].length, 6);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('createResilientTcpBridge serializes concurrent writes without WritableStream lock errors', async () => {
  const writtenChunks = [];
  const mockServer = { readyState: 1, send() {}, close() {} };
  const mockSocket = {
    opened: Promise.resolve(),
    writable: new WritableStream({
      async write(chunk) {
        await new Promise((r) => setTimeout(r, 5));
        writtenChunks.push(new TextDecoder().decode(chunk));
      },
    }),
    readable: new ReadableStream({
      start(controller) {
        setTimeout(() => controller.close(), 50);
      },
    }),
    close() {},
  };

  const bridge = await createResilientTcpBridge({
    connectFn: () => mockSocket,
    server: mockServer,
    targetHost: 'www.gstatic.com',
    targetPort: 80,
    initialPayload: new TextEncoder().encode('A-'),
    version: new Uint8Array([0]),
    dialTimeoutMs: 1000,
  });

  assert.ok(bridge);
  await Promise.all([
    bridge.write(new TextEncoder().encode('B-')),
    bridge.write(new TextEncoder().encode('C-')),
    bridge.write(new TextEncoder().encode('D')),
  ]);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(writtenChunks.join(''), 'A-B-C-D');
});

test('probeTrueConnection tests both gstatic/Cloudflare 2-stage health and candidate testProxyIP', async () => {
  function makeHttpSocket(statusLine) {
    return {
      opened: Promise.resolve(),
      writable: new WritableStream({ write() {} }),
      readable: new ReadableStream({
        start(controller) {
          if (statusLine) {
            controller.enqueue(new TextEncoder().encode(`${statusLine}\r\nContent-Length: 0\r\n\r\n`));
          }
          controller.close();
        },
      }),
      close() {},
    };
  }

  const connectFn = ({ hostname }) => {
    // Simulate CF Workers blocking direct CF CDN IPs while www.gstatic.com and ProxyIP succeed
    if (hostname === 'cp.cloudflare.com') {
      return makeHttpSocket(null);
    }
    if (hostname === 'www.gstatic.com' || hostname === '203.0.113.88') {
      return makeHttpSocket('HTTP/1.1 204 No Content');
    }
    throw new Error('Connection refused');
  };

  const withoutProxy = await probeTrueConnection({ connectFn });
  assert.equal(withoutProxy.ok, true);
  assert.equal(withoutProxy.directGstatic.ok, true);
  assert.equal(withoutProxy.directGstatic.statusCode, 204);
  assert.equal(withoutProxy.cfCdnCheck.ok, false);

  const testValidProxy = await probeTrueConnection({ connectFn, testProxyIP: '203.0.113.88:443' });
  assert.equal(testValidProxy.ok, true);
  assert.equal(testValidProxy.via, 'proxyip');
  assert.equal(testValidProxy.statusCode, 204);

  const testBadProxy = await probeTrueConnection({ connectFn, testProxyIP: '198.51.100.77:443' });
  assert.equal(testBadProxy.ok, false);

  const testInvalidFormat = await probeTrueConnection({
    connectFn: () => makeHttpSocket('HTTP/1.1 204 No Content'),
    testProxyIP: 'not valid',
  });
  assert.equal(testInvalidFormat.ok, false);

  const testUnreachableWhenDirectOpen = await probeTrueConnection({
    connectFn: ({ hostname }) => {
      if (hostname === '198.51.100.77') throw new Error('Connection refused');
      return makeHttpSocket('HTTP/1.1 204 No Content');
    },
    testProxyIP: '198.51.100.77:443',
  });
  assert.equal(testUnreachableWhenDirectOpen.ok, false);
});

test('sha224Hex matches NIST FIPS 180-4 test vectors', () => {
  assert.equal(sha224Hex(''), 'd14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f');
  assert.equal(sha224Hex('abc'), '23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7');
});

test('processTrojanHeader and detectAndProcessProxyHeader parse Trojan TCP/UDP and handle split headers', () => {
  const hash = sha224Hex('secret-trojan-pass');
  const host = 'www.gstatic.com';
  const req = 'GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\n\r\n';
  const enc = new TextEncoder();
  const hostBytes = enc.encode(host);
  const reqBytes = enc.encode(req);
  const hashBytes = enc.encode(hash);

  const pkt = new Uint8Array(hashBytes.length + 2 + 1 + 1 + 1 + hostBytes.length + 2 + 2 + reqBytes.length);
  let i = 0;
  pkt.set(hashBytes, i); i += hashBytes.length;
  pkt[i++] = 0x0d; pkt[i++] = 0x0a;
  pkt[i++] = 1; // TCP
  pkt[i++] = 3; // Domain
  pkt[i++] = hostBytes.length;
  pkt.set(hostBytes, i); i += hostBytes.length;
  pkt[i++] = 0x00; pkt[i++] = 80;
  pkt[i++] = 0x0d; pkt[i++] = 0x0a;
  pkt.set(reqBytes, i);

  // Truncated frame returns needMore: true cleanly instead of hard error
  const truncated = detectAndProcessProxyHeader(pkt.subarray(0, 30), {
    expectedUUID: UUID,
    expectedTrojanHashes: [hash],
  });
  assert.equal(truncated.hasError, true);
  assert.equal(truncated.needMore, true);

  // Full Trojan frame succeeds
  const parsed = detectAndProcessProxyHeader(pkt, {
    expectedUUID: UUID,
    expectedTrojanHashes: [hash],
  });
  assert.equal(parsed.hasError, false);
  assert.equal(parsed.protocol, 'trojan');
  assert.equal(parsed.isUDP, false);
  assert.equal(parsed.remoteAddress, host);
  assert.equal(parsed.remotePort, 80);
  assert.equal(new TextDecoder().decode(pkt.subarray(parsed.payloadIndex)), req);

  // Wrong password is rejected cleanly
  const badHash = pkt.slice();
  badHash[0] = badHash[0] === 0x30 ? 0x31 : 0x30;
  const rejected = processTrojanHeader(badHash, [hash]);
  assert.equal(rejected.hasError, true);
  assert.notEqual(rejected.needMore, true);
});

test('createResilientTcpBridge with sendResponseHeader=false sends raw Trojan downstream bytes', async () => {
  const sentToWs = [];
  const mockServer = {
    readyState: 1,
    send(data) {
      sentToWs.push(new Uint8Array(data));
    },
    close() {},
  };
  const mockSocket = {
    opened: Promise.resolve(),
    writable: new WritableStream({ write() {} }),
    readable: new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
        controller.close();
      },
    }),
    close() {},
  };

  await createResilientTcpBridge({
    connectFn: () => mockSocket,
    server: mockServer,
    targetHost: 'www.gstatic.com',
    targetPort: 80,
    initialPayload: new TextEncoder().encode('GET /generate_204 HTTP/1.1\r\n\r\n'),
    version: new Uint8Array([0]),
    sendResponseHeader: false,
    dialTimeoutMs: 1000,
  });

  await new Promise((r) => setTimeout(r, 30));
  assert.ok(sentToWs.length >= 1);
  // Raw HTTP response starts directly with 'HTTP/1.1 204' (no [0, 0] VLESS prefix)
  assert.match(new TextDecoder().decode(sentToWs[0]), /^HTTP\/1\.1 204 No Content/);
});

test('handleTrojanUdpDns parses Trojan UDP DNS frames and replies in Trojan UDP format', async () => {
  const sent = [];
  const mockServer = {
    readyState: 1,
    send(buf) {
      sent.push(new Uint8Array(buf));
    },
  };
  // Build Trojan UDP packet: ATYP=1 (IPv4 1.1.1.1), PORT=53, LEN=4, CRLF, 4-byte query
  const dnsQuery = Uint8Array.from([0xaa, 0xbb, 0x01, 0x00]);
  const udpPkt = new Uint8Array([
    1, 1, 1, 1, 1, // ATYP 1 + 1.1.1.1
    0x00, 53, // Port 53
    0x00, dnsQuery.length, // Length
    0x0d, 0x0a, // CRLF
    ...dnsQuery,
  ]);

  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: true,
    async arrayBuffer() {
      return Uint8Array.from([0xaa, 0xbb, 0x81, 0x80, 0x00, 0x00]).buffer;
    },
  });

  try {
    await handleTrojanUdpDns(mockServer, udpPkt, ['https://1.1.1.1/dns-query']);
    assert.equal(sent.length, 1);
    // Response: [1, 1,1,1,1, 0,53, 0,6, 13,10, <6-byte answer>]
    assert.deepEqual([...sent[0].slice(0, 11)], [1, 1, 1, 1, 1, 0, 53, 0, 6, 0x0d, 0x0a]);
    assert.equal(sent[0].length, 17);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('md5Bytes and evpBytesToKey match RFC 1321 and OpenSSL EVP_BytesToKey', () => {
  const toHex = (arr) => Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  assert.equal(toHex(md5Bytes(new Uint8Array(0))), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(toHex(md5Bytes(new TextEncoder().encode('abc'))), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(toHex(md5Bytes(new TextEncoder().encode('message digest'))), 'f96b697d7cb7938d525a2f31aaf161d0');

  const key16 = evpBytesToKey('foobar', 16);
  assert.equal(key16.length, 16);
  assert.equal(toHex(key16), '3858f62230ac3c915f300c664312c63f');
  assert.equal(evpBytesToKey('foobar', 32).length, 32);
});

test('probeShadowsocksHeader, detectProxyProtocol, and ShadowsocksAeadCodec roundtrip aes-128-gcm TCP frames', async () => {
  const password = 'ss-unit-test-password';
  const ssSpecs = buildShadowsocksKeySpecs([password]);
  const masterKey = evpBytesToKey(password, 16);

  // Build client AEAD packet: [16-byte salt][enc len (18)][enc (ATYP=3 Domain + port 80 + HTTP payload)]
  const clientSalt = crypto.getRandomValues(new Uint8Array(16));
  const ikm = await crypto.subtle.importKey('raw', masterKey, 'HKDF', false, ['deriveKey']);
  const txKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-1', salt: clientSalt, info: new TextEncoder().encode('ss-subkey') },
    ikm,
    { name: 'AES-GCM', length: 128 },
    false,
    ['encrypt'],
  );

  const hostBytes = new TextEncoder().encode('www.gstatic.com');
  const httpReq = new TextEncoder().encode('GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\n\r\n');
  const firstPlain = new Uint8Array(1 + 1 + hostBytes.length + 2 + httpReq.length);
  let k = 0;
  firstPlain[k++] = 3;
  firstPlain[k++] = hostBytes.length;
  firstPlain.set(hostBytes, k);
  k += hostBytes.length;
  firstPlain[k++] = 0x00;
  firstPlain[k++] = 80;
  firstPlain.set(httpReq, k);

  const nonce0 = new Uint8Array(12);
  const nonce1 = new Uint8Array(12);
  nonce1[0] = 1;
  const lenBytes = new Uint8Array([(firstPlain.length >> 8) & 0xff, firstPlain.length & 0xff]);
  const encLen = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce0 }, txKey, lenBytes));
  const encPayload = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce1 }, txKey, firstPlain));

  const packet = new Uint8Array(clientSalt.length + encLen.length + encPayload.length);
  packet.set(clientSalt, 0);
  packet.set(encLen, clientSalt.length);
  packet.set(encPayload, clientSalt.length + encLen.length);

  // Wrong password rejects
  const wrongRes = await probeShadowsocksHeader(packet, buildShadowsocksKeySpecs(['wrong-password']));
  assert.equal(wrongRes.hasError, true);

  // Correct password auto-detects via detectProxyProtocol
  const parsed = await detectProxyProtocol(packet, {
    expectedUUID: UUID,
    expectedTrojanHashes: [sha224Hex('other-pass')],
    ssSpecs,
  });
  assert.equal(parsed.hasError, false);
  assert.equal(parsed.protocol, 'shadowsocks');
  assert.equal(parsed.method, 'aes-128-gcm');
  assert.equal(parsed.remoteAddress, 'www.gstatic.com');
  assert.equal(parsed.remotePort, 80);
  assert.equal(new TextDecoder().decode(parsed.initialPayload), 'GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\n\r\n');

  // Encrypt downstream server response and decrypt it back like a real Shadowsocks client
  const serverReplyPlain = new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n');
  const wireReply = await parsed.ssCodec.encryptChunk(serverReplyPlain);
  const serverSalt = wireReply.subarray(0, 16);
  const rxKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-1', salt: serverSalt, info: new TextEncoder().encode('ss-subkey') },
    ikm,
    { name: 'AES-GCM', length: 128 },
    false,
    ['decrypt'],
  );
  const decLen = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, rxKey, wireReply.subarray(16, 34)),
  );
  const rLen = ((decLen[0] << 8) | decLen[1]) & 0x3fff;
  const rxNonce1 = new Uint8Array(12);
  rxNonce1[0] = 1;
  const decBody = new Uint8Array(
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rxNonce1 }, rxKey, wireReply.subarray(34, 34 + rLen + 16)),
  );
  assert.equal(new TextDecoder().decode(decBody), 'HTTP/1.1 204 No Content\r\n\r\n');
});

import {
  probeHttpTarget,
  probeTlsProxyTarget,
  createVlessUdpRelay,
  createTrojanUdpRelay,
} from '../src/vless-core.js';

test('buildDialPlan appends port 80 fallback when targetPort=80 and proxyIP specifies :443', () => {
  const plan = buildDialPlan({
    targetHost: 'cp.cloudflare.com',
    targetPort: 80,
    proxyIP: '203.0.113.10:443',
  });
  assert.deepEqual(
    plan.map((c) => [c.kind, c.host, c.port]),
    [
      ['direct', 'cp.cloudflare.com', 80],
      ['proxyip', '203.0.113.10', 443],
      ['proxyip', '203.0.113.10', 80],
    ],
  );
});

test('decodeEarlyData accepts Trojan and Shadowsocks AEAD payloads and chunked 0x00 SS salt waits for full block', async () => {
  const trojanHash = sha224Hex('trojan-pass');
  const fakeTrojan = new Uint8Array(64);
  fakeTrojan.set(new TextEncoder().encode(trojanHash), 0);
  fakeTrojan[56] = 0x0d;
  fakeTrojan[57] = 0x0a;
  assert.ok(decodeEarlyData(Buffer.from(fakeTrojan).toString('base64url')) instanceof Uint8Array);

  const fakeSs = crypto.getRandomValues(new Uint8Array(64));
  fakeSs[0] = 0x99;
  assert.ok(decodeEarlyData(Buffer.from(fakeSs).toString('base64url')) instanceof Uint8Array);

  // Split Shadowsocks header whose random salt starts with 0x00 (< 57 bytes) must request more bytes
  const partialZeroSalt = new Uint8Array(40);
  partialZeroSalt[0] = 0x00;
  partialZeroSalt[1] = 0xaa;
  const ssSpecs = buildShadowsocksKeySpecs(['ss-unit-test-password']);
  const detected = await detectProxyProtocol(partialZeroSalt, { expectedUUID: UUID, ssSpecs });
  assert.equal(detected.hasError, true);
  assert.equal(detected.needMore, true);
});

test('createResilientTcpBridge fails over when direct socket accepts TCP but stalls with 0 incoming bytes', async () => {
  const attempts = [];
  const sentToWs = [];
  const mockServer = {
    readyState: 1,
    send(data) {
      sentToWs.push(new Uint8Array(data));
    },
    close() {},
  };

  const bridge = await createResilientTcpBridge({
    connectFn: ({ hostname, port }) => {
      attempts.push(`${hostname}:${port}`);
      if (hostname === 'stalled.example') {
        return {
          opened: Promise.resolve(),
          writable: new WritableStream({ write() {} }),
          readable: new ReadableStream({
            start() {
              // Stays open forever without sending a single byte
            },
          }),
          close() {},
        };
      }
      return {
        opened: Promise.resolve(),
        writable: new WritableStream({ write() {} }),
        readable: new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
            controller.close();
          },
        }),
        close() {},
      };
    },
    server: mockServer,
    targetHost: 'stalled.example',
    targetPort: 443,
    initialPayload: new TextEncoder().encode('CLIENT_HELLO'),
    version: new Uint8Array([0]),
    proxyIP: '203.0.113.55:443',
    dialTimeoutMs: 500,
    firstByteTimeoutMs: 40,
  });

  assert.ok(bridge);
  await new Promise((r) => setTimeout(r, 120));
  assert.deepEqual(attempts, ['stalled.example:443', '203.0.113.55:443']);
  assert.ok(sentToWs.length >= 1);
  assert.match(new TextDecoder().decode(sentToWs[0].slice(2)), /204 No Content/);
});

test('probeHttpTarget rejects HTTP 404/500 false positives and probeTlsProxyTarget verifies TLS 443 ProxyIPs', async () => {
  const http404 = await probeHttpTarget({
    connectFn: () => ({
      opened: Promise.resolve(),
      writable: new WritableStream({ write() {} }),
      readable: new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('HTTP/1.1 404 Not Found\r\n\r\n'));
          controller.close();
        },
      }),
      close() {},
    }),
    targetHost: 'cp.cloudflare.com',
    proxyIP: '203.0.113.10:80',
    allowDirect: false,
  });
  assert.equal(http404.ok, false);

  // TLS-only ProxyIP: port 80 closes empty, port 443 returns TLS ServerHello (0x16...0x02) + Cloudflare cert
  const serverHello = new Uint8Array(1300);
  serverHello[0] = 0x16;
  serverHello[1] = 0x03;
  serverHello[2] = 0x03;
  serverHello[5] = 0x02;
  serverHello.set(new TextEncoder().encode('cp.cloudflare.com Cloudflare Inc ECC CA-3'), 60);

  const tlsRes = await probeTrueConnection({
    connectFn: ({ hostname, port }) => {
      if (hostname === 'www.gstatic.com') {
        return {
          opened: Promise.resolve(),
          writable: new WritableStream({ write() {} }),
          readable: new ReadableStream({
            start(c) {
              c.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
              c.close();
            },
          }),
          close() {},
        };
      }
      if (port === 80) {
        return {
          opened: Promise.resolve(),
          writable: new WritableStream({ write() {} }),
          readable: new ReadableStream({ start(c) { c.close(); } }),
          close() {},
        };
      }
      return {
        opened: Promise.resolve(),
        writable: new WritableStream({ write() {} }),
        readable: new ReadableStream({
          start(c) {
            c.enqueue(serverHello);
            c.close();
          },
        }),
        close() {},
      };
    },
    testProxyIP: 'tls-only.proxyip.example:443',
  });
  assert.equal(tlsRes.ok, true);
  assert.equal(tlsRes.tlsVerified, true);

  const tlsBad = await probeTlsProxyTarget({
    connectFn: () => ({
      opened: Promise.resolve(),
      writable: new WritableStream({ write() {} }),
      readable: new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode('HTTP/1.1 400 Bad Request\r\n\r\n'));
          c.close();
        },
      }),
      close() {},
    }),
    proxyIP: 'bad-tls.example:443',
  });
  assert.equal(tlsBad.ok, false);
});

test('createVlessUdpRelay and createTrojanUdpRelay exchange non-53 UDP datagrams cleanly', async () => {
  const wsSent = [];
  const mockServer = {
    readyState: 1,
    send(buf) {
      wsSent.push(new Uint8Array(buf));
    },
    close() {},
  };

  let onUpstreamWrite;
  let ctrl;
  const mockUdpSocket = {
    opened: Promise.resolve(),
    writable: new WritableStream({
      write(chunk) {
        if (onUpstreamWrite) onUpstreamWrite(new Uint8Array(chunk));
        // Echo WireGuard-like packet back with byte[0]=4 (WG response type)
        const reply = new Uint8Array(chunk.length);
        reply.set(chunk);
        reply[0] = 4;
        ctrl.enqueue(reply);
      },
    }),
    readable: new ReadableStream({
      start(controller) {
        ctrl = controller;
      },
    }),
    close() {},
  };

  const receivedByUdp = [];
  onUpstreamWrite = (b) => receivedByUdp.push(b);

  const vlessUdp = createVlessUdpRelay({
    udpConnectFn: () => mockUdpSocket,
    server: mockServer,
    remoteAddress: '162.159.192.1',
    remotePort: 2408,
  });
  const wgInit = Uint8Array.from([1, 0, 0, 0, 0xaa, 0xbb]);
  const vlessFrame = new Uint8Array([0, wgInit.length, ...wgInit]);
  await vlessUdp.write(vlessFrame);
  await new Promise((r) => setTimeout(r, 30));
  vlessUdp.close();

  assert.deepEqual([...receivedByUdp[0]], [...wgInit]);
  assert.equal(wsSent.length, 1);
  // First VLESS UDP response starts with [0, 0] + [0, 6] + echoed 6 bytes starting with 4
  assert.deepEqual([...wsSent[0].slice(0, 5)], [0, 0, 0, 6, 4]);

  // Trojan UDP relay test
  const trojanWsSent = [];
  const trojanServer = {
    readyState: 1,
    send(b) {
      trojanWsSent.push(new Uint8Array(b));
    },
    close() {},
  };
  let tCtrl;
  const trojanUdpSocket = {
    opened: Promise.resolve(),
    writable: new WritableStream({
      write(chunk) {
        const reply = new Uint8Array(chunk.length);
        reply.set(chunk);
        reply[0] = 2;
        tCtrl.enqueue(reply);
      },
    }),
    readable: new ReadableStream({
      start(c) {
        tCtrl = c;
      },
    }),
    close() {},
  };
  const trojanUdp = createTrojanUdpRelay({
    udpConnectFn: () => trojanUdpSocket,
    server: trojanServer,
    remoteAddress: '162.159.192.1',
    remotePort: 2408,
  });
  const trojanFrame = new Uint8Array([
    1, 162, 159, 192, 1, // ATYP=1 IPv4
    0x09, 0x68, // Port 2408
    0x00, 0x04, // Len 4
    0x0d, 0x0a, // CRLF
    0x01, 0x11, 0x22, 0x33,
  ]);
  await trojanUdp.write(trojanFrame);
  await new Promise((r) => setTimeout(r, 30));
  trojanUdp.close();

  assert.equal(trojanWsSent.length, 1);
  assert.deepEqual([...trojanWsSent[0].slice(0, 12)], [1, 162, 159, 192, 1, 0x09, 0x68, 0, 4, 0x0d, 0x0a, 2]);
});

test('split Shadowsocks frame whose salt starts with ASCII hex waits for full block instead of failing Trojan check', async () => {
  const ssSpecs = buildShadowsocksKeySpecs(['ss-unit-test-password']);
  const partialHexSalt = new Uint8Array(40);
  partialHexSalt[0] = 0x61; // 'a' — valid ASCII hex char
  partialHexSalt[1] = 0xff;
  const detected = await detectProxyProtocol(partialHexSalt, {
    expectedUUID: UUID,
    expectedTrojanHashes: [sha224Hex('trojan-pass')],
    ssSpecs,
  });
  assert.equal(detected.hasError, true);
  assert.equal(detected.needMore, true);
});

test('isCloudflareIp and preferProxyOverCfIp prioritize ProxyIP before direct on Cloudflare targets', () => {
  assert.equal(isCloudflareIp('104.16.132.229'), true);
  assert.equal(isCloudflareIp('172.67.180.33'), true);
  assert.equal(isCloudflareIp('8.8.8.8'), false);

  const plan = buildDialPlan({
    targetHost: '104.16.132.229',
    targetPort: 443,
    proxyIP: '203.0.113.50:443',
    preferProxyOverCfIp: true,
  });
  assert.deepEqual(
    plan.map((c) => [c.kind, c.host, c.port]),
    [
      ['proxyip', '203.0.113.50', 443],
      ['direct', '104.16.132.229', 443],
    ],
  );
});

test('vlessOverWSHandler omits large Sec-WebSocket-Protocol early-data echo on 101 while preserving valid short subprotocols', async () => {
  function makePair() {
    const handlers = {};
    const pairSide = {
      accept() {},
      addEventListener(evt, fn) {
        handlers[evt] = fn;
      },
      send() {},
      close() {},
      emit(evt, data) {
        if (handlers[evt]) handlers[evt](data);
      },
    };
    return [pairSide, pairSide];
  }

  const runtime = createProxyRuntime(() => ({
    opened: Promise.resolve(),
    writable: new WritableStream({ write() {} }),
    readable: new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('HTTP/1.1 200 OK\r\n\r\n')); c.close(); } }),
    close() {},
  }));

  const pkt = buildVlessPacket(UUID, 'www.gstatic.com', 80, 'GET / HTTP/1.1\r\nHost: www.gstatic.com\r\n\r\n');
  const earlyDataB64 = Buffer.from(pkt).toString('base64url');

  const earlyRes = await runtime.vlessOverWSHandler(
    new Request('https://pages.example.com/region=JP/strict=1?ed=2560', {
      headers: {
        Upgrade: 'websocket',
        'sec-websocket-protocol': earlyDataB64,
      },
    }),
    UUID,
    {
      createWebSocketPair: makePair,
      onServerReady({ server }) {
        setTimeout(() => server.emit('close', {}), 20);
      },
    },
  );
  assert.equal(earlyRes.status, 101);
  assert.equal(earlyRes.headers.get('Sec-WebSocket-Protocol'), null);

  const subprotoRes = await runtime.vlessOverWSHandler(
    new Request('https://pages.example.com/?ed=2560', {
      headers: {
        Upgrade: 'websocket',
        'sec-websocket-protocol': 'vless',
      },
    }),
    UUID,
    {
      createWebSocketPair: makePair,
      onServerReady({ server }) {
        setTimeout(() => server.emit('close', {}), 20);
      },
    },
  );
  assert.equal(subprotoRes.status, 101);
  assert.equal(subprotoRes.headers.get('Sec-WebSocket-Protocol'), 'vless');
});

test('ShadowsocksAeadCodec decrypts chunks split across length tag and body, and aes-256-gcm waits for full first block', async () => {
  const password = 'ss-split-chunk-password';
  const ssSpecs = buildShadowsocksKeySpecs([password]);

  // 64 bytes is smaller than aes-256-gcm minimum (32+18+7+16=73), so probe must request more if 128-gcm doesn't match
  const partialFor256 = crypto.getRandomValues(new Uint8Array(64));
  const partialRes = await probeShadowsocksHeader(partialFor256, ssSpecs);
  assert.equal(partialRes.hasError, true);
  assert.equal(partialRes.needMore, true);

  // Build valid aes-128-gcm stream with 2 chunks, then split chunk #2 across length(18B) + payload boundaries
  const masterKey = evpBytesToKey(password, 16);
  const clientSalt = crypto.getRandomValues(new Uint8Array(16));
  const ikm = await crypto.subtle.importKey('raw', masterKey, 'HKDF', false, ['deriveKey']);
  const txKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-1', salt: clientSalt, info: new TextEncoder().encode('ss-subkey') },
    ikm,
    { name: 'AES-GCM', length: 128 },
    false,
    ['encrypt'],
  );

  let nonceVal = 0;
  async function sealChunk(plain) {
    const iv0 = new Uint8Array(12);
    iv0[0] = nonceVal++;
    const encLen = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv0 }, txKey, new Uint8Array([(plain.length >> 8) & 0xff, plain.length & 0xff])),
    );
    const iv1 = new Uint8Array(12);
    iv1[0] = nonceVal++;
    const encBody = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv1 }, txKey, plain));
    const out = new Uint8Array(encLen.length + encBody.length);
    out.set(encLen, 0);
    out.set(encBody, encLen.length);
    return out;
  }

  const hostBytes = new TextEncoder().encode('www.gstatic.com');
  const firstPlain = new Uint8Array(1 + 1 + hostBytes.length + 2);
  firstPlain[0] = 3;
  firstPlain[1] = hostBytes.length;
  firstPlain.set(hostBytes, 2);
  firstPlain[2 + hostBytes.length] = 0;
  firstPlain[3 + hostBytes.length] = 80;

  const c1 = await sealChunk(firstPlain);
  const pkt1 = new Uint8Array(16 + c1.length);
  pkt1.set(clientSalt, 0);
  pkt1.set(c1, 16);

  const parsed = await probeShadowsocksHeader(pkt1, ssSpecs);
  assert.equal(parsed.hasError, false);
  assert.equal(parsed.initialPayload.length, 0);

  const c2 = await sealChunk(new TextEncoder().encode('GET /generate_204 HTTP/1.1\r\n\r\n'));
  // Feed 18-byte encrypted length + half of encrypted body first
  const decPart1 = await parsed.ssCodec.decryptChunk(c2.subarray(0, 22));
  assert.equal(decPart1.length, 0);
  // Feed remaining bytes -> must decrypt cleanly without re-reading length prefix
  const decPart2 = await parsed.ssCodec.decryptChunk(c2.subarray(22));
  assert.equal(new TextDecoder().decode(decPart2), 'GET /generate_204 HTTP/1.1\r\n\r\n');
});

test('createResilientTcpBridge cleanly forwards delayed client write after header-only initial frame', async () => {
  const sentToWs = [];
  let ctrl;
  const receivedByUpstream = [];
  const bridge = await createResilientTcpBridge({
    connectFn: () => ({
      opened: Promise.resolve(),
      writable: new WritableStream({
        write(chunk) {
          receivedByUpstream.push(new Uint8Array(chunk));
          ctrl.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
          ctrl.close();
        },
      }),
      readable: new ReadableStream({
        start(c) {
          ctrl = c;
        },
      }),
      close() {},
    }),
    server: {
      readyState: 1,
      send(b) {
        sentToWs.push(new Uint8Array(b));
      },
      close() {},
    },
    targetHost: 'www.gstatic.com',
    targetPort: 80,
    initialPayload: new Uint8Array(0),
    version: new Uint8Array([0]),
    proxyIP: '203.0.113.10:443',
    firstByteTimeoutMs: 2200,
  });

  await new Promise((r) => setTimeout(r, 25));
  await bridge.write(new TextEncoder().encode('GET /generate_204 HTTP/1.1\r\n\r\n'));
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(receivedByUpstream.length, 1);
  assert.match(new TextDecoder().decode(sentToWs[0].slice(2)), /204 No Content/);
});

test('buildDialPlan filters avoided country ProxyIPs and regional ProxyIPs', () => {
  const plan = buildDialPlan({
    targetHost: 'example.com',
    targetPort: 443,
    regionCode: 'HK',
    regionProxyIP: 'proxyip.hk.cmliussss.net',
    proxyIP: 'proxyip.hk.cmliussss.net,proxyip.jp.cmliussss.net,203.0.113.20',
    avoidRegions: ['HK', 'CN'],
  });
  const hosts = plan.map((c) => c.host);
  assert.ok(!hosts.includes('proxyip.hk.cmliussss.net'));
  assert.ok(hosts.includes('proxyip.jp.cmliussss.net'));
  assert.ok(hosts.includes('203.0.113.20'));
});

test('vlessOverWSHandler supports clean CDN WebSocket paths without ?ed=2560 and honors /avoid=CC selection', async () => {
  const dialedHosts = [];
  function makePair() {
    const handlers = {};
    const side = {
      accept() {},
      addEventListener(evt, fn) {
        handlers[evt] = fn;
      },
      send() {},
      close() {},
      emit(evt, data) {
        if (handlers[evt]) handlers[evt](data);
      },
    };
    return [side, side];
  }

  const runtime = createProxyRuntime(({ hostname }) => {
    dialedHosts.push(hostname);
    return {
      opened: Promise.resolve(),
      writable: new WritableStream({ write() {} }),
      readable: new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
          c.close();
        },
      }),
      close() {},
    };
  });

  const pkt = buildVlessPacket(UUID, 'www.gstatic.com', 80, 'GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\n\r\n');
  const res = await runtime.vlessOverWSHandler(
    new Request('https://tx-cdn.example.com/avoid=CN,HK', {
      headers: { Upgrade: 'websocket' },
    }),
    UUID,
    {
      regionExits: {
        HK: '198.51.100.10:443',
        JP: '203.0.113.77:443',
      },
      proxyIP: 'proxyip.hk.cmliussss.net',
      createWebSocketPair: makePair,
      onServerReady({ server }) {
        server.emit('message', { data: pkt.buffer });
        setTimeout(() => server.emit('close', {}), 25);
      },
    },
  );
  assert.equal(res.status, 101);
  assert.equal(res.headers.get('Sec-WebSocket-Protocol'), null);
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(dialedHosts.includes('203.0.113.77'));
  assert.ok(!dialedHosts.includes('198.51.100.10'));
  assert.ok(!dialedHosts.includes('proxyip.hk.cmliussss.net'));
});

test('Cloudflare Pages true-connection detects CF IPv6/known hosts and fast DoH CF domains to skip stalled direct', async () => {
  assert.equal(isCloudflareIp('2606:4700:4700::1111'), true);
  assert.equal(isCloudflareIp('[2400:cb00:2048:1::6814:155]'), true);
  assert.equal(isKnownCloudflareTargetHost('cp.cloudflare.com'), true);
  assert.equal(isKnownCloudflareTargetHost('api.chatgpt.com'), true);
  assert.equal(isKnownCloudflareTargetHost('www.gstatic.com'), false);

  const cfHostPlan = buildDialPlan({
    targetHost: 'chatgpt.com',
    targetPort: 443,
    proxyIP: '203.0.113.44:443',
    preferProxyOverCfIp: true,
  });
  assert.deepEqual(
    cfHostPlan.map((c) => [c.kind, c.host]),
    [
      ['proxyip', '203.0.113.44'],
      ['direct', 'chatgpt.com'],
    ],
  );

  // Fast DoH pre-check skips direct when a non-static domain resolves to Cloudflare Anycast IP
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const str = String(url);
    if (str.includes('name=cf-resolved.example.net')) {
      return new Response(
        JSON.stringify({ Answer: [{ type: 1, data: '104.26.10.228' }] }),
        { status: 200, headers: { 'content-type': 'application/dns-json' } },
      );
    }
    throw new Error(`Unexpected fetch in test: ${str}`);
  };

  try {
    const attempts = [];
    const sentToWs = [];
    const bridge = await createResilientTcpBridge({
      connectFn: ({ hostname, port }) => {
        attempts.push(`${hostname}:${port}`);
        return {
          opened: Promise.resolve(),
          writable: new WritableStream({ write() {} }),
          readable: new ReadableStream({
            start(c) {
              c.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
              c.close();
            },
          }),
          close() {},
        };
      },
      server: {
        readyState: 1,
        send(b) {
          sentToWs.push(new Uint8Array(b));
        },
        close() {},
      },
      targetHost: 'cf-resolved.example.net',
      targetPort: 443,
      initialPayload: new TextEncoder().encode('GET /generate_204 HTTP/1.1\r\n\r\n'),
      version: new Uint8Array([0]),
      proxyIP: '203.0.113.88:443',
      preferProxyOverCfIp: true,
      dohUrls: ['https://1.1.1.1/dns-query'],
    });
    assert.ok(bridge);
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(attempts, ['203.0.113.88:443']);
    assert.match(new TextDecoder().decode(sentToWs[0].slice(2)), /204 No Content/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('createResilientTcpBridge isolates per-socket write chains, tightens delayed-write stall timeout, and prioritizes healthy ProxyIPs', async () => {
  const attemptsConn1 = [];
  const sentToWs = [];
  let socket1Closed = false;

  const bridge = await createResilientTcpBridge({
    connectFn: ({ hostname, port }) => {
      attemptsConn1.push(`${hostname}:${port}`);
      if (hostname === 'dead-proxy.invalid' || hostname === 'stalled-origin.example') {
        return {
          opened: Promise.resolve(),
          writable: new WritableStream({
            write() {
              // Hang write indefinitely on dead socket #1 to verify per-socket write chain isolation
              return new Promise(() => {});
            },
          }),
          readable: new ReadableStream({ start() {} }),
          close() {
            socket1Closed = true;
          },
        };
      }
      let ctrl;
      return {
        opened: Promise.resolve(),
        writable: new WritableStream({
          write(chunk) {
            const text = new TextDecoder().decode(chunk);
            if (text.includes('CLIENT_HELLO')) {
              ctrl.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
              ctrl.close();
            }
          },
        }),
        readable: new ReadableStream({
          start(c) {
            ctrl = c;
          },
        }),
        close() {},
      };
    },
    server: {
      readyState: 1,
      send(b) {
        sentToWs.push(new Uint8Array(b));
      },
      close() {},
    },
    targetHost: 'stalled-origin.example',
    targetPort: 443,
    initialPayload: new Uint8Array(0),
    version: new Uint8Array([0]),
    proxyIP: 'dead-proxy.invalid:443,203.0.113.201:443',
    landingFirst: true,
    dialTimeoutMs: 70,
    firstByteTimeoutMs: 45,
    dohUrls: [],
  });

  assert.ok(bridge);
  // Send ClientHello shortly after empty header frame; must tighten stall timer and fail over past hung write on socket #1
  await new Promise((r) => setTimeout(r, 15));
  await bridge.write(new TextEncoder().encode('CLIENT_HELLO'));
  await new Promise((r) => setTimeout(r, 140));

  assert.equal(socket1Closed, true);
  assert.deepEqual(attemptsConn1, ['dead-proxy.invalid:443', '203.0.113.201:443']);
  assert.ok(sentToWs.length >= 1);
  assert.match(new TextDecoder().decode(sentToWs[0].slice(2)), /204 No Content/);

  // Subsequent connection should automatically prioritize healthy 203.0.113.201 ahead of failed dead-proxy.invalid
  const attemptsConn2 = [];
  await createResilientTcpBridge({
    connectFn: ({ hostname, port }) => {
      attemptsConn2.push(`${hostname}:${port}`);
      return {
        opened: Promise.resolve(),
        writable: new WritableStream({ write() {} }),
        readable: new ReadableStream({
          start(c) {
            c.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
            c.close();
          },
        }),
        close() {},
      };
    },
    server: { readyState: 1, send() {}, close() {} },
    targetHost: 'stalled-origin.example',
    targetPort: 443,
    initialPayload: new TextEncoder().encode('CLIENT_HELLO'),
    version: new Uint8Array([0]),
    proxyIP: 'dead-proxy.invalid:443,203.0.113.201:443',
    landingFirst: true,
    dohUrls: [],
  });
  await new Promise((r) => setTimeout(r, 25));
  assert.deepEqual(attemptsConn2, ['203.0.113.201:443']);
});

test('Cloudflare app handler registers ctx.waitUntil promises for Pages WebSocket failover loops', async () => {
  const waitUntilPromises = [];
  const wsSent = [];
  function makePair() {
    const handlers = {};
    const side = {
      readyState: 1,
      accept() {},
      addEventListener(evt, fn) {
        handlers[evt] = fn;
      },
      send(buf) {
        wsSent.push(new Uint8Array(buf));
      },
      close() {},
      emit(evt, data) {
        if (handlers[evt]) handlers[evt](data);
      },
    };
    return [side, side];
  }

  const dialedHosts = [];
  const { handleFetch } = createApp({
    platform: 'cloudflare',
    connect: ({ hostname }) => {
      dialedHosts.push(hostname);
      return {
        opened: Promise.resolve(),
        writable: new WritableStream({ write() {} }),
        readable: new ReadableStream({
          start(c) {
            c.enqueue(new TextEncoder().encode('HTTP/1.1 204 No Content\r\n\r\n'));
            c.close();
          },
        }),
        close() {},
      };
    },
  });

  const pkt = buildVlessPacket(UUID, 'cp.cloudflare.com', 80, 'GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n');
  const res = await handleFetch(
    new Request('https://demo.pages.dev/?ed=2560', {
      headers: {
        Upgrade: 'websocket',
        'sec-websocket-protocol': Buffer.from(pkt).toString('base64url'),
      },
    }),
    {
      UUID,
      PASSWORD: 'Strong-Pages-Password-2026!',
      PROXYIP: '203.0.113.66:443',
    },
    {
      waitUntil: (p) => waitUntilPromises.push(p),
      createWebSocketPair: makePair,
      onServerReady({ server }) {
        setTimeout(() => server.emit('close', {}), 40);
      },
    },
  );

  assert.equal(res.status, 101);
  assert.ok(waitUntilPromises.length >= 1);
  await Promise.allSettled(waitUntilPromises);
  assert.equal(dialedHosts[0], '203.0.113.66');
  assert.ok(wsSent.length >= 1);
});

