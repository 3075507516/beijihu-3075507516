import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseProxyList,
  parseUpstreamProxy,
  maskUpstreamProxy,
  ipv4ToNat64,
  decodeEarlyData,
  processVlessHeader,
  buildDialPlan,
  createResilientTcpBridge,
  handleUdpDns,
  probeTrueConnection,
} from '../src/vless-core.js';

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
  await new Promise((r) => setTimeout(r, 40));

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


