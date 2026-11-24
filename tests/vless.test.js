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

