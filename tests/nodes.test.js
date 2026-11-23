import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildNodes,
  buildSubscription,
  buildSingboxOutbounds,
  buildSingboxLocalProxyConfig,
  buildClashMetaProxies,
  parsePreferred,
} from '../src/nodes.js';
import { resolvePassword } from '../src/auth.js';

const UUID = 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10';

function decodeSubscription(encoded) {
  return Buffer.from(encoded, 'base64').toString('utf8');
}

test('default endpoint is the actual deployment host, not a random public IP', () => {
  const result = buildNodes({ uuid: UUID, host: 'my-worker.example.workers.dev' });
  assert.equal(result.items.length, 1);
  assert.equal(result.items[0].type, 'vless');
  assert.equal(result.items[0].address, 'my-worker.example.workers.dev');
  assert.equal(result.items[0].port, 443);
  assert.match(result.items[0].link, /sni=my-worker\.example\.workers\.dev/);
});

test('only protocols implemented by the Worker are advertised', () => {
  const nodes = buildNodes({ uuid: UUID, host: 'panel.example.com' });
  assert.deepEqual(nodes.items.map((node) => node.type), ['vless']);
  for (const key of ['vmess', 'trojan', 'shadowsocks', 'socks', 'http', 'wireguard', 'hysteria2', 'tuic']) {
    assert.equal(nodes[key].length, 0, `${key} must not be advertised as a working endpoint`);
  }
});

test('custom preferred endpoints are parsed and emitted with the deployment SNI', () => {
  const result = buildNodes({
    uuid: UUID,
    host: 'panel.example.com',
    preferred: '203.0.113.10#operator-test, edge.example.net#alternate',
    count: 2,
  });
  assert.equal(result.items.length, 2);
  assert.equal(result.items[0].address, '203.0.113.10');
  assert.equal(result.items[1].address, 'edge.example.net');
  assert.match(result.items[0].link, /sni=panel\.example\.com/);
});

test('empty preferred list falls back safely and count is bounded', () => {
  assert.deepEqual(parsePreferred(' ,\n '), []);
  const result = buildNodes({ uuid: UUID, host: 'panel.example.com', count: 99 });
  assert.equal(result.items.length, 1);
});

test('all subscription contains only VLESS and rejects no credential leakage into other formats', () => {
  const content = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'all'));
  assert.match(content, /^vless:\/\//);
  assert.doesNotMatch(content, /^(vmess|trojan|ss|socks|hysteria2|tuic):/m);
  assert.equal(decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'vmess')), '');
});

test('sing-box and Mihomo exports contain only a real VLESS endpoint', () => {
  const cfg = { uuid: UUID, host: 'panel.example.com' };
  const singbox = JSON.parse(buildSingboxOutbounds(cfg));
  assert.deepEqual(singbox.map((outbound) => outbound.type), ['vless']);
  assert.match(buildClashMetaProxies(cfg), /type: vless/);
  assert.doesNotMatch(buildClashMetaProxies(cfg), /type: (vmess|trojan|hysteria2)/);
});

test('HTTP and SOCKS listeners are generated as local sing-box inbounds over VLESS', () => {
  const config = JSON.parse(buildSingboxLocalProxyConfig({ uuid: UUID, host: 'panel.example.com' }));
  assert.deepEqual(
    config.inbounds.map((inbound) => [inbound.type, inbound.listen, inbound.listen_port]),
    [
      ['http', '127.0.0.1', 2080],
      ['socks', '127.0.0.1', 1080],
    ],
  );
  assert.equal(config.outbounds[0].type, 'vless');
  assert.equal(config.route.final, config.outbounds[0].tag);
  assert.match(config.outbounds[0].transport.path, /^\//);
});

test('no built-in weak panel password is used', async () => {
  assert.equal(await resolvePassword({}), '');
  assert.equal(await resolvePassword({ PASSWORD: 'test-password' }), 'test-password');
});
