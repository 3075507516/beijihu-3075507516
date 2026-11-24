import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildNodes,
  buildSocksNodes,
  buildSubscription,
  buildSingboxOutbounds,
  buildSingboxLocalProxyConfig,
  buildSingboxSocksOutbounds,
  buildClashMetaProxies,
  buildClashSocksProxies,
  socksLink,
  telegramSocksLink,
  parsePreferred,
} from '../src/nodes.js';
import { resolvePassword } from '../src/auth.js';

const UUID = 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10';

function decodeSubscription(encoded) {
  return Buffer.from(encoded, 'base64').toString('utf8');
}

test('default subscription generates at least 10 multi-region VLESS nodes on the real deployment host', () => {
  const result = buildNodes({ uuid: UUID, host: 'my-worker.example.workers.dev' });
  assert.ok(result.items.length >= 10, `expected >= 10 nodes, got ${result.items.length}`);
  assert.equal(result.items.length, 12);
  for (const item of result.items) {
    assert.equal(item.type, 'vless');
    assert.equal(item.address, 'my-worker.example.workers.dev');
    assert.equal(item.port, 443);
    assert.match(item.link, /sni=my-worker\.example\.workers\.dev/);
  }
  const codes = result.items.map((n) => n.region);
  for (const required of ['US', 'JP', 'SG', 'HK', 'GB', 'EG']) {
    assert.ok(codes.includes(required), `missing required region ${required}`);
  }
});

test('only working protocols (VLESS + real SOCKS5 bridge/remote) are advertised', () => {
  const nodes = buildNodes({ uuid: UUID, host: 'panel.example.com' });
  assert.ok(nodes.items.length >= 10);
  assert.ok(nodes.items.every((node) => node.type === 'vless'));
  assert.ok(nodes.socks.length >= 13);
  assert.ok(nodes.socks.every((node) => node.type === 'socks'));
  for (const key of ['vmess', 'trojan', 'shadowsocks', 'http', 'wireguard', 'hysteria2', 'tuic']) {
    assert.equal(nodes[key].length, 0, `${key} must not be advertised as a working endpoint`);
  }
});

test('custom preferred endpoints are parsed, emitted with deployment SNI, and keep region secrets server-side', () => {
  const result = buildNodes({
    uuid: UUID,
    host: 'panel.example.com',
    preferred: '203.0.113.10#operator-test, edge.example.net#alternate',
    regionExits: { EG: 'socks5://alice:supersecret@198.51.100.77:1080' },
    strictRegion: true,
    count: 12,
  });
  assert.equal(result.items.length, 12);
  assert.equal(result.items[0].address, '203.0.113.10');
  assert.equal(result.items[1].address, 'edge.example.net');
  assert.match(result.items[0].link, /sni=panel\.example\.com/);
  const egyptNode = result.items.find((n) => n.region === 'EG');
  assert.ok(egyptNode);
  assert.equal(egyptNode.landingConfigured, true);
  assert.match(egyptNode.wsPath, /region=EG/);
  assert.match(egyptNode.wsPath, /strict=1/);
  assert.doesNotMatch(egyptNode.link, /supersecret|198\.51\.100\.77/);
});

test('empty preferred list falls back safely and count is bounded between 1 and 50', () => {
  assert.deepEqual(parsePreferred(' ,\n '), []);
  const result = buildNodes({ uuid: UUID, host: 'panel.example.com', count: 99 });
  assert.equal(result.items.length, 50);
  assert.ok(result.items.every((n) => n.address === 'panel.example.com'));
});

test('all subscription contains >=10 VLESS links and rejects unsupported formats', () => {
  const content = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'all'));
  const lines = content.trim().split('\n');
  assert.ok(lines.length >= 10);
  assert.ok(lines.every((l) => l.startsWith('vless://')));
  assert.doesNotMatch(content, /^(vmess|trojan|ss|socks|hysteria2|tuic):/m);
  assert.equal(decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'vmess')), '');
});

test('sing-box and Mihomo exports contain >=10 real VLESS endpoints and proxy groups', () => {
  const cfg = { uuid: UUID, host: 'panel.example.com' };
  const singbox = JSON.parse(buildSingboxOutbounds(cfg));
  assert.ok(singbox.length >= 10);
  assert.ok(singbox.every((outbound) => outbound.type === 'vless'));
  const clash = buildClashMetaProxies(cfg);
  assert.match(clash, /type: vless/);
  assert.match(clash, /proxy-groups:/);
  assert.doesNotMatch(clash, /type: (vmess|trojan|hysteria2)/);
});

test('HTTP and multi-region SOCKS5 listeners are generated in sing-box with remote DoH anti-DNS-leak', () => {
  const config = JSON.parse(
    buildSingboxLocalProxyConfig({
      uuid: UUID,
      host: 'panel.example.com',
      socksUser: 'alice',
      socksPass: 'secret99',
    }),
  );
  assert.deepEqual(
    config.inbounds.map((inbound) => [inbound.type, inbound.listen, inbound.listen_port]).slice(0, 3),
    [
      ['http', '127.0.0.1', 2080],
      ['socks', '127.0.0.1', 1080],
      ['socks', '127.0.0.1', 1081],
    ],
  );
  assert.equal(config.inbounds.length, 14);
  assert.deepEqual(config.inbounds[1].users, [{ username: 'alice', password: 'secret99' }]);
  assert.ok(config.route.rules.some((r) => r.inbound?.[0] === 'local-socks5-US' && r.outbound.includes('美国')));
  assert.ok(config.route.rules.some((r) => r.inbound?.[0] === 'local-socks5-EG' && r.outbound.includes('埃及')));
  assert.equal(config.dns.servers[0].tag, 'remote-doh');
  assert.equal(config.outbounds[0].type, 'selector');
  assert.equal(config.outbounds[1].type, 'urltest');
  const vlessOutbounds = config.outbounds.filter((o) => o.type === 'vless');
  assert.ok(vlessOutbounds.length >= 10);
  assert.equal(config.route.final, config.outbounds[0].tag);
  assert.match(vlessOutbounds[0].transport.path, /^\//);
});

test('SOCKS5 node generator builds bridge, Telegram, Clash, sing-box, subscription, and remote exit nodes', () => {
  assert.equal(socksLink({ address: '127.0.0.1', port: 1080, name: 'auto' }), 'socks5://127.0.0.1:1080#auto');
  assert.equal(socksLink({ address: '2001:db8::1', port: 1080, username: 'u', password: 'p' }), 'socks5://u:p@[2001:db8::1]:1080');
  assert.equal(telegramSocksLink({ address: '127.0.0.1', port: 1081, username: 'u', password: 'p' }), 'tg://socks?server=127.0.0.1&port=1081&user=u&pass=p');

  const cfg = {
    uuid: UUID,
    host: 'panel.example.com',
    socksHost: '192.168.1.5',
    socksPort: 20800,
    socksUser: 'fox',
    socksPass: 'pass123',
    regionExits: { EG: 'socks5://eguser:egpass@198.51.100.88:1080' },
    includeRemoteSocks: true,
  };
  const list = buildSocksNodes(cfg);
  assert.equal(list.length, 14);
  const autoNode = list.find((n) => n.region === 'AUTO');
  assert.equal(autoNode.port, 20800);
  assert.match(autoNode.link, /^socks5:\/\/fox:pass123@192\.168\.1\.5:20800#/);
  const egRemote = list.find((n) => n.mode === 'remote' && n.region === 'EG');
  assert.ok(egRemote);
  assert.match(egRemote.link, /^socks5:\/\/eguser:egpass@198\.51\.100\.88:1080#/);

  const subText = decodeSubscription(buildSubscription(cfg, 'socks'));
  assert.match(subText, /^socks5:\/\/fox:pass123@192\.168\.1\.5:20800#/m);

  const sb = JSON.parse(buildSingboxSocksOutbounds(cfg));
  assert.equal(sb.length, 14);
  assert.equal(sb[0].type, 'socks');
  assert.equal(sb[0].username, 'fox');

  const clash = buildClashSocksProxies(cfg);
  assert.match(clash, /type: socks/);
  assert.match(clash, /proxy-groups:/);
});

test('no built-in weak panel password is used', async () => {
  assert.equal(await resolvePassword({}), '');
  assert.equal(await resolvePassword({ PASSWORD: 'test-password' }), 'test-password');
});

test('preferred endpoints support custom ports and non-TLS HTTP ports', () => {
  const result = buildNodes({
    uuid: UUID,
    host: 'panel.example.com',
    preferred: '203.0.113.10:8443#tls-alt, 203.0.113.11:80#http-alt',
    count: 2,
  });
  assert.equal(result.items[0].address, '203.0.113.10');
  assert.equal(result.items[0].port, 8443);
  assert.match(result.items[0].link, /@203\.0\.113\.10:8443\?/);
  assert.match(result.items[0].link, /security=tls/);

  assert.equal(result.items[1].address, '203.0.113.11');
  assert.equal(result.items[1].port, 80);
  assert.match(result.items[1].link, /@203\.0\.113\.11:80\?/);
  assert.match(result.items[1].link, /security=none/);

  const singbox = JSON.parse(
    buildSingboxOutbounds({
      uuid: UUID,
      host: 'panel.example.com',
      preferred: '203.0.113.11:80#http-alt',
      count: 1,
    }),
  );
  assert.equal(singbox[0].server_port, 80);
  assert.equal(singbox[0].tls, undefined);
});

test('enableFragment emits tlshello fragment with fp=chrome and includeNoTls appends port 80 fallback nodes', () => {
  const result = buildNodes({
    uuid: UUID,
    host: 'custom.example.com',
    preferred: '203.0.113.10#hk-clean',
    enableFragment: true,
    includeNoTls: true,
    count: 10,
  });
  // First 10 are primary TLS nodes with fragment + fp=chrome
  assert.equal(result.items.length, 20);
  const tlsNode = result.items[0];
  assert.equal(tlsNode.port, 443);
  assert.match(tlsNode.link, /fp=chrome/);
  assert.match(tlsNode.link, /fragment=10-20%2C10-20%2Ctlshello/);
  assert.match(tlsNode.link, /sni=custom\.example\.com/);

  // Appended non-TLS fallback nodes on port 80 preserve host header & address
  const noTlsNode = result.items[10];
  assert.equal(noTlsNode.port, 80);
  assert.equal(noTlsNode.address, '203.0.113.10');
  assert.match(noTlsNode.link, /security=none/);
  assert.match(noTlsNode.link, /host=custom\.example\.com/);
});
