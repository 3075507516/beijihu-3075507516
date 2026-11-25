import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_PREFERRED,
  buildNodes,
  buildShadowsocksNodes,
  buildSubscription,
  buildSingboxOutbounds,
  buildSingboxClientConfig,
  buildSingboxShadowsocksOutbounds,
  buildClashMetaProxies,
  buildClashShadowsocksProxies,
  buildXrayVisionTemplate,
  buildRegionWsPath,
  shadowsocksLink,
  parsePreferred,
} from '../src/nodes.js';
import { resolvePassword } from '../src/auth.js';

const UUID = 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10';

function decodeSubscription(encoded) {
  return Buffer.from(encoded, 'base64').toString('utf8');
}

test('default subscription uses 10 preferred Cloudflare IPs across >= 10 multi-region VLESS, Trojan, and Shadowsocks nodes', () => {
  assert.equal(DEFAULT_PREFERRED.length, 10);
  const result = buildNodes({ uuid: UUID, host: 'my-worker.example.workers.dev' });
  assert.ok(result.items.length >= 10, `expected >= 10 VLESS nodes, got ${result.items.length}`);
  assert.equal(result.items.length, 12);
  assert.equal(result.trojan.length, 12);
  assert.equal(result.shadowsocks.length, 12);

  const uniqueAddresses = new Set(result.items.map((n) => n.address));
  assert.equal(uniqueAddresses.size, 10);

  for (const item of [...result.items, ...result.trojan]) {
    assert.equal(item.port, 443);
    assert.match(item.link, /sni=my-worker\.example\.workers\.dev/);
    assert.match(item.link, /alpn=http%2F1\.1/);
  }
  for (const ssItem of result.shadowsocks) {
    assert.equal(ssItem.port, 443);
    assert.match(ssItem.link, /^ss:\/\//);
    assert.match(ssItem.link, /v2ray-plugin/);
    assert.match(ssItem.link, /host%3Dmy-worker\.example\.workers\.dev/);
  }
  const codes = result.items.map((n) => n.region);
  for (const required of ['US', 'JP', 'SG', 'HK', 'GB', 'EG']) {
    assert.ok(codes.includes(required), `missing required region ${required}`);
  }
});

test('only working protocols (VLESS + Trojan + Shadowsocks WS+TLS) are advertised and SOCKS is removed', () => {
  const nodes = buildNodes({ uuid: UUID, host: 'panel.example.com' });
  assert.ok(nodes.vless.length >= 10);
  assert.ok(nodes.trojan.length >= 10);
  assert.ok(nodes.shadowsocks.length >= 10);
  assert.ok(nodes.vless.every((node) => node.type === 'vless'));
  assert.ok(nodes.trojan.every((node) => node.type === 'trojan'));
  assert.ok(nodes.shadowsocks.every((node) => node.type === 'ss'));
  for (const key of ['vmess', 'socks', 'http', 'wireguard', 'hysteria2', 'tuic']) {
    assert.equal(nodes[key].length, 0, `${key} must not be advertised as a working endpoint`);
  }
});

test('preferred=direct routes directly through deployment host and custom preferred endpoints keep region secrets server-side', () => {
  const directRes = buildNodes({ uuid: UUID, host: 'vps.example.com', preferred: 'direct', count: 12 });
  assert.ok(directRes.items.every((n) => n.address === 'vps.example.com'));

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

test('empty preferred list falls back to 10 default preferred IPs and count is bounded between 1 and 50', () => {
  assert.deepEqual(parsePreferred(' ,\n '), []);
  assert.deepEqual(parsePreferred('direct'), []);
  const result = buildNodes({ uuid: UUID, host: 'panel.example.com', count: 99 });
  assert.equal(result.items.length, 50);
  const allowed = new Set(DEFAULT_PREFERRED.map((d) => d.addr));
  assert.ok(result.items.every((n) => allowed.has(n.address)));
});

test('subscriptions support all (VLESS+Trojan+SS), vless, trojan, ss, and return empty for removed/unsupported formats', () => {
  const allContent = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'all'));
  const lines = allContent.trim().split('\n');
  assert.ok(lines.length >= 30);
  assert.ok(lines.some((l) => l.startsWith('vless://')));
  assert.ok(lines.some((l) => l.startsWith('trojan://')));
  assert.ok(lines.some((l) => l.startsWith('ss://')));
  assert.doesNotMatch(allContent, /^(vmess|socks|socks5|hysteria2|tuic):/m);

  const vlessOnly = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'vless')).trim().split('\n');
  assert.ok(vlessOnly.length >= 10 && vlessOnly.every((l) => l.startsWith('vless://')));

  const trojanOnly = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'trojan')).trim().split('\n');
  assert.ok(trojanOnly.length >= 10 && trojanOnly.every((l) => l.startsWith('trojan://')));

  const ssOnly = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'ss')).trim().split('\n');
  assert.ok(ssOnly.length >= 10 && ssOnly.every((l) => l.startsWith('ss://')));

  assert.equal(decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'socks')), '');
  assert.equal(decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'vmess')), '');
});

test('sing-box and Mihomo exports contain VLESS + Trojan + Shadowsocks WS endpoints and XTLS-Vision VPS template works', () => {
  const cfg = { uuid: UUID, host: 'panel.example.com', ssPassword: 'ss-custom-password' };
  const singbox = JSON.parse(buildSingboxOutbounds(cfg));
  assert.ok(singbox.filter((o) => o.type === 'vless').length >= 10);
  assert.ok(singbox.filter((o) => o.type === 'trojan').length >= 10);
  const ssOutbounds = singbox.filter((o) => o.type === 'shadowsocks');
  assert.ok(ssOutbounds.length >= 10);
  assert.equal(ssOutbounds[0].method, 'aes-128-gcm');
  assert.equal(ssOutbounds[0].password, 'ss-custom-password');
  assert.equal(ssOutbounds[0].plugin, 'v2ray-plugin');

  const clash = buildClashMetaProxies(cfg);
  assert.match(clash, /type: vless/);
  assert.match(clash, /type: trojan/);
  assert.match(clash, /type: ss/);
  assert.match(clash, /plugin: v2ray-plugin/);
  assert.match(clash, /proxy-groups:/);
  assert.doesNotMatch(clash, /type: (vmess|socks|hysteria2)/);

  const vision = JSON.parse(buildXrayVisionTemplate({ uuid: UUID, domain: 'vps.example.com' }));
  assert.equal(vision.outbounds[0].settings.vnext[0].users[0].flow, 'xtls-rprx-vision');
});

test('sing-box complete client config includes local HTTP/SOCKS listeners, remote DoH, and VLESS+Trojan+SS outbounds', () => {
  const config = JSON.parse(
    buildSingboxClientConfig({
      uuid: UUID,
      host: 'panel.example.com',
      ssPassword: 'ss-password-99',
    }),
  );
  assert.deepEqual(
    config.inbounds.map((inbound) => [inbound.type, inbound.listen, inbound.listen_port]),
    [
      ['http', '127.0.0.1', 2080],
      ['socks', '127.0.0.1', 1080],
    ],
  );
  assert.equal(config.dns.servers[0].tag, 'remote-doh');
  assert.equal(config.dns.servers[0].type, 'https');
  assert.equal(config.dns.servers[0].server, '1.1.1.1');
  assert.equal(config.dns.servers[1].tag, 'direct-dns');
  assert.equal(config.dns.servers[1].type, 'local');
  assert.equal(config.route.default_domain_resolver, 'direct-dns');
  assert.ok(config.route.rules.some((r) => r.protocol === 'dns' && r.action === 'hijack-dns'));
  assert.ok(!config.outbounds.some((o) => o.type === 'dns'));
  assert.equal(config.outbounds[0].type, 'selector');
  assert.equal(config.outbounds[1].type, 'urltest');
  assert.ok(config.outbounds.filter((o) => o.type === 'vless').length >= 10);
  assert.ok(config.outbounds.filter((o) => o.type === 'trojan').length >= 10);
  assert.ok(config.outbounds.filter((o) => o.type === 'shadowsocks').length >= 10);
  assert.equal(config.route.final, config.outbounds[0].tag);
});

test('Shadowsocks helpers emit SIP002 v2ray-plugin URIs, sing-box JSON, and Clash YAML with mux=0 cleanly', () => {
  const link = shadowsocksLink({
    method: 'aes-128-gcm',
    password: 'pw',
    address: '104.16.132.229',
    port: 443,
    host: 'panel.example.com',
    name: 'test-ss',
    wsPath: '/?ed=2560&region=JP',
  });
  assert.match(link, /^ss:\/\/[A-Za-z0-9_-]+@104\.16\.132\.229:443\/\?plugin=v2ray-plugin/);
  assert.match(decodeURIComponent(link), /mux=0/);

  const cfg = { uuid: UUID, host: 'panel.example.com', ssPassword: 'pw' };
  assert.equal(buildShadowsocksNodes(cfg).length, 12);
  const sb = JSON.parse(buildSingboxShadowsocksOutbounds(cfg));
  assert.equal(sb.length, 12);
  assert.equal(sb[0].type, 'shadowsocks');
  assert.equal(sb[0].password, 'pw');
  assert.match(sb[0].plugin_opts, /mux=0/);

  const clash = buildClashShadowsocksProxies(cfg);
  assert.match(clash, /type: ss/);
  assert.match(clash, /cipher: aes-128-gcm/);
  assert.match(clash, /mux: false/);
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

test('buildRegionWsPath places region and strict path segments before ?ed=2560 for Pages/Xray compatibility', () => {
  assert.equal(buildRegionWsPath('/?ed=2560', 'EG', false), '/region=EG?ed=2560');
  assert.equal(buildRegionWsPath('/?ed=2560', 'JP', true), '/region=JP/strict=1?ed=2560');
  assert.equal(buildRegionWsPath('/custom/ws', 'US', true), '/custom/ws/region=US/strict=1?ed=2560');
  assert.equal(buildRegionWsPath('/?ed=2560', '', false), '/?ed=2560');
  assert.equal(buildRegionWsPath('/?ed=2560', 'JP', false, { omitEarlyData: true }), '/region=JP');
  assert.equal(
    buildRegionWsPath('/?ed=2560', '', false, { avoidRegions: ['CN', 'HK'] }),
    '/avoid=CN%2CHK?ed=2560',
  );
});

import { createApp } from '../src/app.js';

test('Tencent and Aliyun CDN nodes omit ?ed=2560/max_early_data and support cdn=all filtering', async () => {
  const cfg = {
    uuid: UUID,
    host: 'cf.example.com',
    cdn: 'all',
    tencentDomain: 'tx-cdn.example.com',
    tencentPreferredIPs: '119.29.29.29#腾讯云上海',
    aliyunDomain: 'ali-cdn.example.com',
    aliyunPreferredIPs: '47.96.1.1#阿里云杭州',
    count: 12,
  };

  const nodes = buildNodes(cfg);
  const cfVless = nodes.vless.filter((n) => n.cdn === 'cloudflare');
  const txVless = nodes.vless.filter((n) => n.cdn === 'tencent');
  const aliVless = nodes.vless.filter((n) => n.cdn === 'aliyun');
  assert.equal(cfVless.length, 12);
  assert.equal(txVless.length, 6);
  assert.equal(aliVless.length, 6);

  assert.match(cfVless[0].wsPath, /ed=2560/);
  assert.equal(txVless[0].sniHost, 'tx-cdn.example.com');
  assert.equal(txVless[0].address, '119.29.29.29');
  assert.doesNotMatch(txVless[0].wsPath, /ed=2560/);
  assert.doesNotMatch(txVless[0].link, /ed%3D2560/);
  assert.match(txVless[0].link, /sni=tx-cdn\.example\.com/);
  assert.match(txVless[0].link, /alpn=http%2F1\.1/);

  assert.equal(aliVless[0].sniHost, 'ali-cdn.example.com');
  assert.equal(aliVless[0].address, '47.96.1.1');
  assert.doesNotMatch(aliVless[0].wsPath, /ed=2560/);
  assert.match(aliVless[0].link, /sni=ali-cdn\.example\.com/);

  const txTrojan = nodes.trojan.find((n) => n.cdn === 'tencent');
  const aliSs = nodes.shadowsocks.find((n) => n.cdn === 'aliyun');
  assert.ok(txTrojan && aliSs);
  assert.doesNotMatch(txTrojan.link, /ed%3D2560/);
  assert.doesNotMatch(decodeURIComponent(aliSs.link), /ed=2560/);
  assert.match(decodeURIComponent(aliSs.link), /host=ali-cdn\.example\.com/);

  const singbox = JSON.parse(buildSingboxOutbounds(cfg));
  const sbTxVless = singbox.find((o) => o.type === 'vless' && o.tag.includes('腾讯云'));
  const sbCfVless = singbox.find((o) => o.type === 'vless' && !o.tag.includes('腾讯云') && !o.tag.includes('阿里云'));
  assert.ok(sbTxVless && sbCfVless);
  assert.equal(sbTxVless.transport.max_early_data, undefined);
  assert.equal(sbTxVless.transport.early_data_header_name, undefined);
  assert.equal(sbTxVless.tls.server_name, 'tx-cdn.example.com');
  assert.equal(sbCfVless.transport.max_early_data, 2560);

  const clash = buildClashMetaProxies(cfg);
  assert.match(clash, /servername: tx-cdn\.example\.com/);
  assert.match(clash, /servername: ali-cdn\.example\.com/);

  // HTTP /sub/<uuid>?cdn=tencent and /api/nodes?cdn=aliyun
  const app = createApp({ connect: () => { throw new Error('unused'); }, platform: 'cloudflare' });
  const env = {
    UUID,
    PASSWORD: 'TestStrongPassword!99',
    CDN_MODE: 'all',
    TENCENT_CDN_DOMAIN: 'tx-cdn.example.com',
    ALIYUN_CDN_DOMAIN: 'ali-cdn.example.com',
  };
  const txSubRes = await app.handleFetch(
    new Request(`https://cf.example.com/sub/${UUID}?cdn=tencent&type=vless`),
    env,
  );
  assert.equal(txSubRes.status, 200);
  const txLines = decodeSubscription(await txSubRes.text()).trim().split('\n');
  assert.equal(txLines.length, 12);
  assert.ok(txLines.every((l) => l.includes('sni=tx-cdn.example.com') && !l.includes('ed%3D2560')));

  const form = new FormData();
  form.set('password', env.PASSWORD);
  const loginRes = await app.handleFetch(new Request('https://cf.example.com/login', { method: 'POST', body: form }), env);
  const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];
  const apiNodesRes = await app.handleFetch(
    new Request('https://cf.example.com/api/nodes?cdn=aliyun', { headers: { Cookie: cookie } }),
    env,
  );
  assert.equal(apiNodesRes.status, 200);
  const apiPayload = await apiNodesRes.json();
  assert.equal(apiPayload.cdn, 'aliyun');
  assert.ok(apiPayload.vless.every((n) => n.cdn === 'aliyun' && n.omitEarlyData === true));
});

