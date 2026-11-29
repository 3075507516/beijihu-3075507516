import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_PREFERRED,
  buildNodes,
  buildShadowsocksNodes,
  buildSubscription,
  buildSingboxOutbounds,
  buildSingboxClientConfig,
  buildKaringClientConfig,
  buildNekoboxClientConfig,
  buildV2rayngClientConfig,
  buildSingboxShadowsocksOutbounds,
  buildClashMetaProxies,
  buildClashShadowsocksProxies,
  buildXrayVisionTemplate,
  buildRegionWsPath,
  vlessLink,
  shadowsocksLink,
  parsePreferred,
} from '../src/nodes.js';
import { OFFICIAL_CF_PREFERRED_POOLS, detectClientNetwork } from '../src/regions.js';
import { resolvePassword } from '../src/auth.js';
import { createApp, detectRouteConflicts, resolveEffectiveTlsContext } from '../src/app.js';

const UUID = 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10';

function decodeSubscription(encoded) {
  return Buffer.from(encoded, 'base64').toString('utf8');
}

test('default subscription uses 10 preferred Cloudflare IPs across VLESS and Shadowsocks nodes with Trojan generation removed', () => {
  assert.equal(DEFAULT_PREFERRED.length, 10);
  const result = buildNodes({ uuid: UUID, host: 'my-worker.example.workers.dev' });
  assert.equal(result.items.length, 12);
  assert.equal(result.trojan.length, 0);
  assert.equal(result.shadowsocks.length, 12);

  const uniqueAddresses = new Set(result.items.map((n) => n.address));
  assert.equal(uniqueAddresses.size, 10);

  for (const item of result.items) {
    assert.equal(item.port, 443);
    assert.match(item.link, /security=tls/);
    assert.match(item.link, /encryption=none/);
    assert.match(item.link, /insecure=0/);
    assert.match(item.link, /allowInsecure=0/);
    assert.match(item.link, /type=ws/);
    assert.match(item.link, /host=my-worker\.example\.workers\.dev/);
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

test('only working protocols (VLESS + Shadowsocks WS+TLS) are advertised and Trojan/SOCKS are removed', () => {
  const nodes = buildNodes({ uuid: UUID, host: 'panel.example.com' });
  assert.ok(nodes.vless.length >= 10);
  assert.ok(nodes.shadowsocks.length >= 10);
  assert.ok(nodes.vless.every((node) => node.type === 'vless'));
  assert.ok(nodes.shadowsocks.every((node) => node.type === 'ss'));
  for (const key of ['vmess', 'trojan', 'socks', 'http', 'wireguard', 'hysteria2', 'tuic']) {
    assert.equal(nodes[key].length, 0, `${key} must not be advertised as a working endpoint`);
  }
});

test('vlessLink matches verified parameter structure and supports clean /vless path + ECH', () => {
  const cleanLink = vlessLink({
    uuid: 'a227f38d-11ec-40bd-86ec-de025ac4bd96',
    address: 'JavaScript.com',
    port: 443,
    host: 'sd.luobikangfuwuqi.cc.cd',
    wsPath: '/vless',
    name: 'Railway-Singbox',
    enableEch: true,
  });
  const parsed = new URL(cleanLink);
  assert.equal(parsed.protocol, 'vless:');
  assert.equal(parsed.username, 'a227f38d-11ec-40bd-86ec-de025ac4bd96');
  assert.equal(parsed.hostname.toLowerCase(), 'javascript.com');
  assert.equal(parsed.port, '443');
  assert.equal(parsed.searchParams.get('path'), '/vless');
  assert.equal(parsed.searchParams.get('security'), 'tls');
  assert.equal(parsed.searchParams.get('encryption'), 'none');
  assert.equal(parsed.searchParams.get('insecure'), '0');
  assert.equal(parsed.searchParams.get('host'), 'sd.luobikangfuwuqi.cc.cd');
  assert.equal(parsed.searchParams.get('type'), 'ws');
  assert.equal(parsed.searchParams.get('allowInsecure'), '0');
  assert.equal(parsed.searchParams.get('sni'), 'sd.luobikangfuwuqi.cc.cd');
  assert.match(parsed.searchParams.get('ech') || '', /^cloudflare-ech\.com\+/);

  const builtClean = buildNodes({
    uuid: UUID,
    host: 'sd.example.com',
    wsPath: '/vless',
    disableEarlyData: true,
    enableEch: true,
    count: 10,
  });
  assert.equal(builtClean.vless[0].wsPath, '/vless/region=US');
  assert.doesNotMatch(builtClean.vless[0].link, /ed%3D2560/);
  assert.match(builtClean.vless[0].link, /ech=/);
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

test('subscriptions support all (VLESS+SS), vless, ss, and return empty for removed trojan/socks/vmess', () => {
  const allContent = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'all'));
  const lines = allContent.trim().split('\n');
  assert.equal(lines.length, 24);
  assert.ok(lines.some((l) => l.startsWith('vless://')));
  assert.ok(lines.some((l) => l.startsWith('ss://')));
  assert.doesNotMatch(allContent, /^(trojan|vmess|socks|socks5|hysteria2|tuic):/m);

  const vlessOnly = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'vless')).trim().split('\n');
  assert.ok(vlessOnly.length >= 10 && vlessOnly.every((l) => l.startsWith('vless://')));

  const ssOnly = decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'ss')).trim().split('\n');
  assert.ok(ssOnly.length >= 10 && ssOnly.every((l) => l.startsWith('ss://')));

  assert.equal(decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'trojan')), '');
  assert.equal(decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'socks')), '');
  assert.equal(decodeSubscription(buildSubscription({ uuid: UUID, host: 'panel.example.com' }, 'vmess')), '');
});

test('sing-box, Karing, NekoBox, v2rayNG, and Mihomo exports generate separated non-mixed client configs without Trojan', () => {
  const cfg = { uuid: UUID, host: 'panel.example.com', ssPassword: 'ss-custom-password', enableEch: true };
  const singboxOutbounds = JSON.parse(buildSingboxOutbounds(cfg));
  assert.ok(singboxOutbounds.filter((o) => o.type === 'vless').length >= 10);
  assert.equal(singboxOutbounds.filter((o) => o.type === 'trojan').length, 0);
  assert.equal(singboxOutbounds.find((o) => o.type === 'vless').tls.ech.enabled, true);

  const singboxClient = JSON.parse(buildSingboxClientConfig(cfg));
  assert.equal(singboxClient.dns.servers[0].server, '8.8.8.8');
  assert.equal(singboxClient.route.default_domain_resolver, 'direct-dns');

  const karingClient = JSON.parse(buildKaringClientConfig(cfg));
  assert.equal(karingClient.dns.servers[0].server, '8.8.8.8');
  assert.ok(karingClient.inbounds.some((i) => i.type === 'tun') && karingClient.inbounds.some((i) => i.type === 'mixed'));
  assert.equal(karingClient.outbounds[0].tag, '🚀 Karing-北极狐切换');

  const nekoboxClient = JSON.parse(buildNekoboxClientConfig(cfg));
  assert.equal(nekoboxClient.dns.servers[0].address, 'https://8.8.8.8/dns-query');
  assert.ok(nekoboxClient.dns.rules.some((r) => r.outbound === 'any' && r.server === 'local-dns'));
  assert.ok(nekoboxClient.outbounds.some((o) => o.type === 'dns' && o.tag === 'dns-out'));

  const v2rayngClient = JSON.parse(buildV2rayngClientConfig(cfg));
  assert.ok(v2rayngClient.inbounds.some((i) => i.protocol === 'socks' && i.port === 10808));
  assert.ok(v2rayngClient.outbounds.some((o) => o.protocol === 'vless' && o.streamSettings.tlsSettings.echConfigList));
  assert.ok(v2rayngClient.routing && Array.isArray(v2rayngClient.routing.rules));

  const clash = buildClashMetaProxies(cfg);
  assert.match(clash, /type: vless/);
  assert.match(clash, /ech-opts:/);
  assert.match(clash, /type: ss/);
  assert.doesNotMatch(clash, /type: trojan/);

  const vision = JSON.parse(buildXrayVisionTemplate({ uuid: UUID, domain: 'vps.example.com' }));
  assert.equal(vision.outbounds[0].settings.vnext[0].users[0].flow, 'xtls-rprx-vision');
});

test('randomPreferred detects client ISP network and returns official network-matched preferred IPs with no-store header', async () => {
  assert.equal(detectClientNetwork({ url: 'https://edge.example.com/sub/123?isp=ct' }).key, 'CT');
  assert.equal(detectClientNetwork({ url: 'https://edge.example.com/sub/123?isp=cu' }).key, 'CU');
  assert.equal(detectClientNetwork({ url: 'https://edge.example.com/sub/123?isp=cmcc' }).key, 'CMCC');
  assert.equal(detectClientNetwork({ url: 'https://edge.example.com/sub/123', cf: { asn: 4134, asOrganization: 'CHINANET-BACKBONE' } }).key, 'CT');
  assert.equal(detectClientNetwork({ url: 'https://edge.example.com/sub/123', cf: { asn: 4837, asOrganization: 'China Unicom' } }).key, 'CU');

  const app = createApp({ connect: () => { throw new Error('unused'); }, platform: 'cloudflare' });
  const env = {
    UUID,
    PASSWORD: 'TestStrongPassword!99',
    RANDOM_PREFERRED: 'true',
    ENABLE_ECH: 'true',
  };
  const cuSubRes = await app.handleFetch(
    new Request(`https://edge.example.com/sub/${UUID}?type=vless&isp=cu`),
    env,
  );
  assert.equal(cuSubRes.status, 200);
  assert.equal(cuSubRes.headers.get('cache-control'), 'no-store');
  const cuLines = decodeSubscription(await cuSubRes.text()).trim().split('\n');
  assert.equal(cuLines.length, 12);
  const cuPool = new Set([...OFFICIAL_CF_PREFERRED_POOLS.CU.ips, ...OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.ips]);
  for (const line of cuLines) {
    const parsed = new URL(line);
    assert.ok(cuPool.has(parsed.hostname), `expected official CU/GLOBAL IP, got ${parsed.hostname}`);
    assert.ok(parsed.searchParams.get('ech'));
  }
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
  assert.equal(result.items.length, 20);
  const tlsNode = result.items[0];
  assert.equal(tlsNode.port, 443);
  assert.match(tlsNode.link, /fp=chrome/);
  assert.match(tlsNode.link, /fragment=10-20%2C10-20%2Ctlshello/);
  assert.match(tlsNode.link, /sni=custom\.example\.com/);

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

test('Tencent and Aliyun CDN nodes omit ?ed=2560/max_early_data and support cdn=all filtering without Trojan', async () => {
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
  assert.equal(nodes.trojan.length, 0);

  assert.match(cfVless[0].wsPath, /ed=2560/);
  assert.equal(txVless[0].sniHost, 'tx-cdn.example.com');
  assert.equal(txVless[0].address, '119.29.29.29');
  assert.doesNotMatch(txVless[0].wsPath, /ed=2560/);
  assert.doesNotMatch(txVless[0].link, /ed%3D2560/);
  assert.match(txVless[0].link, /sni=tx-cdn\.example\.com/);
  assert.match(txVless[0].link, /alpn=http%2F1\.1/);

  const aliSs = nodes.shadowsocks.find((n) => n.cdn === 'aliyun');
  assert.ok(aliSs);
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
  assert.ok(apiPayload.karingClientConfig && apiPayload.nekoboxClientConfig && apiPayload.v2rayngClientConfig);
});

test('route isolation prevents ADMIN_PATH/WS_PATH sibling prefix collisions and detects route conflicts', async () => {
  const conflicts = detectRouteConflicts({ adminBase: '/sub', wsPath: '/sub/ws', hideSub: false });
  assert.equal(conflicts.ok, false);
  assert.ok(conflicts.warnings.length >= 2);
  assert.equal(detectRouteConflicts({ adminBase: '/panel-9x', wsPath: '/vless', hideSub: true }).ok, true);

  const app = createApp({ connect: () => { throw new Error('unused'); }, platform: 'cloudflare' });
  const env = {
    UUID,
    PASSWORD: 'TestStrongPassword!99',
    ADMIN_PATH: '/admin',
    WS_PATH: '/vless/',
  };

  // Sibling /admin-other MUST NOT match ADMIN_PATH=/admin -> camouflaged (404 Nginx page, no login UI)
  const siblingRes = await app.handleFetch(new Request('https://panel.example.com/admin-other'), env);
  assert.equal(siblingRes.status, 404);
  const siblingHtml = await siblingRes.text();
  assert.match(siblingHtml, /404 Not Found/);
  assert.doesNotMatch(siblingHtml, /面板访问密码/);

  // Exact /admin MUST render login page
  const adminRes = await app.handleFetch(new Request('https://panel.example.com/admin'), env);
  assert.equal(adminRes.status, 200);
  assert.match(await adminRes.text(), /面板访问密码/);

  // WebSocket Upgrade on sibling /vless-bad MUST be camouflaged (not treated as proxy WS)
  const badWs = await app.handleFetch(
    new Request('https://panel.example.com/vless-bad', { headers: { Upgrade: 'websocket' } }),
    env,
  );
  assert.notEqual(badWs.status, 101);
});

test('resolveEffectiveTlsContext detects Cloudflare Flexible SSL and plain HTTP VPS ports cleanly', async () => {
  const flexCtx = resolveEffectiveTlsContext({
    request: new Request('http://vps.example.com/api/nodes', {
      headers: { 'cf-visitor': '{"scheme":"https"}' },
    }),
    url: new URL('http://vps.example.com/api/nodes'),
    runtimeSettings: { tlsMode: 'auto' },
    activePlatform: 'docker',
  });
  assert.equal(flexCtx.detectedProto, 'https');
  assert.equal(flexCtx.directTls, true);
  assert.match(flexCtx.mismatchWarning, /Flexible/);

  const httpVpsCtx = resolveEffectiveTlsContext({
    request: new Request('http://198.51.100.2:80/api/nodes'),
    url: new URL('http://198.51.100.2:80/api/nodes'),
    runtimeSettings: { tlsMode: 'auto', domain: '' },
    activePlatform: 'docker',
  });
  assert.equal(httpVpsCtx.directTls, false);
  assert.equal(httpVpsCtx.directPort, 80);

  const app = createApp({ connect: () => { throw new Error('unused'); }, platform: 'docker' });
  const env = {
    UUID,
    PASSWORD: 'TestStrongPassword!99',
    PREFERRED_IPS: 'direct',
    TLS_MODE: 'none',
    TIMEZONE: 'Asia/Tokyo',
  };
  const form = new FormData();
  form.set('password', env.PASSWORD);
  const loginRes = await app.handleFetch(new Request('http://198.51.100.2:8080/login', { method: 'POST', body: form }), env);
  const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];

  const nodesRes = await app.handleFetch(
    new Request('http://198.51.100.2:8080/api/nodes', { headers: { Cookie: cookie } }),
    env,
  );
  assert.equal(nodesRes.status, 200);
  const payload = await nodesRes.json();
  assert.equal(payload.effectiveTimezone, 'Asia/Tokyo');
  assert.equal(payload.tlsDiagnostics.directTls, false);
  assert.equal(payload.tlsDiagnostics.directPort, 8080);
  assert.equal(payload.vless[0].port, 8080);
  assert.equal(payload.vless[0].tls, false);
  assert.match(payload.vless[0].link, /security=none/);
});

test('non-CF platforms auto-fallback empty PREFERRED_IPS to direct host when unproxied, honor x-forwarded-port, and expose tcpSupported flags', async () => {
  // x-forwarded-port custom HTTPS port
  const customPortCtx = resolveEffectiveTlsContext({
    request: new Request('http://app.cloady.example/api/nodes', {
      headers: { 'x-forwarded-proto': 'https', 'x-forwarded-port': '8443' },
    }),
    url: new URL('http://app.cloady.example/api/nodes'),
    runtimeSettings: { tlsMode: 'auto', domain: '' },
    activePlatform: 'docker',
  });
  assert.equal(customPortCtx.directTls, true);
  assert.equal(customPortCtx.directPort, 8443);

  const app = createApp({ connect: () => { throw new Error('unused'); }, platform: 'docker' });
  const env = { UUID, PASSWORD: 'TestStrongPassword!99' };
  const form = new FormData();
  form.set('password', env.PASSWORD);
  const loginRes = await app.handleFetch(
    new Request('https://my-app.cloady.example/login', { method: 'POST', body: form }),
    env,
  );
  const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];

  // Direct container request (no cf-ray / cf-visitor) -> autoDirectApplied=true -> address=my-app.cloady.example
  const directNodesRes = await app.handleFetch(
    new Request('https://my-app.cloady.example/api/nodes', { headers: { Cookie: cookie } }),
    env,
  );
  assert.equal(directNodesRes.status, 200);
  const directPayload = await directNodesRes.json();
  assert.equal(directPayload.tcpSupported, true);
  assert.equal(directPayload.viaCloudflare, false);
  assert.equal(directPayload.autoDirectApplied, true);
  assert.ok(directPayload.vless.every((n) => n.address === 'my-app.cloady.example' && n.port === 443 && n.tls === true));

  // Request proxied behind Cloudflare (cf-ray present) -> keeps CF DEFAULT_PREFERRED
  const cfProxiedRes = await app.handleFetch(
    new Request('https://my-app.cloady.example/api/nodes', {
      headers: { Cookie: cookie, 'cf-ray': '8a1b2c3d4e5f6789-SJC' },
    }),
    env,
  );
  assert.equal(cfProxiedRes.status, 200);
  const cfPayload = await cfProxiedRes.json();
  assert.equal(cfPayload.viaCloudflare, true);
  assert.equal(cfPayload.autoDirectApplied, false);
  const allowedCf = new Set(DEFAULT_PREFERRED.map((d) => d.addr));
  assert.ok(cfPayload.vless.some((n) => allowedCf.has(n.address)));

  // Vercel platform reports tcpSupported=false
  const vercelApp = createApp({ connect: () => { throw new Error('unused'); }, platform: 'vercel' });
  const vLogin = await vercelApp.handleFetch(
    new Request('https://my-app.vercel.app/login', { method: 'POST', body: form }),
    env,
  );
  const vCookie = (vLogin.headers.get('set-cookie') || '').split(';')[0];
  const vNodesRes = await vercelApp.handleFetch(
    new Request('https://my-app.vercel.app/api/nodes', { headers: { Cookie: vCookie } }),
    env,
  );
  const vPayload = await vNodesRes.json();
  assert.equal(vPayload.tcpSupported, false);
});

