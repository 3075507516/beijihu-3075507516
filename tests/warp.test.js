import test from 'node:test';
import assert from 'node:assert/strict';
import { generateWarpNode, buildWarpProfileBundle, registerVpsWireGuardPeer } from '../src/warp.js';
import { crc32, buildZipArchive } from '../src/zip.js';
import {
  parseAvoidRegions,
  loadWarpHistory,
  saveWarpHistoryItem,
  deleteWarpHistoryItem,
  clearWarpHistory,
  syncWarpHistory,
} from '../src/regions.js';
import { createApp } from '../src/app.js';

const PEER_KEY = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wMbgyo=';
const CLIENT_ID = Buffer.from([0x12, 0x34, 0x56, 0x78, 0x9a]).toString('base64');

function registrationResponse(overrides = {}) {
  return {
    config: {
      client_id: CLIENT_ID,
      interface: { addresses: { v4: '172.16.0.2/32', v6: '2606:4700:110:8757::2/128' } },
      peers: [{ public_key: PEER_KEY }],
      ...overrides,
    },
  };
}

test('WARP registration produces complete WireGuard profiles, separated Android client JSONs (sing-box/Karing/NekoBox/v2rayNG), and SVG QR code', async () => {
  const originalFetch = globalThis.fetch;
  let registeredPublicKey = '';
  globalThis.fetch = async (_url, init) => {
    registeredPublicKey = JSON.parse(init.body).key;
    return new Response(JSON.stringify(registrationResponse()), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };

  try {
    const node = await generateWarpNode();
    assert.equal(Buffer.from(registeredPublicKey, 'base64').length, 32);
    assert.equal(node.wireguardConf, node.conf);
    assert.equal(node.wireguardLink, node.link);
    assert.equal(node.confFileName, 'bjh-warp.conf');
    assert.equal(node.zipFileName, 'bjh-warp.zip');
    assert.equal(node.singboxFileName, 'beijihu-warp-singbox.json');
    assert.equal(node.karingFileName, 'beijihu-warp-karing.json');
    assert.equal(node.nekoboxFileName, 'beijihu-warp-nekobox.json');
    assert.equal(node.v2rayngFileName, 'beijihu-warp-v2rayng.json');
    assert.match(node.conf, /PrivateKey = [A-Za-z0-9+/]+=*/);
    assert.match(node.conf, /Address = 172\.16\.0\.2\/32, 2606:4700:110:8757::2\/128/);
    assert.match(node.conf, new RegExp(`PublicKey = ${PEER_KEY.replace(/[+/=]/g, '\\$&')}`));
    assert.match(node.conf, /Endpoint = engage\.cloudflareclient\.com:2408/);
    assert.match(node.link, /^wireguard:\/\//);
    assert.deepEqual(node.reserved, [0x12, 0x34, 0x56]);
    assert.match(node.qrSvg, /^<svg[\s>]/);

    const singbox = JSON.parse(node.singbox);
    assert.equal(singbox.inbounds[0].type, 'tun');
    assert.equal(singbox.dns.final, 'wg-doh');
    assert.equal(singbox.dns.servers[0].tag, 'wg-doh');
    assert.equal(singbox.dns.servers[0].type, 'https');
    assert.equal(singbox.dns.servers[0].server, '8.8.8.8');
    assert.equal(singbox.dns.servers[1].tag, 'direct-dns');
    assert.equal(singbox.dns.servers[1].type, 'local');
    assert.ok(
      singbox.dns.rules.some(
        (r) => Array.isArray(r.domain) && r.domain.includes('engage.cloudflareclient.com') && r.action === 'route' && r.server === 'direct-dns',
      ),
    );
    assert.equal(singbox.route.default_domain_resolver, 'direct-dns');
    assert.equal(singbox.endpoints[0].type, 'wireguard');
    assert.equal(singbox.endpoints[0].domain_resolver, 'direct-dns');
    assert.deepEqual(singbox.endpoints[0].peers[0].reserved, [0x12, 0x34, 0x56]);
    assert.equal(singbox.route.final, singbox.endpoints[0].tag);

    // Karing separate JSON
    const karing = JSON.parse(node.karing);
    assert.ok(karing.inbounds.some((i) => i.type === 'tun') && karing.inbounds.some((i) => i.type === 'mixed'));
    assert.equal(karing.dns.servers[0].server, '8.8.8.8');

    // NekoBox (NB4A) legacy-safe sing-box JSON (WireGuard inside outbounds, not endpoints)
    const nekobox = JSON.parse(node.nekobox);
    assert.equal(nekobox.endpoints, undefined);
    assert.equal(nekobox.dns.servers[0].address, 'https://8.8.8.8/dns-query');
    const nbWg = nekobox.outbounds.find((o) => o.type === 'wireguard');
    assert.ok(nbWg);
    assert.deepEqual(nbWg.reserved, [0x12, 0x34, 0x56]);

    // v2rayNG (Xray-core) JSON
    const v2rayng = JSON.parse(node.v2rayng);
    assert.ok(v2rayng.inbounds.some((i) => i.protocol === 'socks' && i.port === 10808));
    assert.ok(v2rayng.outbounds.some((o) => o.protocol === 'wireguard'));
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('WARP with wssTunnel=true detours pure WARP on UDP runtimes and routes country landing cleanly without WARP loop', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify(registrationResponse()), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });

  try {
    // Pure WARP (!region) on UDP runtime tunnels WireGuard over WSS
    const dockerNode = await generateWarpNode({
      wssTunnel: true,
      udpRelaySupported: true,
      tunnel: {
        uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
        host: 'edge.example.com',
        port: 443,
        wsPath: '/?ed=2560',
      },
    });
    const dockerSb = JSON.parse(dockerNode.singbox);
    assert.equal(dockerSb.endpoints[0].detour, '北极狐-WSS-TLS13-443');
    const vlessDetour = dockerSb.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443');
    assert.ok(vlessDetour);
    assert.equal(vlessDetour.tls.min_version, '1.3');

    // Country landing (region: 'JP') MUST NOT loop wgEndpoint.detour; selector must default to JP WSS exit
    const cfNode = await generateWarpNode({
      wssTunnel: true,
      udpRelaySupported: true,
      region: 'JP',
      tunnel: {
        uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
        host: 'edge.example.com',
        port: 443,
        wsPath: '/?ed=2560',
      },
    });
    const cfSb = JSON.parse(cfNode.singbox);
    assert.equal(cfSb.endpoints[0].detour, undefined);
    const cfSelector = cfSb.outbounds.find((o) => o.type === 'selector');
    assert.ok(cfSelector);
    assert.equal(cfSelector.default, '北极狐-WSS-TLS13-443-JP');
    assert.equal(cfSb.route.final, cfSelector.tag);

    const jpV2rayng = JSON.parse(cfNode.v2rayng);
    assert.equal(jpV2rayng.outbounds[0].protocol, 'vless');
    assert.equal(jpV2rayng.outbounds[0].tag, '北极狐-WSS-TLS13-443-JP');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('buildWarpProfileBundle switches registered WARP profile between regional landing countries without re-registering', () => {
  const profile = {
    endpoint: 'engage.cloudflareclient.com:2408',
    v4: '172.16.0.2/32',
    v6: '2606:4700:110:8757::2/128',
    peerPublicKey: PEER_KEY,
    privateKey: 'MOCK_PRIV_KEY_BASE64=',
    reserved: [0x12, 0x34, 0x56],
  };

  const jpBundle = buildWarpProfileBundle(profile, {
    wssTunnel: true,
    udpRelaySupported: true,
    region: 'JP',
    strictRegion: true,
    regionExits: { JP: 'socks5://alice:secret@203.0.113.50:1080' },
    tunnel: {
      uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
      host: 'custom.example.com',
      port: 443,
      wsPath: '/?ed=2560',
      enableEch: true,
    },
  });

  assert.equal(jpBundle.region, 'JP');
  assert.equal(jpBundle.regionInfo.landingConfigured, true);
  assert.equal(jpBundle.regionInfo.exitType, 'socks5');
  assert.equal(jpBundle.regionInfo.strictRegion, true);
  assert.equal(jpBundle.confFileName, 'bjh-warp-jp.conf');
  assert.ok(jpBundle.confFileName.replace(/\.conf$/, '').length <= 15);
  assert.equal(jpBundle.zipFileName, 'bjh-warp-jp.zip');
  assert.equal(jpBundle.singboxFileName, 'beijihu-warp-singbox-jp.json');
  assert.equal(jpBundle.karingFileName, 'beijihu-warp-karing-jp.json');
  assert.equal(jpBundle.nekoboxFileName, 'beijihu-warp-nekobox-jp.json');
  assert.equal(jpBundle.v2rayngFileName, 'beijihu-warp-v2rayng-jp.json');

  const jpSingbox = JSON.parse(jpBundle.singbox);
  assert.equal(jpSingbox.endpoints[0].detour, undefined);
  const detour = jpSingbox.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443-JP');
  assert.ok(detour);
  assert.equal(detour.transport.path, '/region=JP/strict=1?ed=2560');
  assert.equal(detour.tls.ech.enabled, true);
  const selector = jpSingbox.outbounds.find((o) => o.type === 'selector');
  assert.ok(selector);
  assert.equal(selector.default, '北极狐-WSS-TLS13-443-JP');
  assert.equal(jpSingbox.route.final, selector.tag);
  assert.ok(selector.outbounds.includes('北极狐-WSS-TLS13-443-JP'));
  assert.doesNotMatch(jpBundle.singbox, /alice|secret|203\.0\.113\.50/);

  // Non-WSS mode + country exit chains SOCKS5 outbound through WireGuard directly
  const directChainBundle = buildWarpProfileBundle(profile, {
    wssTunnel: false,
    region: 'JP',
    regionExits: { JP: 'socks5://alice:secret@203.0.113.50:1080' },
  });
  const directChainSb = JSON.parse(directChainBundle.singbox);
  const chainedExit = directChainSb.outbounds.find((o) => o.tag === '落地-JP-出口');
  assert.ok(chainedExit);
  assert.equal(chainedExit.type, 'socks');
  assert.equal(chainedExit.detour, directChainBundle.name);

  assert.throws(() => buildWarpProfileBundle({ privateKey: '' }), /WARP 凭证不完整/);
});

test('buildZipArchive generates a valid STORE ZIP archive with CRC32 for WireGuard Android import', () => {
  const confText = '[Interface]\nPrivateKey = TEST\n';
  const raw = new TextEncoder().encode(confText);
  assert.equal(crc32(new TextEncoder().encode('123456789')), 0xcbf43926);

  const zipBytes = buildZipArchive([{ name: 'bjh-warp.conf', data: confText }], { timezone: 'Asia/Tokyo' });
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  assert.equal(view.getUint32(0, true), 0x04034b50);
  assert.equal(view.getUint16(6, true), 0x0800);
  assert.equal(view.getUint16(8, true), 0);
  assert.equal(view.getUint32(14, true), crc32(raw));
  assert.equal(view.getUint32(18, true), raw.length);
  const nameLen = view.getUint16(26, true);
  assert.equal(new TextDecoder().decode(zipBytes.subarray(30, 30 + nameLen)), 'bjh-warp.conf');
  assert.equal(new TextDecoder().decode(zipBytes.subarray(30 + nameLen, 30 + nameLen + raw.length)), confText);
  assert.equal(view.getUint32(zipBytes.length - 22, true), 0x06054b50);
  assert.equal(view.getUint16(zipBytes.length - 12, true), 1);

  const noTlsBundle = buildWarpProfileBundle(
    {
      endpoint: 'engage.cloudflareclient.com:2408',
      v4: '172.16.0.2/32',
      v6: '2606:4700:110:8757::2/128',
      peerPublicKey: PEER_KEY,
      privateKey: 'MOCK_PRIV_KEY_BASE64=',
      reserved: [1, 2, 3],
    },
    {
      wssTunnel: true,
      tunnel: { uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10', host: 'vps.local', port: 8080, tls: false },
    },
  );
  const noTlsSb = JSON.parse(noTlsBundle.singbox);
  const noTlsOut = noTlsSb.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443');
  assert.equal(noTlsOut.server_port, 8080);
  assert.equal(noTlsOut.tls, undefined);
  const noTlsV2rayng = JSON.parse(noTlsBundle.v2rayng);
  const noTlsVless = noTlsV2rayng.outbounds.find((o) => o.protocol === 'vless');
  assert.equal(noTlsVless.streamSettings.security, 'none');
});

test('invalid WARP registration is rejected instead of returning a broken profile', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ config: { interface: { addresses: {} }, peers: [] } }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  try {
    await assert.rejects(generateWarpNode(), /缺少有效地址或 peer 公钥/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

function createMockKV() {
  const store = new Map();
  return {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, val) {
      store.set(key, String(val));
    },
  };
}

function createMockD1() {
  const rows = new Map();
  return {
    prepare(sql) {
      const bound = [];
      return {
        bind(...args) {
          bound.push(...args);
          return this;
        },
        async run() {
          if (/INSERT INTO settings/i.test(sql) && bound.length >= 2) {
            rows.set(bound[0], bound[1]);
          }
          return { success: true };
        },
        async first() {
          if (/SELECT 1/i.test(sql)) return { ok: 1 };
          if (/SELECT value FROM settings/i.test(sql) && bound.length >= 1) {
            return rows.has(bound[0]) ? { value: rows.get(bound[0]) } : null;
          }
          return null;
        },
      };
    },
  };
}

test('WARP smart routing avoidRegions filters excluded exits and embeds /avoid= path in sing-box', () => {
  assert.deepEqual(parseAvoidRegions('cn, uk, hk, cn, invalid, jp'), ['CN', 'GB', 'HK', 'JP']);

  const profile = {
    endpoint: 'engage.cloudflareclient.com:2408',
    v4: '172.16.0.2/32',
    v6: '2606:4700:110:8757::2/128',
    peerPublicKey: PEER_KEY,
    privateKey: 'MOCK_PRIV_KEY_BASE64=',
    reserved: [0x12, 0x34, 0x56],
  };

  const bundle = buildWarpProfileBundle(profile, {
    wssTunnel: true,
    udpRelaySupported: false,
    region: '',
    avoidRegions: ['CN', 'HK'],
    regionExits: {
      HK: 'socks5://hk.example:1080',
      JP: 'socks5://jp.example:1080',
    },
    tunnel: {
      uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
      host: 'custom.example.com',
      port: 443,
      wsPath: '/?ed=2560',
    },
  });

  assert.deepEqual(bundle.avoidRegions, ['CN', 'HK']);
  assert.deepEqual(bundle.regionInfo.avoidRegions, ['CN', 'HK']);
  assert.deepEqual(bundle.regionInfo.nonAvoidedExits, ['JP']);

  const sb = JSON.parse(bundle.singbox);
  const selector = sb.outbounds.find((o) => o.type === 'selector');
  assert.ok(selector);
  assert.equal(selector.default, '北极狐-WSS-TLS13-443-JP');
  assert.ok(!selector.outbounds.includes('北极狐-WSS-TLS13-443-HK'));
  const smartTunnel = sb.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443');
  assert.ok(smartTunnel);
  assert.equal(smartTunnel.transport.path, '/avoid=CN%2CHK?ed=2560');
});

test('WARP history save, delete, clear, and two-way sync preserve prior records with and without KV/D1', async () => {
  const sampleA = {
    id: 'warp-item-a',
    label: 'WARP-US-1',
    updatedAt: '2026-01-01T00:00:00.000Z',
    profile: {
      privateKey: 'PRIV_KEY_A=',
      v4: '172.16.0.2/32',
      v6: '2606:4700:110::2/128',
      peerPublicKey: PEER_KEY,
      reserved: [1, 2, 3],
      endpoint: 'engage.cloudflareclient.com:2408',
    },
    options: { region: 'US', avoidRegions: ['CN'], wssTunnel: true },
    wireguardConf: '[Interface]\nPrivateKey = PRIV_KEY_A=\n',
    singbox: '{"endpoints":[]}',
  };
  const sampleB = {
    ...sampleA,
    id: 'warp-item-b',
    label: 'WARP-JP-2',
    updatedAt: '2026-01-02T00:00:00.000Z',
    options: { region: 'JP', avoidRegions: ['CN', 'HK'], wssTunnel: true },
  };

  // Without KV/D1: fallbackClientItems ensures generating a new node preserves prior items!
  const noKvSave = await saveWarpHistoryItem({}, sampleB, [sampleA]);
  assert.equal(noKvSave.persistent, false);
  assert.equal(noKvSave.items.length, 2);
  assert.ok(noKvSave.items.some((i) => i.id === 'warp-item-a'));
  assert.ok(noKvSave.items.some((i) => i.id === 'warp-item-b'));

  // With KV
  const kvEnv = { KV: createMockKV() };
  const saveRes = await saveWarpHistoryItem(kvEnv, sampleA);
  assert.equal(saveRes.backend, 'KV');
  assert.equal(saveRes.persistent, true);
  assert.equal(saveRes.items.length, 1);

  const syncRes = await syncWarpHistory(kvEnv, [
    { ...sampleA, label: 'WARP-US-1-NEW', updatedAt: '2026-01-03T00:00:00.000Z' },
    sampleB,
  ]);
  assert.equal(syncRes.items.length, 2);
  assert.equal(syncRes.items[0].id, 'warp-item-a');
  assert.equal(syncRes.items[0].label, 'WARP-US-1-NEW');

  const delRes = await deleteWarpHistoryItem(kvEnv, 'warp-item-a');
  assert.equal(delRes.items.length, 1);
  assert.equal(delRes.items[0].id, 'warp-item-b');

  // With D1
  const d1Env = { DB: createMockD1() };
  await saveWarpHistoryItem(d1Env, sampleB);
  const loadedD1 = await loadWarpHistory(d1Env);
  assert.equal(loadedD1.backend, 'D1');
  assert.equal(loadedD1.items.length, 1);

  const cleared = await clearWarpHistory(d1Env);
  assert.equal(cleared.items.length, 0);
  const afterClear = await loadWarpHistory(d1Env);
  assert.equal(afterClear.items.length, 0);
});

test('/api/warp-history auth/origin checks and panel HTML structure match Turn 11 requirements', async () => {
  const app = createApp({ connect: () => { throw new Error('unused'); }, platform: 'cloudflare' });
  const env = {
    UUID: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
    PASSWORD: 'TestStrongPassword!99',
    KV: createMockKV(),
  };

  const unauthRes = await app.handleFetch(new Request('https://panel.example.com/api/warp-history'), env);
  assert.equal(unauthRes.status, 401);

  const form = new FormData();
  form.set('password', env.PASSWORD);
  const loginRes = await app.handleFetch(
    new Request('https://panel.example.com/login', { method: 'POST', body: form }),
    env,
  );
  assert.equal(loginRes.status, 302);
  const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];
  assert.ok(cookie.includes('session='));

  const badOriginRes = await app.handleFetch(
    new Request('https://panel.example.com/api/warp-history', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://evil.example.net', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'clear' }),
    }),
    env,
  );
  assert.equal(badOriginRes.status, 403);

  const item = {
    id: 'warp-http-1',
    label: 'WARP-TEST',
    profile: {
      privateKey: 'PRIV_HTTP=',
      v4: '172.16.0.9/32',
      v6: '2606:4700:110::9/128',
      peerPublicKey: PEER_KEY,
      reserved: [5, 6, 7],
    },
    wireguardConf: '[Interface]\nPrivateKey = PRIV_HTTP=\n',
    singbox: '{}',
  };
  const postSave = await app.handleFetch(
    new Request('https://panel.example.com/api/warp-history', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://panel.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'save', item }),
    }),
    env,
  );
  assert.equal(postSave.status, 200);
  const savedBody = await postSave.json();
  assert.equal(savedBody.items.length, 1);
  assert.equal(savedBody.storageConnected, true);

  // Save ECH, randomPreferred, wsPath, and warpAvoidRegions via /api/settings
  const saveSettings = await app.handleFetch(
    new Request('https://panel.example.com/api/settings', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://panel.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        warpAvoidRegions: 'CN,HK,RU',
        enableEch: true,
        randomPreferred: true,
        wsPath: '/vless',
        disableEarlyData: true,
        cdnMode: 'all',
        tencentDomain: 'tx.cdn.example.com',
        aliyunDomain: 'ali.cdn.example.com',
      }),
    }),
    env,
  );
  assert.equal(saveSettings.status, 200);
  const settingsData = await saveSettings.json();
  assert.deepEqual(settingsData.settings.warpAvoidRegions, ['CN', 'HK', 'RU']);
  assert.equal(settingsData.settings.enableEch, true);
  assert.equal(settingsData.settings.randomPreferred, true);
  assert.equal(settingsData.settings.wsPath, '/vless');
  assert.equal(settingsData.settings.disableEarlyData, true);

  const panelRes = await app.handleFetch(
    new Request('https://panel.example.com/', { headers: { Cookie: cookie } }),
    env,
  );
  assert.equal(panelRes.status, 200);
  const html = await panelRes.text();

  // Standalone warpRegionPills removed; quick country switching preserved inside #warpRegionSection
  assert.ok(!html.includes('id="warpRegionPills"'), 'standalone #warpRegionPills must be removed');
  assert.ok(html.includes('id="warpRegionSection"'));
  assert.ok(html.includes('id="warpRegionSelect"'));
  assert.ok(html.includes('id="warpRegionQuickPills"'));
  assert.ok(
    html.indexOf('id="warpRegionQuickPills"') > html.indexOf('id="warpRegionSection"') &&
      html.indexOf('id="warpRegionQuickPills"') < html.indexOf('id="warpAvoidSection"'),
    '#warpRegionQuickPills must live inside #warpRegionSection',
  );

  // Collapsible environment card + collapsible WARP sub-sections
  assert.ok(html.includes('<details class="card collapsible-card" id="envInfoDetails"'));
  assert.ok(html.includes('class="meta-item collapsible-sub"'));

  // Trojan generation removed from UI
  assert.ok(!html.includes('<option value="trojan">'));
  assert.ok(!html.includes("filterProto('trojan'"));

  // Separated JSON client selectors (sing-box / Karing / NekoBox / v2rayNG)
  assert.ok(html.includes('id="warpClientSelectorBar"'));
  assert.ok(html.includes('id="nodesClientSelectorBar"'));

  // ECH + random preferred toggles + expiry refresh alert
  assert.ok(html.includes('id="quickEchToggle"'));
  assert.ok(html.includes('id="quickRandomToggle"'));
  assert.ok(html.includes('历史节点已过有效期，请在对应软件'));

  // Register button positioned below textarea#warpConf
  const warpConfIdx = html.indexOf('id="warpConf"');
  const genBtnIdx = html.indexOf('onclick="genWarp()"');
  assert.ok(warpConfIdx > 0 && genBtnIdx > warpConfIdx);
  assert.ok(!/<div id="warpResult"[^>]*display:none/.test(html));
});

test('registerVpsWireGuardPeer generates unique X25519 keys, presharedKey, wg0.conf, and 4-client JSONs without WARP reserved bytes', async () => {
  const first = await registerVpsWireGuardPeer(
    {},
    {
      peerName: 'iphone-15',
      endpointHost: 'vps.example.com',
      listenPort: 51820,
      wssTunnel: true,
      udpRelaySupported: true,
      tunnel: {
        uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
        host: 'vps.example.com',
        port: 443,
        tls: true,
        wsPath: '/vless',
      },
    },
  );
  assert.equal(first.peer.v4, '10.66.66.2/32');
  assert.equal(first.peer.v6, 'fd66:66:66::2/128');
  assert.match(first.bundle.serverSetup.wg0Conf, /ListenPort = 51820/);
  assert.match(first.bundle.serverSetup.wgAddPeerCmd, /^wg set wg0 peer /);
  assert.match(first.bundle.conf, /PresharedKey = /);
  assert.match(first.bundle.conf, /Endpoint = vps\.example\.com:51820/);

  const sb = JSON.parse(first.bundle.singbox);
  assert.equal(sb.endpoints[0].type, 'wireguard');
  assert.equal(sb.endpoints[0].peers[0].reserved, undefined);
  assert.equal(sb.endpoints[0].detour, '北极狐-WSS-TLS13-443');

  const second = await registerVpsWireGuardPeer(first.nextState, {
    peerName: 'macbook',
    endpointHost: 'vps.example.com',
    listenPort: 51820,
    wssTunnel: false,
    udpRelaySupported: true,
  });
  assert.equal(second.peer.v4, '10.66.66.3/32');
  assert.equal(second.nextState.peers.length, 2);
});

test('/api/vps-wg enforces auth/origin/non-UDP gating and supports register, delete, and reset on UDP platforms', async () => {
  const env = {
    UUID: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
    PASSWORD: 'TestStrongPassword!99',
    KV: createMockKV(),
  };

  // Non-UDP platform (Cloudflare) must reject registration with HTTP 400
  const cfApp = createApp({ connect: () => { throw new Error('unused'); }, platform: 'cloudflare' });
  const cfForm = new FormData();
  cfForm.set('password', env.PASSWORD);
  const cfLogin = await cfApp.handleFetch(new Request('https://cf.example.com/login', { method: 'POST', body: cfForm }), env);
  const cfCookie = (cfLogin.headers.get('set-cookie') || '').split(';')[0];

  const cfReject = await cfApp.handleFetch(
    new Request('https://cf.example.com/api/vps-wg', {
      method: 'POST',
      headers: { Cookie: cfCookie, Origin: 'https://cf.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'register', peerName: 'phone' }),
    }),
    env,
  );
  assert.equal(cfReject.status, 400);
  const cfRejectData = await cfReject.json();
  assert.equal(cfRejectData.udpRelaySupported, false);

  // UDP-capable platform (Docker / VPS)
  const dockerApp = createApp({
    connect: () => { throw new Error('unused'); },
    udpConnect: () => { throw new Error('unused'); },
    platform: 'docker',
  });
  const unauth = await dockerApp.handleFetch(new Request('https://vps.example.com/api/vps-wg'), env);
  assert.equal(unauth.status, 401);

  const form = new FormData();
  form.set('password', env.PASSWORD);
  const loginRes = await dockerApp.handleFetch(
    new Request('https://vps.example.com/login', { method: 'POST', body: form }),
    env,
  );
  const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];

  const badOrigin = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://evil.example.net', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'register' }),
    }),
    env,
  );
  assert.equal(badOrigin.status, 403);

  const badKey = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://vps.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'register', serverPublicKey: 'not-a-valid-key' }),
    }),
    env,
  );
  assert.equal(badKey.status, 400);

  const regRes = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://vps.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'register', peerName: 'laptop', listenPort: 51821 }),
    }),
    env,
  );
  assert.equal(regRes.status, 200);
  const regData = await regRes.json();
  assert.equal(regData.ok, true);
  assert.equal(regData.udpRelaySupported, true);
  assert.equal(regData.peers.length, 1);
  assert.equal(regData.peer.v4, '10.66.66.2/32');
  assert.match(regData.serverSetup.wg0Conf, /ListenPort = 51821/);

  const delRes = await dockerApp.handleFetch(
    new Request(`https://vps.example.com/api/vps-wg?id=${encodeURIComponent(regData.peer.id)}`, {
      method: 'DELETE',
      headers: { Cookie: cookie, Origin: 'https://vps.example.com' },
    }),
    env,
  );
  assert.equal(delRes.status, 200);
  const delData = await delRes.json();
  assert.equal(delData.peers.length, 0);

  const resetRes = await dockerApp.handleFetch(
    new Request('https://vps.example.com/api/vps-wg', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://vps.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'reset' }),
    }),
    env,
  );
  assert.equal(resetRes.status, 200);
  const resetData = await resetRes.json();
  assert.equal(resetData.initialized, false);
  assert.equal(resetData.peers.length, 0);
});

