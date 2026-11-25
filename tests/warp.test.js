import test from 'node:test';
import assert from 'node:assert/strict';
import { generateWarpNode, buildWarpProfileBundle } from '../src/warp.js';
import { crc32, buildZipArchive } from '../src/zip.js';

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

test('WARP registration produces complete WireGuard profiles, Android sing-box TUN config, and SVG QR code', async () => {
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
    assert.match(node.conf, /PrivateKey = [A-Za-z0-9+/]+=*/);
    assert.match(node.conf, /Address = 172\.16\.0\.2\/32, 2606:4700:110:8757::2\/128/);
    assert.match(node.conf, new RegExp(`PublicKey = ${PEER_KEY.replace(/[+/=]/g, '\\$&')}`));
    assert.match(node.conf, /Endpoint = engage\.cloudflareclient\.com:2408/);
    assert.match(node.link, /^wireguard:\/\//);
    assert.deepEqual(node.reserved, [0x12, 0x34, 0x56]);
    assert.match(node.qrSvg, /^<svg[\s>]/);
    const singbox = JSON.parse(node.singbox);
    assert.equal(singbox.inbounds[0].type, 'tun');
    assert.equal(singbox.inbounds[0].tag, 'tun-in');
    assert.equal(singbox.inbounds[0].interface_name, undefined);
    assert.deepEqual(singbox.inbounds[0].address, ['172.19.0.1/30', 'fdfe:dcba:9876::1/126']);
    assert.equal(singbox.inbounds[0].stack, 'mixed');
    assert.equal(singbox.dns.final, 'wg-doh');
    assert.equal(singbox.dns.servers[0].tag, 'wg-doh');
    assert.equal(singbox.dns.servers[0].type, 'https');
    assert.equal(singbox.dns.servers[0].server, '1.1.1.1');
    assert.equal(singbox.dns.servers[0].address, undefined);
    assert.equal(singbox.dns.servers[1].tag, 'direct-dns');
    assert.equal(singbox.dns.servers[1].type, 'local');
    assert.equal(singbox.dns.servers[1].detour, undefined);
    assert.equal(singbox.dns.servers[1].address, undefined);
    assert.ok(
      singbox.dns.rules.some(
        (r) => Array.isArray(r.domain) && r.domain.includes('engage.cloudflareclient.com') && r.action === 'route' && r.server === 'direct-dns',
      ),
    );
    assert.ok(!singbox.dns.rules.some((r) => 'outbound' in r));
    assert.equal(singbox.route.default_domain_resolver, 'direct-dns');
    assert.ok(singbox.route.rules.some((r) => r.action === 'sniff'));
    assert.ok(singbox.route.rules.some((r) => r.protocol === 'dns' && r.action === 'hijack-dns'));
    assert.ok(singbox.route.rules.some((r) => r.ip_is_private === true && r.outbound === 'direct'));
    assert.equal(singbox.endpoints[0].type, 'wireguard');
    assert.equal(singbox.endpoints[0].domain_resolver, 'direct-dns');
    assert.equal(singbox.endpoints[0].peers[0].port, 2408);
    assert.deepEqual(singbox.endpoints[0].peers[0].reserved, [0x12, 0x34, 0x56]);
    assert.equal(singbox.route.final, singbox.endpoints[0].tag);
    assert.equal(singbox.endpoints[0].peers[0].address, 'engage.cloudflareclient.com');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('WARP with wssTunnel=true attaches detour on UDP-capable runtimes and uses safe selector on Cloudflare runtime', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify(registrationResponse()), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });

  try {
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
    assert.equal(vlessDetour.type, 'vless');
    assert.equal(vlessDetour.server_port, 443);
    assert.equal(vlessDetour.tls.min_version, '1.3');
    assert.equal(vlessDetour.transport.type, 'ws');

    const cfNode = await generateWarpNode({
      wssTunnel: true,
      udpRelaySupported: false,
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

  const jpSingbox = JSON.parse(jpBundle.singbox);
  assert.equal(jpSingbox.endpoints[0].detour, '北极狐-WSS-TLS13-443-JP');
  const detour = jpSingbox.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443-JP');
  assert.ok(detour);
  assert.equal(detour.transport.path, '/region=JP/strict=1?ed=2560');
  const selector = jpSingbox.outbounds.find((o) => o.type === 'selector');
  assert.ok(selector);
  assert.equal(jpSingbox.route.final, selector.tag);
  assert.ok(selector.outbounds.includes('北极狐-WSS-TLS13-443-JP'));

  const egBundle = buildWarpProfileBundle(profile, {
    wssTunnel: true,
    region: 'EG',
    strictRegion: false,
    tunnel: {
      uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
      host: 'custom.example.com',
    },
  });
  assert.equal(egBundle.region, 'EG');
  assert.equal(egBundle.regionInfo.landingConfigured, false);
  const egSingbox = JSON.parse(egBundle.singbox);
  const egDetour = egSingbox.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443-EG');
  assert.equal(egDetour.transport.path, '/region=EG?ed=2560');
  assert.equal(egDetour.domain_resolver, 'direct-dns');
  assert.equal(egDetour.flow, undefined);

  const ipEndpointBundle = buildWarpProfileBundle(profile, {
    endpoint: '162.159.192.1:2408',
    wssTunnel: false,
  });
  const ipSingbox = JSON.parse(ipEndpointBundle.singbox);
  assert.equal(ipSingbox.endpoints[0].peers[0].address, '162.159.192.1');
  assert.equal(ipSingbox.endpoints[0].domain_resolver, undefined);
  assert.equal(ipSingbox.dns.rules.length, 0);
  assert.equal(ipSingbox.route.default_domain_resolver, 'direct-dns');

  assert.throws(() => buildWarpProfileBundle({ privateKey: '' }), /WARP 凭证不完整/);
});

test('buildZipArchive generates a valid STORE ZIP archive with CRC32 for WireGuard Android import', () => {
  const confText = '[Interface]\nPrivateKey = TEST\n';
  const raw = new TextEncoder().encode(confText);
  assert.equal(crc32(new TextEncoder().encode('123456789')), 0xcbf43926);

  const zipBytes = buildZipArchive([{ name: 'bjh-warp.conf', data: confText }]);
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  // Local file header PK\x03\x04
  assert.equal(view.getUint32(0, true), 0x04034b50);
  // UTF-8 flag + STORE method (0)
  assert.equal(view.getUint16(6, true), 0x0800);
  assert.equal(view.getUint16(8, true), 0);
  assert.equal(view.getUint32(14, true), crc32(raw));
  assert.equal(view.getUint32(18, true), raw.length);
  const nameLen = view.getUint16(26, true);
  assert.equal(new TextDecoder().decode(zipBytes.subarray(30, 30 + nameLen)), 'bjh-warp.conf');
  assert.equal(new TextDecoder().decode(zipBytes.subarray(30 + nameLen, 30 + nameLen + raw.length)), confText);
  // End of central directory PK\x05\x06 at tail - 22
  assert.equal(view.getUint32(zipBytes.length - 22, true), 0x06054b50);
  assert.equal(view.getUint16(zipBytes.length - 12, true), 1);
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

import {
  parseAvoidRegions,
  loadWarpHistory,
  saveWarpHistoryItem,
  deleteWarpHistoryItem,
  clearWarpHistory,
  syncWarpHistory,
} from '../src/regions.js';
import { createApp } from '../src/app.js';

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
  // Selector defaults to non-avoided configured exit JP instead of avoided HK or direct WARP
  assert.equal(selector.default, '北极狐-WSS-TLS13-443-JP');
  assert.ok(!selector.outbounds.includes('北极狐-WSS-TLS13-443-HK'));
  const smartTunnel = sb.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443');
  assert.ok(smartTunnel);
  assert.equal(smartTunnel.transport.path, '/avoid=CN%2CHK?ed=2560');
});

test('WARP history save, delete, clear, and two-way sync work with KV and D1', async () => {
  const kvEnv = { KV: createMockKV() };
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

test('/api/warp-history enforces auth/origin checks and panel HTML renders WARP button below warpConf + avoid section + CDN inputs', async () => {
  const app = createApp({ connect: () => { throw new Error('unused'); }, platform: 'cloudflare' });
  const env = {
    UUID: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
    PASSWORD: 'TestStrongPassword!99',
    KV: createMockKV(),
  };

  // Unauthenticated access rejected
  const unauthRes = await app.handleFetch(new Request('https://panel.example.com/api/warp-history'), env);
  assert.equal(unauthRes.status, 401);

  // Authenticate via POST /login
  const form = new FormData();
  form.set('password', env.PASSWORD);
  const loginRes = await app.handleFetch(
    new Request('https://panel.example.com/login', { method: 'POST', body: form }),
    env,
  );
  assert.equal(loginRes.status, 302);
  const cookie = (loginRes.headers.get('set-cookie') || '').split(';')[0];
  assert.ok(cookie.includes('session='));

  // Cross-origin POST rejected with 403
  const badOriginRes = await app.handleFetch(
    new Request('https://panel.example.com/api/warp-history', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://evil.example.net', 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'clear' }),
    }),
    env,
  );
  assert.equal(badOriginRes.status, 403);

  // Valid save -> get -> sync -> delete cycle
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

  // Save warpAvoidRegions via /api/settings
  const saveAvoid = await app.handleFetch(
    new Request('https://panel.example.com/api/settings', {
      method: 'POST',
      headers: { Cookie: cookie, Origin: 'https://panel.example.com', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        warpAvoidRegions: 'CN,HK,RU',
        cdnMode: 'all',
        tencentDomain: 'tx.cdn.example.com',
        aliyunDomain: 'ali.cdn.example.com',
      }),
    }),
    env,
  );
  assert.equal(saveAvoid.status, 200);
  const avoidData = await saveAvoid.json();
  assert.deepEqual(avoidData.settings.warpAvoidRegions, ['CN', 'HK', 'RU']);
  assert.equal(avoidData.settings.cdnMode, 'all');

  // Inspect rendered panel HTML structure
  const panelRes = await app.handleFetch(
    new Request('https://panel.example.com/', { headers: { Cookie: cookie } }),
    env,
  );
  assert.equal(panelRes.status, 200);
  const html = await panelRes.text();
  const warpConfIdx = html.indexOf('id="warpConf"');
  const genBtnIdx = html.indexOf('onclick="genWarp()"');
  assert.ok(warpConfIdx > 0 && genBtnIdx > warpConfIdx, 'WARP register button must be positioned below textarea#warpConf');
  assert.ok(!/<div id="warpResult"[^>]*display:none/.test(html), '#warpResult must be visible by default');
  assert.ok(html.includes('id="warpAvoidSection"'));
  assert.ok(html.includes('id="warpAvoidRegionsInput"'));
  assert.ok(html.includes('id="warpHistoryList"'));
  assert.ok(html.includes('id="cfgCdnMode"'));
  assert.ok(html.includes('id="cfgTencentDomain"'));
  assert.ok(html.includes('id="cfgAliyunDomain"'));
});

