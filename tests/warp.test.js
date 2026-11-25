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
    assert.ok(singbox.dns.rules.some((r) => Array.isArray(r.domain) && r.domain.includes('engage.cloudflareclient.com')));
    assert.ok(singbox.route.rules.some((r) => r.action === 'sniff'));
    assert.ok(singbox.route.rules.some((r) => r.protocol === 'dns' && r.action === 'hijack-dns'));
    assert.ok(singbox.route.rules.some((r) => r.ip_is_private === true && r.outbound === 'direct'));
    assert.equal(singbox.endpoints[0].type, 'wireguard');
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
