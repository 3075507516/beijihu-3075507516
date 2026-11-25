import test from 'node:test';
import assert from 'node:assert/strict';
import { generateWarpNode, buildWarpProfileBundle } from '../src/warp.js';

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

test('WARP registration produces complete WireGuard profiles and an SVG QR code', async () => {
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
    assert.match(node.conf, /PrivateKey = [A-Za-z0-9+/]+=*/);
    assert.match(node.conf, /Address = 172\.16\.0\.2\/32, 2606:4700:110:8757::2\/128/);
    assert.match(node.conf, new RegExp(`PublicKey = ${PEER_KEY.replace(/[+/=]/g, '\\$&')}`));
    assert.match(node.conf, /Endpoint = engage\.cloudflareclient\.com:2408/);
    assert.match(node.link, /^wireguard:\/\//);
    assert.deepEqual(node.reserved, [0x12, 0x34, 0x56]);
    assert.match(node.qrSvg, /^<svg[\s>]/);
    const singbox = JSON.parse(node.singbox);
    assert.equal(singbox.endpoints[0].type, 'wireguard');
    assert.equal(singbox.endpoints[0].peers[0].port, 2408);
    assert.deepEqual(singbox.endpoints[0].peers[0].reserved, [0x12, 0x34, 0x56]);
    assert.equal(singbox.route.final, singbox.endpoints[0].tag);
    assert.equal(singbox.endpoints[0].peers[0].address, 'engage.cloudflareclient.com');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('WARP with wssTunnel=true wraps WireGuard inside HTTPS/TLS 1.3 + WebSocket TCP 443 detour', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(JSON.stringify(registrationResponse()), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });

  try {
    const node = await generateWarpNode({
      wssTunnel: true,
      tunnel: {
        uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
        host: 'edge.example.com',
        port: 443,
        wsPath: '/?ed=2560',
      },
    });
    const singbox = JSON.parse(node.singbox);
    assert.equal(singbox.endpoints[0].detour, '北极狐-WSS-TLS13-443');
    const vlessDetour = singbox.outbounds.find((o) => o.tag === '北极狐-WSS-TLS13-443');
    assert.ok(vlessDetour);
    assert.equal(vlessDetour.type, 'vless');
    assert.equal(vlessDetour.server_port, 443);
    assert.equal(vlessDetour.tls.min_version, '1.3');
    assert.equal(vlessDetour.transport.type, 'ws');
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
