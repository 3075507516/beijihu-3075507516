import test from 'node:test';
import assert from 'node:assert/strict';
import { generateWarpNode, parseWireGuardConf, buildWireGuardPoolBundle } from '../src/warp.js';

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

test('parseWireGuardConf parses VPS .conf and buildWireGuardPoolBundle produces multi-country routing + WSS encapsulation', () => {
  const rawConf = `
[Interface]
PrivateKey = US_PRIV_KEY_BASE64=
Address = 10.8.0.2/32, fd00::2/128
MTU = 1380

[Peer]
PublicKey = US_PEER_PUB_KEY=
Endpoint = 198.51.100.10:51820
`;
  const parsed = parseWireGuardConf(rawConf);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.privateKey, 'US_PRIV_KEY_BASE64=');
  assert.equal(parsed.publicKey, 'US_PEER_PUB_KEY=');
  assert.equal(parsed.server, '198.51.100.10');
  assert.equal(parsed.port, 51820);
  assert.equal(parsed.mtu, 1380);

  const bundle = buildWireGuardPoolBundle({
    wssTunnel: true,
    poolConfig: {
      directDomains: 'cn,baidu.com,cloudflare.com',
      warpDomains: 'spotify.com',
      finalPool: 'warp',
      slots: [
        {
          code: 'US',
          tag: 'wg-us',
          enabled: true,
          mode: 'vps',
          endpoint: parsed.endpoint,
          publicKey: parsed.publicKey,
          privateKey: parsed.privateKey,
          address: parsed.address,
          mtu: parsed.mtu,
          domains: 'openai.com,netflix.com',
        },
        {
          code: 'JP',
          tag: 'wg-jp',
          enabled: true,
          mode: 'vps',
          endpoint: '203.0.113.20:51820',
          publicKey: 'JP_PUB=',
          privateKey: 'JP_PRIV=',
          address: '10.9.0.2/32',
          mtu: 1280,
          domains: 'nicovideo.jp,dmm.co.jp',
        },
        {
          code: 'HK',
          tag: 'wg-hk',
          enabled: true,
          mode: 'cf',
          endpoint: '',
          domains: 'tvb.com,viu.tv',
        },
      ],
    },
    tunnel: {
      uuid: 'a34b12f8-13c4-4a6b-9d32-8b7f34767c10',
      host: 'custom.example.com',
    },
  });

  const sb = JSON.parse(bundle.singbox);
  const wgUs = sb.endpoints.find((e) => e.tag === 'wg-us');
  const wgJp = sb.endpoints.find((e) => e.tag === 'wg-jp');
  const warpEp = sb.endpoints.find((e) => e.tag === 'warp');
  assert.ok(wgUs && wgJp && warpEp);
  assert.equal(wgUs.detour, '北极狐-WSS-TLS13-443');
  assert.equal(wgUs.peers[0].address, '198.51.100.10');
  assert.equal(wgJp.peers[0].address, '203.0.113.20');
  assert.ok(sb.outbounds.some((o) => o.tag === 'cf-wss-hk'));
  assert.ok(sb.route.rules.some((r) => r.outbound === 'wg-us' && r.domain_suffix.includes('openai.com')));
  assert.ok(sb.route.rules.some((r) => r.outbound === 'wg-jp' && r.domain_suffix.includes('nicovideo.jp')));
  assert.ok(sb.route.rules.some((r) => r.outbound === 'cf-wss-hk' && r.domain_suffix.includes('tvb.com')));
  assert.ok(sb.route.rules.some((r) => r.outbound === 'direct' && Array.isArray(r.domain_suffix) && r.domain_suffix.includes('baidu.com')));
  assert.ok(sb.dns.rules.some((r) => r.server === 'dns-wg-us'));
  assert.ok(bundle.confFiles.some((f) => f.filename === 'wg-us.conf' && f.configured));
  assert.ok(bundle.confFiles.some((f) => f.filename === 'warp.conf'));
  assert.match(bundle.wstunnelCommands, /wss:\/\/custom\.example\.com:443/);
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
