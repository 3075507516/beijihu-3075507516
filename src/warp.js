// Creates a real Cloudflare WARP WireGuard profile by registering a fresh
// client public key with Cloudflare's WARP registration API, with support for:
//   - WireGuard over HTTPS/TLS 1.3 + WebSocket (TCP 443) tunneling (sing-box 1.11+ detour)
//   - Multi-country landing IP selection matching VLESS region exits (`?region=US/JP/...`)
import qrcode from 'qrcode-generator';
import { POPULAR_REGIONS, getRegionMeta, normalizeRegionCode, parseAvoidRegions, parseRegionExitSpec } from './regions.js';
import { buildRegionWsPath } from './nodes.js';

export const WARP_ENDPOINTS = [
  'engage.cloudflareclient.com:2408',
  '162.159.192.1:2408',
  '162.159.193.10:2408',
  '188.114.96.1:2408',
  '188.114.97.1:2408',
];

const WSS_TUNNEL_TAG = '北极狐-WSS-TLS13-443';

function toB64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromB64(value) {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function generateKeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const privateKey = toB64(pkcs8.slice(-32));
  const publicKey = toB64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  return { privateKey, publicKey };
}

async function registerWarp(publicKey) {
  const response = await fetch('https://api.cloudflareclient.com/v0a2158/reg', {
    method: 'POST',
    headers: {
      'CF-Client-Version': 'a-6.11-2223',
      'User-Agent': 'okhttp/3.12.1',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      key: publicKey,
      install_id: '',
      fcm_token: '',
      tos: new Date().toISOString(),
      model: 'PC',
      serial_number: '',
      locale: 'en_US',
    }),
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 240);
    throw new Error(`WARP 注册失败：HTTP ${response.status}${detail ? ` (${detail})` : ''}`);
  }
  return response.json();
}

function assignedAddress(value, prefix) {
  if (typeof value !== 'string' || !value.trim()) return '';
  return `${value.trim().split('/')[0]}/${prefix}`;
}

function reservedFromClientId(clientId) {
  if (typeof clientId !== 'string' || !clientId) {
    throw new Error('WARP 注册响应缺少 client_id，无法生成有效的 WARP 标识字节');
  }
  const bytes = fromB64(clientId);
  if (bytes.length < 3) throw new Error('WARP 注册响应中的 client_id 格式无效');
  return Array.from(bytes.slice(0, 3));
}

function splitEndpointHostPort(endpoint, defaultPort = 2408) {
  const s = String(endpoint || '').trim();
  if (!s) return { server: '', port: defaultPort };
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end !== -1) {
      const host = s.slice(1, end).trim();
      const rest = s.slice(end + 1).trim();
      const port = rest.startsWith(':') ? Number(rest.slice(1)) || defaultPort : defaultPort;
      return { server: host, port };
    }
  }
  const lastColon = s.lastIndexOf(':');
  const firstColon = s.indexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = s.slice(0, lastColon).trim();
    const port = Number(s.slice(lastColon + 1).trim()) || defaultPort;
    return { server: host, port };
  }
  return { server: s, port: defaultPort };
}

function buildConf({ privateKey, v4, v6, peerPublicKey, endpoint, presharedKey = '', mtu = 1280, dns = '1.1.1.1, 2606:4700:4700::1111' }) {
  const addresses = [v4, v6].filter(Boolean).join(', ');
  const lines = [
    '[Interface]',
    `PrivateKey = ${privateKey}`,
    `Address = ${addresses}`,
    ...(dns ? [`DNS = ${dns}`] : []),
    `MTU = ${mtu}`,
    '',
    '[Peer]',
    `PublicKey = ${peerPublicKey}`,
    ...(presharedKey ? [`PresharedKey = ${presharedKey}`] : []),
    'AllowedIPs = 0.0.0.0/0, ::/0',
    `Endpoint = ${endpoint}`,
    'PersistentKeepalive = 25',
    '',
  ];
  return lines.join('\n');
}

function buildVlessWssTls13Outbound({ uuid, host, server = '', port = 443, wsPath = '/?ed=2560', tag = WSS_TUNNEL_TAG }) {
  const cleanHost = String(host || '').trim() || 'your-domain.example.com';
  const targetServer = String(server || '').trim() || cleanHost;
  const path = wsPath.startsWith('/') ? wsPath : `/${wsPath}`;
  return {
    type: 'vless',
    tag,
    server: targetServer,
    server_port: Number(port) || 443,
    uuid: uuid || '00000000-0000-4000-8000-000000000000',
    ...(!isIpAddress(targetServer) ? { domain_resolver: 'direct-dns' } : {}),
    tls: {
      enabled: true,
      server_name: cleanHost,
      alpn: ['http/1.1'],
      min_version: '1.3',
      utls: { enabled: true, fingerprint: 'chrome' },
    },
    transport: {
      type: 'ws',
      path,
      headers: { Host: cleanHost },
      max_early_data: 2560,
      early_data_header_name: 'Sec-WebSocket-Protocol',
    },
  };
}

function isIpAddress(host) {
  const clean = String(host || '').replace(/^\[|\]$/g, '').trim();
  if (!clean) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  return clean.includes(':');
}

function buildSingbox({
  privateKey,
  v4,
  v6,
  peerPublicKey,
  endpoint,
  reserved,
  name,
  wssTunnel = false,
  udpRelaySupported = true,
  tunnel = null,
  region = '',
  strictRegion = false,
  avoidRegions = [],
  regionExits = {},
}) {
  const { server, port: serverPort } = splitEndpointHostPort(endpoint, 2408);
  const useDetour = Boolean(wssTunnel && tunnel && tunnel.host && tunnel.uuid);
  const attachEndpointDetour = Boolean(useDetour && udpRelaySupported !== false);
  const avoidList = parseAvoidRegions(avoidRegions);
  const regionCode = normalizeRegionCode(region);
  const regionMeta = regionCode ? getRegionMeta(regionCode) : null;
  const tunnelTag = regionMeta ? `${WSS_TUNNEL_TAG}-${regionMeta.code}` : WSS_TUNNEL_TAG;
  const tunnelWsPath = buildRegionWsPath(
    tunnel?.wsPath || '/?ed=2560',
    regionCode,
    strictRegion && Boolean(regionCode),
    { avoidRegions: regionMeta ? [] : avoidList },
  );

  // When WARP is in default smart routing (!regionMeta) with avoidRegions configured,
  // find any non-avoided configured regional exits so sing-box can cleanly bypass avoided countries.
  const nonAvoidedExits =
    !regionMeta && avoidList.length > 0 && regionExits
      ? POPULAR_REGIONS.filter((r) => Boolean(regionExits[r.code]) && !avoidList.includes(r.code))
      : [];
  const primaryNonAvoidedTag =
    nonAvoidedExits.length > 0 ? `${WSS_TUNNEL_TAG}-${nonAvoidedExits[0].code}` : '';
  const activeDetourTag = primaryNonAvoidedTag || tunnelTag;

  const wgEndpoint = {
    type: 'wireguard',
    tag: name,
    system: false,
    mtu: 1280,
    address: [v4, v6].filter(Boolean),
    private_key: privateKey,
    peers: [
      {
        address: server,
        port: serverPort,
        public_key: peerPublicKey,
        allowed_ips: ['0.0.0.0/0', '::/0'],
        persistent_keepalive_interval: 25,
        reserved,
      },
    ],
    ...(!isIpAddress(server) ? { domain_resolver: 'direct-dns' } : {}),
    ...(attachEndpointDetour ? { detour: activeDetourTag } : {}),
  };

  const outbounds = [];
  const tunnelTags = [];
  if (useDetour) {
    for (const r of nonAvoidedExits) {
      const rTag = `${WSS_TUNNEL_TAG}-${r.code}`;
      tunnelTags.push(rTag);
      outbounds.push(
        buildVlessWssTls13Outbound({
          uuid: tunnel.uuid,
          host: tunnel.host,
          server: tunnel.server || tunnel.host,
          port: tunnel.port || 443,
          wsPath: buildRegionWsPath(tunnel?.wsPath || '/?ed=2560', r.code, false),
          tag: rTag,
        }),
      );
    }
    tunnelTags.push(tunnelTag);
    outbounds.push(
      buildVlessWssTls13Outbound({
        uuid: tunnel.uuid,
        host: tunnel.host,
        server: tunnel.server || tunnel.host,
        port: tunnel.port || 443,
        wsPath: tunnelWsPath,
        tag: tunnelTag,
      }),
    );
  }
  outbounds.push({ type: 'direct', tag: 'direct' });

  // Build selector when country routing OR avoid-country filtering is active,
  // or when Cloudflare platform requires safe switching between Direct WARP and TCP-443 WSS.
  const needsSelector = Boolean(useDetour && (regionMeta || avoidList.length > 0 || !attachEndpointDetour));
  const finalOutbound = needsSelector ? `${name} · 切换控制` : name;
  if (needsSelector) {
    const preferTunnelDefault = Boolean(!attachEndpointDetour && (regionMeta || avoidList.length > 0));
    const selectorList = preferTunnelDefault
      ? [...tunnelTags, name]
      : [name, ...tunnelTags];
    outbounds.unshift({
      type: 'selector',
      tag: finalOutbound,
      outbounds: selectorList,
      default: preferTunnelDefault ? tunnelTags[0] : name,
    });
  }

  const bootstrapDomains = [
    ...new Set([server, useDetour ? tunnel.host : ''].filter((h) => h && !isIpAddress(h))),
  ];
  const dnsRules = [];
  if (bootstrapDomains.length) {
    dnsRules.push({ domain: bootstrapDomains, action: 'route', server: 'direct-dns' });
  }

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          {
            tag: 'wg-doh',
            type: 'https',
            server: '1.1.1.1',
            server_port: 443,
            path: '/dns-query',
            detour: finalOutbound,
          },
          {
            tag: 'direct-dns',
            type: 'local',
          },
        ],
        rules: dnsRules,
        final: 'wg-doh',
        strategy: 'prefer_ipv4',
      },
      inbounds: [
        {
          type: 'tun',
          tag: 'tun-in',
          address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
          mtu: 1400,
          auto_route: true,
          strict_route: false,
          stack: 'mixed',
        },
      ],
      endpoints: [wgEndpoint],
      outbounds,
      route: {
        rules: [
          { action: 'sniff' },
          { protocol: 'dns', action: 'hijack-dns' },
          { ip_is_private: true, outbound: 'direct' },
        ],
        default_domain_resolver: 'direct-dns',
        final: finalOutbound,
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

function buildShareLink({ privateKey, v4, v6, peerPublicKey, endpoint, reserved, name }) {
  const { server, port } = splitEndpointHostPort(endpoint, 2408);
  const uriHost = server.includes(':') && !server.startsWith('[') ? `[${server}]` : server;
  const params = new URLSearchParams({
    address: [v4, v6].filter(Boolean).join(','),
    publickey: peerPublicKey,
    reserved: reserved.join(','),
    mtu: '1280',
  });
  return `wireguard://${encodeURIComponent(privateKey)}@${uriHost}:${port}/?${params.toString()}#${encodeURIComponent(name)}`;
}

function buildQrSvg(conf) {
  const qr = qrcode(0, 'M');
  qr.addData(conf, 'Byte');
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}

function buildRegionSummary(region, regionExits = {}, strictRegion = false, avoidRegions = []) {
  const code = normalizeRegionCode(region);
  const meta = code ? getRegionMeta(code) : null;
  const avoidList = parseAvoidRegions(avoidRegions);
  const nonAvoidedExits = POPULAR_REGIONS.filter(
    (r) => Boolean(regionExits && regionExits[r.code]) && !avoidList.includes(r.code),
  ).map((r) => r.code);
  if (!meta) {
    return {
      code: '',
      flag: '🌐',
      name: avoidList.length ? `WARP 智能调度 (避开 ${avoidList.join(',')})` : 'WARP 智能调度 (Cloudflare)',
      landingConfigured: nonAvoidedExits.length > 0 && avoidList.length > 0,
      exitType: nonAvoidedExits.length > 0 && avoidList.length > 0 ? 'avoid-filtered' : 'warp',
      strictRegion: false,
      avoidRegions: avoidList,
      nonAvoidedExits,
    };
  }
  const raw = (regionExits && regionExits[meta.code]) || '';
  const spec = parseRegionExitSpec(raw);
  return {
    code: meta.code,
    flag: meta.flag,
    name: meta.name,
    landingConfigured: Boolean(raw),
    exitType: spec.kind,
    strictRegion: Boolean(strictRegion),
    avoidRegions: avoidList,
    nonAvoidedExits,
  };
}

/**
 * Rebuild complete WireGuard / sing-box / QR configs from an existing WARP credential
 * when switching target landing country, avoidRegions, or WSS tunnel mode without re-registering.
 */
export function buildWarpProfileBundle(profile, options = {}) {
  const endpoint = WARP_ENDPOINTS.includes(options.endpoint || profile?.endpoint)
    ? (options.endpoint || profile.endpoint)
    : WARP_ENDPOINTS[0];
  const regionCode = normalizeRegionCode(options.region || '');
  const regionMeta = regionCode ? getRegionMeta(regionCode) : null;
  const avoidRegions = parseAvoidRegions(options.avoidRegions || []);
  const strictRegion = Boolean(options.strictRegion);
  const wssTunnel = Boolean(options.wssTunnel);
  const udpRelaySupported = options.udpRelaySupported !== false;
  const tunnel = options.tunnel || null;
  const baseName = options.name || '北极狐-WARP';
  const name = regionMeta ? `${baseName}-${regionMeta.flag}${regionMeta.name}` : `${baseName}-Cloudflare`;

  const privateKey = String(profile?.privateKey || '');
  const v4 = String(profile?.v4 || '');
  const v6 = String(profile?.v6 || '');
  const peerPublicKey = String(profile?.peerPublicKey || '');
  const reserved = Array.isArray(profile?.reserved) ? profile.reserved : [0, 0, 0];

  if (!privateKey || !v4 || !v6 || !peerPublicKey) {
    throw new Error('WARP 凭证不完整，请重新注册');
  }

  const renderProfile = {
    privateKey,
    v4,
    v6,
    peerPublicKey,
    endpoint,
    reserved,
    name,
    wssTunnel,
    udpRelaySupported,
    tunnel,
    region: regionMeta ? regionMeta.code : '',
    strictRegion,
    avoidRegions,
    regionExits: options.regionExits || {},
  };
  const conf = buildConf(renderProfile);
  const link = buildShareLink(renderProfile);
  const regionInfo = buildRegionSummary(regionMeta ? regionMeta.code : '', options.regionExits, strictRegion, avoidRegions);
  const safeSuffix = regionMeta ? `-${regionMeta.code.toLowerCase()}` : '';
  // Official WireGuard for Android enforces <= 15 ASCII chars for tunnel filename stem
  const confFileName = `bjh-warp${safeSuffix}.conf`;
  const zipFileName = `bjh-warp${safeSuffix}.zip`;
  const singboxFileName = `beijihu-warp-singbox${safeSuffix}.json`;

  return {
    name,
    endpoint,
    v4,
    v6,
    peerPublicKey,
    privateKey,
    reserved,
    wssTunnel,
    udpRelaySupported,
    region: regionInfo.code,
    avoidRegions,
    regionInfo,
    confFileName,
    zipFileName,
    singboxFileName,
    conf,
    wireguardConf: conf,
    singbox: buildSingbox(renderProfile),
    link,
    wireguardLink: link,
    qrSvg: buildQrSvg(conf),
    endpoints: WARP_ENDPOINTS,
  };
}

/** Register a new WARP device and return complete, importable client profiles. */
export async function generateWarpNode(options = {}) {
  const { privateKey, publicKey } = await generateKeyPair();
  const registration = await registerWarp(publicKey);
  const config = registration?.config;
  const iface = config?.interface;
  const addresses = iface?.addresses;
  const v4 = assignedAddress(addresses?.v4, 32);
  const v6 = assignedAddress(addresses?.v6, 128);
  const peerPublicKey = config?.peers?.[0]?.public_key;

  if (!v4 || !v6 || typeof peerPublicKey !== 'string') {
    throw new Error('WARP 注册响应缺少有效地址或 peer 公钥；未生成不完整配置');
  }
  if (fromB64(peerPublicKey).length !== 32) {
    throw new Error('WARP 注册响应中的 peer 公钥长度无效');
  }

  const reserved = reservedFromClientId(config.client_id);
  return buildWarpProfileBundle(
    { privateKey, v4, v6, peerPublicKey, reserved },
    options,
  );
}
