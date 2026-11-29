// Creates a real Cloudflare WARP WireGuard profile by registering a fresh
// client public key with Cloudflare's WARP registration API, with support for:
//   - WireGuard over HTTPS/TLS 1.3 + WebSocket (TCP 443) tunneling
//   - Genuine multi-country landing IP routing (`?region=US/JP/...`) without WARP UDP loop
//   - Separate client JSON builders: sing-box (1.12–1.14+), Karing, NekoBox (NB4A), v2rayNG (Xray)
import qrcode from 'qrcode-generator';
import { POPULAR_REGIONS, getRegionMeta, normalizeRegionCode, parseAvoidRegions, parseRegionExitSpec } from './regions.js';
import { DEFAULT_ECH_CONFIG, buildRegionWsPath } from './nodes.js';
import { parseUpstreamProxy } from './vless-core.js';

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

export async function generateX25519KeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const privateKey = toB64(pkcs8.slice(-32));
  const publicKey = toB64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  return { privateKey, publicKey };
}

export function generatePresharedKey() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return toB64(bytes);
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

function isIpAddress(host) {
  const clean = String(host || '').replace(/^\[|\]$/g, '').trim();
  if (!clean) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  return clean.includes(':');
}

function buildConf({ privateKey, v4, v6, peerPublicKey, endpoint, presharedKey = '', mtu = 1280, dns = '8.8.8.8, 1.1.1.1' }) {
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

function buildVlessWssTls13Outbound({
  uuid,
  host,
  server = '',
  port = 443,
  tls = true,
  wsPath = '/?ed=2560',
  tag = WSS_TUNNEL_TAG,
  enableEch = false,
  omitEarlyData = false,
  includeDomainResolver = true,
}) {
  const cleanHost = String(host || '').trim() || 'your-domain.example.com';
  const targetServer = String(server || '').trim() || cleanHost;
  const path = wsPath.startsWith('/') ? wsPath : `/${wsPath}`;
  const out = {
    type: 'vless',
    tag,
    server: targetServer,
    server_port: Number(port) || (tls ? 443 : 80),
    uuid: uuid || '00000000-0000-4000-8000-000000000000',
    ...(includeDomainResolver && !isIpAddress(targetServer) ? { domain_resolver: 'direct-dns' } : {}),
    transport: {
      type: 'ws',
      path,
      headers: { Host: cleanHost },
      ...(!omitEarlyData
        ? {
            max_early_data: 2560,
            early_data_header_name: 'Sec-WebSocket-Protocol',
          }
        : {}),
    },
  };
  if (tls !== false) {
    out.tls = {
      enabled: true,
      server_name: cleanHost,
      alpn: ['http/1.1'],
      min_version: '1.3',
      utls: { enabled: true, fingerprint: 'chrome' },
      ...(enableEch ? { ech: { enabled: true } } : {}),
    };
  }
  return out;
}

function buildChainedCountryExitOutbound(regionCode, regionExits = {}, baseDetourTag = '') {
  const raw = (regionExits && regionExits[regionCode]) || '';
  if (!raw) return null;
  const spec = parseRegionExitSpec(raw);
  if (!spec.upstreamProxy) return null;
  const parsed = parseUpstreamProxy(spec.upstreamProxy);
  if (!parsed) return null;
  const tag = `落地-${regionCode}-出口`;
  const outbound = {
    type: parsed.type === 'http' ? 'http' : 'socks',
    tag,
    server: parsed.host,
    server_port: Number(parsed.port) || 1080,
    ...(parsed.username ? { username: parsed.username } : {}),
    ...(parsed.password ? { password: parsed.password } : {}),
    ...(baseDetourTag ? { detour: baseDetourTag } : {}),
  };
  return outbound;
}

function prepareWarpRoutingPlan({
  privateKey,
  v4,
  v6,
  peerPublicKey,
  presharedKey = '',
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
  const avoidList = parseAvoidRegions(avoidRegions);
  const regionCode = normalizeRegionCode(region);
  const regionMeta = regionCode ? getRegionMeta(regionCode) : null;
  const omitEarlyData = Boolean(tunnel?.disableEarlyData);
  const enableEch = Boolean(tunnel?.enableEch);
  const tunnelTag = regionMeta ? `${WSS_TUNNEL_TAG}-${regionMeta.code}` : WSS_TUNNEL_TAG;
  const tunnelWsPath = buildRegionWsPath(
    tunnel?.wsPath || (omitEarlyData ? '/' : '/?ed=2560'),
    regionCode,
    strictRegion && Boolean(regionCode),
    {
      avoidRegions: regionMeta ? [] : avoidList,
      omitEarlyData,
    },
  );

  // When WARP is in default smart routing (!regionMeta) with avoidRegions configured,
  // expose non-avoided configured regional exits so clients can cleanly bypass avoided countries.
  const nonAvoidedExits =
    !regionMeta && avoidList.length > 0 && regionExits
      ? POPULAR_REGIONS.filter((r) => Boolean(regionExits[r.code]) && !avoidList.includes(r.code))
      : [];
  const primaryNonAvoidedTag =
    nonAvoidedExits.length > 0 ? `${WSS_TUNNEL_TAG}-${nonAvoidedExits[0].code}` : '';

  // IMPORTANT FIX for WireGuard + landing IP:
  // Never loop wgEndpoint.detour back into 北极狐-WSS-TLS13-443-${CC} when a target country IS chosen,
  // because WARP UDP packets routed into CF WARP still exit at WARP's colocation IP instead of EXIT_${CC}
  // (and fail outright on CF Workers/Pages where UDP sockets are disallowed).
  // Attach wgEndpoint.detour ONLY in pure WARP mode (!regionMeta) on UDP-capable runtimes.
  const attachEndpointDetour = Boolean(useDetour && !regionMeta && udpRelaySupported !== false);
  const wgDetourTag = attachEndpointDetour ? (primaryNonAvoidedTag || tunnelTag) : undefined;

  // Optional direct proxy chain when user disabled WSS tunnel but still requested a country exit
  const directChainedExit =
    !useDetour && regionMeta ? buildChainedCountryExitOutbound(regionMeta.code, regionExits, name) : null;

  return {
    server,
    serverPort,
    privateKey,
    v4,
    v6,
    peerPublicKey,
    presharedKey: String(presharedKey || '').trim(),
    reserved: Array.isArray(reserved) && reserved.length === 3 ? reserved : null,
    name,
    useDetour,
    attachEndpointDetour,
    wgDetourTag,
    avoidList,
    regionCode,
    regionMeta,
    omitEarlyData,
    enableEch,
    tunnelTag,
    tunnelWsPath,
    nonAvoidedExits,
    primaryNonAvoidedTag,
    directChainedExit,
    tunnel,
  };
}

function buildModernProfile({
  plan,
  includeMixedInbound = false,
  selectorPrefix = '',
}) {
  const wgEndpoint = {
    type: 'wireguard',
    tag: plan.name,
    system: false,
    mtu: 1280,
    address: [plan.v4, plan.v6].filter(Boolean),
    private_key: plan.privateKey,
    peers: [
      {
        address: plan.server,
        port: plan.serverPort,
        public_key: plan.peerPublicKey,
        ...(plan.presharedKey ? { pre_shared_key: plan.presharedKey } : {}),
        allowed_ips: ['0.0.0.0/0', '::/0'],
        persistent_keepalive_interval: 25,
        ...(plan.reserved ? { reserved: plan.reserved } : {}),
      },
    ],
    ...(!isIpAddress(plan.server) ? { domain_resolver: 'direct-dns' } : {}),
    ...(plan.wgDetourTag ? { detour: plan.wgDetourTag } : {}),
  };

  const outbounds = [];
  const tunnelTags = [];
  if (plan.useDetour) {
    for (const r of plan.nonAvoidedExits) {
      const rTag = `${WSS_TUNNEL_TAG}-${r.code}`;
      tunnelTags.push(rTag);
      outbounds.push(
        buildVlessWssTls13Outbound({
          uuid: plan.tunnel.uuid,
          host: plan.tunnel.host,
          server: plan.tunnel.server || plan.tunnel.host,
          port: plan.tunnel.port || 443,
          tls: plan.tunnel.tls !== false,
          wsPath: buildRegionWsPath(
            plan.tunnel?.wsPath || (plan.omitEarlyData ? '/' : '/?ed=2560'),
            r.code,
            false,
            { omitEarlyData: plan.omitEarlyData },
          ),
          tag: rTag,
          enableEch: plan.enableEch,
          omitEarlyData: plan.omitEarlyData,
        }),
      );
    }
    tunnelTags.push(plan.tunnelTag);
    outbounds.push(
      buildVlessWssTls13Outbound({
        uuid: plan.tunnel.uuid,
        host: plan.tunnel.host,
        server: plan.tunnel.server || plan.tunnel.host,
        port: plan.tunnel.port || 443,
        tls: plan.tunnel.tls !== false,
        wsPath: plan.tunnelWsPath,
        tag: plan.tunnelTag,
        enableEch: plan.enableEch,
        omitEarlyData: plan.omitEarlyData,
      }),
    );
  }
  if (plan.directChainedExit) {
    outbounds.push(plan.directChainedExit);
  }
  outbounds.push({ type: 'direct', tag: 'direct' });

  const needsSelector = Boolean(
    (plan.useDetour && (plan.regionMeta || plan.avoidList.length > 0 || !plan.attachEndpointDetour)) ||
      plan.directChainedExit,
  );
  const selectorTag = `${selectorPrefix}${plan.name} · 切换控制`;
  const finalOutbound = needsSelector ? selectorTag : plan.name;

  if (needsSelector) {
    let selectorList;
    let defaultTag;
    if (plan.directChainedExit) {
      selectorList = [plan.directChainedExit.tag, plan.name];
      defaultTag = plan.directChainedExit.tag;
    } else if (plan.regionMeta) {
      // Country landing selected: default directly to the country's VLESS WSS landing outbound so IP actually switches!
      selectorList = [...tunnelTags, plan.name];
      defaultTag = plan.tunnelTag;
    } else if (!plan.attachEndpointDetour && plan.avoidList.length > 0) {
      selectorList = [...tunnelTags, plan.name];
      defaultTag = tunnelTags[0];
    } else {
      selectorList = [plan.name, ...tunnelTags];
      defaultTag = plan.name;
    }
    outbounds.unshift({
      type: 'selector',
      tag: selectorTag,
      outbounds: selectorList,
      default: defaultTag,
    });
  }

  const bootstrapDomains = [
    ...new Set(
      [
        plan.server,
        plan.useDetour ? plan.tunnel.host : '',
        plan.useDetour && plan.tunnel.server ? plan.tunnel.server : '',
      ].filter((h) => h && !isIpAddress(h)),
    ),
  ];
  const dnsRules = [];
  if (bootstrapDomains.length) {
    dnsRules.push({ domain: bootstrapDomains, action: 'route', server: 'direct-dns' });
  }

  const inbounds = [
    {
      type: 'tun',
      tag: 'tun-in',
      address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
      mtu: 1400,
      auto_route: true,
      strict_route: false,
      stack: 'mixed',
    },
  ];
  if (includeMixedInbound) {
    inbounds.push({ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 });
  }

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          {
            tag: 'wg-doh',
            type: 'https',
            server: '8.8.8.8',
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
      inbounds,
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

/**
 * 1. [sing-box 1.12–1.14+] Modern WARP + Multi-country Landing JSON
 */
function buildSingbox(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);
  return buildModernProfile({ plan, includeMixedInbound: false, selectorPrefix: '' });
}

/**
 * 2. [Karing] Dedicated Android Karing JSON (sing-box kernel with TUN + Mixed 2080)
 */
function buildWarpKaringConfig(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);
  return buildModernProfile({ plan, includeMixedInbound: true, selectorPrefix: 'Karing-' });
}

/**
 * 3. [NekoBox for Android (NB4A)] Legacy-safe sing-box JSON (WireGuard inside outbounds + address DNS)
 */
function buildWarpNekoboxConfig(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);

  const wgOutbound = {
    type: 'wireguard',
    tag: plan.name,
    server: plan.server,
    server_port: plan.serverPort,
    local_address: [plan.v4, plan.v6].filter(Boolean),
    private_key: plan.privateKey,
    peer_public_key: plan.peerPublicKey,
    ...(plan.presharedKey ? { pre_shared_key: plan.presharedKey } : {}),
    ...(plan.reserved ? { reserved: plan.reserved } : {}),
    mtu: 1280,
    ...(plan.wgDetourTag ? { detour: plan.wgDetourTag } : {}),
  };

  const outbounds = [wgOutbound];
  const tunnelTags = [];
  if (plan.useDetour) {
    for (const r of plan.nonAvoidedExits) {
      const rTag = `${WSS_TUNNEL_TAG}-${r.code}`;
      tunnelTags.push(rTag);
      outbounds.push(
        buildVlessWssTls13Outbound({
          uuid: plan.tunnel.uuid,
          host: plan.tunnel.host,
          server: plan.tunnel.server || plan.tunnel.host,
          port: plan.tunnel.port || 443,
          tls: plan.tunnel.tls !== false,
          wsPath: buildRegionWsPath(
            plan.tunnel?.wsPath || (plan.omitEarlyData ? '/' : '/?ed=2560'),
            r.code,
            false,
            { omitEarlyData: plan.omitEarlyData },
          ),
          tag: rTag,
          enableEch: plan.enableEch,
          omitEarlyData: plan.omitEarlyData,
          includeDomainResolver: false,
        }),
      );
    }
    tunnelTags.push(plan.tunnelTag);
    outbounds.push(
      buildVlessWssTls13Outbound({
        uuid: plan.tunnel.uuid,
        host: plan.tunnel.host,
        server: plan.tunnel.server || plan.tunnel.host,
        port: plan.tunnel.port || 443,
        tls: plan.tunnel.tls !== false,
        wsPath: plan.tunnelWsPath,
        tag: plan.tunnelTag,
        enableEch: plan.enableEch,
        omitEarlyData: plan.omitEarlyData,
        includeDomainResolver: false,
      }),
    );
  }
  if (plan.directChainedExit) {
    outbounds.push(plan.directChainedExit);
  }

  const needsSelector = Boolean(
    (plan.useDetour && (plan.regionMeta || plan.avoidList.length > 0 || !plan.attachEndpointDetour)) ||
      plan.directChainedExit,
  );
  const selectorTag = `NekoBox-${plan.name}`;
  const finalOutbound = needsSelector ? selectorTag : plan.name;
  if (needsSelector) {
    let selectorList;
    let defaultTag;
    if (plan.directChainedExit) {
      selectorList = [plan.directChainedExit.tag, plan.name];
      defaultTag = plan.directChainedExit.tag;
    } else if (plan.regionMeta) {
      selectorList = [...tunnelTags, plan.name];
      defaultTag = plan.tunnelTag;
    } else if (!plan.attachEndpointDetour && plan.avoidList.length > 0) {
      selectorList = [...tunnelTags, plan.name];
      defaultTag = tunnelTags[0];
    } else {
      selectorList = [plan.name, ...tunnelTags];
      defaultTag = plan.name;
    }
    outbounds.unshift({
      type: 'selector',
      tag: selectorTag,
      outbounds: selectorList,
      default: defaultTag,
    });
  }
  outbounds.push({ type: 'direct', tag: 'direct' });
  outbounds.push({ type: 'dns', tag: 'dns-out' });
  outbounds.push({ type: 'block', tag: 'block' });

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          {
            tag: 'remote-dns',
            address: 'https://8.8.8.8/dns-query',
            detour: finalOutbound,
          },
          {
            tag: 'local-dns',
            address: 'local',
            detour: 'direct',
          },
        ],
        rules: [{ outbound: 'any', server: 'local-dns' }],
        final: 'remote-dns',
        strategy: 'prefer_ipv4',
      },
      inbounds: [
        {
          type: 'tun',
          tag: 'tun-in',
          inet4_address: '172.19.0.1/30',
          mtu: 1400,
          auto_route: true,
          strict_route: false,
          stack: 'system',
          sniff: true,
        },
        { type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080, sniff: true },
      ],
      outbounds,
      route: {
        rules: [
          { protocol: 'dns', outbound: 'dns-out' },
          { ip_is_private: true, outbound: 'direct' },
        ],
        final: finalOutbound,
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

/**
 * 4. [v2rayNG / Xray-core] Pure Xray JSON with WireGuard outbound + optional Country VLESS WSS outbound
 */
function buildWarpV2rayngConfig(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);
  const wgOutbound = {
    tag: plan.name,
    protocol: 'wireguard',
    settings: {
      secretKey: plan.privateKey,
      address: [plan.v4, plan.v6].filter(Boolean),
      peers: [
        {
          publicKey: plan.peerPublicKey,
          ...(plan.presharedKey ? { preSharedKey: plan.presharedKey } : {}),
          allowedIPs: ['0.0.0.0/0', '::/0'],
          endpoint: `${plan.server}:${plan.serverPort}`,
          keepAlive: 25,
        },
      ],
      ...(plan.reserved ? { reserved: plan.reserved } : {}),
      mtu: 1280,
    },
  };

  const outbounds = [];
  let activeTag = plan.name;

  if (plan.useDetour) {
    const vlessTag = plan.tunnelTag;
    const cleanHost = String(plan.tunnel.host || '').trim() || 'your-domain.example.com';
    const targetServer = String(plan.tunnel.server || '').trim() || cleanHost;
    const useTls = plan.tunnel.tls !== false;
    const vlessOutbound = {
      tag: vlessTag,
      protocol: 'vless',
      settings: {
        vnext: [
          {
            address: targetServer,
            port: Number(plan.tunnel.port) || (useTls ? 443 : 80),
            users: [{ id: plan.tunnel.uuid, encryption: 'none' }],
          },
        ],
      },
      streamSettings: {
        network: 'ws',
        security: useTls ? 'tls' : 'none',
        ...(useTls
          ? {
              tlsSettings: {
                serverName: cleanHost,
                allowInsecure: false,
                fingerprint: 'chrome',
                alpn: ['http/1.1'],
                ...(plan.enableEch ? { echConfigList: DEFAULT_ECH_CONFIG } : {}),
              },
            }
          : {}),
        wsSettings: {
          path: plan.tunnelWsPath,
          host: cleanHost,
          headers: { Host: cleanHost },
        },
      },
    };
    if (plan.regionMeta || !plan.attachEndpointDetour) {
      outbounds.push(vlessOutbound, wgOutbound);
      activeTag = vlessTag;
    } else {
      outbounds.push(wgOutbound, vlessOutbound);
      activeTag = plan.name;
    }
  } else {
    outbounds.push(wgOutbound);
  }

  outbounds.push(
    { tag: 'direct', protocol: 'freedom', settings: {} },
    { tag: 'block', protocol: 'blackhole', settings: {} },
  );

  return JSON.stringify(
    {
      log: { loglevel: 'warning' },
      dns: {
        servers: ['https+local://8.8.8.8/dns-query', 'localhost'],
      },
      inbounds: [
        {
          tag: 'socks-in',
          port: 10808,
          listen: '127.0.0.1',
          protocol: 'socks',
          sniffing: { enabled: true, destOverride: ['http', 'tls'] },
          settings: { auth: 'noauth', udp: true },
        },
        {
          tag: 'http-in',
          port: 10809,
          listen: '127.0.0.1',
          protocol: 'http',
          sniffing: { enabled: true, destOverride: ['http', 'tls'] },
          settings: { allowTransparent: false },
        },
      ],
      outbounds,
      routing: {
        domainStrategy: 'IPIfNonMatch',
        rules: [
          { type: 'field', ip: ['geoip:private'], outboundTag: 'direct' },
          { type: 'field', port: '0-65535', outboundTag: activeTag },
        ],
      },
    },
    null,
    2,
  );
}

function buildShareLink({ privateKey, v4, v6, peerPublicKey, presharedKey = '', endpoint, reserved, name }) {
  const { server, port } = splitEndpointHostPort(endpoint, 2408);
  const uriHost = server.includes(':') && !server.startsWith('[') ? `[${server}]` : server;
  const params = new URLSearchParams({
    address: [v4, v6].filter(Boolean).join(','),
    publickey: peerPublicKey,
    ...(presharedKey ? { presharedkey: presharedKey } : {}),
    ...(Array.isArray(reserved) && reserved.length === 3 ? { reserved: reserved.join(',') } : {}),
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
 * Rebuild complete WireGuard / sing-box / Karing / NekoBox / v2rayNG / QR configs
 * from an existing WARP credential when switching landing country or options.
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
  const karingFileName = `beijihu-warp-karing${safeSuffix}.json`;
  const nekoboxFileName = `beijihu-warp-nekobox${safeSuffix}.json`;
  const v2rayngFileName = `beijihu-warp-v2rayng${safeSuffix}.json`;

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
    karingFileName,
    nekoboxFileName,
    v2rayngFileName,
    conf,
    wireguardConf: conf,
    singbox: buildSingbox(renderProfile),
    karing: buildWarpKaringConfig(renderProfile),
    nekobox: buildWarpNekoboxConfig(renderProfile),
    v2rayng: buildWarpV2rayngConfig(renderProfile),
    link,
    wireguardLink: link,
    qrSvg: buildQrSvg(conf),
    endpoints: WARP_ENDPOINTS,
  };
}

/** Register a new WARP device and return complete, importable client profiles. */
export async function generateWarpNode(options = {}) {
  const { privateKey, publicKey } = await generateX25519KeyPair();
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

/** Build VPS host /etc/wireguard/wg0.conf and incremental wg set command from state. */
export function buildVpsWireGuardServerSetup(state = {}, latestPeer = null) {
  const listenPort = Number(state.listenPort) || 51820;
  const privLine = state.serverPrivateKey || '<替换为你的_VPS_WireGuard_PrivateKey>';
  const peers = Array.isArray(state.peers) ? state.peers : [];
  const wg0Lines = [
    '[Interface]',
    `PrivateKey = ${privLine}`,
    `Address = ${state.subnetV4 || '10.66.66.1/24'}, ${state.subnetV6 || 'fd66:66:66::1/64'}`,
    `ListenPort = ${listenPort}`,
    'PostUp = sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE',
    'PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE',
    '',
  ];
  for (const p of peers) {
    wg0Lines.push(`# Peer: ${p.name || p.id}`);
    wg0Lines.push('[Peer]');
    wg0Lines.push(`PublicKey = ${p.publicKey}`);
    if (p.presharedKey) wg0Lines.push(`PresharedKey = ${p.presharedKey}`);
    wg0Lines.push(`AllowedIPs = ${[p.v4, p.v6].filter(Boolean).join(', ')}`);
    wg0Lines.push('');
  }

  let wgAddPeerCmd = '';
  if (latestPeer && latestPeer.publicKey) {
    const allowed = [latestPeer.v4, latestPeer.v6].filter(Boolean).join(',');
    wgAddPeerCmd = latestPeer.presharedKey
      ? `wg set wg0 peer ${latestPeer.publicKey} preshared-key <(echo '${latestPeer.presharedKey}') allowed-ips ${allowed}`
      : `wg set wg0 peer ${latestPeer.publicKey} allowed-ips ${allowed}`;
  }

  return {
    wg0Conf: wg0Lines.join('\n'),
    wgAddPeerCmd,
    listenPort,
    serverPublicKey: state.serverPublicKey || '',
  };
}

/**
 * Register a brand-new client peer on the self-hosted VPS/Docker WireGuard interface
 * and emit full `.conf` / `wireguard://` / SVG QR / 4-client JSONs (with optional WSS 443 UDP Relay detour).
 */
export async function registerVpsWireGuardPeer(state = {}, options = {}) {
  let serverPrivateKey = String(state.serverPrivateKey || '').trim();
  let serverPublicKey = String(state.serverPublicKey || '').trim();
  if (!serverPublicKey) {
    const serverKeys = await generateX25519KeyPair();
    serverPrivateKey = serverKeys.privateKey;
    serverPublicKey = serverKeys.publicKey;
  }

  const existingPeers = Array.isArray(state.peers) ? state.peers : [];
  const usedOctets = new Set(
    existingPeers.map((p) => {
      if (Number(p.hostOctet) >= 2 && Number(p.hostOctet) <= 254) return Number(p.hostOctet);
      const m = String(p.v4 || '').match(/10\.66\.66\.(\d+)/);
      return m ? Number(m[1]) : 0;
    }),
  );

  let nextOctet = 0;
  for (let o = 2; o <= 254; o++) {
    if (!usedOctets.has(o)) {
      nextOctet = o;
      break;
    }
  }
  if (!nextOctet) {
    throw new Error('WireGuard 子网 (10.66.66.2–254) 已满，请先删除闲置 Peer');
  }

  const clientKeys = await generateX25519KeyPair();
  const presharedKey = generatePresharedKey();
  const listenPort = Number(options.listenPort || state.listenPort) || 51820;
  const endpointHost = String(options.endpointHost || state.endpointHost || options.defaultHost || '127.0.0.1').trim();
  const uriHost = endpointHost.includes(':') && !endpointHost.startsWith('[') ? `[${endpointHost}]` : endpointHost;
  const endpoint = `${uriHost}:${listenPort}`;

  const peerNum = existingPeers.length + 1;
  const cleanName = String(options.peerName || `bjh-vps-${peerNum}`)
    .trim()
    .replace(/[^A-Za-z0-9._\u4e00-\u9fa5-]/g, '-')
    .slice(0, 32) || `bjh-vps-${peerNum}`;
  const peerId = `vpswg-${Date.now().toString(36)}-${nextOctet}`;
  const v4 = `10.66.66.${nextOctet}/32`;
  const v6 = `fd66:66:66::${nextOctet}/128`;
  const createdAt = new Date().toISOString();

  const storedPeer = {
    id: peerId,
    name: cleanName,
    publicKey: clientKeys.publicKey,
    presharedKey,
    v4,
    v6,
    hostOctet: nextOctet,
    createdAt,
  };
  const nextState = {
    serverPublicKey,
    serverPrivateKey,
    listenPort,
    endpointHost,
    subnetV4: state.subnetV4 || '10.66.66.1/24',
    subnetV6: state.subnetV6 || 'fd66:66:66::1/64',
    peers: [storedPeer, ...existingPeers].slice(0, 50),
  };

  const wssTunnel = Boolean(options.wssTunnel);
  const udpRelaySupported = options.udpRelaySupported !== false;
  const tunnel = options.tunnel || null;
  const region = normalizeRegionCode(options.region || '');
  const renderProfile = {
    privateKey: clientKeys.privateKey,
    v4,
    v6,
    peerPublicKey: serverPublicKey,
    presharedKey,
    endpoint,
    reserved: null,
    name: `北极狐-VPS-WG-${cleanName}`,
    wssTunnel,
    udpRelaySupported,
    tunnel,
    region,
    strictRegion: Boolean(options.strictRegion),
    avoidRegions: parseAvoidRegions(options.avoidRegions || []),
    regionExits: options.regionExits || {},
  };

  const conf = buildConf(renderProfile);
  const link = buildShareLink(renderProfile);
  const serverSetup = buildVpsWireGuardServerSetup(nextState, storedPeer);

  return {
    nextState,
    peer: storedPeer,
    bundle: {
      id: peerId,
      name: renderProfile.name,
      endpoint,
      v4,
      v6,
      peerPublicKey: serverPublicKey,
      clientPublicKey: clientKeys.publicKey,
      privateKey: clientKeys.privateKey,
      presharedKey,
      wssTunnel,
      udpRelaySupported,
      confFileName: `bjh-vps-${nextOctet}.conf`,
      zipFileName: `bjh-vps-${nextOctet}.zip`,
      singboxFileName: `beijihu-vpswg-singbox-${nextOctet}.json`,
      karingFileName: `beijihu-vpswg-karing-${nextOctet}.json`,
      nekoboxFileName: `beijihu-vpswg-nekobox-${nextOctet}.json`,
      v2rayngFileName: `beijihu-vpswg-v2rayng-${nextOctet}.json`,
      conf,
      wireguardConf: conf,
      singbox: buildSingbox(renderProfile),
      karing: buildWarpKaringConfig(renderProfile),
      nekobox: buildWarpNekoboxConfig(renderProfile),
      v2rayng: buildWarpV2rayngConfig(renderProfile),
      link,
      wireguardLink: link,
      qrSvg: buildQrSvg(conf),
      serverSetup,
    },
  };
}

