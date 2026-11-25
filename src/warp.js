// Creates a real Cloudflare WARP WireGuard profile by registering a fresh
// client public key with Cloudflare's WARP registration API, AND supports:
//   - WireGuard over HTTPS/TLS 1.3 + WebSocket (TCP 443) tunneling (sing-box 1.11+ detour + wstunnel)
//   - Multi-country WireGuard exit pool (`wg-us.conf`, `wg-jp.conf`, `wg-hk.conf`, `warp.conf`, `direct`)
//     with per-country DNS + policy routing rules.
import qrcode from 'qrcode-generator';
import { DEFAULT_WG_POOL_CONFIG } from './regions.js';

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

function splitEndpointHostPort(endpoint, defaultPort = 51820) {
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
    flow: '',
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

function buildSingbox({ privateKey, v4, v6, peerPublicKey, endpoint, reserved, name, wssTunnel = false, tunnel = null }) {
  const { server, port: serverPort } = splitEndpointHostPort(endpoint, 2408);
  const useDetour = Boolean(wssTunnel && tunnel && tunnel.host && tunnel.uuid);
  const wgEndpoint = {
    type: 'wireguard',
    tag: name,
    system: false,
    mtu: 1280,
    address: [v4, v6],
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
    ...(useDetour ? { detour: tunnel.tag || WSS_TUNNEL_TAG } : {}),
  };

  const outbounds = [];
  if (useDetour) {
    outbounds.push(
      buildVlessWssTls13Outbound({
        uuid: tunnel.uuid,
        host: tunnel.host,
        server: tunnel.server || tunnel.host,
        port: tunnel.port || 443,
        wsPath: tunnel.wsPath || '/?ed=2560',
        tag: tunnel.tag || WSS_TUNNEL_TAG,
      }),
    );
  }
  outbounds.push({ type: 'direct', tag: 'direct' });
  outbounds.push({ type: 'dns', tag: 'dns-out' });

  return JSON.stringify(
    {
      log: { level: 'warn' },
      ...(useDetour
        ? {
            dns: {
              servers: [
                { tag: 'wg-doh', address: 'https://1.1.1.1/dns-query', detour: name },
                { tag: 'direct-dns', address: '223.5.5.5', detour: 'direct' },
              ],
              rules: [
                { outbound: ['any'], server: 'direct-dns' },
                { domain: [tunnel.host], server: 'direct-dns' },
              ],
              final: 'wg-doh',
            },
          }
        : {}),
      endpoints: [wgEndpoint],
      outbounds,
      route: {
        ...(useDetour
          ? {
              rules: [
                { protocol: 'dns', outbound: 'dns-out' },
                { ip_is_private: true, outbound: 'direct' },
              ],
            }
          : {}),
        final: name,
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

function buildShareLink({ privateKey, v4, v6, peerPublicKey, endpoint, reserved, name }) {
  const { server, port } = splitEndpointHostPort(endpoint, 2408);
  const params = new URLSearchParams({
    address: `${v4},${v6}`,
    publickey: peerPublicKey,
    reserved: reserved.join(','),
    mtu: '1280',
  });
  return `wireguard://${encodeURIComponent(privateKey)}@${server}:${port}/?${params.toString()}#${encodeURIComponent(name)}`;
}

function buildQrSvg(conf) {
  const qr = qrcode(0, 'M');
  qr.addData(conf, 'Byte');
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}

/**
 * Parse a standard WireGuard .conf file pasted by the operator (e.g. wg-us.conf / wg-jp.conf / wg-hk.conf).
 */
export function parseWireGuardConf(raw) {
  const text = String(raw || '');
  const fields = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('[')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim();
    if (val) fields[key] = val;
  }

  const privateKey = fields.privatekey || '';
  const publicKey = fields.publickey || '';
  const presharedKey = fields.presharedkey || '';
  const endpoint = fields.endpoint || '';
  const mtu = Math.max(1200, Math.min(1500, Number(fields.mtu) || 1280));
  const rawAddr = fields.address || '10.8.0.2/32';
  const addresses = rawAddr
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const { server, port } = splitEndpointHostPort(endpoint, 51820);

  return {
    privateKey,
    publicKey,
    presharedKey,
    endpoint,
    server,
    port,
    mtu,
    address: addresses.join(', '),
    addresses,
    valid: Boolean(privateKey && publicKey && endpoint),
  };
}

function parseDomainList(raw) {
  if (!raw) return [];
  return String(raw)
    .split(/[\n,;]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

/**
 * Build a complete Multi-Country WireGuard + HTTPS/TLS 1.3 WebSocket Tunnel bundle:
 *   - wg-us.conf  -> US VPS fixed landing IP
 *   - wg-jp.conf  -> JP VPS fixed landing IP
 *   - wg-hk.conf  -> HK VPS fixed landing IP
 *   - (plus any additional enabled country slots)
 *   - warp.conf   -> Cloudflare WARP (auto-scheduled exit)
 *   - direct      -> Domestic domains, LAN, CDN ops traffic
 * Outputs sing-box 1.11+ JSON with per-country DNS + policy routing + WSS TLS 1.3 TCP-443 encapsulation.
 */
export function buildWireGuardPoolBundle({
  poolConfig = DEFAULT_WG_POOL_CONFIG,
  wssTunnel = true,
  warpProfile = null,
  tunnel = {},
} = {}) {
  const cfg = typeof poolConfig === 'string' ? JSON.parse(poolConfig) : poolConfig || DEFAULT_WG_POOL_CONFIG;
  const slots = Array.isArray(cfg.slots) ? cfg.slots : DEFAULT_WG_POOL_CONFIG.slots;
  const tunnelHost = String(tunnel.host || '').trim() || 'your-domain.example.com';
  const tunnelServer = String(tunnel.server || '').trim() || tunnelHost;
  const tunnelUuid = String(tunnel.uuid || '').trim() || '00000000-0000-4000-8000-000000000000';
  const tunnelPort = Number(tunnel.port) || 443;
  const baseWsPath = tunnel.wsPath || '/?ed=2560';

  const useWss = Boolean(wssTunnel);
  const tunnelTag = WSS_TUNNEL_TAG;

  const endpoints = [];
  const outbounds = [];
  if (useWss) {
    outbounds.push(
      buildVlessWssTls13Outbound({
        uuid: tunnelUuid,
        host: tunnelHost,
        server: tunnelServer,
        port: tunnelPort,
        wsPath: baseWsPath,
        tag: tunnelTag,
      }),
    );
  }

  const dnsServers = [
    { tag: 'dns-direct', address: '223.5.5.5', detour: 'direct' },
  ];
  const dnsRules = [
    { outbound: ['any'], server: 'dns-direct' },
    ...(tunnelHost ? [{ domain: [tunnelHost], server: 'dns-direct' }] : []),
  ];
  const routeRules = [
    { protocol: 'dns', outbound: 'dns-out' },
    { ip_is_private: true, outbound: 'direct' },
  ];

  const directDomains = parseDomainList(cfg.directDomains);
  if (directDomains.length) {
    dnsRules.push({ domain_suffix: directDomains, server: 'dns-direct' });
    routeRules.push({ domain_suffix: directDomains, outbound: 'direct' });
  }

  const confFiles = [];
  const wstunnelCommands = [];
  const poolTags = [];

  for (const slot of slots) {
    if (!slot || !slot.enabled) continue;
    const code = String(slot.code || 'US').toUpperCase();
    const tag = slot.tag || `wg-${code.toLowerCase()}`;
    const domains = parseDomainList(slot.domains);
    const hasCustomWg = Boolean(slot.privateKey && slot.publicKey && slot.endpoint);
    const { server, port } = splitEndpointHostPort(slot.endpoint || `${code.toLowerCase()}-vps.example.com:51820`, 51820);
    const addrs = String(slot.address || '10.8.0.2/32')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const mtu = Number(slot.mtu) || 1280;

    if (slot.mode === 'cf' || !hasCustomWg) {
      // Edge WSS regional pool (works directly on CF CDN / VPS without separate WG daemon, or until VPS .conf is pasted)
      const cfTag = hasCustomWg ? tag : `cf-wss-${code.toLowerCase()}`;
      const regionPath = `${baseWsPath}${baseWsPath.includes('?') ? '&' : '?'}region=${encodeURIComponent(code)}`;
      outbounds.push(
        buildVlessWssTls13Outbound({
          uuid: tunnelUuid,
          host: tunnelHost,
          server: tunnelServer,
          port: tunnelPort,
          wsPath: regionPath,
          tag: cfTag,
        }),
      );
      poolTags.push(cfTag);
      const dnsTag = `dns-${cfTag}`;
      dnsServers.push({ tag: dnsTag, address: 'https://1.1.1.1/dns-query', detour: cfTag });
      if (domains.length) {
        dnsRules.push({ domain_suffix: domains, server: dnsTag });
        routeRules.push({ domain_suffix: domains, outbound: cfTag });
      }
    }

    if (hasCustomWg || slot.mode !== 'cf') {
      const wgPriv = slot.privateKey || `<填入_${code}_VPS_PRIVATE_KEY>`;
      const wgPub = slot.publicKey || `<填入_${code}_VPS_PUBLIC_KEY>`;
      const wgEndpointStr = slot.endpoint || `${code.toLowerCase()}-vps.example.com:51820`;

      endpoints.push({
        type: 'wireguard',
        tag,
        system: false,
        mtu,
        address: addrs.length ? addrs : ['10.8.0.2/32'],
        private_key: wgPriv,
        peers: [
          {
            address: server,
            port,
            public_key: wgPub,
            ...(slot.presharedKey ? { preshared_key: slot.presharedKey } : {}),
            allowed_ips: ['0.0.0.0/0', '::/0'],
            persistent_keepalive_interval: 25,
          },
        ],
        ...(useWss ? { detour: tunnelTag } : {}),
      });
      poolTags.push(tag);

      const dnsTag = `dns-${tag}`;
      dnsServers.push({ tag: dnsTag, address: 'https://1.1.1.1/dns-query', detour: tag });
      if (domains.length && hasCustomWg) {
        dnsRules.push({ domain_suffix: domains, server: dnsTag });
        routeRules.push({ domain_suffix: domains, outbound: tag });
      }

      const confContent = buildConf({
        privateKey: wgPriv,
        v4: addrs[0] || '10.8.0.2/32',
        v6: addrs[1] || '',
        peerPublicKey: wgPub,
        presharedKey: slot.presharedKey || '',
        endpoint: useWss ? `127.0.0.1:${51820 + confFiles.length}` : wgEndpointStr,
        mtu,
      });
      confFiles.push({
        filename: `${tag}.conf`,
        tag,
        code,
        configured: hasCustomWg,
        content: confContent,
      });

      const localPort = 51820 + confFiles.length - 1;
      wstunnelCommands.push(
        `# ${tag}.conf (${code}) -> TCP 443 WSS TLS 1.3 隧道封装\n` +
          `wstunnel client -L udp://127.0.0.1:${localPort}:${server}:${port} wss://${tunnelHost}:443 --http-upgrade-path-prefix ${tag}`,
      );
    }
  }

  // Add warp.conf endpoint (Cloudflare-scheduled fallback/general pool)
  const warpEp = splitEndpointHostPort(warpProfile?.endpoint || WARP_ENDPOINTS[0], 2408);
  const warpV4 = warpProfile?.v4 || '172.16.0.2/32';
  const warpV6 = warpProfile?.v6 || '2606:4700:110::2/128';
  const warpPriv = warpProfile?.privateKey || '<点击上方“立即免密注册并生成”或填入_WARP_PRIVATE_KEY>';
  const warpPeerPub = warpProfile?.peerPublicKey || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wMbgyo=';
  const warpReserved = Array.isArray(warpProfile?.reserved) ? warpProfile.reserved : [0, 0, 0];

  endpoints.push({
    type: 'wireguard',
    tag: 'warp',
    system: false,
    mtu: 1280,
    address: [warpV4, warpV6],
    private_key: warpPriv,
    peers: [
      {
        address: warpEp.server,
        port: warpEp.port,
        public_key: warpPeerPub,
        allowed_ips: ['0.0.0.0/0', '::/0'],
        persistent_keepalive_interval: 25,
        reserved: warpReserved,
      },
    ],
    ...(useWss ? { detour: tunnelTag } : {}),
  });
  poolTags.push('warp');
  dnsServers.push({ tag: 'dns-warp', address: 'https://1.1.1.1/dns-query', detour: 'warp' });

  const warpDomains = parseDomainList(cfg.warpDomains);
  if (warpDomains.length) {
    dnsRules.push({ domain_suffix: warpDomains, server: 'dns-warp' });
    routeRules.push({ domain_suffix: warpDomains, outbound: 'warp' });
  }

  confFiles.push({
    filename: 'warp.conf',
    tag: 'warp',
    code: 'WARP',
    configured: Boolean(warpProfile?.privateKey),
    content: buildConf({
      privateKey: warpPriv,
      v4: warpV4,
      v6: warpV6,
      peerPublicKey: warpPeerPub,
      endpoint: warpProfile?.endpoint || WARP_ENDPOINTS[0],
      mtu: 1280,
    }),
  });

  const requestedFinal = String(cfg.finalPool || 'warp').trim();
  const finalOutbound = poolTags.includes(requestedFinal) ? requestedFinal : 'warp';

  dnsRules.push({ final: `dns-${poolTags.includes(requestedFinal) ? requestedFinal : 'warp'}` });
  const normalizedDnsRules = dnsRules.filter((r) => !r.final);

  outbounds.push({
    type: 'selector',
    tag: '🛡️ WireGuard-多国池总控',
    outbounds: [...poolTags, 'direct'],
    default: finalOutbound,
  });
  outbounds.push({ type: 'direct', tag: 'direct' });
  outbounds.push({ type: 'dns', tag: 'dns-out' });

  const singboxConfig = {
    log: { level: 'warn' },
    dns: {
      servers: dnsServers,
      rules: normalizedDnsRules,
      final: dnsServers.some((s) => s.tag === `dns-${finalOutbound}`) ? `dns-${finalOutbound}` : 'dns-warp',
      strategy: 'prefer_ipv4',
    },
    inbounds: [
      { type: 'http', tag: 'local-http', listen: '127.0.0.1', listen_port: 2080 },
      { type: 'socks', tag: 'local-socks', listen: '127.0.0.1', listen_port: 1080 },
    ],
    endpoints,
    outbounds,
    route: {
      rules: routeRules,
      final: '🛡️ WireGuard-多国池总控',
      auto_detect_interface: true,
    },
  };

  return {
    wssTunnel: useWss,
    tunnelTag,
    singbox: JSON.stringify(singboxConfig, null, 2),
    confFiles,
    wstunnelCommands: wstunnelCommands.join('\n\n'),
    summary: {
      totalPools: poolTags.length,
      pools: poolTags,
      directDomainCount: directDomains.length,
    },
  };
}

/** Register a new WARP device and return complete, importable client profiles. */
export async function generateWarpNode(options = {}) {
  const endpoint = WARP_ENDPOINTS.includes(options.endpoint) ? options.endpoint : WARP_ENDPOINTS[0];
  const name = options.name || '北极狐-Cloudflare-WARP';
  const wssTunnel = Boolean(options.wssTunnel);
  const tunnel = options.tunnel || null;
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
  const profile = { privateKey, v4, v6, peerPublicKey, endpoint, reserved, name, wssTunnel, tunnel };
  const conf = buildConf(profile);
  const link = buildShareLink(profile);

  return {
    name,
    endpoint,
    v4,
    v6,
    peerPublicKey,
    privateKey,
    reserved,
    wssTunnel,
    conf,
    wireguardConf: conf,
    singbox: buildSingbox(profile),
    link,
    wireguardLink: link,
    qrSvg: buildQrSvg(conf),
    endpoints: WARP_ENDPOINTS,
  };
}
