// Pure Web-standard VPS WireGuard 1-Click Registration & Config Engine.
// IMPORTANT: Zero `node:*` built-in imports so esbuild bundles src/index.js cleanly for Cloudflare Workers.
// Node-only OS kernel checks (`wg`, `wg0`) & public IP probes are passed via optional `vpsWgHost`.
import qrcode from 'qrcode-generator';
import { DEFAULT_ECH_CONFIG } from './nodes.js';

const WG_KEY_RE = /^[A-Za-z0-9+/]{42,44}=$/;
const DEFAULT_SUBNET_PREFIX = '10.66.66';
const DEFAULT_V6_PREFIX = 'fd42:42:42::';
const DEFAULT_PORT = 51820;
const DEFAULT_MTU = 1280;
const DEFAULT_DNS = '8.8.8.8, 1.1.1.1';
const WSS_TUNNEL_TAG = '北极狐-VPS-WSS-TLS13-443';

function toB64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export async function generateX25519KeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const privateKey = toB64(pkcs8.slice(-32));
  const publicKey = toB64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  return { privateKey, publicKey };
}

function generatePresharedKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return toB64(bytes);
}

function sanitizeEndpoint(raw, defaultPort = DEFAULT_PORT) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end === -1) return '';
    const host = s.slice(1, end).trim();
    const rest = s.slice(end + 1).trim();
    const port = rest.startsWith(':') ? Number(rest.slice(1)) : defaultPort;
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return '';
    return `[${host}]:${port}`;
  }
  const firstColon = s.indexOf(':');
  const lastColon = s.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = s.slice(0, lastColon).trim();
    const port = Number(s.slice(lastColon + 1).trim());
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return '';
    return `${host}:${port}`;
  }
  return `${s.replace(/[/:?#\s].*$/, '')}:${defaultPort}`;
}

function splitEndpointHostPort(endpoint, defaultPort = DEFAULT_PORT) {
  const clean = sanitizeEndpoint(endpoint, defaultPort);
  if (!clean) return { server: '', port: defaultPort };
  if (clean.startsWith('[')) {
    const end = clean.indexOf(']');
    return {
      server: clean.slice(1, end),
      port: Number(clean.slice(end + 2)) || defaultPort,
    };
  }
  const idx = clean.lastIndexOf(':');
  return {
    server: clean.slice(0, idx),
    port: Number(clean.slice(idx + 1)) || defaultPort,
  };
}

function sanitizeSubnetPrefix(raw) {
  const clean = String(raw || '').trim();
  const match = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.\d{1,3}(?:\/\d{1,2})?)?$/);
  if (!match) return DEFAULT_SUBNET_PREFIX;
  const octets = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (octets.some((n) => n < 0 || n > 255)) return DEFAULT_SUBNET_PREFIX;
  return octets.join('.');
}

function sanitizeWgPublicKey(raw) {
  const s = String(raw || '').trim();
  return WG_KEY_RE.test(s) ? s : '';
}

function sanitizeIface(raw) {
  const s = String(raw || 'wg0').trim();
  return /^wg[0-9a-z_-]{0,12}$/i.test(s) ? s : 'wg0';
}

let memoryVpsWgState = null;

function defaultStateFromEnv(env = {}) {
  const port = Math.max(1, Math.min(Number(env.WG_VPS_PORT) || DEFAULT_PORT, 65535));
  return {
    iface: sanitizeIface(env.WG_VPS_INTERFACE || 'wg0'),
    endpoint: env.WG_VPS_ENDPOINT ? sanitizeEndpoint(env.WG_VPS_ENDPOINT, port) : '',
    port,
    subnetPrefix: sanitizeSubnetPrefix(env.WG_VPS_SUBNET || DEFAULT_SUBNET_PREFIX),
    v6Prefix: DEFAULT_V6_PREFIX,
    dns: String(env.WG_VPS_DNS || DEFAULT_DNS).trim() || DEFAULT_DNS,
    mtu: Math.max(576, Math.min(Number(env.WG_VPS_MTU) || DEFAULT_MTU, 1500)),
    publicKey: sanitizeWgPublicKey(env.WG_VPS_PUBLIC_KEY || ''),
    privateKey: '',
    nextHostOctet: 2,
    peers: [],
  };
}

export async function loadVpsWgConfig(env = {}) {
  const state = defaultStateFromEnv(env);
  let persisted = null;

  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
        .bind('vps_wg_config')
        .first();
      if (row && row.value) persisted = JSON.parse(String(row.value));
    } catch {
      // ignore
    }
  }
  if (!persisted && env.KV && typeof env.KV.get === 'function') {
    try {
      const raw = await env.KV.get('vps_wg_config');
      if (raw) persisted = JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  if (!persisted && memoryVpsWgState) {
    persisted = memoryVpsWgState;
  }

  if (persisted && typeof persisted === 'object') {
    if (persisted.iface) state.iface = sanitizeIface(persisted.iface);
    if (persisted.port && !env.WG_VPS_PORT) {
      state.port = Math.max(1, Math.min(Number(persisted.port) || DEFAULT_PORT, 65535));
    }
    if (persisted.endpoint && !env.WG_VPS_ENDPOINT) {
      state.endpoint = sanitizeEndpoint(persisted.endpoint, state.port);
    }
    if (persisted.subnetPrefix && !env.WG_VPS_SUBNET) {
      state.subnetPrefix = sanitizeSubnetPrefix(persisted.subnetPrefix);
    }
    if (persisted.dns && !env.WG_VPS_DNS) state.dns = String(persisted.dns).trim() || DEFAULT_DNS;
    if (persisted.mtu) state.mtu = Math.max(576, Math.min(Number(persisted.mtu) || DEFAULT_MTU, 1500));
    if (persisted.publicKey && !env.WG_VPS_PUBLIC_KEY) {
      state.publicKey = sanitizeWgPublicKey(persisted.publicKey);
    }
    if (persisted.privateKey && typeof persisted.privateKey === 'string') {
      state.privateKey = persisted.privateKey.trim();
    }
    if (Number.isInteger(Number(persisted.nextHostOctet)) && Number(persisted.nextHostOctet) >= 2) {
      state.nextHostOctet = Math.min(254, Number(persisted.nextHostOctet));
    }
    if (Array.isArray(persisted.peers)) {
      state.peers = persisted.peers.slice(0, 50);
    }
  }

  return state;
}

export async function saveVpsWgConfig(env = {}, updates = {}) {
  const current = await loadVpsWgConfig(env);
  const next = { ...current };

  if (updates.iface !== undefined) next.iface = sanitizeIface(updates.iface);
  if (updates.port !== undefined) {
    const p = Number(updates.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      throw new Error('WireGuard 监听端口必须在 1–65535 之间');
    }
    next.port = p;
  }
  if (updates.endpoint !== undefined) {
    const rawEp = String(updates.endpoint || '').trim();
    if (!rawEp) {
      next.endpoint = '';
    } else {
      const cleanEp = sanitizeEndpoint(rawEp, next.port);
      if (!cleanEp) throw new Error('VPS Endpoint 格式无效（示例：1.2.3.4:51820 或 wg.example.com:51820）');
      next.endpoint = cleanEp;
    }
  }
  if (updates.publicKey !== undefined) {
    const rawPk = String(updates.publicKey || '').trim();
    if (!rawPk) {
      next.publicKey = '';
    } else {
      const cleanPk = sanitizeWgPublicKey(rawPk);
      if (!cleanPk) throw new Error('VPS 服务端公钥格式无效（应为 44 位 Base64 X25519 公钥）');
      next.publicKey = cleanPk;
    }
  }
  if (updates.privateKey !== undefined) {
    next.privateKey = String(updates.privateKey || '').trim();
  }
  if (updates.subnetPrefix !== undefined || updates.subnet !== undefined) {
    next.subnetPrefix = sanitizeSubnetPrefix(updates.subnetPrefix ?? updates.subnet);
  }
  if (updates.dns !== undefined) {
    next.dns = String(updates.dns || DEFAULT_DNS).trim().slice(0, 120) || DEFAULT_DNS;
  }
  if (updates.mtu !== undefined) {
    next.mtu = Math.max(576, Math.min(Number(updates.mtu) || DEFAULT_MTU, 1500));
  }
  if (updates.nextHostOctet !== undefined) {
    const oct = Number(updates.nextHostOctet);
    if (Number.isInteger(oct) && oct >= 2 && oct <= 254) next.nextHostOctet = oct;
  }
  if (Array.isArray(updates.peers)) {
    next.peers = updates.peers.slice(0, 50);
  }

  memoryVpsWgState = next;
  const serialized = JSON.stringify(next);

  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)').run();
      await env.DB.prepare(
        'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      )
        .bind('vps_wg_config', serialized)
        .run();
      return { backend: 'D1', persistent: true, config: next };
    } catch {
      // fall through
    }
  }

  if (env.KV && typeof env.KV.put === 'function') {
    try {
      await env.KV.put('vps_wg_config', serialized);
      return { backend: 'KV', persistent: true, config: next };
    } catch {
      // fall through
    }
  }

  return { backend: '内存会话 (建议挂载 /data 或绑定 KV 持久保存)', persistent: false, config: next };
}

export function sanitizePeerSummary(p) {
  if (!p || typeof p !== 'object') return null;
  const octet = Number(p.octet) || 0;
  const id = String(p.id || `vpswg-${octet || 'peer'}`).trim();
  const name = String(p.name || p.label || `北极狐-VPS-WG-${octet || 'peer'}`).trim();
  return {
    id,
    name,
    label: p.label || name,
    octet,
    publicKey: p.publicKey || '',
    v4: p.v4 || '',
    v6: p.v6 || '',
    createdAt: p.createdAt || '',
  };
}

export function buildVpsWgServerSetup(cfg = {}, latestPeer = null) {
  const iface = sanitizeIface(cfg.iface || 'wg0');
  const listenPort = Number(cfg.port) || DEFAULT_PORT;
  const serverPrivateKey = cfg.privateKey || '<替换为你的_VPS_WireGuard_PrivateKey>';
  const peers = Array.isArray(cfg.peers) ? cfg.peers : [];
  const wg0Conf = buildHostWgSetupScript({
    privateKey: serverPrivateKey,
    subnetPrefix: cfg.subnetPrefix || DEFAULT_SUBNET_PREFIX,
    v6Prefix: cfg.v6Prefix || DEFAULT_V6_PREFIX,
    port: listenPort,
    iface,
    peers,
  });
  let wgAddPeerCmd = '';
  if (latestPeer && latestPeer.publicKey) {
    const allowed = [latestPeer.v4, latestPeer.v6].filter(Boolean).join(',');
    wgAddPeerCmd = latestPeer.presharedKey
      ? `wg set ${iface} peer ${latestPeer.publicKey} preshared-key <(echo '${latestPeer.presharedKey}') allowed-ips ${allowed}`
      : `wg set ${iface} peer ${latestPeer.publicKey} allowed-ips ${allowed}`;
  }
  return {
    iface,
    listenPort,
    serverPublicKey: cfg.publicKey || '',
    wg0Conf,
    wgAddPeerCmd,
  };
}

function redactPublicConfig(cfg) {
  return {
    iface: cfg.iface,
    endpoint: cfg.endpoint,
    port: cfg.port,
    subnetPrefix: cfg.subnetPrefix,
    v6Prefix: cfg.v6Prefix,
    dns: cfg.dns,
    mtu: cfg.mtu,
    publicKey: cfg.publicKey,
    hasServerPrivateKey: Boolean(cfg.privateKey),
    nextHostOctet: cfg.nextHostOctet,
    registeredCount: Array.isArray(cfg.peers) ? cfg.peers.length : 0,
  };
}

export async function deleteVpsWgPeer(env = {}, targetId = '') {
  const cleanId = String(targetId || '').trim();
  const current = await loadVpsWgConfig(env);
  const nextPeers = (current.peers || []).filter((p) => {
    const summary = sanitizePeerSummary(p);
    return summary && summary.id !== cleanId;
  });
  const saved = await saveVpsWgConfig(env, { peers: nextPeers });
  return {
    ok: true,
    backend: saved.backend,
    persistent: saved.persistent,
    config: redactPublicConfig(saved.config),
    peers: (saved.config.peers || []).map(sanitizePeerSummary).filter(Boolean),
    serverSetup: buildVpsWgServerSetup(saved.config),
  };
}

export async function resetVpsWgConfig(env = {}) {
  memoryVpsWgState = null;
  const saved = await saveVpsWgConfig(env, {
    endpoint: '',
    publicKey: '',
    privateKey: '',
    nextHostOctet: 2,
    peers: [],
  });
  return {
    ok: true,
    backend: saved.backend,
    persistent: saved.persistent,
    initialized: false,
    serverPublicKey: '',
    config: redactPublicConfig(saved.config),
    peers: [],
  };
}

export async function detectVpsWgCapabilities({
  env = {},
  platform = 'cloudflare',
  udpRelaySupported = false,
  reqHost = '',
  vpsWgHost = null,
} = {}) {
  const activePlatform = String(env.DEPLOY_PLATFORM || platform || 'cloudflare').toLowerCase();
  const saved = await loadVpsWgConfig(env);
  const canHostNode = Boolean(udpRelaySupported) && activePlatform !== 'cloudflare' && activePlatform !== 'vercel';

  let kernel = {
    runtime: canHostNode ? 'node' : activePlatform,
    wgCliAvailable: false,
    wgInterfaceUp: false,
    iface: saved.iface,
    listenPort: null,
    publicKey: '',
  };
  let detectedPublicIp = '';

  if (canHostNode && vpsWgHost) {
    const [kProbe, pubIp] = await Promise.all([
      typeof vpsWgHost.probeKernelInterface === 'function'
        ? vpsWgHost.probeKernelInterface(saved.iface).catch(() => kernel)
        : kernel,
      !saved.endpoint && typeof vpsWgHost.detectPublicIp === 'function'
        ? vpsWgHost.detectPublicIp().catch(() => '')
        : '',
    ]);
    kernel = { ...kernel, ...kProbe };
    detectedPublicIp = pubIp || '';
  }

  const effectivePort = kernel.listenPort || saved.port || DEFAULT_PORT;
  const fallbackHost = detectedPublicIp || String(reqHost || '').split(':')[0] || '';
  const suggestedEndpoint =
    saved.endpoint ||
    (fallbackHost && !/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)$/i.test(fallbackHost)
      ? `${fallbackHost}:${effectivePort}`
      : '');
  const effectivePublicKey = kernel.publicKey || saved.publicKey || '';

  let mode = 'unsupported';
  let statusText = '';
  if (!canHostNode) {
    mode = 'unsupported';
    statusText =
      activePlatform === 'vercel'
        ? '当前为 Vercel Serverless 环境，不支持本机 UDP/WireGuard 服务端，请改用 Docker / cloady.io / VPS 部署，或手动填入外部 VPS 公钥/Endpoint 生成客户端配置。'
        : '当前为 Cloudflare Workers / Pages 边缘无服务器环境，不允许直接运行本机 WireGuard 服务端或非 53 UDP 中继。请使用 Docker / cloady.io / VPS 部署启用一键注册，或使用上方 WARP 注册。';
  } else if (kernel.wgInterfaceUp) {
    mode = 'kernel';
    statusText = `✅ 宿主机内核接口 ${kernel.iface} 已运行（端口 ${effectivePort}），点击一键注册将实时下发客户端密钥并写入内核 Peer 白名单。`;
  } else {
    mode = 'container';
    statusText =
      '🐳 已运行在 Node.js / Docker 容器环境（支持 TCP 443 WSS-UDP 中继 & 客户端一键注册）：可点击「🔑 一键生成服务端 wg0.conf」在宿主机启用内核 WireGuard，或直接填入已有 VPS 的公钥与 Endpoint 一键注册节点。';
  }

  const peers = (saved.peers || []).map(sanitizePeerSummary).filter(Boolean);
  const mergedCfg = {
    ...saved,
    endpoint: saved.endpoint || suggestedEndpoint,
    port: effectivePort,
    publicKey: effectivePublicKey,
  };
  return {
    supported: canHostNode,
    platform: activePlatform,
    mode,
    statusText,
    kernel,
    detectedPublicIp,
    suggestedEndpoint,
    effectivePublicKey,
    serverReady: Boolean(effectivePublicKey && (saved.endpoint || suggestedEndpoint)),
    peers,
    ...(effectivePublicKey ? { serverSetup: buildVpsWgServerSetup(mergedCfg) } : {}),
    config: redactPublicConfig(mergedCfg),
  };
}

function buildHostWgSetupScript({ privateKey, subnetPrefix, v6Prefix, port, iface, peers = [] }) {
  const peerBlocks = peers
    .map(
      (p) =>
        `\n[Peer]\n# ${p.label || p.v4}\nPublicKey = ${p.publicKey}\n${p.presharedKey ? `PresharedKey = ${p.presharedKey}\n` : ''}AllowedIPs = ${p.v4}, ${p.v6}\n`,
    )
    .join('');

  return [
    `[Interface]`,
    `PrivateKey = ${privateKey}`,
    `Address = ${subnetPrefix}.1/24, ${v6Prefix}1/64`,
    `ListenPort = ${port}`,
    `SaveConfig = false`,
    `PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE`,
    `PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE`,
    peerBlocks,
  ].join('\n');
}

export async function initVpsWgServer({
  env = {},
  platform = 'docker',
  udpRelaySupported = false,
  reqHost = '',
  vpsWgHost = null,
  overrides = {},
} = {}) {
  const current = await loadVpsWgConfig(env);
  const { privateKey, publicKey } = await generateX25519KeyPair();

  let detectedIp = '';
  if (!overrides.endpoint && !current.endpoint && vpsWgHost && typeof vpsWgHost.detectPublicIp === 'function') {
    detectedIp = await vpsWgHost.detectPublicIp().catch(() => '');
  }
  const cleanPort = Math.max(1, Math.min(Number(overrides.port || current.port || DEFAULT_PORT), 65535));
  const fallbackHost = detectedIp || String(reqHost || '').split(':')[0] || 'YOUR_VPS_IP';
  const endpoint = overrides.endpoint
    ? sanitizeEndpoint(overrides.endpoint, cleanPort)
    : current.endpoint || `${fallbackHost}:${cleanPort}`;
  const subnetPrefix = sanitizeSubnetPrefix(overrides.subnetPrefix || overrides.subnet || current.subnetPrefix);
  const dns = String(overrides.dns || current.dns || DEFAULT_DNS).trim() || DEFAULT_DNS;
  const mtu = Math.max(576, Math.min(Number(overrides.mtu || current.mtu || DEFAULT_MTU), 1500));
  const iface = sanitizeIface(overrides.iface || current.iface);

  const saved = await saveVpsWgConfig(env, {
    iface,
    port: cleanPort,
    endpoint,
    subnetPrefix,
    dns,
    mtu,
    publicKey,
    privateKey,
  });

  const serverConf = buildHostWgSetupScript({
    privateKey,
    subnetPrefix,
    v6Prefix: saved.config.v6Prefix,
    port: cleanPort,
    iface,
    peers: saved.config.peers,
  });

  const oneLineInstallCmd = [
    `cat <<'EOF' > /etc/wireguard/${iface}.conf`,
    serverConf.trim(),
    `EOF`,
    `chmod 600 /etc/wireguard/${iface}.conf && wg-quick down ${iface} 2>/dev/null || true; wg-quick up ${iface}`,
  ].join('\n');

  const caps = await detectVpsWgCapabilities({ env, platform, udpRelaySupported, reqHost, vpsWgHost });
  return {
    ok: true,
    backend: saved.backend,
    persistent: saved.persistent,
    publicKey,
    endpoint,
    iface,
    serverConf,
    oneLineInstallCmd,
    serverSetup: buildVpsWgServerSetup(saved.config),
    peers: caps.peers,
    capabilities: caps,
  };
}

function buildConf({ privateKey, v4, v6, peerPublicKey, presharedKey = '', endpoint, mtu = 1280, dns = DEFAULT_DNS }) {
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

function isIpAddress(host) {
  const clean = String(host || '').replace(/^\[|\]$/g, '').trim();
  if (!clean) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  return clean.includes(':');
}

function buildVlessDetourOutbound({ tunnel, omitEarlyData = false, enableEch = false, includeDomainResolver = true }) {
  const cleanHost = String(tunnel.host || '').trim() || 'your-domain.example.com';
  const targetServer = String(tunnel.server || '').trim() || cleanHost;
  const path = String(tunnel.wsPath || (omitEarlyData ? '/' : '/?ed=2560'));
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const useTls = tunnel.tls !== false;

  const out = {
    type: 'vless',
    tag: WSS_TUNNEL_TAG,
    server: targetServer,
    server_port: Number(tunnel.port) || (useTls ? 443 : 80),
    uuid: tunnel.uuid,
    ...(includeDomainResolver && !isIpAddress(targetServer) ? { domain_resolver: 'direct-dns' } : {}),
    transport: {
      type: 'ws',
      path: normalizedPath,
      headers: { Host: cleanHost },
      ...(!omitEarlyData
        ? {
            max_early_data: 2560,
            early_data_header_name: 'Sec-WebSocket-Protocol',
          }
        : {}),
    },
  };
  if (useTls) {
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

function buildModernVpsWgJson({
  name,
  v4,
  v6,
  privateKey,
  peerPublicKey,
  presharedKey,
  server,
  serverPort,
  mtu,
  useDetour,
  tunnel,
  includeMixedInbound = false,
}) {
  const omitEarlyData = Boolean(tunnel?.disableEarlyData);
  const enableEch = Boolean(tunnel?.enableEch);
  const wgEndpoint = {
    type: 'wireguard',
    tag: name,
    system: false,
    mtu,
    address: [v4, v6].filter(Boolean),
    private_key: privateKey,
    peers: [
      {
        address: server,
        port: serverPort,
        public_key: peerPublicKey,
        ...(presharedKey ? { pre_shared_key: presharedKey } : {}),
        allowed_ips: ['0.0.0.0/0', '::/0'],
        persistent_keepalive_interval: 25,
      },
    ],
    ...(!isIpAddress(server) ? { domain_resolver: 'direct-dns' } : {}),
    ...(useDetour ? { detour: WSS_TUNNEL_TAG } : {}),
  };

  const outbounds = [];
  if (useDetour && tunnel?.host && tunnel?.uuid) {
    outbounds.push(buildVlessDetourOutbound({ tunnel, omitEarlyData, enableEch, includeDomainResolver: true }));
  }
  outbounds.push({ type: 'direct', tag: 'direct' });

  const bootstrapDomains = [
    ...new Set(
      [server, useDetour ? tunnel?.host : '', useDetour ? tunnel?.server : ''].filter((h) => h && !isIpAddress(h)),
    ),
  ];
  const dnsRules = bootstrapDomains.length
    ? [{ domain: bootstrapDomains, action: 'route', server: 'direct-dns' }]
    : [];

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
            detour: name,
          },
          { tag: 'direct-dns', type: 'local' },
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
        final: name,
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

function buildNekoboxVpsWgJson({
  name,
  v4,
  v6,
  privateKey,
  peerPublicKey,
  presharedKey,
  server,
  serverPort,
  mtu,
  useDetour,
  tunnel,
}) {
  const omitEarlyData = Boolean(tunnel?.disableEarlyData);
  const enableEch = Boolean(tunnel?.enableEch);
  const wgOutbound = {
    type: 'wireguard',
    tag: name,
    server,
    server_port: serverPort,
    local_address: [v4, v6].filter(Boolean),
    private_key: privateKey,
    peer_public_key: peerPublicKey,
    ...(presharedKey ? { pre_shared_key: presharedKey } : {}),
    mtu,
    ...(useDetour ? { detour: WSS_TUNNEL_TAG } : {}),
  };

  const outbounds = [wgOutbound];
  if (useDetour && tunnel?.host && tunnel?.uuid) {
    outbounds.push(buildVlessDetourOutbound({ tunnel, omitEarlyData, enableEch, includeDomainResolver: false }));
  }
  outbounds.push({ type: 'direct', tag: 'direct' }, { type: 'dns', tag: 'dns-out' }, { type: 'block', tag: 'block' });

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          { tag: 'remote-dns', address: 'https://8.8.8.8/dns-query', detour: name },
          { tag: 'local-dns', address: 'local', detour: 'direct' },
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
        final: name,
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

function buildV2rayngVpsWgJson({
  name,
  v4,
  v6,
  privateKey,
  peerPublicKey,
  presharedKey,
  server,
  serverPort,
  mtu,
  useDetour,
  tunnel,
}) {
  const useTls = tunnel?.tls !== false;
  const cleanHost = String(tunnel?.host || '').trim() || 'your-domain.example.com';
  const targetServer = String(tunnel?.server || '').trim() || cleanHost;
  const wsPath = String(tunnel?.wsPath || '/?ed=2560');
  const outbounds = [
    {
      tag: name,
      protocol: 'wireguard',
      settings: {
        secretKey: privateKey,
        address: [v4, v6].filter(Boolean),
        peers: [
          {
            publicKey: peerPublicKey,
            ...(presharedKey ? { preSharedKey: presharedKey } : {}),
            allowedIPs: ['0.0.0.0/0', '::/0'],
            endpoint: `${server}:${serverPort}`,
            keepAlive: 25,
          },
        ],
        mtu,
      },
      ...(useDetour && tunnel?.host && tunnel?.uuid ? { proxySettings: { tag: WSS_TUNNEL_TAG } } : {}),
    },
  ];
  if (useDetour && tunnel?.host && tunnel?.uuid) {
    outbounds.push({
      tag: WSS_TUNNEL_TAG,
      protocol: 'vless',
      settings: {
        vnext: [{ address: targetServer, port: Number(tunnel.port) || (useTls ? 443 : 80), users: [{ id: tunnel.uuid, encryption: 'none' }] }],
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
                ...(tunnel.enableEch ? { echConfigList: DEFAULT_ECH_CONFIG } : {}),
              },
            }
          : {}),
        wsSettings: {
          path: wsPath.startsWith('/') ? wsPath : `/${wsPath}`,
          host: cleanHost,
          headers: { Host: cleanHost },
        },
      },
    });
  }
  outbounds.push({ tag: 'direct', protocol: 'freedom', settings: {} }, { tag: 'block', protocol: 'blackhole', settings: {} });

  return JSON.stringify(
    {
      log: { loglevel: 'warning' },
      dns: { servers: ['https+local://8.8.8.8/dns-query', 'localhost'] },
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
          { type: 'field', port: '0-65535', outboundTag: name },
        ],
      },
    },
    null,
    2,
  );
}

function buildQrSvg(conf) {
  const qr = qrcode(0, 'M');
  qr.addData(conf, 'Byte');
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}

export async function registerVpsWgPeer({
  env = {},
  platform = 'cloudflare',
  udpRelaySupported = false,
  reqHost = '',
  vpsWgHost = null,
  tunnel = null,
  wssTunnel = true,
  usePsk = true,
  peerName = '',
  serverOverride = {},
} = {}) {
  const caps = await detectVpsWgCapabilities({ env, platform, udpRelaySupported, reqHost, vpsWgHost });
  let cfg = await loadVpsWgConfig(env);

  const mergedPort = Math.max(1, Math.min(Number(serverOverride?.port || caps.kernel.listenPort || cfg.port || DEFAULT_PORT), 65535));
  let peerPublicKey = sanitizeWgPublicKey(serverOverride?.publicKey || caps.effectivePublicKey || '');
  let autoInitedServerConf = '';

  // Auto-initialize a persistent X25519 VPS server keypair on supported Node/Docker platforms if not yet present
  if (!peerPublicKey) {
    if (!caps.supported) {
      throw new Error('当前运行平台（Cloudflare Workers / Pages / Vercel）无法自动建立 VPS WireGuard 服务端，请部署到 Docker / VPS，或手动填写外部 VPS 公钥。');
    }
    const initRes = await initVpsWgServer({
      env,
      platform,
      udpRelaySupported,
      reqHost,
      vpsWgHost,
      overrides: { ...serverOverride, port: mergedPort },
    });
    cfg = await loadVpsWgConfig(env);
    peerPublicKey = initRes.publicKey;
    autoInitedServerConf = initRes.serverConf;
  }

  const endpoint = sanitizeEndpoint(
    serverOverride?.endpoint || cfg.endpoint || caps.suggestedEndpoint,
    mergedPort,
  );
  if (!endpoint) {
    throw new Error('缺少 VPS WireGuard 对端接入地址 (Endpoint)，请先填写 VPS 公网 IP:端口（如 1.2.3.4:51820）');
  }

  const subnetPrefix = sanitizeSubnetPrefix(serverOverride?.subnetPrefix || serverOverride?.subnet || cfg.subnetPrefix);
  const v6Prefix = cfg.v6Prefix || DEFAULT_V6_PREFIX;
  const mtu = Math.max(576, Math.min(Number(serverOverride?.mtu || cfg.mtu || DEFAULT_MTU), 1500));
  const dns = String(serverOverride?.dns || cfg.dns || DEFAULT_DNS).trim() || DEFAULT_DNS;

  const usedOctets = new Set((cfg.peers || []).map((p) => Number(p.octet)).filter(Boolean));
  let octet = Number(cfg.nextHostOctet) || 2;
  for (let attempt = 0; attempt < 252; attempt++) {
    const candidate = ((octet - 2 + attempt) % 253) + 2;
    if (!usedOctets.has(candidate)) {
      octet = candidate;
      break;
    }
  }

  const v4 = `${subnetPrefix}.${octet}/32`;
  const v6 = `${v6Prefix}${octet}/128`;
  const { privateKey, publicKey: clientPublicKey } = await generateX25519KeyPair();
  const presharedKey = usePsk ? generatePresharedKey() : '';
  const cleanLabel = String(peerName || `北极狐-VPS-WG-${octet}`).trim().slice(0, 64);

  let kernelStatus = { kernelApplied: false, detail: 'container/manual mode' };
  if (caps.supported && caps.kernel.wgInterfaceUp && vpsWgHost && typeof vpsWgHost.authorizePeer === 'function') {
    kernelStatus = await vpsWgHost.authorizePeer({
      iface: cfg.iface || 'wg0',
      publicKey: clientPublicKey,
      presharedKey,
      allowedIps: `${v4},${v6}`,
    });
  }

  const peerId = `vpswg-${octet}-${Date.now().toString(36)}`;
  const peerRecord = {
    id: peerId,
    octet,
    name: cleanLabel,
    label: cleanLabel,
    publicKey: clientPublicKey,
    ...(presharedKey ? { presharedKey } : {}),
    v4,
    v6,
    createdAt: new Date().toISOString(),
  };

  const nextOctet = octet >= 254 ? 2 : octet + 1;
  const nextPeers = [peerRecord, ...(cfg.peers || []).filter((p) => p.octet !== octet)].slice(0, 50);
  const saveRes = await saveVpsWgConfig(env, {
    endpoint,
    publicKey: peerPublicKey,
    port: mergedPort,
    subnetPrefix,
    dns,
    mtu,
    nextHostOctet: nextOctet,
    peers: nextPeers,
  });

  const { server, port: serverPort } = splitEndpointHostPort(endpoint, mergedPort);
  const useDetour = Boolean(wssTunnel && udpRelaySupported && tunnel?.host && tunnel?.uuid);
  const conf = buildConf({ privateKey, v4, v6, peerPublicKey, presharedKey, endpoint, mtu, dns });
  const uriHost = server.includes(':') && !server.startsWith('[') ? `[${server}]` : server;
  const linkParams = new URLSearchParams({
    address: `${v4},${v6}`,
    publickey: peerPublicKey,
    ...(presharedKey ? { presharedkey: presharedKey } : {}),
    mtu: String(mtu),
  });
  const link = `wireguard://${encodeURIComponent(privateKey)}@${uriHost}:${serverPort}/?${linkParams.toString()}#${encodeURIComponent(cleanLabel)}`;

  const serverPeerSnippet = [
    `[Peer]`,
    `# ${cleanLabel} (${peerRecord.createdAt})`,
    `PublicKey = ${clientPublicKey}`,
    ...(presharedKey ? [`PresharedKey = ${presharedKey}`] : []),
    `AllowedIPs = ${v4}, ${v6}`,
  ].join('\n');

  const singbox = buildModernVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel,
    includeMixedInbound: false,
  });
  const karing = buildModernVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel,
    includeMixedInbound: true,
  });
  const nekobox = buildNekoboxVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel,
  });
  const v2rayng = buildV2rayngVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel,
  });

  const slug = `vps-${octet}`;
  const peerSummary = sanitizePeerSummary(peerRecord);
  const peerSummaries = (saveRes.config.peers || []).map(sanitizePeerSummary).filter(Boolean);
  const serverSetup = buildVpsWgServerSetup(saveRes.config, peerRecord);
  return {
    kind: 'vps-wg',
    id: peerId,
    name: cleanLabel,
    endpoint,
    v4,
    v6,
    privateKey,
    clientPublicKey,
    peerPublicKey,
    ...(presharedKey ? { presharedKey } : {}),
    reserved: [],
    wssTunnel: useDetour,
    udpRelaySupported,
    kernelApplied: kernelStatus.kernelApplied,
    kernelDetail: kernelStatus.detail || '',
    serverPeerSnippet,
    ...(autoInitedServerConf ? { autoInitedServerConf } : {}),
    serverSetup,
    peer: peerSummary,
    peers: peerSummaries,
    backend: saveRes.backend,
    persistent: saveRes.persistent,
    confFileName: `bjh-${slug}.conf`,
    zipFileName: `bjh-${slug}.zip`,
    singboxFileName: `beijihu-${slug}-singbox.json`,
    karingFileName: `beijihu-${slug}-karing.json`,
    nekoboxFileName: `beijihu-${slug}-nekobox.json`,
    v2rayngFileName: `beijihu-${slug}-v2rayng.json`,
    conf,
    wireguardConf: conf,
    singbox,
    karing,
    nekobox,
    v2rayng,
    link,
    wireguardLink: link,
    qrSvg: buildQrSvg(conf),
  };
}
