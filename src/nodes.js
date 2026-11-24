// Generates actual client links only for working protocols:
// VLESS over WebSocket (Worker native) and SOCKS5 (VLESS-to-SOCKS5 local/LAN bridge + configured remote SOCKS5 exits).
import { POPULAR_REGIONS, parseRegionExitSpec } from './regions.js';
import { parseUpstreamProxy, maskUpstreamProxy } from './vless-core.js';

// A deployment hostname is the only safe default: arbitrary Cloudflare anycast IPs
// and third-party domains do not route to this particular Worker/Pages project.
export const DEFAULT_PREFERRED = [];

export const TLS_PORTS = [443, 8443, 2053, 2083, 2087, 2096];
export const HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
const DEFAULT_WS_PATH = '/?ed=2560';

function buildRegionWsPath(baseWsPath, regionCode, strictRegion = false) {
  let path = normalizeWsPath(baseWsPath);
  if (regionCode) {
    path += (path.includes('?') ? '&' : '?') + `region=${encodeURIComponent(regionCode)}`;
  }
  if (strictRegion) {
    path += (path.includes('?') ? '&' : '?') + 'strict=1';
  }
  return path;
}

function toBase64(str) {
  if (typeof btoa === 'function') {
    return btoa(unescape(encodeURIComponent(str)));
  }
  if (typeof globalThis.Buffer !== 'undefined') {
    return globalThis.Buffer.from(str).toString('base64');
  }
  return '';
}

export function normalizeWsPath(p) {
  if (!p) return DEFAULT_WS_PATH;
  let path = p.startsWith('/') ? p : `/${p}`;
  if (!path.includes('?')) {
    path += '?ed=2560';
  } else if (!path.includes('ed=')) {
    path += '&ed=2560';
  }
  return path;
}

function splitAddrAndPort(rawAddr) {
  const s = String(rawAddr || '').trim();
  if (!s) return { addr: '', port: undefined };
  if (s.startsWith('[')) {
    const end = s.indexOf(']');
    if (end !== -1) {
      const host = s.slice(1, end).trim();
      const rest = s.slice(end + 1).trim();
      if (rest.startsWith(':')) {
        const p = Number(rest.slice(1));
        if (Number.isInteger(p) && p >= 1 && p <= 65535) return { addr: host, port: p };
      }
      return { addr: host, port: undefined };
    }
  }
  const firstColon = s.indexOf(':');
  const lastColon = s.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = s.slice(0, firstColon).trim();
    const p = Number(s.slice(firstColon + 1).trim());
    if (host && Number.isInteger(p) && p >= 1 && p <= 65535) {
      return { addr: host, port: p };
    }
  }
  return { addr: s, port: undefined };
}

function formatUriHost(addr) {
  if (!addr) return '';
  if (addr.includes(':') && !addr.startsWith('[')) return `[${addr}]`;
  return addr;
}

export function parsePreferred(envValue) {
  if (!envValue) return [];
  const items = String(envValue)
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const hashIndex = s.indexOf('#');
      const rawAddr = hashIndex === -1 ? s : s.slice(0, hashIndex);
      const rawNote = hashIndex === -1 ? '' : s.slice(hashIndex + 1);
      const { addr, port } = splitAddrAndPort(rawAddr);
      return { addr, port, note: (rawNote || '自定义').trim() };
    })
    .filter((item) => Boolean(item.addr));
  return items.length ? items : DEFAULT_PREFERRED;
}

/**
 * 1. [VLESS] Standard Link (WS + TLS or WS plain on HTTP_PORTS)
 */
export function vlessLink({ uuid, address, port, host, name, wsPath, enableFragment = false }) {
  const useTls = !HTTP_PORTS.includes(Number(port));
  const params = new URLSearchParams({
    encryption: 'none',
    security: useTls ? 'tls' : 'none',
    ...(useTls
      ? {
          sni: host,
          fp: 'chrome',
          alpn: 'h2,http/1.1',
          ...(enableFragment ? { fragment: '10-20,10-20,tlshello' } : {}),
        }
      : {}),
    type: 'ws',
    host,
    path: wsPath || DEFAULT_WS_PATH,
  });
  return `vless://${uuid}@${formatUriHost(address)}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}

/**
 * 2. [VMess] Standard Link (Base64 JSON, WS + TLS)
 */
export function vmessLink({ uuid, address, port, host, name, wsPath }) {
  const vmessConfig = {
    v: '2',
    ps: name,
    add: address,
    port: String(port),
    id: uuid,
    aid: '0',
    scy: 'auto',
    net: 'ws',
    type: 'none',
    host: host,
    path: wsPath || DEFAULT_WS_PATH,
    tls: 'tls',
    sni: host,
    alpn: 'h2,http/1.1',
    fp: 'chrome',
  };
  const jsonStr = JSON.stringify(vmessConfig);
  const base64 = toBase64(jsonStr);
  return `vmess://${base64}`;
}

/**
 * 3. [Trojan] Standard Link (WS + TLS)
 */
export function trojanLink({ password, address, port, host, name, wsPath }) {
  const params = new URLSearchParams({
    security: 'tls',
    sni: host,
    alpn: 'h2,http/1.1',
    type: 'ws',
    host,
    path: wsPath || DEFAULT_WS_PATH,
  });
  return `trojan://${encodeURIComponent(password)}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}

/**
 * 4. [Shadowsocks] Standard SIP002 Link with WebSocket Plugin
 */
export function shadowsocksLink({ password, address, port, host, name, wsPath }) {
  // Method: chacha20-ietf-poly1305 or aes-256-gcm
  const method = 'chacha20-ietf-poly1305';
  const userInfo = `${method}:${password}`;
  const base64User = toBase64(userInfo);
  const pluginStr = `v2ray-plugin;tls;host=${host};path=${wsPath || DEFAULT_WS_PATH}`;
  const pluginParam = encodeURIComponent(pluginStr);
  return `ss://${base64User}@${address}:${port}/?plugin=${pluginParam}#${encodeURIComponent(name)}`;
}

/**
 * 5. [SOCKS5] Standard Link (with optional credentials & IPv6 safety)
 */
export function socksLink({ username, uuid, password, address, port, name }) {
  const userVal = username !== undefined ? String(username) : String(uuid || '');
  const passVal = password !== undefined ? String(password) : '';
  let auth = '';
  if (userVal && passVal) {
    auth = `${encodeURIComponent(userVal)}:${encodeURIComponent(passVal)}@`;
  } else if (userVal) {
    auth = `${encodeURIComponent(userVal)}@`;
  }
  const suffix = name ? `#${encodeURIComponent(name)}` : '';
  return `socks5://${auth}${formatUriHost(address)}:${port}${suffix}`;
}

/**
 * [Telegram] One-click SOCKS5 proxy link
 */
export function telegramSocksLink({ username, password, address, port }) {
  const params = new URLSearchParams({
    server: String(address),
    port: String(port),
  });
  if (username) params.set('user', String(username));
  if (password) params.set('pass', String(password));
  return `tg://socks?${params.toString()}`;
}

function escapeYaml(str) {
  return String(str ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/**
 * 6. [HTTP] Standard HTTPS Proxy Link
 */
export function httpLink({ uuid, password, address, port, host, name }) {
  const user = encodeURIComponent(uuid);
  const pass = encodeURIComponent(password);
  return `https://${user}:${pass}@${address}:${port}#${encodeURIComponent(name)}`;
}

/**
 * 7. [Wireguard] Standard Link (WARP)
 */
export function wireguardLink({ address, port, name, publicKey, privateKey, clientIp }) {
  const pub = publicKey || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wMbgyo=';
  const priv = privateKey || 'aGVsby13b3JsZC1wcml2YXRlLWtleS1kZW1vCg==';
  const ip = clientIp || '172.16.0.2/32';
  return `wireguard://${priv}@${address}:${port}?publickey=${encodeURIComponent(pub)}&address=${encodeURIComponent(ip)}#${encodeURIComponent(name)}`;
}

/**
 * 8. [Hysteria2] Standard Link
 */
export function hysteria2Link({ password, address, port, host, name }) {
  const params = new URLSearchParams({
    sni: host,
    insecure: '1',
    alpn: 'h3',
  });
  return `hy2://${encodeURIComponent(password)}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}

/**
 * TUIC Link (maintained for backward compatibility)
 */
export function tuicLink({ uuid, password, address, port, host, name }) {
  const params = new URLSearchParams({
    congestion_control: 'bbr',
    alpn: 'h3',
    sni: host,
    udp_relay_mode: 'native',
    allow_insecure: '1',
  });
  return `tuic://${uuid}:${password}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}

/**
 * Build real, usable SOCKS5 nodes:
 *  1) Local/LAN multi-region VLESS-to-SOCKS5 bridge nodes (ports 1080..1092 via sing-box)
 *  2) Optionally, configured remote SOCKS5 landing exits (SOCKS5 / UPSTREAM_PROXY / EXIT_*)
 */
export function buildSocksNodes(cfg = {}) {
  const socksHost = String(cfg.socksHost || '127.0.0.1').trim() || '127.0.0.1';
  const rawBasePort = Number(cfg.socksPort || cfg.socksBasePort);
  const socksBasePort = Number.isInteger(rawBasePort) && rawBasePort >= 1 && rawBasePort <= 65000 ? rawBasePort : 1080;
  const socksUser = String(cfg.socksUser || '').trim();
  const socksPass = String(cfg.socksPass || '').trim();
  const regionExits = cfg.regionExits || {};

  const regionFilter = cfg.region
    ? String(cfg.region)
        .split(/[\s,]+/)
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean)
    : null;

  const list = [];

  if (!regionFilter?.length) {
    const autoName = '北极狐-SOCKS5-⚡自动优选';
    list.push({
      type: 'socks',
      mode: 'bridge',
      name: autoName,
      region: 'AUTO',
      regionFlag: '⚡',
      regionName: '自动优选',
      address: socksHost,
      port: socksBasePort,
      username: socksUser,
      password: socksPass,
      hasAuth: Boolean(socksUser || socksPass),
      landingConfigured: Object.keys(regionExits).length > 0,
      inboundTag: 'local-socks5',
      link: socksLink({ username: socksUser, password: socksPass, address: socksHost, port: socksBasePort, name: autoName }),
      tgLink: telegramSocksLink({ username: socksUser, password: socksPass, address: socksHost, port: socksBasePort }),
    });
  }

  POPULAR_REGIONS.forEach((region, idx) => {
    if (regionFilter?.length && !regionFilter.includes(region.code)) return;
    const port = socksBasePort + 1 + idx;
    if (port > 65535) return;
    const exitRaw = regionExits[region.code] || '';
    const name = `北极狐-SOCKS5-${region.flag}${region.name}${exitRaw ? '-独立落地' : ''}`;
    list.push({
      type: 'socks',
      mode: 'bridge',
      name,
      region: region.code,
      regionFlag: region.flag,
      regionName: region.name,
      address: socksHost,
      port,
      username: socksUser,
      password: socksPass,
      hasAuth: Boolean(socksUser || socksPass),
      landingConfigured: Boolean(exitRaw),
      inboundTag: `local-socks5-${region.code}`,
      link: socksLink({ username: socksUser, password: socksPass, address: socksHost, port, name }),
      tgLink: telegramSocksLink({ username: socksUser, password: socksPass, address: socksHost, port }),
    });
  });

  if (cfg.includeRemoteSocks) {
    const appendRemote = (rawProxy, regionMeta) => {
      const parsed = parseUpstreamProxy(rawProxy);
      if (!parsed || parsed.type !== 'socks5') return;
      const name = `北极狐-远端SOCKS5-${regionMeta.flag}${regionMeta.name}`;
      const exposeCreds = !cfg.maskRemoteSecrets;
      const username = exposeCreds ? parsed.username : '';
      const password = exposeCreds ? parsed.password : '';
      list.push({
        type: 'socks',
        mode: 'remote',
        name,
        region: regionMeta.code,
        regionFlag: regionMeta.flag,
        regionName: regionMeta.name,
        address: parsed.host,
        port: parsed.port,
        username,
        password,
        hasAuth: Boolean(parsed.username || parsed.password),
        maskedEndpoint: maskUpstreamProxy(rawProxy),
        landingConfigured: true,
        link: socksLink({ username, password, address: parsed.host, port: parsed.port, name }),
        tgLink: telegramSocksLink({ username, password, address: parsed.host, port: parsed.port }),
      });
    };

    if (cfg.upstreamProxy && (!regionFilter?.length)) {
      appendRemote(cfg.upstreamProxy, { code: 'GLOBAL', flag: '🌐', name: '全局出口' });
    }
    for (const region of POPULAR_REGIONS) {
      if (regionFilter?.length && !regionFilter.includes(region.code)) continue;
      const exitRaw = regionExits[region.code] || '';
      if (!exitRaw) continue;
      const spec = parseRegionExitSpec(exitRaw);
      if (spec.upstreamProxy) {
        appendRemote(spec.upstreamProxy, region);
      }
    }
  }

  return list;
}

/**
 * Generate working node lists (VLESS over WebSocket + SOCKS5 nodes).
 */
export function buildNodes(cfg) {
  const uuid = cfg.uuid;
  const host = cfg.host;
  const preferred = parsePreferred(cfg.preferred);
  // Unless the operator supplies verified endpoints, connect to the actual
  // deployment hostname. Repeating public anycast IPs is not a health strategy.
  const baseEndpoints = preferred.length
    ? preferred
    : [
        {
          addr: host,
          note: '直连入口',
          tag: 'stable',
          port: 443,
        },
      ];
  const endpoints = [...baseEndpoints];
  const noTlsRequested =
    Boolean(cfg.includeNoTls) && !baseEndpoints.some((e) => HTTP_PORTS.includes(Number(e.port)));

  const regionExits = cfg.regionExits || {};
  const strictRegion = Boolean(cfg.strictRegion);
  const enableFragment = Boolean(cfg.enableFragment);
  const regionFilter = cfg.region
    ? String(cfg.region)
        .split(/[\s,]+/)
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean)
    : null;
  const activeRegions = regionFilter?.length
    ? POPULAR_REGIONS.filter((r) => regionFilter.includes(r.code))
    : POPULAR_REGIONS;
  const regionPool = activeRegions.length ? activeRegions : POPULAR_REGIONS;

  const defaultCount = Math.max(regionPool.length, preferred.length ? preferred.length : 10);
  const count = Math.max(1, Math.min(Number(cfg.count) || defaultCount, 50));
  const vless = [];

  for (let i = 0; i < count; i++) {
    const p = endpoints[i % endpoints.length];
    const region = regionPool[i % regionPool.length];
    const exitRaw = regionExits[region.code] || '';
    const exitSpec = parseRegionExitSpec(exitRaw);
    const port = Number(p.port) || 443;
    const tls = !HTTP_PORTS.includes(port);
    const indexStr = String(i + 1).padStart(2, '0');
    const landingTag = exitRaw ? `独立落地:${exitSpec.kind.toUpperCase()}` : p.note;
    const name = `北极狐-${indexStr}-${region.flag}${region.name}-${landingTag}`;
    const nodeWsPath = buildRegionWsPath(cfg.wsPath, region.code, strictRegion && Boolean(exitRaw));

    vless.push({
      type: 'vless',
      name,
      region: region.code,
      regionFlag: region.flag,
      regionName: region.name,
      landingConfigured: Boolean(exitRaw),
      landingType: exitSpec.kind,
      address: p.addr,
      port,
      tls,
      wsPath: nodeWsPath,
      isBest: Boolean(exitRaw) || p.tag === 'best' || p.note.includes('最佳推荐'),
      link: vlessLink({ uuid, address: p.addr, port, host, name, wsPath: nodeWsPath, enableFragment }),
    });
  }

  if (noTlsRequested) {
    for (let i = 0; i < count; i++) {
      const p = baseEndpoints[i % baseEndpoints.length];
      const region = regionPool[i % regionPool.length];
      const exitRaw = regionExits[region.code] || '';
      const exitSpec = parseRegionExitSpec(exitRaw);
      const indexStr = String(count + i + 1).padStart(2, '0');
      const landingTag = exitRaw ? `独立落地:${exitSpec.kind.toUpperCase()}-80` : `${p.note}-免TLS(80)`;
      const name = `北极狐-${indexStr}-${region.flag}${region.name}-${landingTag}`;
      const nodeWsPath = buildRegionWsPath(cfg.wsPath, region.code, strictRegion && Boolean(exitRaw));

      vless.push({
        type: 'vless',
        name,
        region: region.code,
        regionFlag: region.flag,
        regionName: region.name,
        landingConfigured: Boolean(exitRaw),
        landingType: exitSpec.kind,
        address: p.addr,
        port: 80,
        tls: false,
        wsPath: nodeWsPath,
        isBest: false,
        link: vlessLink({ uuid, address: p.addr, port: 80, host, name, wsPath: nodeWsPath, enableFragment: false }),
      });
    }
  }

  const socks = buildSocksNodes(cfg);

  // Do not advertise unimplemented VMess/Trojan/SS/HTTP/TUIC/Hysteria endpoints as fake Worker nodes.
  const empty = [];
  return {
    vless,
    vmess: empty,
    trojan: empty,
    shadowsocks: empty,
    socks,
    http: empty,
    wireguard: empty,
    hysteria2: empty,
    tuic: empty,
    items: vless,
  };
}

/**
 * Generate sing-box outbounds configuration.
 */
export function buildSingboxOutbounds(cfg) {
  const nodes = buildNodes(cfg);
  const outbounds = [];

  for (const n of nodes.vless) {
    const outbound = {
      type: 'vless',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      flow: '',
      transport: {
        type: 'ws',
        path: n.wsPath || normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
        max_early_data: 2560,
        early_data_header_name: 'Sec-WebSocket-Protocol',
      },
    };
    if (n.tls !== false) {
      outbound.tls = {
        enabled: true,
        server_name: cfg.host,
        utls: { enabled: true, fingerprint: 'chrome' },
      };
    }
    outbounds.push(outbound);
  }

  for (const n of nodes.vmess) {
    outbounds.push({
      type: 'vmess',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      security: 'auto',
      alter_id: 0,
      tls: {
        enabled: true,
        server_name: cfg.host,
      },
      transport: {
        type: 'ws',
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
      },
    });
  }

  for (const n of nodes.trojan) {
    outbounds.push({
      type: 'trojan',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      password: cfg.password || cfg.uuid,
      tls: {
        enabled: true,
        server_name: cfg.host,
      },
      transport: {
        type: 'ws',
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
      },
    });
  }

  for (const n of nodes.wireguard) {
    outbounds.push({
      type: 'wireguard',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      system_interface: false,
      interface_name: 'wg0',
      local_address: ['172.16.0.2/32', '2606:4700:110:8757:68b8:dfc4:405a:cb01/128'],
      private_key: '<YOUR_WARP_PRIVATE_KEY>',
      peer_public_key: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wMbgyo=',
    });
  }

  for (const n of nodes.hysteria2) {
    outbounds.push({
      type: 'hysteria2',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      password: cfg.password || cfg.uuid,
      tls: {
        enabled: true,
        server_name: cfg.host,
        insecure: true,
      },
    });
  }

  return JSON.stringify(outbounds, null, 2);
}

/**
 * Build sing-box SOCKS5 outbounds JSON from generated SOCKS5 nodes.
 */
export function buildSingboxSocksOutbounds(cfg) {
  const socksNodes = buildSocksNodes(cfg);
  const outbounds = socksNodes.map((n) => {
    const out = {
      type: 'socks',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      version: '5',
    };
    if (n.username) out.username = n.username;
    if (n.password) out.password = n.password;
    return out;
  });
  return JSON.stringify(outbounds, null, 2);
}

/**
 * Build Clash Meta (Mihomo) SOCKS5 proxies & proxy-groups YAML.
 */
export function buildClashSocksProxies(cfg) {
  const socksNodes = buildSocksNodes(cfg);
  if (!socksNodes.length) return 'proxies: []';
  const lines = ['proxies:'];
  for (const n of socksNodes) {
    lines.push(`  - name: "${escapeYaml(n.name)}"`);
    lines.push(`    type: socks`);
    lines.push(`    server: ${n.address}`);
    lines.push(`    port: ${n.port}`);
    if (n.username) lines.push(`    username: "${escapeYaml(n.username)}"`);
    if (n.password) lines.push(`    password: "${escapeYaml(n.password)}"`);
    lines.push(`    udp: true`);
  }
  lines.push('');
  lines.push('proxy-groups:');
  lines.push('  - name: "🔌 北极狐-SOCKS5节点池"');
  lines.push('    type: select');
  lines.push('    proxies:');
  for (const n of socksNodes) {
    lines.push(`      - "${escapeYaml(n.name)}"`);
  }
  return lines.join('\n');
}

/**
 * Build a complete sing-box config with local HTTP and multi-region SOCKS5 listeners.
 * Port 2080 = HTTP (auto-select), Port 1080 = SOCKS5 (auto-select),
 * Ports 1081..1092 = dedicated per-country SOCKS5 nodes routed to each country's VLESS exit.
 */
export function buildSingboxLocalProxyConfig(cfg) {
  const baseCount = Math.max(POPULAR_REGIONS.length, Number(cfg.count) || POPULAR_REGIONS.length);
  const fullNodes = buildNodes({
    ...cfg,
    region: '',
    count: baseCount,
  });
  const vlessNodes = fullNodes.vless;
  if (!vlessNodes.length) throw new Error('没有可用的 VLESS 出站配置');

  const vlessOutbounds = JSON.parse(
    buildSingboxOutbounds({
      ...cfg,
      region: '',
      count: baseCount,
    }),
  );
  const tags = vlessOutbounds.map((o) => o.tag);

  const socksHost = String(cfg.socksHost || '127.0.0.1').trim() || '127.0.0.1';
  const rawBasePort = Number(cfg.socksPort || cfg.socksBasePort);
  const socksBasePort = Number.isInteger(rawBasePort) && rawBasePort >= 1 && rawBasePort <= 65000 ? rawBasePort : 1080;
  const socksUser = String(cfg.socksUser || '').trim();
  const socksPass = String(cfg.socksPass || '').trim();
  const socksUsers = socksUser || socksPass ? [{ username: socksUser, password: socksPass }] : undefined;

  const inbounds = [
    { type: 'http', tag: 'local-http', listen: socksHost, listen_port: 2080 },
    {
      type: 'socks',
      tag: 'local-socks5',
      listen: socksHost,
      listen_port: socksBasePort,
      ...(socksUsers ? { users: socksUsers } : {}),
    },
  ];

  const routeRules = [{ protocol: 'dns', outbound: 'dns-out' }];

  POPULAR_REGIONS.forEach((region, idx) => {
    const port = socksBasePort + 1 + idx;
    if (port > 65535) return;
    const matchNode = vlessNodes.find((n) => n.region === region.code);
    if (!matchNode) return;
    const inboundTag = `local-socks5-${region.code}`;
    inbounds.push({
      type: 'socks',
      tag: inboundTag,
      listen: socksHost,
      listen_port: port,
      ...(socksUsers ? { users: socksUsers } : {}),
    });
    routeRules.push({ inbound: [inboundTag], outbound: matchNode.name });
  });

  const outbounds = [
    {
      type: 'selector',
      tag: '🚀 北极狐-区域切换',
      outbounds: ['⚡ 自动优选', ...tags],
      default: '⚡ 自动优选',
    },
    {
      type: 'urltest',
      tag: '⚡ 自动优选',
      outbounds: tags,
      url: 'https://www.gstatic.com/generate_204',
      interval: '5m',
      tolerance: 50,
    },
    ...vlessOutbounds,
    { type: 'direct', tag: 'direct' },
    { type: 'dns', tag: 'dns-out' },
  ];

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          { tag: 'remote-doh', address: 'https://1.1.1.1/dns-query', detour: '🚀 北极狐-区域切换' },
        ],
        strategy: 'prefer_ipv4',
      },
      inbounds,
      outbounds,
      route: {
        rules: routeRules,
        final: '🚀 北极狐-区域切换',
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

/**
 * Generate Clash Meta (Mihomo) proxies configuration.
 */
export function buildClashMetaProxies(cfg) {
  const nodes = buildNodes(cfg);
  const proxies = [];

  for (const n of nodes.vless) {
    const useTls = n.tls !== false;
    proxies.push({
      name: n.name,
      type: 'vless',
      server: n.address,
      port: n.port,
      uuid: cfg.uuid,
      cipher: 'auto',
      tls: useTls,
      ...(useTls ? { 'client-fingerprint': 'chrome', servername: cfg.host } : {}),
      network: 'ws',
      'ws-opts': {
        path: n.wsPath || normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
        'max-early-data': 2560,
        'early-data-header-name': 'Sec-WebSocket-Protocol',
      },
      udp: true,
    });
  }

  for (const n of nodes.vmess) {
    proxies.push({
      name: n.name,
      type: 'vmess',
      server: n.address,
      port: n.port,
      uuid: cfg.uuid,
      alterId: 0,
      cipher: 'auto',
      tls: true,
      servername: cfg.host,
      network: 'ws',
      'ws-opts': {
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
      },
      udp: true,
    });
  }

  for (const n of nodes.trojan) {
    proxies.push({
      name: n.name,
      type: 'trojan',
      server: n.address,
      port: n.port,
      password: cfg.password || cfg.uuid,
      sni: cfg.host,
      network: 'ws',
      'ws-opts': {
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
      },
      udp: true,
    });
  }

  for (const n of nodes.hysteria2) {
    proxies.push({
      name: n.name,
      type: 'hysteria2',
      server: n.address,
      port: n.port,
      password: cfg.password || cfg.uuid,
      sni: cfg.host,
      'skip-cert-verify': true,
      alpn: ['h3'],
    });
  }

  const yamlLines = ['proxies:'];
  for (const p of proxies) {
    yamlLines.push(`  - name: "${escapeYaml(p.name)}"`);
    yamlLines.push(`    type: ${p.type}`);
    yamlLines.push(`    server: ${p.server}`);
    yamlLines.push(`    port: ${p.port}`);
    if (p.uuid) yamlLines.push(`    uuid: ${p.uuid}`);
    if (p.password) yamlLines.push(`    password: "${escapeYaml(p.password)}"`);
    if (p.alterId !== undefined) yamlLines.push(`    alterId: ${p.alterId}`);
    if (p.cipher) yamlLines.push(`    cipher: ${p.cipher}`);
    if (p.tls) yamlLines.push(`    tls: true`);
    if (p.servername) yamlLines.push(`    servername: ${p.servername}`);
    if (p.sni) yamlLines.push(`    sni: ${p.sni}`);
    if (p['client-fingerprint']) yamlLines.push(`    client-fingerprint: ${p['client-fingerprint']}`);
    if (p.network) yamlLines.push(`    network: ${p.network}`);
    if (p['skip-cert-verify']) yamlLines.push(`    skip-cert-verify: true`);
    if (p['ws-opts']) {
      yamlLines.push(`    ws-opts:`);
      yamlLines.push(`      path: "${escapeYaml(p['ws-opts'].path)}"`);
      yamlLines.push(`      headers:`);
      yamlLines.push(`        Host: ${p['ws-opts'].headers.Host}`);
      if (p['ws-opts']['max-early-data']) {
        yamlLines.push(`      max-early-data: ${p['ws-opts']['max-early-data']}`);
      }
      if (p['ws-opts']['early-data-header-name']) {
        yamlLines.push(`      early-data-header-name: ${p['ws-opts']['early-data-header-name']}`);
      }
    }
    if (p.udp) yamlLines.push(`    udp: true`);
  }
  if (proxies.length) {
    yamlLines.push('');
    yamlLines.push('proxy-groups:');
    yamlLines.push('  - name: "🚀 北极狐全球节点"');
    yamlLines.push('    type: select');
    yamlLines.push('    proxies:');
    yamlLines.push('      - "⚡ 自动测速"');
    for (const p of proxies) {
      yamlLines.push(`      - "${escapeYaml(p.name)}"`);
    }
    yamlLines.push('  - name: "⚡ 自动测速"');
    yamlLines.push('    type: url-test');
    yamlLines.push('    url: https://www.gstatic.com/generate_204');
    yamlLines.push('    interval: 300');
    yamlLines.push('    proxies:');
    for (const p of proxies) {
      yamlLines.push(`      - "${escapeYaml(p.name)}"`);
    }
  }
  return yamlLines.join('\n');
}

/**
 * Build subscription string for different formats / protocols.
 */
export function buildSubscription(cfg, type = 'all') {
  const nodes = buildNodes(cfg);
  let targetNodes = [];

  const t = (type || 'all').toLowerCase();
  switch (t) {
    case 'vless':
      targetNodes = nodes.vless;
      break;
    case 'vmess':
      targetNodes = nodes.vmess;
      break;
    case 'trojan':
      targetNodes = nodes.trojan;
      break;
    case 'ss':
    case 'shadowsocks':
      targetNodes = nodes.shadowsocks;
      break;
    case 'socks':
    case 'socks5':
      targetNodes = nodes.socks;
      break;
    case 'http':
    case 'https':
      targetNodes = nodes.http;
      break;
    case 'wireguard':
    case 'warp':
      targetNodes = nodes.wireguard;
      break;
    case 'hysteria2':
    case 'hy2':
      targetNodes = nodes.hysteria2;
      break;
    case 'tuic':
      targetNodes = nodes.tuic;
      break;
    case 'all':
    default:
      targetNodes = nodes.vless;
      break;
  }

  const plain = targetNodes.map((n) => n.link).join('\n');
  return toBase64(plain);
}
