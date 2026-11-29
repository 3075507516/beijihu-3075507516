// Generates client links and client configs for working Edge WebSocket protocols:
// VLESS over WebSocket (+ TLS 1.3 / ECH) and Shadowsocks (AEAD aes-128-gcm + v2ray-plugin WS).
import {
  POPULAR_REGIONS,
  normalizeCdnMode,
  normalizeRegionCode,
  parseAvoidRegions,
  parseRegionExitSpec,
  sanitizeDomainInput,
  sanitizeWsPathInput,
  selectNetworkPreferredIPs,
} from './regions.js';

// 10 built-in Cloudflare official Anycast edge IPs for default VLESS / Shadowsocks nodes.
export const DEFAULT_PREFERRED = [
  { addr: '104.16.132.229', port: 443, note: '优选01·CF电信移动', tag: 'best' },
  { addr: '104.17.148.22', port: 443, note: '优选02·CF通用', tag: 'best' },
  { addr: '104.18.21.81', port: 443, note: '优选03·CF联通', tag: 'best' },
  { addr: '104.21.64.11', port: 443, note: '优选04·CF边缘', tag: 'stable' },
  { addr: '104.24.22.15', port: 443, note: '优选05·CF均衡', tag: 'stable' },
  { addr: '172.64.155.12', port: 443, note: '优选06·CF北美', tag: 'stable' },
  { addr: '172.67.180.33', port: 443, note: '优选07·CF亚太', tag: 'best' },
  { addr: '162.159.135.42', port: 443, note: '优选08·CF高速', tag: 'stable' },
  { addr: '188.114.96.3', port: 443, note: '优选09·CF欧洲', tag: 'stable' },
  { addr: '198.41.209.140', port: 443, note: '优选10·CF备用', tag: 'stable' },
];

export const TLS_PORTS = [443, 8443, 2053, 2083, 2087, 2096];
export const HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
export const SS_METHOD = 'aes-128-gcm';
export const DEFAULT_ECH_CONFIG = 'cloudflare-ech.com+https://dns.alidns.com/dns-query';
const DEFAULT_WS_PATH = '/?ed=2560';

function stripEarlyDataQuery(rawQuery) {
  const parts = String(rawQuery || '')
    .split('&')
    .filter((kv) => kv && !/^ed=/i.test(kv));
  return parts.join('&');
}

export function buildRegionWsPath(baseWsPath, regionCode, strictRegion = false, extraOpts = {}) {
  const omitEarlyData = Boolean(extraOpts && extraOpts.omitEarlyData);
  const avoidList = parseAvoidRegions((extraOpts && extraOpts.avoidRegions) || []);
  const cleanBase = sanitizeWsPathInput(baseWsPath);
  const normalized = omitEarlyData ? (cleanBase || '/') : normalizeWsPath(cleanBase);
  const qIdx = normalized.indexOf('?');
  const rawPath = qIdx === -1 ? normalized : normalized.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? (omitEarlyData ? '' : 'ed=2560') : normalized.slice(qIdx + 1);
  let path = rawPath.replace(/\/+$/, '');
  const cc = normalizeRegionCode(regionCode);
  if (cc) {
    path += `/region=${encodeURIComponent(cc)}`;
  } else if (avoidList.length > 0) {
    path += `/avoid=${encodeURIComponent(avoidList.join(','))}`;
  }
  if (strictRegion) {
    path += '/strict=1';
  }
  if (!path) path = '/';
  if (!path.startsWith('/')) path = `/${path}`;
  const finalQuery = omitEarlyData ? stripEarlyDataQuery(rawQuery) : rawQuery;
  return finalQuery ? `${path}?${finalQuery}` : path;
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

function toBase64Url(str) {
  return toBase64(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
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
  const raw = String(envValue).trim();
  if (!raw || /^(?:direct|host)$/i.test(raw)) return [];
  const items = raw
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
  return items;
}

/**
 * 1. [VLESS] Standard Link aligned with verified v2rayNG / Xray / sing-box / Karing structure:
 *    path + security=tls + encryption=none + insecure=0 + host + type=ws + allowInsecure=0 + sni (+ fp/alpn/ech)
 */
export function vlessLink({
  uuid,
  address,
  port,
  host,
  name,
  wsPath,
  enableFragment = false,
  enableEch = false,
  tls = undefined,
}) {
  const useTls = tls !== undefined ? Boolean(tls) : !HTTP_PORTS.includes(Number(port));
  const params = new URLSearchParams({
    path: wsPath || DEFAULT_WS_PATH,
    security: useTls ? 'tls' : 'none',
    encryption: 'none',
    ...(useTls ? { insecure: '0' } : {}),
    host,
    type: 'ws',
    ...(useTls
      ? {
          allowInsecure: '0',
          sni: host,
          fp: 'chrome',
          alpn: 'http/1.1',
          ...(enableFragment ? { fragment: '10-20,10-20,tlshello' } : {}),
          ...(enableEch ? { ech: DEFAULT_ECH_CONFIG } : {}),
        }
      : {}),
  });
  return `vless://${uuid}@${formatUriHost(address)}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}

/**
 * 2. [Shadowsocks] Standard SIP002 Link with v2ray-plugin (WebSocket + optional TLS)
 */
export function shadowsocksLink({ method = SS_METHOD, password, address, port, host, name, wsPath, tls = undefined }) {
  const useTls = tls !== undefined ? Boolean(tls) : !HTTP_PORTS.includes(Number(port));
  const userInfo = `${method}:${password}`;
  const base64User = toBase64Url(userInfo);
  const resolvedPath = wsPath || DEFAULT_WS_PATH;
  const pluginOpts = useTls
    ? `v2ray-plugin;mode=websocket;tls;mux=0;host=${host};path=${resolvedPath}`
    : `v2ray-plugin;mode=websocket;mux=0;host=${host};path=${resolvedPath}`;
  const pluginParam = encodeURIComponent(pluginOpts);
  return `ss://${base64User}@${formatUriHost(address)}:${port}/?plugin=${pluginParam}#${encodeURIComponent(name)}`;
}

function escapeYaml(str) {
  return String(str ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function resolveEndpoints(cfg) {
  const rawPref = String(cfg.preferred || '').trim();
  if (/^(?:direct|host)$/i.test(rawPref)) {
    const directPort = Number(cfg.directPort) || (cfg.directTls === false ? 80 : 443);
    return [{ addr: cfg.host, port: directPort, note: '直连入口', tag: 'stable' }];
  }
  if (cfg.randomPreferred) {
    return selectNetworkPreferredIPs({
      networkKey: cfg.networkKey || 'GLOBAL',
      count: Math.max(10, Math.min(Number(cfg.count) || 12, 16)),
      seed: cfg.randomSeed ?? null,
    });
  }
  const preferred = parsePreferred(cfg.preferred);
  if (preferred.length) return preferred;
  if (cfg.autoDirect) {
    const directPort = Number(cfg.directPort) || (cfg.directTls === false ? 80 : 443);
    return [{ addr: cfg.host, port: directPort, note: '直连当前实例', tag: 'best' }];
  }
  return DEFAULT_PREFERRED;
}

function resolveCdnProviderConfigs(cfg) {
  const mode = normalizeCdnMode(cfg.cdn || cfg.cdnMode || 'cloudflare');
  const cfHost = sanitizeDomainInput(cfg.host) || cfg.host;
  const cfEndpoints = resolveEndpoints(cfg);

  const txDomain = sanitizeDomainInput(cfg.tencentDomain) || cfHost;
  const txParsed = parsePreferred(cfg.tencentPreferredIPs || cfg.tencentPreferred || '');
  const txEndpoints = txParsed.length
    ? txParsed
    : [{ addr: txDomain, port: 443, note: '腾讯云CDN/EdgeOne', tag: 'best' }];

  const aliDomain = sanitizeDomainInput(cfg.aliyunDomain) || cfHost;
  const aliParsed = parsePreferred(cfg.aliyunPreferredIPs || cfg.aliyunPreferred || '');
  const aliEndpoints = aliParsed.length
    ? aliParsed
    : [{ addr: aliDomain, port: 443, note: '阿里云CDN/ESA', tag: 'best' }];

  const allDefs = {
    cloudflare: {
      provider: 'cloudflare',
      label: 'Cloudflare',
      prefixTag: '',
      host: cfHost,
      endpoints: cfEndpoints,
      omitEarlyData: Boolean(cfg.disableEarlyData),
    },
    tencent: {
      provider: 'tencent',
      label: '腾讯云 CDN',
      prefixTag: '腾讯云-',
      host: txDomain,
      endpoints: txEndpoints,
      omitEarlyData: true,
    },
    aliyun: {
      provider: 'aliyun',
      label: '阿里云 CDN',
      prefixTag: '阿里云-',
      host: aliDomain,
      endpoints: aliEndpoints,
      omitEarlyData: true,
    },
  };

  if (mode === 'all') {
    const list = [allDefs.cloudflare];
    if (sanitizeDomainInput(cfg.tencentDomain) || txParsed.length || cfg.includeAllCdnFallback) {
      list.push(allDefs.tencent);
    }
    if (sanitizeDomainInput(cfg.aliyunDomain) || aliParsed.length || cfg.includeAllCdnFallback) {
      list.push(allDefs.aliyun);
    }
    if (list.length === 1) {
      list.push(allDefs.tencent, allDefs.aliyun);
    }
    return list;
  }

  return [allDefs[mode] || allDefs.cloudflare];
}

/**
 * Generate working Edge WebSocket node lists:
 *  - VLESS over WebSocket (+ 10 built-in or network-aware random preferred IPs)
 *  - Shadowsocks (AEAD aes-128-gcm + v2ray-plugin WS+TLS)
 * Supports Cloudflare, Tencent Cloud CDN/EdgeOne, and Aliyun CDN/ESA/DCDN.
 */
export function buildNodes(cfg) {
  const uuid = cfg.uuid;
  const regionExits = cfg.regionExits || {};
  const strictRegion = Boolean(cfg.strictRegion);
  const enableFragment = Boolean(cfg.enableFragment);
  const enableEch = Boolean(cfg.enableEch);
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

  const providers = resolveCdnProviderConfigs(cfg);
  const ssPassword = String(cfg.ssPassword || cfg.password || cfg.uuid || '');
  const ssMethod = String(cfg.ssMethod || SS_METHOD);

  const vless = [];
  const shadowsocks = [];

  for (const prov of providers) {
    const baseEndpoints = prov.endpoints;
    const provHost = prov.host;
    const noTlsRequested =
      Boolean(cfg.includeNoTls) &&
      prov.provider === 'cloudflare' &&
      !baseEndpoints.some((e) => HTTP_PORTS.includes(Number(e.port)));

    const defaultCount = Math.max(regionPool.length, baseEndpoints.length, 10);
    const rawCount = Math.max(1, Math.min(Number(cfg.count) || defaultCount, 50));
    const count =
      providers.length > 1 && prov.provider !== 'cloudflare'
        ? Math.min(rawCount, Math.max(baseEndpoints.length, Math.min(6, regionPool.length)))
        : rawCount;

    const makeWsPath = (regionCode, exitRaw) =>
      buildRegionWsPath(cfg.wsPath, regionCode, strictRegion && Boolean(exitRaw), {
        omitEarlyData: prov.omitEarlyData,
      });

    for (let i = 0; i < count; i++) {
      const p = baseEndpoints[i % baseEndpoints.length];
      const region = regionPool[i % regionPool.length];
      const exitRaw = regionExits[region.code] || '';
      const exitSpec = parseRegionExitSpec(exitRaw);
      const port = Number(p.port) || 443;
      const isDirectPortMatch = prov.provider === 'cloudflare' && Number(cfg.directPort) > 0 && port === Number(cfg.directPort);
      const tls =
        prov.provider === 'cloudflare' && cfg.forceNoTls === true
          ? false
          : isDirectPortMatch && typeof cfg.directTls === 'boolean'
            ? cfg.directTls
            : !HTTP_PORTS.includes(port);
      const indexStr = String(i + 1).padStart(2, '0');
      const landingTag = exitRaw ? `独立落地:${exitSpec.kind.toUpperCase()}` : p.note;
      const nodeWsPath = makeWsPath(region.code, exitRaw);

      const vlessName = `北极狐-${prov.prefixTag}${indexStr}-${region.flag}${region.name}-${landingTag}`;
      vless.push({
        type: 'vless',
        cdn: prov.provider,
        cdnLabel: prov.label,
        sniHost: provHost,
        omitEarlyData: prov.omitEarlyData,
        enableEch: tls && enableEch,
        name: vlessName,
        region: region.code,
        regionFlag: region.flag,
        regionName: region.name,
        landingConfigured: Boolean(exitRaw),
        landingType: exitSpec.kind,
        address: p.addr,
        port,
        tls,
        wsPath: nodeWsPath,
        isBest: Boolean(exitRaw) || p.tag === 'best' || p.note.includes('优选'),
        link: vlessLink({
          uuid,
          address: p.addr,
          port,
          host: provHost,
          name: vlessName,
          wsPath: nodeWsPath,
          enableFragment,
          enableEch,
          tls,
        }),
      });

      const ssName = `北极狐-${prov.prefixTag}SS-${indexStr}-${region.flag}${region.name}-${landingTag}`;
      shadowsocks.push({
        type: 'ss',
        cdn: prov.provider,
        cdnLabel: prov.label,
        sniHost: provHost,
        omitEarlyData: prov.omitEarlyData,
        method: ssMethod,
        password: ssPassword,
        name: ssName,
        region: region.code,
        regionFlag: region.flag,
        regionName: region.name,
        landingConfigured: Boolean(exitRaw),
        landingType: exitSpec.kind,
        address: p.addr,
        port,
        tls,
        wsPath: nodeWsPath,
        isBest: Boolean(exitRaw) || p.tag === 'best' || p.note.includes('优选'),
        link: shadowsocksLink({
          method: ssMethod,
          password: ssPassword,
          address: p.addr,
          port,
          host: provHost,
          name: ssName,
          wsPath: nodeWsPath,
          tls,
        }),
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
        const nodeWsPath = makeWsPath(region.code, exitRaw);

        const vlessNoTlsName = `北极狐-${prov.prefixTag}${indexStr}-${region.flag}${region.name}-${landingTag}`;
        vless.push({
          type: 'vless',
          cdn: prov.provider,
          cdnLabel: prov.label,
          sniHost: provHost,
          omitEarlyData: prov.omitEarlyData,
          enableEch: false,
          name: vlessNoTlsName,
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
          link: vlessLink({
            uuid,
            address: p.addr,
            port: 80,
            host: provHost,
            name: vlessNoTlsName,
            wsPath: nodeWsPath,
            enableFragment: false,
            enableEch: false,
            tls: false,
          }),
        });

        const ssNoTlsName = `北极狐-${prov.prefixTag}SS-${indexStr}-${region.flag}${region.name}-${landingTag}`;
        shadowsocks.push({
          type: 'ss',
          cdn: prov.provider,
          cdnLabel: prov.label,
          sniHost: provHost,
          omitEarlyData: prov.omitEarlyData,
          method: ssMethod,
          password: ssPassword,
          name: ssNoTlsName,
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
          link: shadowsocksLink({
            method: ssMethod,
            password: ssPassword,
            address: p.addr,
            port: 80,
            host: provHost,
            name: ssNoTlsName,
            wsPath: nodeWsPath,
            tls: false,
          }),
        });
      }
    }
  }

  const empty = [];
  return {
    vless,
    vmess: empty,
    trojan: empty,
    shadowsocks,
    socks: empty,
    http: empty,
    wireguard: empty,
    hysteria2: empty,
    tuic: empty,
    items: vless,
  };
}

export function buildShadowsocksNodes(cfg) {
  return buildNodes(cfg).shadowsocks;
}

function buildSingboxOutboundsArray(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const outbounds = [];

  for (const n of nodes.vless) {
    const nodeHost = n.sniHost || cfg.host;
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
        headers: { Host: nodeHost },
        ...(!n.omitEarlyData ? { max_early_data: 2560, early_data_header_name: 'Sec-WebSocket-Protocol' } : {}),
      },
    };
    if (n.tls !== false) {
      outbound.tls = {
        enabled: true,
        server_name: nodeHost,
        alpn: ['http/1.1'],
        utls: { enabled: true, fingerprint: 'chrome' },
        ...(enableEch ? { ech: { enabled: true } } : {}),
      };
    }
    outbounds.push(outbound);
  }

  for (const n of nodes.shadowsocks) {
    const nodeHost = n.sniHost || cfg.host;
    const path = n.wsPath || normalizeWsPath(cfg.wsPath);
    outbounds.push({
      type: 'shadowsocks',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      method: n.method || SS_METHOD,
      password: n.password,
      plugin: 'v2ray-plugin',
      plugin_opts: n.tls !== false ? `tls;mux=0;host=${nodeHost};path=${path}` : `mux=0;host=${nodeHost};path=${path}`,
    });
  }

  return outbounds;
}

/**
 * Generate sing-box outbounds configuration (VLESS + Shadowsocks WS).
 */
export function buildSingboxOutbounds(cfg) {
  return JSON.stringify(buildSingboxOutboundsArray(cfg), null, 2);
}

/**
 * Build sing-box Shadowsocks outbounds JSON.
 */
export function buildSingboxShadowsocksOutbounds(cfg) {
  const ssNodes = buildShadowsocksNodes(cfg);
  const outbounds = ssNodes.map((n) => {
    const nodeHost = n.sniHost || cfg.host;
    const path = n.wsPath || normalizeWsPath(cfg.wsPath);
    return {
      type: 'shadowsocks',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      method: n.method || SS_METHOD,
      password: n.password,
      plugin: 'v2ray-plugin',
      plugin_opts: n.tls !== false ? `tls;mux=0;host=${nodeHost};path=${path}` : `mux=0;host=${nodeHost};path=${path}`,
    };
  });
  return JSON.stringify(outbounds, null, 2);
}

/**
 * Build Clash Meta (Mihomo) Shadowsocks proxies & proxy-groups YAML.
 */
export function buildClashShadowsocksProxies(cfg) {
  const ssNodes = buildShadowsocksNodes(cfg);
  if (!ssNodes.length) return 'proxies: []';
  const lines = ['proxies:'];
  for (const n of ssNodes) {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    lines.push(`  - name: "${escapeYaml(n.name)}"`);
    lines.push(`    type: ss`);
    lines.push(`    server: ${n.address}`);
    lines.push(`    port: ${n.port}`);
    lines.push(`    cipher: ${n.method || SS_METHOD}`);
    lines.push(`    password: "${escapeYaml(n.password)}"`);
    lines.push(`    plugin: v2ray-plugin`);
    lines.push(`    plugin-opts:`);
    lines.push(`      mode: websocket`);
    lines.push(`      tls: ${useTls ? 'true' : 'false'}`);
    lines.push(`      mux: false`);
    lines.push(`      host: ${nodeHost}`);
    if (useTls) lines.push(`      servername: ${nodeHost}`);
    lines.push(`      path: "${escapeYaml(n.wsPath || normalizeWsPath(cfg.wsPath))}"`);
    lines.push(`    udp: false`);
  }
  lines.push('');
  lines.push('proxy-groups:');
  lines.push('  - name: "🔐 北极狐-Shadowsocks"');
  lines.push('    type: select');
  lines.push('    proxies:');
  lines.push('      - "⚡ SS自动测速"');
  for (const n of ssNodes) {
    lines.push(`      - "${escapeYaml(n.name)}"`);
  }
  lines.push('  - name: "⚡ SS自动测速"');
  lines.push('    type: url-test');
  lines.push('    url: https://www.gstatic.com/generate_204');
  lines.push('    interval: 300');
  lines.push('    proxies:');
  for (const n of ssNodes) {
    lines.push(`      - "${escapeYaml(n.name)}"`);
  }
  return lines.join('\n');
}

/**
 * 1. [sing-box 1.12–1.14+] Complete client config (HTTP 2080 + SOCKS5 1080 + Typed DNS 8.8.8.8).
 */
export function buildSingboxClientConfig(cfg) {
  const outbounds = buildSingboxOutboundsArray(cfg);
  if (!outbounds.length) throw new Error('没有可用的出站配置');
  const tags = outbounds.map((o) => o.tag);

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          {
            tag: 'remote-doh',
            type: 'https',
            server: '8.8.8.8',
            server_port: 443,
            path: '/dns-query',
            detour: '🚀 北极狐-全球切换',
          },
          {
            tag: 'direct-dns',
            type: 'local',
          },
        ],
        final: 'remote-doh',
        strategy: 'prefer_ipv4',
      },
      inbounds: [
        { type: 'http', tag: 'local-http', listen: '127.0.0.1', listen_port: 2080 },
        { type: 'socks', tag: 'local-socks', listen: '127.0.0.1', listen_port: 1080 },
      ],
      outbounds: [
        {
          type: 'selector',
          tag: '🚀 北极狐-全球切换',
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
        ...outbounds,
        { type: 'direct', tag: 'direct' },
      ],
      route: {
        rules: [
          { action: 'sniff' },
          { protocol: 'dns', action: 'hijack-dns' },
          { ip_is_private: true, outbound: 'direct' },
        ],
        default_domain_resolver: 'direct-dns',
        final: '🚀 北极狐-全球切换',
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

/**
 * 2. [Karing] Android/Cross-platform sing-box kernel profile (TUN + Mixed 2080 + 8.8.8.8 DoH).
 */
export function buildKaringClientConfig(cfg) {
  const outbounds = buildSingboxOutboundsArray(cfg);
  if (!outbounds.length) throw new Error('没有可用的出站配置');
  const tags = outbounds.map((o) => o.tag);

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          {
            tag: 'remote-doh',
            type: 'https',
            server: '8.8.8.8',
            server_port: 443,
            path: '/dns-query',
            detour: '🚀 Karing-北极狐切换',
          },
          {
            tag: 'direct-dns',
            type: 'local',
          },
        ],
        final: 'remote-doh',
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
        { type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 },
      ],
      outbounds: [
        {
          type: 'selector',
          tag: '🚀 Karing-北极狐切换',
          outbounds: ['⚡ 自动测速', ...tags],
          default: '⚡ 自动测速',
        },
        {
          type: 'urltest',
          tag: '⚡ 自动测速',
          outbounds: tags,
          url: 'https://www.gstatic.com/generate_204',
          interval: '5m',
          tolerance: 50,
        },
        ...outbounds,
        { type: 'direct', tag: 'direct' },
      ],
      route: {
        rules: [
          { action: 'sniff' },
          { protocol: 'dns', action: 'hijack-dns' },
          { ip_is_private: true, outbound: 'direct' },
        ],
        default_domain_resolver: 'direct-dns',
        final: '🚀 Karing-北极狐切换',
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

/**
 * 3. [NekoBox for Android (NB4A)] Legacy-safe sing-box JSON (address DNS + outbound: "any").
 */
export function buildNekoboxClientConfig(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const outbounds = [];

  for (const n of nodes.vless) {
    const nodeHost = n.sniHost || cfg.host;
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
        headers: { Host: nodeHost },
        ...(!n.omitEarlyData ? { max_early_data: 2560, early_data_header_name: 'Sec-WebSocket-Protocol' } : {}),
      },
    };
    if (n.tls !== false) {
      outbound.tls = {
        enabled: true,
        server_name: nodeHost,
        alpn: ['http/1.1'],
        utls: { enabled: true, fingerprint: 'chrome' },
        ...(enableEch ? { ech: { enabled: true } } : {}),
      };
    }
    outbounds.push(outbound);
  }
  for (const n of nodes.shadowsocks) {
    const nodeHost = n.sniHost || cfg.host;
    const path = n.wsPath || normalizeWsPath(cfg.wsPath);
    outbounds.push({
      type: 'shadowsocks',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      method: n.method || SS_METHOD,
      password: n.password,
      plugin: 'v2ray-plugin',
      plugin_opts: n.tls !== false ? `tls;mux=0;host=${nodeHost};path=${path}` : `mux=0;host=${nodeHost};path=${path}`,
    });
  }
  if (!outbounds.length) throw new Error('没有可用的 NekoBox 出站配置');
  const tags = outbounds.map((o) => o.tag);

  return JSON.stringify(
    {
      log: { level: 'warn' },
      dns: {
        servers: [
          {
            tag: 'remote-dns',
            address: 'https://8.8.8.8/dns-query',
            detour: '🚀 NekoBox-北极狐',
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
      outbounds: [
        {
          type: 'selector',
          tag: '🚀 NekoBox-北极狐',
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
        ...outbounds,
        { type: 'direct', tag: 'direct' },
        { type: 'dns', tag: 'dns-out' },
        { type: 'block', tag: 'block' },
      ],
      route: {
        rules: [
          { protocol: 'dns', outbound: 'dns-out' },
          { ip_is_private: true, outbound: 'direct' },
        ],
        final: '🚀 NekoBox-北极狐',
        auto_detect_interface: true,
      },
    },
    null,
    2,
  );
}

/**
 * 4. [v2rayNG / Xray-core] Pure Xray JSON configuration (socks 10808 + http 10809 + vless/ss outbounds).
 */
export function buildV2rayngClientConfig(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const vlessOutbounds = nodes.vless.map((n) => {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    return {
      tag: n.name,
      protocol: 'vless',
      settings: {
        vnext: [
          {
            address: n.address,
            port: n.port,
            users: [{ id: cfg.uuid, encryption: 'none' }],
          },
        ],
      },
      streamSettings: {
        network: 'ws',
        security: useTls ? 'tls' : 'none',
        ...(useTls
          ? {
              tlsSettings: {
                serverName: nodeHost,
                allowInsecure: false,
                fingerprint: 'chrome',
                alpn: ['http/1.1'],
                ...(enableEch ? { echConfigList: DEFAULT_ECH_CONFIG } : {}),
              },
            }
          : {}),
        wsSettings: {
          path: n.wsPath || normalizeWsPath(cfg.wsPath),
          host: nodeHost,
          headers: { Host: nodeHost },
        },
      },
    };
  });

  if (!vlessOutbounds.length) throw new Error('没有可用的 v2rayNG 出站配置');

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
      outbounds: [
        ...vlessOutbounds,
        { tag: 'direct', protocol: 'freedom', settings: {} },
        { tag: 'block', protocol: 'blackhole', settings: {} },
      ],
      routing: {
        domainStrategy: 'IPIfNonMatch',
        rules: [
          { type: 'field', ip: ['geoip:private'], outboundTag: 'direct' },
          { type: 'field', port: '0-65535', outboundTag: vlessOutbounds[0].tag },
        ],
      },
    },
    null,
    2,
  );
}

/**
 * Generate Clash Meta (Mihomo) proxies configuration (VLESS + Shadowsocks).
 */
export function buildClashMetaProxies(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const proxies = [];

  for (const n of nodes.vless) {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    proxies.push({
      name: n.name,
      type: 'vless',
      server: n.address,
      port: n.port,
      uuid: cfg.uuid,
      cipher: 'auto',
      tls: useTls,
      ...(useTls
        ? {
            'client-fingerprint': 'chrome',
            servername: nodeHost,
            alpn: ['http/1.1'],
            ...(enableEch ? { 'ech-opts': { enable: true } } : {}),
          }
        : {}),
      network: 'ws',
      'ws-opts': {
        path: n.wsPath || normalizeWsPath(cfg.wsPath),
        headers: { Host: nodeHost },
        ...(!n.omitEarlyData
          ? {
              'max-early-data': 2560,
              'early-data-header-name': 'Sec-WebSocket-Protocol',
            }
          : {}),
      },
      udp: true,
    });
  }

  for (const n of nodes.shadowsocks) {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    proxies.push({
      name: n.name,
      type: 'ss',
      server: n.address,
      port: n.port,
      cipher: n.method || SS_METHOD,
      password: n.password,
      plugin: 'v2ray-plugin',
      'plugin-opts': {
        mode: 'websocket',
        tls: useTls,
        host: nodeHost,
        ...(useTls ? { servername: nodeHost } : {}),
        path: n.wsPath || normalizeWsPath(cfg.wsPath),
      },
      udp: false,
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
    if (p.cipher) yamlLines.push(`    cipher: ${p.cipher}`);
    if (p.tls) yamlLines.push(`    tls: true`);
    if (p.servername) yamlLines.push(`    servername: ${p.servername}`);
    if (Array.isArray(p.alpn) && p.alpn.length) {
      yamlLines.push(`    alpn:`);
      for (const a of p.alpn) yamlLines.push(`      - ${a}`);
    }
    if (p['client-fingerprint']) yamlLines.push(`    client-fingerprint: ${p['client-fingerprint']}`);
    if (p['ech-opts'] && p['ech-opts'].enable) {
      yamlLines.push(`    ech-opts:`);
      yamlLines.push(`      enable: true`);
    }
    if (p.network) yamlLines.push(`    network: ${p.network}`);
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
    if (p.plugin) {
      yamlLines.push(`    plugin: ${p.plugin}`);
      if (p['plugin-opts']) {
        yamlLines.push(`    plugin-opts:`);
        yamlLines.push(`      mode: ${p['plugin-opts'].mode}`);
        yamlLines.push(`      tls: ${p['plugin-opts'].tls ? 'true' : 'false'}`);
        yamlLines.push(`      mux: false`);
        yamlLines.push(`      host: ${p['plugin-opts'].host}`);
        if (p['plugin-opts'].servername) yamlLines.push(`      servername: ${p['plugin-opts'].servername}`);
        yamlLines.push(`      path: "${escapeYaml(p['plugin-opts'].path)}"`);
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
 * Build subscription string for different formats / protocols (Trojan generation removed).
 */
export function buildSubscription(cfg, type = 'all') {
  const nodes = buildNodes(cfg);
  let targetNodes = [];

  const t = (type || 'all').toLowerCase();
  switch (t) {
    case 'vless':
      targetNodes = nodes.vless;
      break;
    case 'ss':
    case 'shadowsocks':
      targetNodes = nodes.shadowsocks;
      break;
    case 'vmess':
    case 'trojan':
    case 'socks':
    case 'socks5':
    case 'http':
    case 'https':
    case 'wireguard':
    case 'warp':
    case 'hysteria2':
    case 'hy2':
    case 'tuic':
      targetNodes = [];
      break;
    case 'all':
    default:
      targetNodes = [...nodes.vless, ...nodes.shadowsocks];
      break;
  }

  const plain = targetNodes.map((n) => n.link).join('\n');
  return toBase64(plain);
}

/**
 * Optional self-hosted VPS XTLS-Vision reference config (for direct VPS outside Cloudflare CDN).
 */
export function buildXrayVisionTemplate({ uuid, domain = 'your-vps-domain.example.com' }) {
  return JSON.stringify(
    {
      inbounds: [{ listen: '127.0.0.1', port: 10808, protocol: 'socks', settings: { udp: true } }],
      outbounds: [
        {
          protocol: 'vless',
          settings: {
            vnext: [
              {
                address: domain,
                port: 443,
                users: [{ id: uuid, encryption: 'none', flow: 'xtls-rprx-vision' }],
              },
            ],
          },
          streamSettings: {
            network: 'tcp',
            security: 'tls',
            tlsSettings: { serverName: domain, fingerprint: 'chrome', alpn: ['h2', 'http/1.1'] },
          },
        },
      ],
    },
    null,
    2,
  );
}
