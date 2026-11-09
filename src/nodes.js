// Node + subscription generation. Given a UUID and a bound domain, this builds
// VLESS (primary) and TUIC (auxiliary) nodes, subscription links and templates.

// Cloudflare-friendly "preferred" addresses. The SNI / Host header always points
// at your own Worker/Pages domain, while the connection address can be any
// Cloudflare anycast endpoint. Users can override via the PREFERRED_IPS env var.
export const DEFAULT_PREFERRED = [
  { addr: '104.16.0.0', note: '⭐最佳推荐·CF官方Anycast', tag: 'best', port: 443 },
  { addr: '104.17.0.0', note: '⭐最佳推荐·官方高速IP', tag: 'best', port: 443 },
  { addr: '162.159.192.1', note: '⚡极速·WARP优选', tag: 'speed', port: 443 },
  { addr: '104.18.0.0', note: '🛡️抗封锁·官方IPv4', tag: 'stable', port: 8443 },
  { addr: 'icook.hk', note: '电信/联通优选·香港节点', tag: 'speed', port: 443 },
  { addr: 'time.is', note: '通用优选·高可用', tag: 'stable', port: 2053 },
  { addr: 'visa.com.sg', note: '移动优选·新加坡', tag: 'speed', port: 2083 },
  { addr: 'www.visa.com.tw', note: '亚太优选·台湾节点', tag: 'speed', port: 2087 },
  { addr: 'cf.090227.xyz', note: '社区精选·低延迟', tag: 'speed', port: 2096 },
  { addr: 'japan.com', note: '日本优选·东京节点', tag: 'speed', port: 443 },
];

// TLS-capable ports proxied by Cloudflare.
export const TLS_PORTS = [443, 8443, 2053, 2083, 2087, 2096];
// Plain HTTP ports proxied by Cloudflare (only usable when host is not TLS-only).
export const HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];

const DEFAULT_WS_PATH = '/?ed=2560';

function normalizeWsPath(p) {
  if (!p) return DEFAULT_WS_PATH;
  let path = p.startsWith('/') ? p : `/${p}`;
  if (!path.includes('?')) {
    path += '?ed=2560';
  } else if (!path.includes('ed=')) {
    path += '&ed=2560';
  }
  return path;
}

function parsePreferred(envValue) {
  if (!envValue) return DEFAULT_PREFERRED;
  const items = String(envValue)
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      const [addr, note] = s.split('#');
      return { addr: addr.trim(), note: (note || '自定义').trim() };
    });
  return items.length ? items : DEFAULT_PREFERRED;
}

/**
 * Build a single VLESS-over-WS-TLS share link.
 */
export function vlessLink({ uuid, address, port, host, name, wsPath }) {
  const params = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: host,
    fp: 'randomized',
    alpn: 'h2,http/1.1',
    type: 'ws',
    host,
    path: wsPath || DEFAULT_WS_PATH,
  });
  return `vless://${uuid}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}

/**
 * Build a single TUIC share link. TUIC is auxiliary: it needs a QUIC-capable
 * backend (see README) – the link itself is valid for clients like sing-box.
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
 * Generate up to `count` nodes for the given config.
 * @param {{uuid:string, host:string, password?:string, preferred?:string, count?:number}} cfg
 */
export function buildNodes(cfg) {
  const uuid = cfg.uuid;
  const host = cfg.host;
  const password = cfg.password || uuid;
  const count = cfg.count || 10;
  const preferred = parsePreferred(cfg.preferred);
  const wsPath = normalizeWsPath(cfg.wsPath);

  const vless = [];
  for (let i = 0; i < count; i++) {
    const p = preferred[i % preferred.length];
    // 优先采用优选条目指定的端口，若无则使用标准 TLS 端口序列，且前两项固定为 443 以确保最高连通率
    const port = p.port || (i < 2 ? 443 : TLS_PORTS[i % TLS_PORTS.length]);
    const isBest = i < 2 || p.tag === 'best' || p.note.includes('最佳推荐');
    const prefix = isBest ? '北极狐-⭐推荐' : '北极狐';
    const name = `${prefix}-VLESS-${String(i + 1).padStart(2, '0')}-${p.note}`;
    vless.push({
      type: 'vless',
      name,
      address: p.addr,
      port,
      isBest,
      link: vlessLink({ uuid, address: p.addr, port, host, name, wsPath }),
    });
  }

  const tuic = [];
  for (let i = 0; i < count; i++) {
    const p = preferred[i % preferred.length];
    const port = p.port || (i < 2 ? 443 : TLS_PORTS[i % TLS_PORTS.length]);
    const isBest = i === 0;
    const name = `北极狐-TUIC-${String(i + 1).padStart(2, '0')}-${p.note}`;
    tuic.push({
      type: 'tuic',
      name,
      address: p.addr,
      port,
      isBest,
      link: tuicLink({ uuid, password, address: p.addr, port, host, name }),
    });
  }

  return { vless, tuic };
}

/**
 * Build sing-box outbound configuration JSON for best-recommended VLESS and TUIC.
 */
export function buildSingboxOutbounds(cfg) {
  const { vless, tuic } = buildNodes({ ...cfg, count: 5 });
  const outbounds = [];

  for (const n of vless) {
    outbounds.push({
      type: 'vless',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      tls: {
        enabled: true,
        server_name: cfg.host,
        insecure: false,
        utls: { enabled: true, fingerprint: 'chrome' },
      },
      transport: {
        type: 'ws',
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
      },
    });
  }

  for (const n of tuic) {
    outbounds.push({
      type: 'tuic',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      password: cfg.password || cfg.uuid,
      congestion_controller: 'bbr',
      udp_relay_mode: 'native',
      tls: {
        enabled: true,
        server_name: cfg.host,
        insecure: true,
        alpn: ['h3'],
      },
    });
  }

  return JSON.stringify(outbounds, null, 2);
}

/**
 * Build Clash.Meta / Mihomo proxy config YAML snippets.
 */
export function buildClashMetaProxies(cfg) {
  const { vless } = buildNodes({ ...cfg, count: 5 });
  const lines = ['proxies:'];
  for (const n of vless) {
    lines.push(`  - name: "${n.name}"`);
    lines.push(`    type: vless`);
    lines.push(`    server: ${n.address}`);
    lines.push(`    port: ${n.port}`);
    lines.push(`    uuid: ${cfg.uuid}`);
    lines.push(`    udp: true`);
    lines.push(`    tls: true`);
    lines.push(`    servername: ${cfg.host}`);
    lines.push(`    client-fingerprint: chrome`);
    lines.push(`    network: ws`);
    lines.push(`    ws-opts:`);
    lines.push(`      path: "${normalizeWsPath(cfg.wsPath)}"`);
    lines.push(`      headers:`);
    lines.push(`        Host: ${cfg.host}`);
  }
  return lines.join('\n');
}

function b64encode(str) {
  // UTF-8 safe base64 for subscription bodies.
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  bytes.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin);
}

/**
 * Produce a base64 subscription body containing `count` nodes.
 * @param {'vless'|'tuic'|'all'} kind
 */
export function buildSubscription(cfg, kind = 'vless') {
  const { vless, tuic } = buildNodes(cfg);
  let list = [];
  if (kind === 'vless') list = vless;
  else if (kind === 'tuic') list = tuic;
  else list = [...vless, ...tuic];
  const text = list.map((n) => n.link).join('\n');
  return b64encode(text);
}

// Reusable node templates the panel exposes for "custom nodes".
export function nodeTemplates({ uuid, host, password, wsPath }) {
  const pw = password || uuid;
  const path = normalizeWsPath(wsPath);
  return [
    {
      id: 'vless-ws-tls-best',
      title: '⭐ VLESS + WS + TLS（最佳推荐·CF官方Anycast）',
      desc: '使用 Cloudflare 官方 Anycast 节点 104.16.0.0 作为连接地址，全网延迟最低、阻断率最低。',
      example: vlessLink({ uuid, address: '104.16.0.0', port: 443, host, name: '北极狐-⭐最佳推荐-Anycast', wsPath: path }),
    },
    {
      id: 'vless-ws-tls',
      title: 'VLESS + WS + TLS（直连原生域名）',
      desc: 'Cloudflare 边缘直接可用的标准节点。直接连接你的部署域名（适合国外或已配置抗阻断自定义域名）。',
      example: vlessLink({ uuid, address: host, port: 443, host, name: '北极狐-直连域名', wsPath: path }),
    },
    {
      id: 'vless-ws-tls-warp',
      title: '⚡ VLESS + WS + TLS（WARP优选通道）',
      desc: '使用 162.159.192.1 优选端点，适合晚高峰高阻断场景快速恢复。',
      example: vlessLink({ uuid, address: '162.159.192.1', port: 443, host, name: '北极狐-WARP优选', wsPath: path }),
    },
    {
      id: 'tuic-v5',
      title: 'TUIC v5（辅助协议，需QUIC后端）',
      desc: '需要支持 QUIC 的后端（CF Workers 不支持 QUIC 入站）。客户端推荐 sing-box / v2rayN(需 sing-box 内核)。',
      example: tuicLink({ uuid, password: pw, address: host, port: 443, host, name: '北极狐-自定义TUIC' }),
    },
  ];
}
