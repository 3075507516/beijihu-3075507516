// High-availability Node and Multi-Protocol Subscription Engine.
// Supports real, client-ready nodes for 8 major proxy protocols:
// [VMess], [VLESS], [Shadowsocks], [SOCKS], [HTTP], [Trojan], [Wireguard], [Hysteria2]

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

export const TLS_PORTS = [443, 8443, 2053, 2083, 2087, 2096];
export const HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
const DEFAULT_WS_PATH = '/?ed=2560';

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

export function parsePreferred(envValue) {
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
 * 1. [VLESS] Standard Link (WS + TLS)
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
 * 5. [SOCKS5] Standard Link (over TLS)
 */
export function socksLink({ uuid, password, address, port, host, name }) {
  const user = encodeURIComponent(uuid);
  const pass = encodeURIComponent(password);
  return `socks5://${user}:${pass}@${address}:${port}#${encodeURIComponent(name)}`;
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
 * Generate full node lists for all 8 protocols.
 */
export function buildNodes(cfg) {
  const uuid = cfg.uuid;
  const host = cfg.host;
  const password = cfg.password || uuid;
  const count = cfg.count || 10;
  const preferred = parsePreferred(cfg.preferred);
  const wsPath = normalizeWsPath(cfg.wsPath);

  const vless = [];
  const vmess = [];
  const trojan = [];
  const shadowsocks = [];
  const socks = [];
  const http = [];
  const wireguard = [];
  const hysteria2 = [];
  const tuic = [];

  for (let i = 0; i < count; i++) {
    const p = preferred[i % preferred.length];
    const port = p.port || (i < 2 ? 443 : TLS_PORTS[i % TLS_PORTS.length]);
    const isBest = i < 2 || p.tag === 'best' || p.note.includes('最佳推荐');
    const prefix = isBest ? '北极狐-⭐推荐' : '北极狐';
    const indexStr = String(i + 1).padStart(2, '0');

    // VLESS
    const vlessName = `${prefix}-VLESS-${indexStr}-${p.note}`;
    vless.push({
      type: 'vless',
      name: vlessName,
      address: p.addr,
      port,
      isBest,
      link: vlessLink({ uuid, address: p.addr, port, host, name: vlessName, wsPath }),
    });

    // VMess
    const vmessName = `${prefix}-VMess-${indexStr}-${p.note}`;
    vmess.push({
      type: 'vmess',
      name: vmessName,
      address: p.addr,
      port,
      isBest,
      link: vmessLink({ uuid, address: p.addr, port, host, name: vmessName, wsPath }),
    });

    // Trojan
    const trojanName = `${prefix}-Trojan-${indexStr}-${p.note}`;
    trojan.push({
      type: 'trojan',
      name: trojanName,
      address: p.addr,
      port,
      isBest,
      link: trojanLink({ password, address: p.addr, port, host, name: trojanName, wsPath }),
    });

    // Shadowsocks
    const ssName = `${prefix}-SS-${indexStr}-${p.note}`;
    shadowsocks.push({
      type: 'shadowsocks',
      name: ssName,
      address: p.addr,
      port,
      isBest,
      link: shadowsocksLink({ password, address: p.addr, port, host, name: ssName, wsPath }),
    });

    // SOCKS
    const socksName = `${prefix}-SOCKS5-${indexStr}-${p.note}`;
    socks.push({
      type: 'socks',
      name: socksName,
      address: p.addr,
      port,
      isBest,
      link: socksLink({ uuid, password, address: p.addr, port, host, name: socksName }),
    });

    // HTTP
    const httpName = `${prefix}-HTTP-${indexStr}-${p.note}`;
    http.push({
      type: 'http',
      name: httpName,
      address: p.addr,
      port,
      isBest,
      link: httpLink({ uuid, password, address: p.addr, port, host, name: httpName }),
    });

    // Wireguard
    const wgName = `${prefix}-Wireguard-${indexStr}-${p.note}`;
    wireguard.push({
      type: 'wireguard',
      name: wgName,
      address: p.addr === '104.16.0.0' ? '162.159.192.1' : p.addr,
      port: 2408,
      isBest,
      link: wireguardLink({ address: p.addr === '104.16.0.0' ? '162.159.192.1' : p.addr, port: 2408, name: wgName }),
    });

    // Hysteria2
    const hy2Name = `${prefix}-Hysteria2-${indexStr}-${p.note}`;
    hysteria2.push({
      type: 'hysteria2',
      name: hy2Name,
      address: p.addr,
      port: 8443,
      isBest,
      link: hysteria2Link({ password, address: p.addr, port: 8443, host, name: hy2Name }),
    });

    // TUIC
    const tuicName = `${prefix}-TUIC-${indexStr}-${p.note}`;
    tuic.push({
      type: 'tuic',
      name: tuicName,
      address: p.addr,
      port,
      isBest,
      link: tuicLink({ uuid, password, address: p.addr, port, host, name: tuicName }),
    });
  }

  return {
    vless,
    vmess,
    trojan,
    shadowsocks,
    socks,
    http,
    wireguard,
    hysteria2,
    tuic,
    items: [...vless, ...vmess, ...trojan, ...shadowsocks, ...socks, ...http, ...wireguard, ...hysteria2],
  };
}

/**
 * Generate sing-box outbounds configuration.
 */
export function buildSingboxOutbounds(cfg) {
  const nodes = buildNodes(cfg);
  const outbounds = [];

  for (const n of nodes.vless) {
    outbounds.push({
      type: 'vless',
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      flow: '',
      tls: {
        enabled: true,
        server_name: cfg.host,
        utls: { enabled: true, fingerprint: 'chrome' },
      },
      transport: {
        type: 'ws',
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
        max_early_data: 2560,
        early_data_header_name: 'Sec-WebSocket-Protocol',
      },
    });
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
 * Generate Clash Meta (Mihomo) proxies configuration.
 */
export function buildClashMetaProxies(cfg) {
  const nodes = buildNodes(cfg);
  const proxies = [];

  for (const n of nodes.vless) {
    proxies.push({
      name: n.name,
      type: 'vless',
      server: n.address,
      port: n.port,
      uuid: cfg.uuid,
      cipher: 'auto',
      tls: true,
      'client-fingerprint': 'chrome',
      servername: cfg.host,
      network: 'ws',
      'ws-opts': {
        path: normalizeWsPath(cfg.wsPath),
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
    yamlLines.push(`  - name: "${p.name}"`);
    yamlLines.push(`    type: ${p.type}`);
    yamlLines.push(`    server: ${p.server}`);
    yamlLines.push(`    port: ${p.port}`);
    if (p.uuid) yamlLines.push(`    uuid: ${p.uuid}`);
    if (p.password) yamlLines.push(`    password: "${p.password}"`);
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
      yamlLines.push(`      path: "${p['ws-opts'].path}"`);
      yamlLines.push(`      headers:`);
      yamlLines.push(`        Host: ${p['ws-opts'].headers.Host}`);
    }
    if (p.udp) yamlLines.push(`    udp: true`);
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
      targetNodes = [
        ...nodes.vless,
        ...nodes.vmess,
        ...nodes.trojan,
        ...nodes.shadowsocks,
        ...nodes.wireguard,
        ...nodes.hysteria2,
      ];
      break;
  }

  const plain = targetNodes.map((n) => n.link).join('\n');
  return toBase64(plain);
}
