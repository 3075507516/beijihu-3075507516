// Multi-region landing IP registry, network-aware Cloudflare preferred IP pools,
// runtime settings, and persistence (D1 -> KV -> in-memory fallback).

import { maskUpstreamProxy, parseProxyList, parseUpstreamProxy, normalizeNat64Prefix } from './vless-core.js';

export const POPULAR_REGIONS = [
  { code: 'US', flag: '🇺🇸', name: '美国', en: 'United States', tier: 'core' },
  { code: 'JP', flag: '🇯🇵', name: '日本', en: 'Japan', tier: 'core' },
  { code: 'SG', flag: '🇸🇬', name: '新加坡', en: 'Singapore', tier: 'core' },
  { code: 'HK', flag: '🇭🇰', name: '香港', en: 'Hong Kong', tier: 'core' },
  { code: 'GB', flag: '🇬🇧', name: '英国', en: 'United Kingdom', tier: 'core' },
  { code: 'EG', flag: '🇪🇬', name: '埃及', en: 'Egypt', tier: 'core' },
  { code: 'DE', flag: '🇩🇪', name: '德国', en: 'Germany', tier: 'popular' },
  { code: 'KR', flag: '🇰🇷', name: '韩国', en: 'South Korea', tier: 'popular' },
  { code: 'TW', flag: '🇹🇼', name: '台湾', en: 'Taiwan', tier: 'popular' },
  { code: 'NL', flag: '🇳🇱', name: '荷兰', en: 'Netherlands', tier: 'popular' },
  { code: 'CA', flag: '🇨🇦', name: '加拿大', en: 'Canada', tier: 'popular' },
  { code: 'AU', flag: '🇦🇺', name: '澳大利亚', en: 'Australia', tier: 'popular' },
];

const REGION_ALIASES = {
  UK: 'GB',
};

export const REGION_TIMEZONES = {
  US: 'America/New_York',
  JP: 'Asia/Tokyo',
  SG: 'Asia/Singapore',
  HK: 'Asia/Hong_Kong',
  GB: 'Europe/London',
  EG: 'Africa/Cairo',
  DE: 'Europe/Berlin',
  KR: 'Asia/Seoul',
  TW: 'Asia/Taipei',
  NL: 'Europe/Amsterdam',
  CA: 'America/Toronto',
  AU: 'Australia/Sydney',
  GLOBAL: 'UTC',
};

export const TIMEZONE_OPTIONS = [
  { value: '', label: '🌐 自动匹配（按节点落地地区 / UTC）' },
  { value: 'Asia/Shanghai', label: '🇨🇳 UTC+8 · Asia/Shanghai (北京/上海)' },
  { value: 'Asia/Hong_Kong', label: '🇭🇰 UTC+8 · Asia/Hong_Kong (香港)' },
  { value: 'Asia/Taipei', label: '🇹🇼 UTC+8 · Asia/Taipei (台北)' },
  { value: 'Asia/Singapore', label: '🇸🇬 UTC+8 · Asia/Singapore (新加坡)' },
  { value: 'Asia/Tokyo', label: '🇯🇵 UTC+9 · Asia/Tokyo (东京)' },
  { value: 'Asia/Seoul', label: '🇰🇷 UTC+9 · Asia/Seoul (首尔)' },
  { value: 'America/New_York', label: '🇺🇸 UTC-5/-4 · America/New_York (美东)' },
  { value: 'America/Los_Angeles', label: '🇺🇸 UTC-8/-7 · America/Los_Angeles (美西)' },
  { value: 'America/Toronto', label: '🇨🇦 UTC-5/-4 · America/Toronto (多伦多)' },
  { value: 'Europe/London', label: '🇬🇧 UTC+0/+1 · Europe/London (伦敦)' },
  { value: 'Europe/Berlin', label: '🇩🇪 UTC+1/+2 · Europe/Berlin (法兰克福)' },
  { value: 'Europe/Amsterdam', label: '🇳🇱 UTC+1/+2 · Europe/Amsterdam (阿姆斯特丹)' },
  { value: 'Africa/Cairo', label: '🇪🇬 UTC+2/+3 · Africa/Cairo (开罗)' },
  { value: 'Australia/Sydney', label: '🇦🇺 UTC+10/+11 · Australia/Sydney (悉尼)' },
  { value: 'UTC', label: '🕰️ UTC+0 · 协调世界时 (UTC)' },
];

export function sanitizeTimezoneInput(raw) {
  const s = String(raw || '').trim();
  if (!s || /^auto$/i.test(s)) return '';
  try {
    const fmt = new Intl.DateTimeFormat('en-US', { timeZone: s });
    return fmt.resolvedOptions().timeZone || s;
  } catch {
    return '';
  }
}

export function resolveEffectiveTimezone(timezoneSetting = '', regionCode = '') {
  const clean = sanitizeTimezoneInput(timezoneSetting);
  if (clean) return clean;
  const cc = normalizeRegionCode(regionCode);
  if (cc && REGION_TIMEZONES[cc]) return REGION_TIMEZONES[cc];
  return 'UTC';
}

export function normalizeTlsMode(mode) {
  const m = String(mode || '').trim().toLowerCase();
  if (m === 'tls' || m === 'full' || m === 'strict') return 'tls';
  if (m === 'flexible') return 'flexible';
  if (m === 'none' || m === 'off' || m === 'http') return 'none';
  return 'auto';
}

// Official Cloudflare Anycast IPv4 pools grouped by Chinese ISP / Global network
export const OFFICIAL_CF_PREFERRED_POOLS = {
  CT: {
    label: '中国电信优选',
    ips: [
      '104.16.132.229',
      '104.16.123.96',
      '104.17.148.22',
      '104.17.24.14',
      '104.19.148.36',
      '104.22.36.71',
      '172.64.155.12',
      '172.64.228.5',
      '162.159.135.42',
      '162.159.36.11',
      '104.24.22.15',
      '198.41.209.140',
    ],
  },
  CU: {
    label: '中国联通优选',
    ips: [
      '104.18.21.81',
      '104.18.42.19',
      '104.21.64.11',
      '104.21.48.92',
      '104.24.22.15',
      '104.26.10.228',
      '172.67.180.33',
      '172.67.70.44',
      '188.114.96.3',
      '188.114.97.8',
      '162.159.138.105',
      '104.16.132.229',
    ],
  },
  CMCC: {
    label: '中国移动优选',
    ips: [
      '172.64.155.12',
      '172.64.32.17',
      '172.67.180.33',
      '172.67.131.68',
      '162.159.135.42',
      '162.159.44.8',
      '104.16.132.229',
      '104.17.148.22',
      '104.25.152.9',
      '198.41.209.140',
      '198.41.192.47',
      '188.114.96.3',
    ],
  },
  GLOBAL: {
    label: '全球随机优选',
    ips: [
      '104.16.132.229',
      '104.17.148.22',
      '104.18.21.81',
      '104.21.64.11',
      '104.24.22.15',
      '172.64.155.12',
      '172.67.180.33',
      '162.159.135.42',
      '188.114.96.3',
      '198.41.209.140',
      '104.19.148.36',
      '104.26.10.228',
      '104.22.36.71',
      '172.64.228.5',
      '188.114.97.8',
      '198.41.192.47',
    ],
  },
};

const CT_ASNS = new Set([4134, 4809, 4812, 4813, 4816, 4835, 17638, 23764, 58563, 134764, 140061]);
const CU_ASNS = new Set([4808, 4837, 9929, 10099, 17621, 17622, 17623, 17816, 135061, 138421]);
const CMCC_ASNS = new Set([9808, 24400, 24444, 24445, 56040, 56041, 56042, 56044, 56046, 56047, 56048, 58453, 139080]);

export function detectClientNetwork(requestOrHint = null) {
  if (!requestOrHint) return { key: 'GLOBAL', label: OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.label };

  if (typeof requestOrHint === 'string') {
    const clean = requestOrHint.trim().toUpperCase();
    if (OFFICIAL_CF_PREFERRED_POOLS[clean]) {
      return { key: clean, label: OFFICIAL_CF_PREFERRED_POOLS[clean].label };
    }
    return { key: 'GLOBAL', label: OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.label };
  }

  let ispParam = '';
  let cf = requestOrHint.cf || null;
  try {
    if (requestOrHint.url) {
      const url = new URL(requestOrHint.url);
      ispParam = (url.searchParams.get('isp') || url.searchParams.get('net') || '').trim().toLowerCase();
    }
  } catch {
    // ignore invalid URL
  }

  if (ispParam === 'ct' || ispParam === 'telecom' || ispParam === 'dx') {
    return { key: 'CT', label: OFFICIAL_CF_PREFERRED_POOLS.CT.label };
  }
  if (ispParam === 'cu' || ispParam === 'unicom' || ispParam === 'lt') {
    return { key: 'CU', label: OFFICIAL_CF_PREFERRED_POOLS.CU.label };
  }
  if (ispParam === 'cmcc' || ispParam === 'cm' || ispParam === 'mobile' || ispParam === 'yd') {
    return { key: 'CMCC', label: OFFICIAL_CF_PREFERRED_POOLS.CMCC.label };
  }

  if (cf && typeof cf === 'object') {
    const asn = Number(cf.asn || 0);
    const asOrg = String(cf.asOrganization || '');
    if (CT_ASNS.has(asn) || /chinanet|china\s*telecom|ctcc/i.test(asOrg)) {
      return { key: 'CT', label: OFFICIAL_CF_PREFERRED_POOLS.CT.label, asn };
    }
    if (CU_ASNS.has(asn) || /unicom|cncgroup|china169/i.test(asOrg)) {
      return { key: 'CU', label: OFFICIAL_CF_PREFERRED_POOLS.CU.label, asn };
    }
    if (CMCC_ASNS.has(asn) || /china\s*mobile|cmcc|cmnet|tietong/i.test(asOrg)) {
      return { key: 'CMCC', label: OFFICIAL_CF_PREFERRED_POOLS.CMCC.label, asn };
    }
  }

  return { key: 'GLOBAL', label: OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.label };
}

function shuffleWithRng(list, seed = null) {
  const arr = [...list];
  let rngState = typeof seed === 'number' && Number.isFinite(seed) ? (seed >>> 0) || 1 : null;
  const nextRand = () => {
    if (rngState !== null) {
      rngState = (rngState * 1664525 + 1013904223) >>> 0;
      return rngState / 0x100000000;
    }
    if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
      const buf = new Uint32Array(1);
      crypto.getRandomValues(buf);
      return buf[0] / 0x100000000;
    }
    return Math.random();
  };
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(nextRand() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

export function selectNetworkPreferredIPs({ networkKey = 'GLOBAL', count = 10, seed = null } = {}) {
  const key = OFFICIAL_CF_PREFERRED_POOLS[networkKey] ? networkKey : 'GLOBAL';
  const pool = OFFICIAL_CF_PREFERRED_POOLS[key];
  const combined = [...new Set([...pool.ips, ...OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.ips])];
  const shuffled = shuffleWithRng(pool.ips, seed);
  const extraShuffled = shuffleWithRng(
    combined.filter((ip) => !shuffled.includes(ip)),
    seed === null ? null : seed + 17,
  );
  const full = [...shuffled, ...extraShuffled];
  const targetCount = Math.max(1, Math.min(Number(count) || 10, full.length));
  return full.slice(0, targetCount).map((addr, idx) => ({
    addr,
    port: 443,
    note: `随机优选${String(idx + 1).padStart(2, '0')}·${pool.label}`,
    tag: 'best',
  }));
}

const memoryRegionExits = new Map();

export function normalizeRegionCode(code) {
  if (!code) return '';
  const upper = String(code).trim().toUpperCase();
  return REGION_ALIASES[upper] || upper;
}

export function getRegionMeta(code) {
  const normalized = normalizeRegionCode(code);
  return POPULAR_REGIONS.find((r) => r.code === normalized) || null;
}

/**
 * Parse a unified EXIT_PROXIES string (JSON or lines of `CC=exit1,exit2`).
 */
export function parseExitProxiesEnv(raw) {
  const result = {};
  if (!raw) return result;
  const trimmed = String(raw).trim();
  if (!trimmed) return result;

  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      for (const [k, v] of Object.entries(parsed)) {
        const cc = normalizeRegionCode(k);
        if (cc && v) result[cc] = String(v).trim();
      }
      return result;
    } catch {
      // fall through to line parser
    }
  }

  for (const line of trimmed.split(/[\n;]+/)) {
    const clean = line.trim();
    if (!clean || clean.startsWith('#')) continue;
    const eq = clean.indexOf('=');
    if (eq === -1) continue;
    const cc = normalizeRegionCode(clean.slice(0, eq));
    const val = clean.slice(eq + 1).trim();
    if (cc && val) result[cc] = val;
  }
  return result;
}

/**
 * Resolve all configured regional landing exits from D1/KV/memory + env vars.
 */
export async function loadRegionExits(env = {}) {
  const merged = {
    ...parseExitProxiesEnv(env.EXIT_PROXIES),
  };

  for (const r of POPULAR_REGIONS) {
    const envKey = `EXIT_${r.code}`;
    if (env[envKey]) merged[r.code] = String(env[envKey]).trim();
  }
  if (env.EXIT_UK && !merged.GB) {
    merged.GB = String(env.EXIT_UK).trim();
  }

  let persisted = null;
  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
        .bind('region_exits')
        .first();
      if (row && row.value) persisted = JSON.parse(String(row.value));
    } catch {
      // table may not exist yet
    }
  }
  if (!persisted && env.KV && typeof env.KV.get === 'function') {
    try {
      const raw = await env.KV.get('region_exits');
      if (raw) persisted = JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  if (!persisted && memoryRegionExits.size > 0) {
    persisted = Object.fromEntries(memoryRegionExits.entries());
  }

  if (persisted && typeof persisted === 'object') {
    for (const [k, v] of Object.entries(persisted)) {
      const cc = normalizeRegionCode(k);
      if (cc && typeof v === 'string') {
        if (v.trim()) merged[cc] = v.trim();
        else delete merged[cc];
      }
    }
  }

  return merged;
}

export async function saveRegionExits(env = {}, updates = {}) {
  const current = await loadRegionExits(env);
  const next = { ...current };

  for (const [k, v] of Object.entries(updates || {})) {
    const cc = normalizeRegionCode(k);
    if (!getRegionMeta(cc)) continue;
    const val = typeof v === 'string' ? v.trim() : '';
    if (val) {
      next[cc] = val;
      memoryRegionExits.set(cc, val);
    } else {
      delete next[cc];
      memoryRegionExits.delete(cc);
    }
  }

  const serialized = JSON.stringify(next);
  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      await env.DB.prepare(
        'CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)',
      ).run();
      await env.DB.prepare(
        'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      )
        .bind('region_exits', serialized)
        .run();
      return { backend: 'D1', exits: next };
    } catch {
      // fall through
    }
  }

  if (env.KV && typeof env.KV.put === 'function') {
    try {
      await env.KV.put('region_exits', serialized);
      return { backend: 'KV', exits: next };
    } catch {
      // fall through
    }
  }

  return { backend: '内存会话 (绑定 D1/KV 可永久保存)', exits: next };
}

/**
 * Classify a region exit string into upstreamProxy / proxyIP / nat64 parts.
 */
export function parseRegionExitSpec(rawSpec) {
  if (!rawSpec || typeof rawSpec !== 'string') {
    return { upstreamProxy: '', proxyIP: '', nat64: '', kind: 'direct' };
  }
  const tokens = rawSpec
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const upstreams = [];
  const proxyIPs = [];
  let nat64 = '';

  for (const token of tokens) {
    if (/^nat64:/i.test(token)) {
      const prefix = normalizeNat64Prefix(token.slice('nat64:'.length) || 'true');
      if (prefix) nat64 = prefix;
    } else if (/^(socks5?|https?):\/\//i.test(token) || token.includes('@')) {
      if (parseUpstreamProxy(token)) upstreams.push(token);
    } else if (parseProxyList(token).length > 0) {
      proxyIPs.push(token);
    }
  }

  const upstreamProxy = upstreams[0] || '';
  const proxyIP = proxyIPs.join(',');
  const parsedUp = parseUpstreamProxy(upstreamProxy);
  const kind = parsedUp ? parsedUp.type : proxyIP ? 'proxyip' : nat64 ? 'nat64' : 'direct';

  return { upstreamProxy, proxyIP, nat64, kind };
}

/**
 * Produce credential-safe region summaries for the admin UI and node metadata.
 */
export function summarizeRegions(exitsMap = {}) {
  return POPULAR_REGIONS.map((region) => {
    const raw = exitsMap[region.code] || '';
    const spec = parseRegionExitSpec(raw);
    const hasExit = Boolean(raw);
    let masked = '';
    if (spec.upstreamProxy) {
      masked = maskUpstreamProxy(spec.upstreamProxy);
    } else if (spec.proxyIP) {
      masked = spec.proxyIP;
    } else if (spec.nat64) {
      masked = `nat64:${spec.nat64}`;
    }
    return {
      ...region,
      configured: hasExit,
      exitType: spec.kind,
      maskedExit: masked,
    };
  });
}

export const BUILTIN_PROXYIPS = [
  { id: 'cmliu', value: 'proxyip.cmliussss.net', label: '综合主线 · cmliu', region: 'GLOBAL', note: '社区默认主线路（自动均衡）' },
  { id: 'us', value: 'proxyip.us.cmliussss.net', label: '🇺🇸 美国专线 · cmliu', region: 'US', note: '北美低延迟穿透节点' },
  { id: 'sg', value: 'proxyip.sg.cmliussss.net', label: '🇸🇬 新加坡专线 · cmliu', region: 'SG', note: '东南亚主力穿透节点' },
  { id: 'jp', value: 'proxyip.jp.cmliussss.net', label: '🇯🇵 日本专线 · cmliu', region: 'JP', note: '日本东京优化穿透节点' },
  { id: 'hk', value: 'proxyip.hk.cmliussss.net', label: '🇭🇰 香港专线 · cmliu', region: 'HK', note: '港台亚太高速穿透节点' },
  { id: 'kr', value: 'proxyip.kr.cmliussss.net', label: '🇰🇷 韩国专线 · cmliu', region: 'KR', note: '首尔线路穿透节点' },
  { id: 'de', value: 'proxyip.de.cmliussss.net', label: '🇩🇪 德国专线 · cmliu', region: 'DE', note: '欧洲法兰克福穿透节点' },
  { id: 'gb', value: 'proxyip.gb.cmliussss.net', label: '🇬🇧 英国专线 · cmliu', region: 'GB', note: '英国伦敦穿透节点' },
  { id: 'fxxk', value: 'proxyip.fxxk.dedyn.io', label: '经典备线 · fxxk', region: 'GLOBAL', note: 'edgetunnel 经典通用线' },
  { id: 'aliyun', value: 'proxyip.aliyun.fxxk.dedyn.io', label: '☁️ 阿里云专线 · fxxk', region: 'CLOUD', note: '阿里云 BGP 优化穿透' },
];

export const DEFAULT_PROXYIP =
  'proxyip.cmliussss.net,proxyip.fxxk.dedyn.io,proxyip.sg.cmliussss.net,proxyip.jp.cmliussss.net,proxyip.us.cmliussss.net,proxyip.aliyun.fxxk.dedyn.io';

export function parseAvoidRegions(raw) {
  const arr = Array.isArray(raw) ? raw : String(raw || '').split(/[\s,;]+/);
  const out = [];
  const seen = new Set();
  for (const item of arr) {
    const cc = normalizeRegionCode(item);
    if (!cc || !/^[A-Z]{2}$/.test(cc) || seen.has(cc)) continue;
    seen.add(cc);
    out.push(cc);
  }
  return out;
}

export function getProxyIpRegion(host) {
  const clean = String(host || '').trim().toLowerCase();
  if (!clean) return '';
  const builtin = BUILTIN_PROXYIPS.find((p) => p.value.toLowerCase() === clean);
  if (builtin && /^[A-Z]{2}$/.test(builtin.region)) return builtin.region;
  const subMatch = clean.match(/(?:^|\.)proxyip\.([a-z]{2})\./i);
  if (subMatch) {
    const cc = normalizeRegionCode(subMatch[1]);
    if (/^[A-Z]{2}$/.test(cc)) return cc;
  }
  return '';
}

export function normalizeCdnMode(mode) {
  const m = String(mode || '').trim().toLowerCase();
  if (m === 'tencent' || m === 'aliyun' || m === 'all') return m;
  return 'cloudflare';
}

export function sanitizeWsPathInput(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  const clean = s.startsWith('/') ? s : `/${s}`;
  return clean.slice(0, 128);
}

const memoryRuntimeSettings = {};
const BOOLEAN_SETTING_KEYS = new Set([
  'enableFragment',
  'enableEch',
  'randomPreferred',
  'disableEarlyData',
  'includeNoTls',
  'wgWssTunnel',
]);
const RUNTIME_SETTING_KEYS = [
  'domain',
  'wsPath',
  'preferredIPs',
  'proxyIP',
  'nat64',
  'enableFragment',
  'enableEch',
  'randomPreferred',
  'disableEarlyData',
  'includeNoTls',
  'wgWssTunnel',
  'warpRegion',
  'warpAvoidRegions',
  'cdnMode',
  'tencentDomain',
  'tencentPreferredIPs',
  'aliyunDomain',
  'aliyunPreferredIPs',
  'timezone',
  'tlsMode',
];

export function sanitizeDomainInput(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  try {
    const candidate = /^[a-z]+:\/\//i.test(s) ? s : `https://${s}`;
    const parsed = new URL(candidate);
    return (parsed.hostname || '').replace(/^\[|\]$/g, '').trim();
  } catch {
    return s.replace(/^[a-z]+:\/\//i, '').split('/')[0].split(':')[0].trim();
  }
}

export async function loadRuntimeSettings(env = {}) {
  const rawEnvProxy = env.PROXYIP !== undefined ? String(env.PROXYIP).trim() : '';
  const baseProxyIP = /^(?:none|off|disable)$/i.test(rawEnvProxy) ? '' : (rawEnvProxy || DEFAULT_PROXYIP);
  const base = {
    domain: sanitizeDomainInput(env.DOMAIN || ''),
    wsPath: sanitizeWsPathInput(env.WS_PATH || ''),
    preferredIPs: String(env.PREFERRED_IPS || '').trim(),
    proxyIP: baseProxyIP,
    nat64: String(env.NAT64 || '').trim(),
    enableFragment: env.ENABLE_FRAGMENT === 'true' || env.ENABLE_FRAGMENT === '1',
    enableEch: env.ENABLE_ECH === 'true' || env.ENABLE_ECH === '1',
    randomPreferred: env.RANDOM_PREFERRED === 'true' || env.RANDOM_PREFERRED === '1',
    disableEarlyData: env.DISABLE_EARLY_DATA === 'true' || env.DISABLE_EARLY_DATA === '1',
    includeNoTls: env.INCLUDE_NOTLS === 'true' || env.INCLUDE_NOTLS === '1',
    wgWssTunnel: env.WG_WSS_TUNNEL === undefined ? true : env.WG_WSS_TUNNEL === 'true' || env.WG_WSS_TUNNEL === '1',
    warpRegion: normalizeRegionCode(env.WARP_REGION || ''),
    warpAvoidRegions: parseAvoidRegions(env.WARP_AVOID_REGIONS || ''),
    cdnMode: normalizeCdnMode(env.CDN_MODE || 'cloudflare'),
    tencentDomain: sanitizeDomainInput(env.TENCENT_CDN_DOMAIN || ''),
    tencentPreferredIPs: String(env.TENCENT_CDN_IPS || '').trim(),
    aliyunDomain: sanitizeDomainInput(env.ALIYUN_CDN_DOMAIN || ''),
    aliyunPreferredIPs: String(env.ALIYUN_CDN_IPS || '').trim(),
    timezone: sanitizeTimezoneInput(env.TIMEZONE || env.TZ || ''),
    tlsMode: normalizeTlsMode(env.TLS_MODE || env.SSL_MODE || 'auto'),
  };

  let persisted = null;
  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
        .bind('runtime_settings')
        .first();
      if (row && row.value) persisted = JSON.parse(String(row.value));
    } catch {
      // ignore
    }
  }
  if (!persisted && env.KV && typeof env.KV.get === 'function') {
    try {
      const raw = await env.KV.get('runtime_settings');
      if (raw) persisted = JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  if (!persisted && Object.keys(memoryRuntimeSettings).length > 0) {
    persisted = { ...memoryRuntimeSettings };
  }

  if (persisted && typeof persisted === 'object') {
    for (const k of RUNTIME_SETTING_KEYS) {
      if (persisted[k] !== undefined && persisted[k] !== null) {
        if (BOOLEAN_SETTING_KEYS.has(k)) {
          base[k] = Boolean(persisted[k]);
        } else if (k === 'domain' || k === 'tencentDomain' || k === 'aliyunDomain') {
          base[k] = sanitizeDomainInput(persisted[k]);
        } else if (k === 'wsPath') {
          base[k] = sanitizeWsPathInput(persisted[k]);
        } else if (k === 'warpRegion') {
          base[k] = normalizeRegionCode(persisted[k]);
        } else if (k === 'warpAvoidRegions') {
          base[k] = parseAvoidRegions(persisted[k]);
        } else if (k === 'cdnMode') {
          base[k] = normalizeCdnMode(persisted[k]);
        } else if (k === 'timezone') {
          base[k] = sanitizeTimezoneInput(persisted[k]);
        } else if (k === 'tlsMode') {
          base[k] = normalizeTlsMode(persisted[k]);
        } else {
          base[k] = String(persisted[k]).trim();
        }
      }
    }
  }

  return base;
}

export async function saveRuntimeSettings(env = {}, updates = {}) {
  const current = await loadRuntimeSettings(env);
  const next = { ...current };

  for (const k of RUNTIME_SETTING_KEYS) {
    if (updates[k] === undefined) continue;
    if (BOOLEAN_SETTING_KEYS.has(k)) {
      next[k] = Boolean(updates[k]);
    } else if (k === 'domain' || k === 'tencentDomain' || k === 'aliyunDomain') {
      next[k] = sanitizeDomainInput(updates[k]);
    } else if (k === 'wsPath') {
      next[k] = sanitizeWsPathInput(updates[k]);
    } else if (k === 'warpRegion') {
      next[k] = normalizeRegionCode(updates[k]);
    } else if (k === 'warpAvoidRegions') {
      next[k] = parseAvoidRegions(updates[k]);
    } else if (k === 'cdnMode') {
      next[k] = normalizeCdnMode(updates[k]);
    } else if (k === 'timezone') {
      next[k] = sanitizeTimezoneInput(updates[k]);
    } else if (k === 'tlsMode') {
      next[k] = normalizeTlsMode(updates[k]);
    } else {
      next[k] = String(updates[k] ?? '').trim();
    }
    memoryRuntimeSettings[k] = Array.isArray(next[k]) ? [...next[k]] : next[k];
  }

  const serialized = JSON.stringify(next);
  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      await env.DB.prepare(
        'CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)',
      ).run();
      await env.DB.prepare(
        'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      )
        .bind('runtime_settings', serialized)
        .run();
      return { backend: 'D1', settings: next };
    } catch {
      // fall through
    }
  }

  if (env.KV && typeof env.KV.put === 'function') {
    try {
      await env.KV.put('runtime_settings', serialized);
      return { backend: 'KV', settings: next };
    } catch {
      // fall through
    }
  }

  return { backend: '内存会话 (绑定 KV/D1 可永久保存)', settings: next };
}

const MAX_WARP_HISTORY = 30;
let memoryWarpHistory = [];

function sanitizeWarpHistoryEntry(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const profile = raw.profile && typeof raw.profile === 'object' ? raw.profile : raw;
  const privateKey = String(profile.privateKey || '').trim();
  const v4 = String(profile.v4 || '').trim();
  const v6 = String(profile.v6 || '').trim();
  const peerPublicKey = String(profile.peerPublicKey || '').trim();
  if (!privateKey || !v4 || !v6 || !peerPublicKey || privateKey.length > 128 || peerPublicKey.length > 128) {
    return null;
  }
  const reservedRaw = Array.isArray(profile.reserved) ? profile.reserved : [0, 0, 0];
  const reserved = reservedRaw.slice(0, 3).map((n) => {
    const val = Number(n);
    return Number.isInteger(val) && val >= 0 && val <= 255 ? val : 0;
  });
  while (reserved.length < 3) reserved.push(0);

  const opts = raw.options && typeof raw.options === 'object' ? raw.options : {};
  const region = normalizeRegionCode(opts.region || raw.region || '');
  const avoidRegions = parseAvoidRegions(opts.avoidRegions || raw.avoidRegions || []);
  const strictRegion = Boolean(opts.strictRegion ?? raw.strictRegion);
  const wssTunnel = opts.wssTunnel === undefined ? (raw.wssTunnel === undefined ? true : Boolean(raw.wssTunnel)) : Boolean(opts.wssTunnel);
  const endpoint = String(profile.endpoint || raw.endpoint || 'engage.cloudflareclient.com:2408').trim().slice(0, 128);

  const createdAt = raw.createdAt && !Number.isNaN(Date.parse(raw.createdAt))
    ? new Date(raw.createdAt).toISOString()
    : new Date().toISOString();
  const updatedAt = raw.updatedAt && !Number.isNaN(Date.parse(raw.updatedAt))
    ? new Date(raw.updatedAt).toISOString()
    : createdAt;
  const kind = raw.kind === 'vps-wg' ? 'vps-wg' : 'warp';
  const presharedKey = String(profile.presharedKey || raw.presharedKey || '').trim().slice(0, 128);
  const rawId = String(raw.id || '').trim();
  const id = /^[A-Za-z0-9_-]{4,64}$/.test(rawId)
    ? rawId
    : `${kind === 'vps-wg' ? 'vpswg' : 'warp'}-${Date.parse(createdAt).toString(36)}-${v4.split('/')[0].replace(/[^0-9a-z]/gi, '').slice(-6) || 'node'}`;
  const label = String(raw.label || raw.name || (kind === 'vps-wg' ? '北极狐-VPS-WG' : region ? `北极狐-WARP-${region}` : '北极狐-WARP-Cloudflare')).trim().slice(0, 80);

  return {
    id,
    kind,
    label,
    createdAt,
    updatedAt,
    profile: {
      privateKey,
      v4,
      v6,
      peerPublicKey,
      ...(presharedKey ? { presharedKey } : {}),
      reserved,
      endpoint,
    },
    options: {
      region,
      strictRegion,
      wssTunnel,
      avoidRegions,
      endpoint,
    },
    wireguardConf: typeof raw.wireguardConf === 'string' ? raw.wireguardConf.slice(0, 8192) : '',
    singbox: typeof raw.singbox === 'string' ? raw.singbox.slice(0, 32768) : '',
    karing: typeof raw.karing === 'string' ? raw.karing.slice(0, 32768) : '',
    nekobox: typeof raw.nekobox === 'string' ? raw.nekobox.slice(0, 32768) : '',
    v2rayng: typeof raw.v2rayng === 'string' ? raw.v2rayng.slice(0, 32768) : '',
    wireguardLink: typeof raw.wireguardLink === 'string' ? raw.wireguardLink.slice(0, 4096) : '',
    confFileName: String(raw.confFileName || 'bjh-warp.conf').trim().slice(0, 64),
    zipFileName: String(raw.zipFileName || 'bjh-warp.zip').trim().slice(0, 64),
    singboxFileName: String(raw.singboxFileName || 'beijihu-warp-singbox.json').trim().slice(0, 64),
  };
}

function mergeWarpHistoryLists(baseList = [], incomingList = []) {
  const byId = new Map();
  for (const list of [baseList, incomingList]) {
    if (!Array.isArray(list)) continue;
    for (const raw of list) {
      const clean = sanitizeWarpHistoryEntry(raw);
      if (!clean) continue;
      const prev = byId.get(clean.id);
      if (!prev || Date.parse(clean.updatedAt) >= Date.parse(prev.updatedAt)) {
        byId.set(clean.id, clean);
      }
    }
  }
  return Array.from(byId.values())
    .sort((a, b) => Date.parse(b.updatedAt || b.createdAt) - Date.parse(a.updatedAt || a.createdAt))
    .slice(0, MAX_WARP_HISTORY);
}

async function persistWarpHistory(env = {}, items = []) {
  const clean = mergeWarpHistoryLists(items, []);
  memoryWarpHistory = clean;
  const serialized = JSON.stringify(clean);

  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      await env.DB.prepare(
        'CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)',
      ).run();
      await env.DB.prepare(
        'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      )
        .bind('warp_history', serialized)
        .run();
      return { backend: 'D1', persistent: true, items: clean };
    } catch {
      // fall through
    }
  }

  if (env.KV && typeof env.KV.put === 'function') {
    try {
      await env.KV.put('warp_history', serialized);
      return { backend: 'KV', persistent: true, items: clean };
    } catch {
      // fall through
    }
  }

  return { backend: '内存会话 (未绑定 KV/D1，仅当前会话与本地缓存)', persistent: false, items: clean };
}

export async function loadWarpHistory(env = {}) {
  let rawList = null;
  let backend = '内存会话 (未绑定 KV/D1)';
  let persistent = false;

  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
        .bind('warp_history')
        .first();
      backend = 'D1';
      persistent = true;
      if (row && row.value) rawList = JSON.parse(String(row.value));
    } catch {
      // ignore if settings table doesn't exist yet
    }
  }
  if (!rawList && env.KV && typeof env.KV.get === 'function') {
    try {
      const raw = await env.KV.get('warp_history');
      if (!persistent) {
        backend = 'KV';
        persistent = true;
      }
      if (raw) rawList = JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  if (!persistent && !rawList && memoryWarpHistory.length > 0) {
    rawList = memoryWarpHistory;
  }

  const items = mergeWarpHistoryLists(Array.isArray(rawList) ? rawList : [], []);
  return { backend, persistent, items };
}

export async function saveWarpHistoryItem(env = {}, item, fallbackClientItems = []) {
  const clean = sanitizeWarpHistoryEntry(item);
  if (!clean) {
    throw new Error('WireGuard 历史记录格式无效（缺少密钥或接口地址）');
  }
  const current = await loadWarpHistory(env);
  const base = current.persistent
    ? current.items
    : mergeWarpHistoryLists(Array.isArray(fallbackClientItems) ? fallbackClientItems : [], current.items);
  const merged = mergeWarpHistoryLists(base, [clean]);
  return persistWarpHistory(env, merged);
}

export async function deleteWarpHistoryItem(env = {}, id) {
  const targetId = String(id || '').trim();
  const current = await loadWarpHistory(env);
  const filtered = current.items.filter((item) => item.id !== targetId);
  return persistWarpHistory(env, filtered);
}

export async function clearWarpHistory(env = {}) {
  return persistWarpHistory(env, []);
}

export async function syncWarpHistory(env = {}, clientItems = []) {
  const current = await loadWarpHistory(env);
  const merged = mergeWarpHistoryLists(current.items, Array.isArray(clientItems) ? clientItems : []);
  return persistWarpHistory(env, merged);
}

const MAX_VPS_WG_PEERS = 50;
let memoryVpsWgState = null;

function sanitizeWgKeyString(val) {
  const s = String(val || '').trim();
  return /^[A-Za-z0-9+/=_-]{32,128}$/.test(s) ? s : '';
}

function sanitizeVpsWgPeer(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const id = String(raw.id || '').trim();
  const publicKey = sanitizeWgKeyString(raw.publicKey);
  const v4 = String(raw.v4 || '').trim();
  const v6 = String(raw.v6 || '').trim();
  if (!/^[A-Za-z0-9_-]{4,64}$/.test(id) || !publicKey || !v4) return null;
  const hostOctet = Number(raw.hostOctet);
  return {
    id,
    name: String(raw.name || `peer-${id}`).trim().replace(/[\r\n]/g, '').slice(0, 40),
    publicKey,
    presharedKey: sanitizeWgKeyString(raw.presharedKey),
    v4: v4.slice(0, 32),
    v6: v6.slice(0, 64),
    hostOctet: Number.isInteger(hostOctet) && hostOctet >= 2 && hostOctet <= 254 ? hostOctet : 0,
    createdAt:
      raw.createdAt && !Number.isNaN(Date.parse(raw.createdAt))
        ? new Date(raw.createdAt).toISOString()
        : new Date().toISOString(),
  };
}

function normalizeVpsWgState(raw = {}, env = {}) {
  const portCandidate = Number(raw?.listenPort || env.VPS_WG_PORT || 51820);
  const listenPort =
    Number.isInteger(portCandidate) && portCandidate >= 1 && portCandidate <= 65535 ? portCandidate : 51820;
  const envPub = sanitizeWgKeyString(env.VPS_WG_PUBLIC_KEY || '');
  const envPriv = sanitizeWgKeyString(env.VPS_WG_PRIVATE_KEY || '');
  const serverPublicKey = envPub || sanitizeWgKeyString(raw?.serverPublicKey);
  const serverPrivateKey = envPriv || sanitizeWgKeyString(raw?.serverPrivateKey);
  const endpointHost = sanitizeDomainInput(raw?.endpointHost || env.VPS_WG_ENDPOINT || '');
  const peers = Array.isArray(raw?.peers)
    ? raw.peers.map(sanitizeVpsWgPeer).filter(Boolean).slice(0, MAX_VPS_WG_PEERS)
    : [];
  return {
    serverPublicKey,
    serverPrivateKey,
    listenPort,
    endpointHost,
    subnetV4: '10.66.66.1/24',
    subnetV6: 'fd66:66:66::1/64',
    peers,
  };
}

export async function loadVpsWgState(env = {}) {
  let rawState = null;
  let backend = '内存会话 (未绑定 KV/D1)';
  let persistent = false;

  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?')
        .bind('vps_wg_state')
        .first();
      backend = 'D1';
      persistent = true;
      if (row && row.value) rawState = JSON.parse(String(row.value));
    } catch {
      // ignore if settings table not initialized yet
    }
  }
  if (!rawState && env.KV && typeof env.KV.get === 'function') {
    try {
      const raw = await env.KV.get('vps_wg_state');
      if (!persistent) {
        backend = 'KV';
        persistent = true;
      }
      if (raw) rawState = JSON.parse(raw);
    } catch {
      // ignore
    }
  }
  if (!persistent && !rawState && memoryVpsWgState) {
    rawState = memoryVpsWgState;
  }

  return {
    backend,
    persistent,
    state: normalizeVpsWgState(rawState || {}, env),
  };
}

export async function saveVpsWgState(env = {}, nextState = {}) {
  const clean = normalizeVpsWgState(nextState, env);
  memoryVpsWgState = clean;
  const serialized = JSON.stringify(clean);

  if (env.DB && typeof env.DB.prepare === 'function') {
    try {
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)').run();
      await env.DB.prepare(
        'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
      )
        .bind('vps_wg_state', serialized)
        .run();
      return { backend: 'D1', persistent: true, state: clean };
    } catch {
      // fall through
    }
  }

  if (env.KV && typeof env.KV.put === 'function') {
    try {
      await env.KV.put('vps_wg_state', serialized);
      return { backend: 'KV', persistent: true, state: clean };
    } catch {
      // fall through
    }
  }

  return { backend: '内存会话 (绑定 KV/Docker /data 卷可永久保存)', persistent: false, state: clean };
}

export async function resetVpsWgState(env = {}) {
  memoryVpsWgState = null;
  return saveVpsWgState(env, { serverPublicKey: '', serverPrivateKey: '', peers: [] });
}

/**
 * Perform real, live connection probes against KV and D1 database bindings.
 */
export async function checkStorageHealth(env = {}, platform = 'cloudflare') {
  const isDiskKv = Boolean(env.KV_FILE || env.DATA_DIR || platform === 'docker');

  const checkKv = async () => {
    if (!env.KV || typeof env.KV.get !== 'function') {
      return {
        bound: false,
        ok: false,
        state: 'unbound',
        kind: isDiskKv ? '磁盘 KV' : 'KV 存储',
        latencyMs: null,
        label: '未绑定（使用环境变量/内存）',
      };
    }
    const startedAt = Date.now();
    try {
      await env.KV.get('__health_check__');
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return {
        bound: true,
        ok: true,
        state: 'connected',
        kind: isDiskKv ? '磁盘 KV' : 'KV 存储',
        latencyMs,
        label: `${isDiskKv ? '磁盘 KV' : 'KV'} 已连接 (${latencyMs}ms)`,
      };
    } catch (err) {
      return {
        bound: true,
        ok: false,
        state: 'error',
        kind: isDiskKv ? '磁盘 KV' : 'KV 存储',
        latencyMs: Math.max(0, Date.now() - startedAt),
        error: String(err?.message || err),
        label: `KV 连接异常: ${String(err?.message || err).slice(0, 60)}`,
      };
    }
  };

  const checkDb = async () => {
    if (!env.DB || typeof env.DB.prepare !== 'function') {
      return {
        bound: false,
        ok: false,
        state: 'unbound',
        kind: 'D1 数据库',
        latencyMs: null,
        label: '未绑定（可选）',
      };
    }
    const startedAt = Date.now();
    try {
      await env.DB.prepare('SELECT 1 AS ok').first();
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return {
        bound: true,
        ok: true,
        state: 'connected',
        kind: 'D1 数据库',
        latencyMs,
        label: `D1 数据库已连接 (${latencyMs}ms)`,
      };
    } catch (err) {
      return {
        bound: true,
        ok: false,
        state: 'error',
        kind: 'D1 数据库',
        latencyMs: Math.max(0, Date.now() - startedAt),
        error: String(err?.message || err),
        label: `数据库连接异常: ${String(err?.message || err).slice(0, 60)}`,
      };
    }
  };

  const [kv, db] = await Promise.all([checkKv(), checkDb()]);
  return {
    kv,
    db,
    checkedAt: new Date().toISOString(),
  };
}
