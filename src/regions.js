// Multi-region landing IP registry and persistence (D1 -> KV -> in-memory fallback).
// Supports dedicated SOCKS5 / HTTP CONNECT / ProxyIP / NAT64 exits per country
// so each subscription node routes out through its target country's clean IP.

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
 * Runtime-saved exits override env vars so online panel edits take effect immediately.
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

  // Load persisted overrides: D1 -> KV -> memory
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
 * Supports comma-separated multiple exits, e.g. "socks5://u:p@1.2.3.4:1080, 5.6.7.8:443".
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
  { id: 'fxxk', value: 'proxyip.fxxk.dedyn.io', label: '经典主线 · fxxk', region: 'GLOBAL', note: 'edgetunnel 经典通用线' },
  { id: 'us', value: 'proxyip.us.fxxk.dedyn.io', label: '🇺🇸 美国专线', region: 'US', note: '北美优化穿透节点' },
  { id: 'sg', value: 'proxyip.sg.fxxk.dedyn.io', label: '🇸🇬 新加坡专线', region: 'SG', note: '东南亚低延迟节点' },
  { id: 'jp', value: 'proxyip.jp.fxxk.dedyn.io', label: '🇯🇵 日本专线', region: 'JP', note: '日本东京/大阪穿透节点' },
  { id: 'hk', value: 'proxyip.hk.fxxk.dedyn.io', label: '🇭🇰 香港专线', region: 'HK', note: '港台亚太穿透节点' },
  { id: 'kr', value: 'proxyip.kr.fxxk.dedyn.io', label: '🇰🇷 韩国专线', region: 'KR', note: '首尔线路穿透节点' },
  { id: 'aliyun', value: 'proxyip.aliyun.fxxk.dedyn.io', label: '☁️ 阿里云专线', region: 'CLOUD', note: '阿里云 BGP 优化穿透' },
  { id: 'oracle', value: 'proxyip.oracle.fxxk.dedyn.io', label: '☁️ 甲骨文专线', region: 'CLOUD', note: 'Oracle Cloud 穿透节点' },
  { id: 'do', value: 'proxyip.digitalocean.fxxk.dedyn.io', label: '☁️ DigitalOcean', region: 'CLOUD', note: 'DO 多区穿透节点' },
];

export const DEFAULT_PROXYIP = 'proxyip.cmliussss.net,proxyip.fxxk.dedyn.io';

const memoryRuntimeSettings = {};
const RUNTIME_SETTING_KEYS = ['domain', 'preferredIPs', 'proxyIP', 'nat64', 'enableFragment', 'includeNoTls'];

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
    preferredIPs: String(env.PREFERRED_IPS || '').trim(),
    proxyIP: baseProxyIP,
    nat64: String(env.NAT64 || '').trim(),
    enableFragment: env.ENABLE_FRAGMENT === 'true' || env.ENABLE_FRAGMENT === '1',
    includeNoTls: env.INCLUDE_NOTLS === 'true' || env.INCLUDE_NOTLS === '1',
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
        if (k === 'enableFragment' || k === 'includeNoTls') {
          base[k] = Boolean(persisted[k]);
        } else if (k === 'domain') {
          base[k] = sanitizeDomainInput(persisted[k]);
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
    if (k === 'enableFragment' || k === 'includeNoTls') {
      next[k] = Boolean(updates[k]);
    } else if (k === 'domain') {
      next[k] = sanitizeDomainInput(updates[k]);
    } else {
      next[k] = String(updates[k] ?? '').trim();
    }
    memoryRuntimeSettings[k] = next[k];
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

