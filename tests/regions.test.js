import test from 'node:test';
import assert from 'node:assert/strict';
import {
  POPULAR_REGIONS,
  BUILTIN_PROXYIPS,
  DEFAULT_PROXYIP,
  REGION_TIMEZONES,
  TIMEZONE_OPTIONS,
  normalizeRegionCode,
  parseExitProxiesEnv,
  loadRegionExits,
  saveRegionExits,
  parseRegionExitSpec,
  summarizeRegions,
  loadRuntimeSettings,
  saveRuntimeSettings,
  sanitizeDomainInput,
  sanitizeTimezoneInput,
  resolveEffectiveTimezone,
  normalizeTlsMode,
  checkStorageHealth,
} from '../src/regions.js';
import { camouflage } from '../src/camouflage.js';
import {
  timingSafeEqual,
  isLoginRateLimited,
  recordLoginFailure,
  clearLoginFailures,
  isHttpsRequest,
} from '../src/auth.js';

test('POPULAR_REGIONS covers US, JP, SG, HK, GB (UK alias), EG and at least 10 countries', () => {
  assert.ok(POPULAR_REGIONS.length >= 10);
  const codes = POPULAR_REGIONS.map((r) => r.code);
  for (const code of ['US', 'JP', 'SG', 'HK', 'GB', 'EG']) {
    assert.ok(codes.includes(code), `Missing ${code}`);
  }
  assert.equal(normalizeRegionCode('uk'), 'GB');
});

test('parseExitProxiesEnv handles JSON and line-delimited CC=exit formats', () => {
  const fromJson = parseExitProxiesEnv('{"us":"socks5://u:p@1.2.3.4:1080","uk":"203.0.113.9:443"}');
  assert.deepEqual(fromJson, {
    US: 'socks5://u:p@1.2.3.4:1080',
    GB: '203.0.113.9:443',
  });

  const fromLines = parseExitProxiesEnv('JP=198.51.100.1:443\n# comment\nEG=http://a:b@198.51.100.2:8080');
  assert.deepEqual(fromLines, {
    JP: '198.51.100.1:443',
    EG: 'http://a:b@198.51.100.2:8080',
  });
});

test('loadRegionExits, saveRegionExits, and summarizeRegions mask credentials cleanly', async () => {
  const kvStore = new Map();
  const mockEnv = {
    EXIT_US: 'socks5://alice:secret123@203.0.113.10:1080',
    KV: {
      async get(k) {
        return kvStore.get(k) || null;
      },
      async put(k, v) {
        kvStore.set(k, v);
      },
    },
  };

  const saved = await saveRegionExits(mockEnv, { EG: 'http://bob:hunter2@198.51.100.33:8080' });
  assert.equal(saved.backend, 'KV');

  const loaded = await loadRegionExits(mockEnv);
  assert.equal(loaded.US, 'socks5://alice:secret123@203.0.113.10:1080');
  assert.equal(loaded.EG, 'http://bob:hunter2@198.51.100.33:8080');

  const spec = parseRegionExitSpec('socks5://alice:secret123@203.0.113.10:1080, 203.0.113.11:443');
  assert.equal(spec.kind, 'socks5');
  assert.equal(spec.proxyIP, '203.0.113.11:443');

  const summary = summarizeRegions(loaded);
  const eg = summary.find((r) => r.code === 'EG');
  assert.ok(eg.configured);
  assert.doesNotMatch(eg.maskedExit, /hunter2/);
  assert.match(eg.maskedExit, /198\.51\.100\.33:8080/);
});

test('camouflage blocks vulnerability scanners and probe paths with 404 nginx and serves multi-page blog', async () => {
  const scannerReq = new Request('https://example.com/', {
    headers: { 'user-agent': 'Mozilla/5.0 Nuclei - Open-source project' },
  });
  const scannerRes = await camouflage(scannerReq, {}, new URL(scannerReq.url));
  assert.equal(scannerRes.status, 404);
  assert.equal(scannerRes.headers.get('server'), 'nginx/1.24.0');

  const probeReq = new Request('https://example.com/.env');
  const probeRes = await camouflage(probeReq, {}, new URL(probeReq.url));
  assert.equal(probeRes.status, 404);

  const robotsReq = new Request('https://example.com/robots.txt');
  const robotsRes = await camouflage(robotsReq, {}, new URL(robotsReq.url));
  assert.equal(robotsRes.status, 200);
  assert.match(await robotsRes.text(), /User-agent/);

  const aboutReq = new Request('https://example.com/about');
  const aboutRes = await camouflage(aboutReq, {}, new URL(aboutReq.url));
  assert.equal(aboutRes.status, 200);
  assert.match(await aboutRes.text(), /Northstar/);
});

test('timingSafeEqual and login rate limiter enforce brute-force lockout', () => {
  assert.equal(timingSafeEqual('secret', 'secret'), true);
  assert.equal(timingSafeEqual('secret', 'secrex'), false);
  assert.equal(timingSafeEqual('short', 'longer'), false);

  const testIp = '203.0.113.250';
  clearLoginFailures(testIp);
  assert.equal(isLoginRateLimited(testIp), false);
  for (let i = 0; i < 8; i++) {
    recordLoginFailure(testIp);
  }
  assert.equal(isLoginRateLimited(testIp), true);
  clearLoginFailures(testIp);
  assert.equal(isLoginRateLimited(testIp), false);
});

test('BUILTIN_PROXYIPS exposes 10 selectable entries and loadRuntimeSettings defaults proxyIP safely', async () => {
  assert.equal(BUILTIN_PROXYIPS.length, 10);
  const uniqueValues = new Set(BUILTIN_PROXYIPS.map((p) => p.value));
  assert.equal(uniqueValues.size, 10);

  const defaults = await loadRuntimeSettings({});
  assert.equal(defaults.proxyIP, DEFAULT_PROXYIP);

  const disabled = await loadRuntimeSettings({ PROXYIP: 'none' });
  assert.equal(disabled.proxyIP, '');
});

test('loadRuntimeSettings and saveRuntimeSettings merge env defaults with KV persistence', async () => {
  const kvStore = new Map();
  const mockEnv = {
    DOMAIN: 'env.example.com',
    PROXYIP: '198.51.100.1:443',
    ENABLE_FRAGMENT: 'false',
    KV: {
      async get(k) {
        return kvStore.get(k) || null;
      },
      async put(k, v) {
        kvStore.set(k, v);
      },
    },
  };

  const initial = await loadRuntimeSettings(mockEnv);
  assert.equal(initial.domain, 'env.example.com');
  assert.equal(initial.proxyIP, '198.51.100.1:443');
  assert.equal(initial.enableFragment, false);

  const saved = await saveRuntimeSettings(mockEnv, {
    domain: 'custom.example.org',
    preferredIPs: '203.0.113.10:443#cn',
    proxyIP: '203.0.113.20:443',
    nat64: 'true',
    enableFragment: true,
    includeNoTls: true,
    timezone: 'Asia/Tokyo',
    tlsMode: 'flexible',
  });
  assert.equal(saved.backend, 'KV');

  const reloaded = await loadRuntimeSettings(mockEnv);
  assert.equal(reloaded.domain, 'custom.example.org');
  assert.equal(reloaded.preferredIPs, '203.0.113.10:443#cn');
  assert.equal(reloaded.proxyIP, '203.0.113.20:443');
  assert.equal(reloaded.nat64, 'true');
  assert.equal(reloaded.enableFragment, true);
  assert.equal(reloaded.includeNoTls, true);
  assert.equal(reloaded.timezone, 'Asia/Tokyo');
  assert.equal(reloaded.tlsMode, 'flexible');

  assert.equal(sanitizeDomainInput('https://edge.example.com:8443/sub/test'), 'edge.example.com');
  assert.equal(sanitizeDomainInput('  my.domain.org/ '), 'my.domain.org');

  const wgSaved = await saveRuntimeSettings(mockEnv, {
    wgWssTunnel: true,
    warpRegion: 'uk',
  });
  const wgReloaded = await loadRuntimeSettings(mockEnv);
  assert.equal(wgSaved.backend, 'KV');
  assert.equal(wgReloaded.wgWssTunnel, true);
  assert.equal(wgReloaded.warpRegion, 'GB');

  const healthyCf = await checkStorageHealth(
    {
      KV: mockEnv.KV,
      DB: {
        prepare() {
          return { async first() { return { ok: 1 }; } };
        },
      },
    },
    'cloudflare',
  );
  assert.equal(healthyCf.kv.bound, true);
  assert.equal(healthyCf.kv.ok, true);
  assert.equal(healthyCf.kv.state, 'connected');
  assert.match(healthyCf.kv.label, /KV 已连接/);
  assert.equal(healthyCf.db.bound, true);
  assert.equal(healthyCf.db.ok, true);
  assert.equal(healthyCf.db.state, 'connected');
  assert.match(healthyCf.db.label, /D1 数据库已连接/);

  const dockerHealth = await checkStorageHealth({ KV: mockEnv.KV }, 'docker');
  assert.equal(dockerHealth.kv.state, 'connected');
  assert.match(dockerHealth.kv.label, /磁盘 KV 已连接/);
  assert.equal(dockerHealth.db.bound, false);
  assert.equal(dockerHealth.db.state, 'unbound');

  const errorHealth = await checkStorageHealth({
    KV: { async get() { throw new Error('KV timeout'); } },
    DB: { prepare() { return { async first() { throw new Error('D1 read failed'); } }; } },
  });
  assert.equal(errorHealth.kv.state, 'error');
  assert.match(errorHealth.kv.label, /KV timeout/);
  assert.equal(errorHealth.db.state, 'error');
  assert.match(errorHealth.db.label, /D1 read failed/);
});

test('timezone helpers, tlsMode normalization, and isHttpsRequest proxy header detection work cleanly', () => {
  assert.ok(TIMEZONE_OPTIONS.length >= 10);
  assert.equal(REGION_TIMEZONES.JP, 'Asia/Tokyo');
  assert.equal(sanitizeTimezoneInput('auto'), '');
  assert.equal(sanitizeTimezoneInput('Invalid/Zone'), '');
  assert.equal(sanitizeTimezoneInput('Asia/Shanghai'), 'Asia/Shanghai');
  assert.equal(resolveEffectiveTimezone('', 'jp'), 'Asia/Tokyo');
  assert.equal(resolveEffectiveTimezone('America/New_York', 'jp'), 'America/New_York');
  assert.equal(resolveEffectiveTimezone('', ''), 'UTC');

  assert.equal(normalizeTlsMode('full'), 'tls');
  assert.equal(normalizeTlsMode('strict'), 'tls');
  assert.equal(normalizeTlsMode('FLEXIBLE'), 'flexible');
  assert.equal(normalizeTlsMode('http'), 'none');
  assert.equal(normalizeTlsMode(''), 'auto');

  const cfVisitorReq = new Request('http://origin.example.com/login', {
    headers: { 'cf-visitor': '{"scheme":"https"}' },
  });
  assert.equal(isHttpsRequest(cfVisitorReq), true);
  const plainHttpReq = new Request('http://127.0.0.1:8787/login');
  assert.equal(isHttpsRequest(plainHttpReq), false);
});


