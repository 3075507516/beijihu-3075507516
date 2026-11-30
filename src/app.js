// Platform-agnostic HTTP & WebSocket router shared across:
//   - Cloudflare Workers / Pages (`src/index.js`)
//   - Docker / Render / Railway / Fly.io / Node.js VPS (`server.mjs`)
//   - Vercel Serverless Node.js (`api/index.js`)
import { createProxyRuntime } from './proxy-handler.js';
import { isValidUUID, maskUpstreamProxy } from './vless-core.js';
import {
  DEFAULT_PREFERRED,
  normalizeWsPath,
  parsePreferred,
  buildNodes,
  buildSubscription,
  buildSingboxOutbounds,
  buildSingboxClientConfig,
  buildKaringClientConfig,
  buildNekoboxClientConfig,
  buildV2rayngClientConfig,
  buildSingboxShadowsocksOutbounds,
  buildClashMetaProxies,
  buildClashShadowsocksProxies,
} from './nodes.js';
import {
  resolvePassword,
  savePassword,
  createToken,
  isAuthed,
  sessionCookie,
  clearCookie,
  timingSafeEqual,
  getClientIp,
  isLoginRateLimited,
  recordLoginFailure,
  clearLoginFailures,
} from './auth.js';
import {
  BUILTIN_PROXYIPS,
  detectClientNetwork,
  loadRegionExits,
  saveRegionExits,
  summarizeRegions,
  normalizeRegionCode,
  normalizeCdnMode,
  normalizeTlsMode,
  resolveEffectiveTimezone,
  parseAvoidRegions,
  loadRuntimeSettings,
  saveRuntimeSettings,
  checkStorageHealth,
  loadWarpHistory,
  saveWarpHistoryItem,
  deleteWarpHistoryItem,
  clearWarpHistory,
  syncWarpHistory,
  sanitizeDomainInput,
} from './regions.js';
import { loginPage, panelPage } from './html.js';
import {
  generateWarpNode,
  buildWarpProfileBundle,
  WARP_ENDPOINTS,
} from './warp.js';
import {
  detectVpsWgCapabilities,
  initVpsWgServer,
  registerVpsWgPeer,
  saveVpsWgConfig,
  deleteVpsWgPeer,
  resetVpsWgConfig,
} from './vps-wg.js';
import { camouflage } from './camouflage.js';

export function detectRouteConflicts({ adminBase = '', wsPath = '', hideSub = false } = {}) {
  const warnings = [];
  const normAdmin = String(adminBase || '').replace(/\/+$/, '');
  const wsPrefix = String(wsPath || '').split('?')[0].replace(/\/+$/, '');
  const reserved = ['/api', '/login', '/logout'];
  if (normAdmin) {
    if (normAdmin === '/sub' || normAdmin.startsWith('/sub/')) {
      warnings.push(`ADMIN_PATH (${normAdmin}) 与默认订阅路径 /sub 冲突，建议改为独立前缀（如 /admin-panel）。`);
    }
    if (reserved.some((r) => normAdmin === r || normAdmin.startsWith(`${r}/`))) {
      warnings.push(`ADMIN_PATH (${normAdmin}) 使用了系统保留路由前缀，可能导致登录或接口拦截冲突。`);
    }
  }
  if (wsPrefix && wsPrefix !== '/') {
    if (wsPrefix === '/sub' || wsPrefix.startsWith('/sub/') || reserved.some((r) => wsPrefix === r || wsPrefix.startsWith(`${r}/`))) {
      warnings.push(`WS_PATH (${wsPrefix}) 与面板路由重叠；虽会按 Upgrade 请求头区分，仍建议改为独立路径（如 /vless）。`);
    }
    if (normAdmin && (wsPrefix === normAdmin || wsPrefix.startsWith(`${normAdmin}/`))) {
      warnings.push(`WS_PATH (${wsPrefix}) 落在 ADMIN_PATH (${normAdmin}) 下，建议将 WebSocket 路径与管理入口分离。`);
    }
  }
  if (hideSub && !normAdmin) {
    warnings.push('已开启 HIDE_SUB=true 但未设置 ADMIN_PATH，订阅路径仍位于 /sub/，请同时配置 ADMIN_PATH。');
  }
  return {
    ok: warnings.length === 0,
    adminBase: normAdmin || '/',
    wsPrefix: wsPrefix || '/',
    warnings,
  };
}

export function resolveEffectiveTlsContext({ request, url, runtimeSettings = {}, activePlatform = 'cloudflare' } = {}) {
  const tlsMode = normalizeTlsMode(runtimeSettings.tlsMode || 'auto');
  const xfProto = (request?.headers?.get('x-forwarded-proto') || '').split(',')[0].trim().toLowerCase();
  let cfVisitorScheme = '';
  const cfVisitorRaw = request?.headers?.get('cf-visitor') || '';
  if (cfVisitorRaw) {
    try {
      cfVisitorScheme = String(JSON.parse(cfVisitorRaw)?.scheme || '').toLowerCase();
    } catch {
      // ignore invalid cf-visitor header
    }
  }
  const forwarded = request?.headers?.get('forwarded') || '';
  const fwdMatch = forwarded.match(/\bproto=(https?)\b/i);
  const forwardedProto = fwdMatch ? fwdMatch[1].toLowerCase() : '';
  const detectedProto = xfProto || cfVisitorScheme || forwardedProto || url.protocol.replace(':', '').toLowerCase();

  const explicitDomain = Boolean(runtimeSettings.domain);
  const xfHostRaw = (request?.headers?.get('x-forwarded-host') || '').split(',')[0].trim();
  const xfPortRaw = (request?.headers?.get('x-forwarded-port') || '').split(',')[0].trim();
  const xfHostPortMatch = xfHostRaw.match(/:(\d{1,5})$/);
  const parsedXfPort = Number(xfPortRaw || (xfHostPortMatch ? xfHostPortMatch[1] : ''));
  const validXfPort = Number.isInteger(parsedXfPort) && parsedXfPort >= 1 && parsedXfPort <= 65535 ? parsedXfPort : 0;
  const urlPort = validXfPort || Number(url.port) || (detectedProto === 'http' ? 80 : 443);
  const isCfFlexibleHint =
    (cfVisitorScheme === 'https' && url.protocol === 'http:') ||
    (xfProto === 'https' && url.protocol === 'http:' && activePlatform !== 'cloudflare');

  let directTls = true;
  let directPort = 443;
  let forceNoTls = false;
  let mismatchWarning = '';

  if (tlsMode === 'none') {
    directTls = false;
    directPort = urlPort;
    forceNoTls = true;
  } else if (tlsMode === 'tls' || tlsMode === 'flexible') {
    directTls = true;
    directPort = detectedProto === 'https' && validXfPort && validXfPort !== 443 ? validXfPort : 443;
  } else if (detectedProto === 'http' && !explicitDomain && activePlatform !== 'cloudflare') {
    directTls = false;
    directPort = urlPort;
  } else if (detectedProto === 'https' && !explicitDomain && activePlatform !== 'cloudflare') {
    const httpsCustomPort = validXfPort || (url.port ? Number(url.port) : 443);
    directTls = true;
    directPort = httpsCustomPort || 443;
  }

  if (tlsMode === 'flexible' || (isCfFlexibleHint && activePlatform !== 'cloudflare')) {
    mismatchWarning =
      '检测到处于 Cloudflare Flexible（灵活）SSL 模式（边缘 HTTPS、回源 HTTP）：若源站开启 HTTPS 强制跳转会触发重定向循环；若出现 525/526 请切换 Cloudflare SSL 为 Full / Full (Strict)。';
  } else if (
    !directTls &&
    !/^(?:direct|host)$/i.test(String(runtimeSettings.preferredIPs || '').trim()) &&
    activePlatform !== 'cloudflare'
  ) {
    mismatchWarning = `当前以 HTTP (端口 ${directPort}) 访问直连服务器，建议点击「设为直连原域名 (direct)」或配置 HTTPS 反向代理后切回 TLS 模式。`;
  } else if (directTls && detectedProto === 'http' && !explicitDomain && tlsMode !== 'flexible' && tlsMode !== 'tls') {
    mismatchWarning =
      '当前请求协议为 HTTP，若源站尚未启用 443 TLS 证书，客户端将无法完成 TLS 握手；请配置 HTTPS 或将 SSL/TLS 模式改为「明文 WS (无 TLS)」。';
  }

  return {
    tlsMode,
    detectedProto,
    cfVisitorScheme: cfVisitorScheme || undefined,
    directTls,
    directPort,
    forceNoTls,
    mismatchWarning,
  };
}

function json(data, init = {}) {
  return new Response(JSON.stringify(data), {
    headers: {
      'content-type': 'application/json;charset=utf-8',
      'x-robots-tag': 'noindex, nofollow',
    },
    ...init,
  });
}

function html(body, init = {}) {
  const { headers: extraHeaders, ...rest } = init;
  const headers = new Headers({
    'content-type': 'text/html;charset=utf-8',
    'x-robots-tag': 'noindex, nofollow',
  });
  if (extraHeaders) {
    for (const [k, v] of new Headers(extraHeaders)) headers.set(k, v);
  }
  return new Response(body, { headers, ...rest });
}

function passwordBackendLabel(env) {
  if (env.DB) return 'D1 数据库';
  if (env.KV) return 'KV 存储';
  return '环境变量 (PASSWORD)';
}

function hasValidOrigin(request) {
  const origin = request.headers.get('origin');
  if (!origin) return true;
  const expectedHost =
    (request.headers.get('x-forwarded-host') || '').split(',')[0].trim() ||
    request.headers.get('host') ||
    new URL(request.url).host;
  try {
    return new URL(origin).host === expectedHost;
  } catch {
    return false;
  }
}

export function createApp({ connect, udpConnect = null, platform = 'cloudflare', vpsWgHost = null } = {}) {
  const runtime = createProxyRuntime(connect, udpConnect);

  async function handleFetch(request, env = {}, wsExtras = null) {
    const url = new URL(request.url);
    const activePlatform = env.DEPLOY_PLATFORM || platform;

    // Container / PaaS healthcheck (must return 200 OK even before UUID/PASSWORD are set)
    if (url.pathname === '/healthz' && (request.method === 'GET' || request.method === 'HEAD')) {
      const configuredUuid = Boolean(env.UUID && isValidUUID(env.UUID));
      const configuredPass = Boolean(env.PASSWORD || env.DB || env.KV);
      return json({
        ok: true,
        platform: activePlatform,
        configured: configuredUuid && configuredPass,
        tcpSupported: activePlatform !== 'vercel',
        udpRelaySupported: Boolean(udpConnect),
        timestamp: new Date().toISOString(),
      });
    }

    const userID = env.UUID && isValidUUID(env.UUID) ? env.UUID.toLowerCase() : '';
    if (!userID) {
      return new Response('配置错误：请在部署平台设置 UUID（标准 UUIDv4）和 PASSWORD。', { status: 503 });
    }
    if (!env.PASSWORD && !env.DB && !env.KV) {
      return new Response('配置错误：请在部署平台设置 PASSWORD。', { status: 503 });
    }

    const runtimeSettings = await loadRuntimeSettings(env);
    const proxyIP = runtimeSettings.proxyIP || '';
    const upstreamProxy = env.SOCKS5 || env.UPSTREAM_PROXY || '';
    const socks5Relay = env.SOCKS5_RELAY === 'true' || env.SOCKS5_RELAY === '1';
    const landingFirst = env.LANDING_FIRST === 'true' || env.LANDING_FIRST === '1';
    const strictRegion = env.STRICT_REGION === 'true' || env.STRICT_REGION === '1';
    const nat64 = runtimeSettings.nat64 || '';
    const dohUrl = env.DOH_URL || '';
    const rawWsPath = runtimeSettings.wsPath || env.WS_PATH || '';
    const wsPath = rawWsPath ? (rawWsPath.startsWith('/') ? rawWsPath : `/${rawWsPath}`) : '';
    const adminBase = (env.ADMIN_PATH || '').replace(/\/+$/, '');

    const forwardedHost = request.headers.get('x-forwarded-host');
    let reqHost = url.hostname;
    if (forwardedHost) {
      try {
        reqHost = new URL(`https://${forwardedHost.split(',')[0].trim()}`).hostname;
      } catch {
        reqHost = url.hostname;
      }
    }
    const host = runtimeSettings.domain || reqHost;
    const path = url.pathname;

    const trojanPasswords = [...new Set([env.TROJAN_PASSWORD, env.TUIC_PASSWORD, userID].filter(Boolean))];
    const ssPassword = env.SS_PASSWORD || env.TROJAN_PASSWORD || env.TUIC_PASSWORD || userID;
    const ssPasswords = [...new Set([env.SS_PASSWORD, env.TROJAN_PASSWORD, env.TUIC_PASSWORD, userID].filter(Boolean))];

    const hideSub = env.HIDE_SUB === 'true' || env.HIDE_SUB === '1';
    const wsPrefix = wsPath ? wsPath.split('?')[0].replace(/\/+$/, '') : '';
    const routeDiagnostics = detectRouteConflicts({ adminBase, wsPath, hideSub });
    const tlsCtx = resolveEffectiveTlsContext({ request, url, runtimeSettings, activePlatform });

    // 1) WebSocket upgrade — VLESS + Shadowsocks proxy core.
    if ((request.headers.get('Upgrade') || '').toLowerCase() === 'websocket') {
      if (wsPrefix && wsPrefix !== '/' && path !== wsPrefix && !path.startsWith(`${wsPrefix}/`)) {
        return camouflage(request, env, url);
      }
      const regionExits = await loadRegionExits(env);
      return runtime.vlessOverWSHandler(request, userID, {
        trojanPasswords,
        ssPasswords,
        proxyIP,
        upstreamProxy,
        socks5Relay,
        landingFirst,
        strictRegion,
        preferProxyOverCfIp: activePlatform === 'cloudflare',
        nat64,
        dohUrl,
        regionExits,
        avoidRegions: runtimeSettings.warpAvoidRegions || [],
        ...(wsExtras || {}),
      });
    }

    // 2) Public multi-region subscription: /sub/{uuid}?type=all&count=12&region=US,JP&cdn=all
    const subPath = hideSub && adminBase ? `${adminBase}/sub/` : '/sub/';
    if (path.startsWith(subPath)) {
      const subUuid = path.slice(subPath.length).split('/')[0];
      if (!isValidUUID(subUuid) || !timingSafeEqual(subUuid.toLowerCase(), userID)) {
        return camouflage(request, env, url);
      }
      const regionExits = await loadRegionExits(env);
      const type = url.searchParams.get('type') || 'all';
      const count = Math.max(10, Math.min(Number(url.searchParams.get('count')) || 12, 50));
      const regionFilter = url.searchParams.get('region') || '';
      const subStrict = url.searchParams.get('strict') === '1' || strictRegion;
      const cdnParam = url.searchParams.get('cdn');
      const cdn = cdnParam ? normalizeCdnMode(cdnParam) : runtimeSettings.cdnMode || 'cloudflare';
      const echParam = url.searchParams.get('ech');
      const enableEch = echParam === null ? Boolean(runtimeSettings.enableEch) : echParam === '1' || echParam === 'true';
      const randParam = url.searchParams.get('rand');
      const randomPreferred = randParam === null ? Boolean(runtimeSettings.randomPreferred) : randParam === '1' || randParam === 'true';
      const networkInfo = detectClientNetwork(request);
      const resolvedWsPath = wsPath
        ? (runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath))
        : '';
      const viaCloudflare = Boolean(request.headers.get('cf-ray') || request.headers.get('cf-visitor'));
      const effectivePreferred =
        !runtimeSettings.preferredIPs &&
        !randomPreferred &&
        activePlatform !== 'cloudflare' &&
        !viaCloudflare &&
        cdn === 'cloudflare'
          ? 'direct'
          : runtimeSettings.preferredIPs;
      const body = buildSubscription(
        {
          uuid: subUuid,
          host,
          ssPassword: ssPassword || subUuid,
          preferred: effectivePreferred,
          randomPreferred,
          networkKey: networkInfo.key,
          cdn,
          tencentDomain: runtimeSettings.tencentDomain,
          tencentPreferredIPs: runtimeSettings.tencentPreferredIPs,
          aliyunDomain: runtimeSettings.aliyunDomain,
          aliyunPreferredIPs: runtimeSettings.aliyunPreferredIPs,
          wsPath: resolvedWsPath,
          disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
          count,
          region: regionFilter,
          regionExits,
          strictRegion: subStrict,
          enableFragment: runtimeSettings.enableFragment,
          enableEch,
          includeNoTls: runtimeSettings.includeNoTls,
          upstreamProxy,
          directPort: tlsCtx.directPort,
          directTls: tlsCtx.directTls,
          forceNoTls: tlsCtx.forceNoTls,
        },
        type,
      );
      return new Response(body, {
        headers: {
          'content-type': 'text/plain;charset=utf-8',
          'cache-control': 'no-store',
          'profile-update-interval': '6',
          'subscription-userinfo': 'upload=0; download=0; total=0',
          'x-robots-tag': 'noindex, nofollow',
        },
      });
    }

    const ctx = {
      userID,
      ssPassword,
      host,
      reqHost,
      wsPath,
      proxyIP,
      upstreamProxy,
      socks5Relay,
      landingFirst,
      strictRegion,
      nat64,
      dohUrl,
      hideSub,
      adminBase,
      runtimeSettings,
      tlsCtx,
      routeDiagnostics,
      platform: activePlatform,
    };

    // 3) Admin area (login page, panel, APIs).
    if (adminBase) {
      if (path === adminBase || path.startsWith(`${adminBase}/`)) {
        return handleAdmin(request, env, url, path.slice(adminBase.length) || '/', adminBase, ctx);
      }
    } else {
      const adminResp = await handleAdmin(request, env, url, path, '', ctx);
      if (adminResp) return adminResp;
    }

    // 4) Everything else: camouflage.
    return camouflage(request, env, url);
  }

  async function handleAdmin(request, env, url, route, base, ctx) {
    const {
      userID,
      ssPassword,
      host,
      reqHost,
      wsPath,
      proxyIP,
      upstreamProxy,
      socks5Relay,
      landingFirst,
      strictRegion,
      nat64,
      dohUrl,
      hideSub,
      runtimeSettings,
      tlsCtx,
      routeDiagnostics,
      platform: activePlatform,
    } = ctx;

    if (route === '/login' && request.method === 'POST') {
      const clientIp = getClientIp(request);
      if (isLoginRateLimited(clientIp)) {
        return html(loginPage('尝试次数过多，请 10 分钟后再试。', base), { status: 429 });
      }
      const form = await request.formData();
      const password = String(form.get('password') || '');
      const real = await resolvePassword(env);
      if (!real) return html(loginPage('请先在平台配置有效的 PASSWORD Secret。', base), { status: 503 });
      if (password && timingSafeEqual(password, real)) {
        clearLoginFailures(clientIp);
        const token = await createToken(env, real);
        return html(redirectTo(base + '/'), {
          status: 302,
          headers: { Location: base + '/', 'Set-Cookie': sessionCookie(token, 7 * 24 * 3600, request) },
        });
      }
      recordLoginFailure(clientIp);
      return html(loginPage('密码错误，请重试', base), { status: 401 });
    }

    if (route === '/logout') {
      return new Response(null, {
        status: 302,
        headers: { Location: base + '/', 'Set-Cookie': clearCookie(request) },
      });
    }

    if (route.startsWith('/api/')) {
      if (!(await isAuthed(request, env))) return json({ error: 'unauthorized' }, { status: 401 });
      if (request.method !== 'GET' && request.method !== 'HEAD' && !hasValidOrigin(request)) {
        return json({ error: 'invalid origin' }, { status: 403 });
      }

      if (route === '/api/nodes') {
        const uuid = url.searchParams.get('uuid') || userID;
        if (!isValidUUID(uuid)) return json({ error: 'invalid uuid' }, { status: 400 });
        const [regionExits, storageHealth] = await Promise.all([
          loadRegionExits(env),
          checkStorageHealth(env, activePlatform),
        ]);
        const count = Math.max(10, Math.min(Number(url.searchParams.get('count')) || 12, 50));
        const regionFilter = url.searchParams.get('region') || '';
        const cdnParam = url.searchParams.get('cdn');
        const cdn = cdnParam ? normalizeCdnMode(cdnParam) : runtimeSettings.cdnMode || 'cloudflare';
        const networkInfo = detectClientNetwork(request);
        const resolvedWsPath = wsPath
          ? (runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath))
          : '';
        const viaCloudflare = Boolean(request.headers.get('cf-ray') || request.headers.get('cf-visitor'));
        const autoDirectApplied = Boolean(
          !runtimeSettings.preferredIPs &&
            !runtimeSettings.randomPreferred &&
            activePlatform !== 'cloudflare' &&
            !viaCloudflare &&
            cdn === 'cloudflare',
        );
        const cfg = {
          uuid,
          host,
          ssPassword: ssPassword || uuid,
          preferred: autoDirectApplied ? 'direct' : runtimeSettings.preferredIPs,
          randomPreferred: Boolean(runtimeSettings.randomPreferred),
          networkKey: networkInfo.key,
          cdn,
          tencentDomain: runtimeSettings.tencentDomain,
          tencentPreferredIPs: runtimeSettings.tencentPreferredIPs,
          aliyunDomain: runtimeSettings.aliyunDomain,
          aliyunPreferredIPs: runtimeSettings.aliyunPreferredIPs,
          wsPath: resolvedWsPath,
          disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
          count,
          region: regionFilter,
          regionExits,
          strictRegion,
          enableFragment: runtimeSettings.enableFragment,
          enableEch: Boolean(runtimeSettings.enableEch),
          includeNoTls: runtimeSettings.includeNoTls,
          upstreamProxy,
          directPort: tlsCtx.directPort,
          directTls: tlsCtx.directTls,
          forceNoTls: tlsCtx.forceNoTls,
        };
        const nodesData = buildNodes(cfg);
        return json({
          ...nodesData,
          platform: activePlatform,
          tcpSupported: activePlatform !== 'vercel',
          udpRelaySupported: Boolean(udpConnect),
          viaCloudflare,
          autoDirectApplied,
          host,
          cdn,
          detectedNetwork: networkInfo,
          runtimeSettings,
          serverTimeUtc: new Date().toISOString(),
          serverEpochMs: Date.now(),
          effectiveTimezone: resolveEffectiveTimezone(runtimeSettings.timezone, regionFilter),
          tlsDiagnostics: tlsCtx,
          routeDiagnostics,
          storageHealth,
          builtinProxyIPs: BUILTIN_PROXYIPS,
          defaultPreferredIPs: DEFAULT_PREFERRED.map((p) => `${p.addr}:${p.port}#${p.note}`),
          regions: summarizeRegions(regionExits),
          singbox: buildSingboxOutbounds(cfg),
          singboxClientConfig: buildSingboxClientConfig(cfg),
          karingClientConfig: buildKaringClientConfig(cfg),
          nekoboxClientConfig: buildNekoboxClientConfig(cfg),
          v2rayngClientConfig: buildV2rayngClientConfig(cfg),
          ssSingbox: buildSingboxShadowsocksOutbounds(cfg),
          ssClash: buildClashShadowsocksProxies(cfg),
          clash: buildClashMetaProxies(cfg),
        });
      }

      if (route === '/api/storage-health') {
        const storageHealth = await checkStorageHealth(env, activePlatform);
        return json({ ok: true, ...storageHealth });
      }

      if (route === '/api/settings') {
        if (request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          const saved = await saveRuntimeSettings(env, body || {});
          return json({ ok: true, backend: saved.backend, settings: saved.settings });
        }
        return json({ ok: true, settings: runtimeSettings });
      }

      if (route === '/api/diag') {
        let testProxyIP = url.searchParams.get('testProxyIP') || '';
        if (request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          if (body && typeof body.testProxyIP === 'string') testProxyIP = body.testProxyIP.trim();
        }
        const diag = await runtime.runConnectionDiagnostics({
          proxyIP,
          upstreamProxy,
          socks5Relay,
          nat64,
          landingFirst,
          dohUrl,
          testProxyIP,
        });
        const now = new Date();
        const regionHint = url.searchParams.get('region') || runtimeSettings.warpRegion || '';
        return json({
          ...diag,
          serverTimeUtc: now.toISOString(),
          serverEpochMs: now.getTime(),
          timezone: runtimeSettings.timezone || '',
          effectiveTimezone: resolveEffectiveTimezone(runtimeSettings.timezone, regionHint),
          protocolTimestampInfo: {
            vless: '无时间戳窗口校验（全球任意时区直接真连接）',
            shadowsocks: 'AEAD 随机盐值加密，无时间戳窗口限制（全球任意时区直接真连接）',
            wireguardWss: '受控于系统时钟用于 TLS 1.3 证书与 WARP API 注册（建议偏差 < 60s）',
          },
          tlsDiagnostics: tlsCtx,
          routeDiagnostics,
        });
      }

      if (route === '/api/regions') {
        if (request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          const exits = body && typeof body.exits === 'object' ? body.exits : {};
          const saved = await saveRegionExits(env, exits);
          return json({
            ok: true,
            backend: saved.backend,
            regions: summarizeRegions(saved.exits),
          });
        }
        const regionExits = await loadRegionExits(env);
        return json({ ok: true, regions: summarizeRegions(regionExits) });
      }

      if (route === '/api/ip-check') {
        const region = normalizeRegionCode(url.searchParams.get('region') || '');
        const regionExits = await loadRegionExits(env);
        const result = await runtime.probeRegionEgress({
          region,
          regionExits,
          proxyIP,
          upstreamProxy,
          socks5Relay,
          nat64,
          landingFirst,
          strictRegion: url.searchParams.get('strict') === '1' || strictRegion,
          dohUrl,
        });
        return json({
          ...result,
          requestedRegion: region || 'GLOBAL',
          hasDedicatedExit: Boolean(region && regionExits[region]),
        });
      }

      if (route === '/api/warp') {
        try {
          const regionExits = await loadRegionExits(env);
          const udpRelaySupported = Boolean(udpConnect);
          const rawPref = String(runtimeSettings.preferredIPs || '').trim();
          const parsedPref = parsePreferred(rawPref);
          const tunnelServer = /^(?:direct|host)$/i.test(rawPref)
            ? host
            : parsedPref.length > 0
              ? parsedPref[0].addr
              : activePlatform === 'cloudflare'
                ? DEFAULT_PREFERRED[0].addr
                : host;
          const tunnelWsPath = wsPath
            ? (runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath))
            : (runtimeSettings.disableEarlyData ? '/' : '/?ed=2560');
          const tunnel = {
            uuid: userID,
            host,
            server: tunnelServer,
            port: tlsCtx.directPort || (tlsCtx.directTls ? 443 : 80),
            tls: tlsCtx.directTls,
            wsPath: tunnelWsPath,
            disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
            enableEch: Boolean(runtimeSettings.enableEch),
          };
          if (request.method === 'POST') {
            const body = await request.json().catch(() => ({}));
            const wssTunnel =
              body && body.wssTunnel !== undefined
                ? Boolean(body.wssTunnel)
                : runtimeSettings.wgWssTunnel !== false;
            const region = normalizeRegionCode(body?.region ?? runtimeSettings.warpRegion ?? '');
            const avoidRegions = parseAvoidRegions(
              body?.avoidRegions !== undefined ? body.avoidRegions : runtimeSettings.warpAvoidRegions || [],
            );
            const warpStrict = body?.strictRegion !== undefined ? Boolean(body.strictRegion) : strictRegion;
            const endpoint = body?.endpoint || WARP_ENDPOINTS[0];
            if (body && (body.wssTunnel !== undefined || body.region !== undefined || body.avoidRegions !== undefined)) {
              await saveRuntimeSettings(env, {
                ...(body.wssTunnel !== undefined ? { wgWssTunnel: wssTunnel } : {}),
                ...(body.region !== undefined ? { warpRegion: region } : {}),
                ...(body.avoidRegions !== undefined ? { warpAvoidRegions: avoidRegions } : {}),
              });
            }
            const node = body?.profile && body.profile.privateKey
              ? buildWarpProfileBundle(body.profile, {
                  endpoint,
                  wssTunnel,
                  udpRelaySupported,
                  region,
                  avoidRegions,
                  strictRegion: warpStrict,
                  regionExits,
                  tunnel,
                })
              : await generateWarpNode({
                  endpoint,
                  wssTunnel,
                  udpRelaySupported,
                  region,
                  avoidRegions,
                  strictRegion: warpStrict,
                  regionExits,
                  tunnel,
                });
            return json({
              ok: true,
              ...node,
              wireguardConf: node.wireguardConf || node.conf,
              wireguardLink: node.wireguardLink || node.link,
            });
          }

          const endpoint = url.searchParams.get('endpoint') || WARP_ENDPOINTS[0];
          const wssParam = url.searchParams.get('wss');
          const wssTunnel = wssParam === null ? runtimeSettings.wgWssTunnel !== false : wssParam === '1' || wssParam === 'true';
          const regionParam = url.searchParams.get('region');
          const region = normalizeRegionCode(regionParam !== null ? regionParam : runtimeSettings.warpRegion || '');
          const avoidParam = url.searchParams.get('avoid');
          const avoidRegions = parseAvoidRegions(avoidParam !== null ? avoidParam : runtimeSettings.warpAvoidRegions || []);
          const strictParam = url.searchParams.get('strict');
          const warpStrict = strictParam === null ? strictRegion : strictParam === '1' || strictParam === 'true';
          const node = await generateWarpNode({
            endpoint,
            wssTunnel,
            udpRelaySupported,
            region,
            avoidRegions,
            strictRegion: warpStrict,
            regionExits,
            tunnel,
          });
          return json({
            ok: true,
            ...node,
            wireguardConf: node.wireguardConf || node.conf,
            wireguardLink: node.wireguardLink || node.link,
          });
        } catch (e) {
          return json({ ok: false, error: String(e && e.message ? e.message : e) }, { status: 502 });
        }
      }

      if (route === '/api/warp-history') {
        if (request.method === 'GET') {
          const hist = await loadWarpHistory(env);
          return json({
            ok: true,
            storageConnected: Boolean(env.DB || env.KV),
            ...hist,
          });
        }
        if (request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          const action = String(body?.action || 'save').toLowerCase();
          try {
            if (action === 'delete') {
              const id = String(body?.id || '').trim();
              if (!id) return json({ ok: false, error: '缺少要删除的记录 ID' }, { status: 400 });
              const res = await deleteWarpHistoryItem(env, id);
              return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res });
            }
            if (action === 'clear') {
              const res = await clearWarpHistory(env);
              return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res });
            }
            if (action === 'sync') {
              const clientItems = Array.isArray(body?.items) ? body.items : [];
              const res = await syncWarpHistory(env, clientItems);
              return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res });
            }
            const res = await saveWarpHistoryItem(env, body?.item || body, body?.items);
            return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res });
          } catch (err) {
            return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
          }
        }
      }

      if (route === '/api/vps-wg') {
        const udpRelaySupported = Boolean(udpConnect);
        const persistBackend = env.DB ? 'D1' : env.KV ? 'KV' : '内存会话 (建议挂载 /data 或绑定 KV 持久保存)';
        const isPersistent = Boolean(env.DB || env.KV);

        if (request.method === 'GET') {
          const caps = await detectVpsWgCapabilities({
            env,
            platform: activePlatform,
            udpRelaySupported,
            reqHost: host,
            vpsWgHost,
          });
          return json({
            ok: true,
            udpRelaySupported,
            backend: persistBackend,
            persistent: isPersistent,
            initialized: caps.serverReady,
            serverPublicKey: caps.effectivePublicKey,
            hasServerPrivateKey: caps.config.hasServerPrivateKey,
            listenPort: caps.config.port,
            endpointHost: (caps.config.endpoint || '').split(':')[0] || host,
            ...caps,
          });
        }

        if (request.method === 'DELETE') {
          const targetId = String(url.searchParams.get('id') || '').trim();
          if (!targetId) return json({ ok: false, error: '缺少 Peer ID' }, { status: 400 });
          const delRes = await deleteVpsWgPeer(env, targetId);
          return json({
            ...delRes,
            platform: activePlatform,
            udpRelaySupported,
            serverPublicKey: delRes.config.publicKey,
            listenPort: delRes.config.port,
            endpointHost: (delRes.config.endpoint || '').split(':')[0] || host,
          });
        }

        if (request.method === 'POST') {
          const body = await request.json().catch(() => ({}));
          const action = String(body?.action || 'register').toLowerCase();

          if (action === 'reset') {
            const resetRes = await resetVpsWgConfig(env);
            return json({
              ...resetRes,
              platform: activePlatform,
              udpRelaySupported,
              listenPort: resetRes.config.port,
              endpointHost: host,
            });
          }

          if (action === 'delete') {
            const targetId = String(body?.id || '').trim();
            if (!targetId) return json({ ok: false, error: '缺少要删除的 Peer ID' }, { status: 400 });
            const delRes = await deleteVpsWgPeer(env, targetId);
            return json({
              ...delRes,
              platform: activePlatform,
              udpRelaySupported,
              serverPublicKey: delRes.config.publicKey,
              listenPort: delRes.config.port,
              endpointHost: (delRes.config.endpoint || '').split(':')[0] || host,
            });
          }

          const customServerPub = String(body?.serverPublicKey ?? body?.publicKey ?? '').trim();
          if (customServerPub && !/^[A-Za-z0-9+/]{42,44}=$/.test(customServerPub)) {
            return json({ ok: false, error: '自定义服务端 WireGuard 公钥格式无效（需为 44 位 Base64）' }, { status: 400 });
          }

          const rawPort = body?.listenPort ?? body?.port;
          let parsedPort;
          if (rawPort !== undefined && rawPort !== '') {
            const p = Number(rawPort);
            if (!Number.isInteger(p) || p < 1 || p > 65535) {
              return json({ ok: false, error: 'WireGuard 监听端口必须在 1–65535 之间' }, { status: 400 });
            }
            parsedPort = p;
          }

          const cleanEndpointHost = body?.endpointHost !== undefined ? sanitizeDomainInput(body.endpointHost) : '';
          const explicitEndpoint = body?.endpoint ? String(body.endpoint).trim() : '';
          const resolvedEndpoint =
            explicitEndpoint || (cleanEndpointHost ? `${cleanEndpointHost}:${parsedPort || 51820}` : undefined);

          if (!udpRelaySupported || activePlatform === 'cloudflare' || activePlatform === 'vercel') {
            return json(
              {
                ok: false,
                platform: activePlatform,
                supported: false,
                udpRelaySupported: false,
                error:
                  '当前运行平台不支持出站 UDP（如 Cloudflare Workers/Pages 或 Vercel Serverless），无法在此一键注册 VPS WireGuard 节点；请部署在独立 VPS、Docker 或支持原生 UDP 的容器平台。',
              },
              { status: 400 },
            );
          }

          if (action === 'init-server') {
            try {
              const initRes = await initVpsWgServer({
                env,
                platform: activePlatform,
                udpRelaySupported,
                reqHost: host,
                vpsWgHost,
                overrides: {
                  ...(parsedPort !== undefined ? { port: parsedPort } : {}),
                  ...(resolvedEndpoint !== undefined ? { endpoint: resolvedEndpoint } : {}),
                  ...(body?.subnetPrefix !== undefined ? { subnetPrefix: body.subnetPrefix } : {}),
                  ...(body?.subnet !== undefined ? { subnet: body.subnet } : {}),
                  ...(body?.dns !== undefined ? { dns: body.dns } : {}),
                  ...(body?.mtu !== undefined ? { mtu: body.mtu } : {}),
                  ...(body?.iface !== undefined ? { iface: body.iface } : {}),
                },
              });
              return json({
                ...initRes,
                platform: activePlatform,
                udpRelaySupported,
              });
            } catch (err) {
              return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
            }
          }

          if (action === 'setserver' || action === 'save-server') {
            try {
              const saved = await saveVpsWgConfig(env, {
                ...(parsedPort !== undefined ? { port: parsedPort } : {}),
                ...(resolvedEndpoint !== undefined ? { endpoint: resolvedEndpoint } : {}),
                ...(customServerPub ? { publicKey: customServerPub, privateKey: '' } : {}),
                ...(body?.subnetPrefix !== undefined ? { subnetPrefix: body.subnetPrefix } : {}),
                ...(body?.dns !== undefined ? { dns: body.dns } : {}),
                ...(body?.mtu !== undefined ? { mtu: body.mtu } : {}),
              });
              return json({
                ok: true,
                platform: activePlatform,
                udpRelaySupported,
                backend: saved.backend,
                persistent: saved.persistent,
                initialized: Boolean(saved.config.publicKey),
                serverPublicKey: saved.config.publicKey,
                listenPort: saved.config.port,
                endpointHost: (saved.config.endpoint || '').split(':')[0] || host,
                peers: saved.config.peers,
              });
            } catch (err) {
              return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
            }
          }

          const rawPref = String(runtimeSettings.preferredIPs || '').trim();
          const parsedPref = parsePreferred(rawPref);
          const tunnelServer =
            /^(?:direct|host)$/i.test(rawPref) || (!rawPref && !runtimeSettings.randomPreferred)
              ? host
              : parsedPref.length > 0
                ? parsedPref[0].addr
                : host;
          const tunnelWsPath = wsPath
            ? (runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath))
            : (runtimeSettings.disableEarlyData ? '/' : '/?ed=2560');
          const wssTunnel = body?.wssTunnel !== undefined ? Boolean(body.wssTunnel) : true;
          const usePsk = body?.usePsk !== undefined ? Boolean(body.usePsk) : true;
          const tunnel = {
            uuid: userID,
            host,
            server: tunnelServer,
            port: tlsCtx.directPort || (tlsCtx.directTls ? 443 : 80),
            tls: tlsCtx.directTls,
            wsPath: tunnelWsPath,
            disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
            enableEch: Boolean(runtimeSettings.enableEch),
          };

          try {
            const bundle = await registerVpsWgPeer({
              env,
              platform: activePlatform,
              udpRelaySupported,
              reqHost: host,
              vpsWgHost,
              tunnel,
              wssTunnel,
              usePsk,
              peerName: body?.peerName || '',
              serverOverride: {
                ...(parsedPort !== undefined ? { port: parsedPort } : {}),
                ...(resolvedEndpoint !== undefined ? { endpoint: resolvedEndpoint } : {}),
                ...(customServerPub ? { publicKey: customServerPub } : {}),
                ...(body?.subnetPrefix !== undefined ? { subnetPrefix: body.subnetPrefix } : {}),
                ...(body?.subnet !== undefined ? { subnet: body.subnet } : {}),
                ...(body?.dns !== undefined ? { dns: body.dns } : {}),
                ...(body?.mtu !== undefined ? { mtu: body.mtu } : {}),
              },
            });
            return json({
              ok: true,
              platform: activePlatform,
              serverPublicKey: bundle.peerPublicKey,
              listenPort: Number(bundle.endpoint.split(':').pop()) || 51820,
              endpointHost: (bundle.endpoint || '').split(':')[0] || host,
              ...bundle,
            });
          } catch (err) {
            return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
          }
        }
      }

      if (route === '/api/password' && request.method === 'POST') {
        const { password } = await request.json().catch(() => ({}));
        if (!password) return json({ error: '密码不能为空' }, { status: 400 });
        const backend = await savePassword(env, password);
        if (!backend) {
          return json({ error: '当前未绑定 D1/KV，无法在线修改；请改用 PASSWORD 环境变量' }, { status: 400 });
        }
        return json({ ok: true, backend });
      }

      return json({ error: 'not found' }, { status: 404 });
    }

    if (route === '/' || route === '') {
      if (await isAuthed(request, env)) {
        const [regionExits, storageHealth] = await Promise.all([
          loadRegionExits(env),
          checkStorageHealth(env, activePlatform),
        ]);
        return html(
          panelPage({
            uuid: userID,
            ssPassword,
            host,
            reqHost,
            wsPath,
            passwordBackend: passwordBackendLabel(env),
            base,
            subPrefix: hideSub && base ? base : '',
            runtimeSettings,
            storageHealth,
            tlsDiagnostics: tlsCtx,
            routeDiagnostics,
            serverEpochMs: Date.now(),
            platform: activePlatform,
            tcpSupported: activePlatform !== 'vercel',
            udpRelaySupported: Boolean(udpConnect),
            antiDetection: {
              adminPathSet: Boolean(base),
              wsPathSet: Boolean(wsPath),
              fakeWebsite: Boolean(env.FAKE_WEBSITE),
              camouflageMode: env.FAKE_WEBSITE ? '反向代理真站' : String(env.CAMOUFLAGE_MODE || 'blog'),
              hideSub,
              strictRegion,
              globalProxyIP: proxyIP ? '已配置' : '未配置',
              globalUpstream: upstreamProxy ? maskUpstreamProxy(upstreamProxy) : '未配置',
              configuredRegionCount: Object.keys(regionExits).length,
            },
          }),
        );
      }
      const effectivePass = await resolvePassword(env);
      if (!effectivePass) {
        return new Response('配置错误：请先在部署平台设置 PASSWORD Secret（首次登录必须配置）。', { status: 503 });
      }
      return html(loginPage('', base));
    }

    return base ? camouflage(request, env, url) : null;
  }

  return { handleFetch };
}

function redirectTo(loc) {
  return `<!doctype html><meta http-equiv="refresh" content="0;url=${loc}">跳转中…`;
}
