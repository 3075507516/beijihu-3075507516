// Entry point / HTTP router for both Cloudflare Workers and Pages.
// - WebSocket upgrade  -> Resilient VLESS proxy core with per-region landing IP routing
// - HTTP routes        -> login page, admin panel, >=10-node multi-region subscriptions, IP check & JSON APIs
import { vlessOverWSHandler, isValidUUID, probeRegionEgress, runConnectionDiagnostics, maskUpstreamProxy } from './vless.js';
import {
  normalizeWsPath,
  buildNodes,
  buildSubscription,
  buildSingboxOutbounds,
  buildSingboxLocalProxyConfig,
  buildSingboxSocksOutbounds,
  buildClashMetaProxies,
  buildClashSocksProxies,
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
  loadRegionExits,
  saveRegionExits,
  summarizeRegions,
  normalizeRegionCode,
  loadRuntimeSettings,
  saveRuntimeSettings,
} from './regions.js';
import { loginPage, panelPage } from './html.js';
import { generateWarpNode, WARP_ENDPOINTS } from './warp.js';
import { camouflage } from './camouflage.js';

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
  if (env.KV) return 'KV 命名空间';
  return '环境变量 (PASSWORD)';
}

async function handleFetch(request, env) {
  const userID = env.UUID && isValidUUID(env.UUID) ? env.UUID.toLowerCase() : '';
  if (!userID) return new Response('配置错误：请在部署平台设置 UUID（标准 UUIDv4）和 PASSWORD。', { status: 503 });
  if (!env.PASSWORD && !env.DB && !env.KV) return new Response('配置错误：请在部署平台设置 PASSWORD。', { status: 503 });

  const runtimeSettings = await loadRuntimeSettings(env);
  const proxyIP = runtimeSettings.proxyIP || '';
  const upstreamProxy = env.SOCKS5 || env.UPSTREAM_PROXY || '';
  const socks5Relay = env.SOCKS5_RELAY === 'true' || env.SOCKS5_RELAY === '1';
  const landingFirst = env.LANDING_FIRST === 'true' || env.LANDING_FIRST === '1';
  const strictRegion = env.STRICT_REGION === 'true' || env.STRICT_REGION === '1';
  const nat64 = runtimeSettings.nat64 || '';
  const dohUrl = env.DOH_URL || '';
  const rawWsPath = env.WS_PATH || '';
  const wsPath = rawWsPath ? (rawWsPath.startsWith('/') ? rawWsPath : `/${rawWsPath}`) : '';
  // Admin panel base path. Default '' = served at root. Set ADMIN_PATH=/secret
  // to hide the panel behind an unguessable path (anti-detection).
  const adminBase = (env.ADMIN_PATH || '').replace(/\/+$/, '');

  const url = new URL(request.url);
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

  // 1) WebSocket upgrade — VLESS proxy core.
  if (request.headers.get('Upgrade') === 'websocket') {
    if (wsPath && !path.startsWith(wsPath.split('?')[0])) {
      return camouflage(request, env, url);
    }
    const regionExits = await loadRegionExits(env);
    return vlessOverWSHandler(request, userID, {
      proxyIP,
      upstreamProxy,
      socks5Relay,
      landingFirst,
      strictRegion,
      nat64,
      dohUrl,
      regionExits,
    });
  }

  // 2) Public multi-region subscription: /sub/{uuid}?type=all&count=12&region=US,JP
  //    If ADMIN_PATH + HIDE_SUB=true is set, require admin prefix; invalid UUIDs return camouflage.
  const hideSub = env.HIDE_SUB === 'true' || env.HIDE_SUB === '1';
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
    const allowRemoteSocksSub = env.ALLOW_REMOTE_SOCKS_SUB === 'true' || env.ALLOW_REMOTE_SOCKS_SUB === '1';
    const includeRemoteSocks = allowRemoteSocksSub && url.searchParams.get('remote') === '1';
    const body = buildSubscription(
      {
        uuid: subUuid,
        host,
        password: env.TUIC_PASSWORD || subUuid,
        preferred: runtimeSettings.preferredIPs,
        wsPath: wsPath ? normalizeWsPath(wsPath) : '',
        count,
        region: regionFilter,
        regionExits,
        strictRegion: subStrict,
        enableFragment: runtimeSettings.enableFragment,
        includeNoTls: runtimeSettings.includeNoTls,
        upstreamProxy,
        socksHost: url.searchParams.get('socksHost') || '127.0.0.1',
        socksPort: url.searchParams.get('socksPort') || '1080',
        socksUser: url.searchParams.get('socksUser') || '',
        socksPass: url.searchParams.get('socksPass') || '',
        includeRemoteSocks,
      },
      type,
    );
    return new Response(body, {
      headers: {
        'content-type': 'text/plain;charset=utf-8',
        'profile-update-interval': '6',
        'subscription-userinfo': 'upload=0; download=0; total=0',
        'x-robots-tag': 'noindex, nofollow',
      },
    });
  }

  const ctx = {
    userID,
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
  };

  // 3) Admin area (login page, panel, APIs). When ADMIN_PATH is set, everything
  //    is served under that prefix and any other request is camouflaged.
  if (adminBase && path.startsWith(adminBase)) {
    return handleAdmin(request, env, url, path.slice(adminBase.length) || '/', adminBase, ctx);
  }
  if (!adminBase) {
    const adminResp = await handleAdmin(request, env, url, path, '', ctx);
    if (adminResp) return adminResp;
  }

  // 4) Everything else: camouflage (reverse-proxy a real site or multi-page benign site).
  return camouflage(request, env, url);
}

/**
 * Handle admin routes. `route` is the path relative to the admin base.
 */
async function handleAdmin(request, env, url, route, base, ctx) {
  const {
    userID,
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

    if (route === '/api/nodes') {
      const uuid = url.searchParams.get('uuid') || userID;
      if (!isValidUUID(uuid)) return json({ error: 'invalid uuid' }, { status: 400 });
      const regionExits = await loadRegionExits(env);
      const count = Math.max(10, Math.min(Number(url.searchParams.get('count')) || 12, 50));
      const regionFilter = url.searchParams.get('region') || '';
      const cfg = {
        uuid,
        host,
        password: env.TUIC_PASSWORD || uuid,
        preferred: runtimeSettings.preferredIPs,
        wsPath: wsPath ? normalizeWsPath(wsPath) : '',
        count,
        region: regionFilter,
        regionExits,
        strictRegion,
        enableFragment: runtimeSettings.enableFragment,
        includeNoTls: runtimeSettings.includeNoTls,
        upstreamProxy,
        socksHost: url.searchParams.get('socksHost') || '127.0.0.1',
        socksPort: url.searchParams.get('socksPort') || '1080',
        socksUser: url.searchParams.get('socksUser') || '',
        socksPass: url.searchParams.get('socksPass') || '',
        includeRemoteSocks: true,
      };
      const nodesData = buildNodes(cfg);
      return json({
        ...nodesData,
        host,
        runtimeSettings,
        regions: summarizeRegions(regionExits),
        singbox: buildSingboxOutbounds(cfg),
        localProxyConfig: buildSingboxLocalProxyConfig(cfg),
        socksSingbox: buildSingboxSocksOutbounds(cfg),
        socksClash: buildClashSocksProxies(cfg),
        clash: buildClashMetaProxies(cfg),
      });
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
      const diag = await runConnectionDiagnostics({
        proxyIP,
        upstreamProxy,
        socks5Relay,
        nat64,
        landingFirst,
        dohUrl,
        testProxyIP,
      });
      return json(diag);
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
      const result = await probeRegionEgress({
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
        const endpoint = url.searchParams.get('endpoint') || WARP_ENDPOINTS[0];
        const node = await generateWarpNode({ endpoint });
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
      const regionExits = await loadRegionExits(env);
      return html(
        panelPage({
          uuid: userID,
          host,
          reqHost,
          wsPath,
          passwordBackend: passwordBackendLabel(env),
          base,
          subPrefix: hideSub && base ? base : '',
          runtimeSettings,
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

function redirectTo(loc) {
  return `<!doctype html><meta http-equiv="refresh" content="0;url=${loc}">跳转中…`;
}

export default {
  async fetch(request, env) {
    try {
      return await handleFetch(request, env);
    } catch (err) {
      return new Response('Error: ' + (err && err.stack ? err.stack : err), { status: 500 });
    }
  },
};
