// Entry point / HTTP router for both Cloudflare Workers and Pages.
// - WebSocket upgrade  -> Modern VLESS proxy core (carries real traffic)
// - HTTP routes        -> login page, admin panel, multi-protocol subscriptions, JSON APIs
import { vlessOverWSHandler, isValidUUID } from './vless.js';
import {
  buildNodes,
  buildSubscription,
  buildSingboxOutbounds,
  buildSingboxLocalProxyConfig,
  buildClashMetaProxies,
} from './nodes.js';
import {
  resolvePassword,
  savePassword,
  createToken,
  isAuthed,
  sessionCookie,
  clearCookie,
} from './auth.js';
import { loginPage, panelPage } from './html.js';
import { generateWarpNode, WARP_ENDPOINTS } from './warp.js';
import { camouflage } from './camouflage.js';


function json(data, init = {}) {
  return new Response(JSON.stringify(data), {
    headers: { 'content-type': 'application/json;charset=utf-8' },
    ...init,
  });
}

function html(body, init = {}) {
  return new Response(body, {
    headers: { 'content-type': 'text/html;charset=utf-8' },
    ...init,
  });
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
  const proxyIP = env.PROXYIP || '';
  const wsPath = env.WS_PATH || '';
  // Admin panel base path. Default '' = served at root. Set ADMIN_PATH=/secret
  // to hide the panel behind an unguessable path (anti-detection).
  const adminBase = (env.ADMIN_PATH || '').replace(/\/+$/, '');

  const url = new URL(request.url);
  const host = env.DOMAIN || url.hostname;
  const path = url.pathname;

  // 1) WebSocket upgrade — VLESS proxy core.
  if (request.headers.get('Upgrade') === 'websocket') {
    if (wsPath && !path.startsWith(wsPath.split('?')[0])) {
      return camouflage(request, env, url);
    }
    return vlessOverWSHandler(request, userID, proxyIP);
  }

  // 2) Public multi-protocol subscription: /sub/{uuid}?type=all|vless|vmess|trojan|ss|socks|http|wireguard|hysteria2
  if (path.startsWith('/sub/')) {
    const subUuid = path.slice('/sub/'.length).split('/')[0];
    if (!isValidUUID(subUuid)) return new Response('invalid uuid', { status: 400 });
    const type = url.searchParams.get('type') || 'all';
    const count = Math.min(Number(url.searchParams.get('count')) || 10, 50);
    const body = buildSubscription(
      {
        uuid: subUuid,
        host,
        password: env.TUIC_PASSWORD || subUuid,
        preferred: env.PREFERRED_IPS,
        wsPath,
        count,
      },
      type,
    );
    return new Response(body, {
      headers: {
        'content-type': 'text/plain;charset=utf-8',
        'profile-update-interval': '6',
        'subscription-userinfo': 'upload=0; download=0; total=0',
      },
    });
  }

  // 3) Admin area (login page, panel, APIs). When ADMIN_PATH is set, everything
  //    is served under that prefix and any other request is camouflaged.
  if (adminBase && path.startsWith(adminBase)) {
    return handleAdmin(request, env, url, path.slice(adminBase.length) || '/', adminBase, {
      userID,
      host,
      wsPath,
    });
  }
  if (!adminBase) {
    const adminResp = await handleAdmin(request, env, url, path, '', { userID, host, wsPath });
    if (adminResp) return adminResp;
  }

  // 4) Everything else: camouflage (reverse-proxy a real site or benign page).
  return camouflage(request, env, url);
}

/**
 * Handle admin routes. `route` is the path relative to the admin base.
 */
async function handleAdmin(request, env, url, route, base, ctx) {
  const { userID, host, wsPath } = ctx;

  if (route === '/login' && request.method === 'POST') {
    const form = await request.formData();
    const password = String(form.get('password') || '');
    const real = await resolvePassword(env);
    if (!real) return html(loginPage('请先在平台配置有效的 PASSWORD Secret。', base), { status: 503 });
    if (password && password === real) {
      const token = await createToken(env, real);
      return html(redirectTo(base + '/'), {
        status: 302,
        headers: { Location: base + '/', 'Set-Cookie': sessionCookie(token) },
      });
    }
    return html(loginPage('密码错误，请重试', base), { status: 401 });
  }

  if (route === '/logout') {
    return new Response(null, {
      status: 302,
      headers: { Location: base + '/', 'Set-Cookie': clearCookie() },
    });
  }

  if (route.startsWith('/api/')) {
    if (!(await isAuthed(request, env))) return json({ error: 'unauthorized' }, { status: 401 });

    if (route === '/api/nodes') {
      const uuid = url.searchParams.get('uuid') || userID;
      if (!isValidUUID(uuid)) return json({ error: 'invalid uuid' }, { status: 400 });
      const count = Math.min(Number(url.searchParams.get('count')) || 10, 50);
      const cfg = {
        uuid,
        host,
        password: env.TUIC_PASSWORD || uuid,
        preferred: env.PREFERRED_IPS,
        wsPath,
        count,
      };
      const nodesData = buildNodes(cfg);
      return json({
        ...nodesData,
        singbox: buildSingboxOutbounds(cfg),
        localProxyConfig: buildSingboxLocalProxyConfig(cfg),
        clash: buildClashMetaProxies(cfg),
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
      return html(panelPage({ uuid: userID, host, wsPath, passwordBackend: passwordBackendLabel(env), base }));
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
