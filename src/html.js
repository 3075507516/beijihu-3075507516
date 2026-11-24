// HTML templates for login & admin panel.
// Accessible glass UI with local theme preference and inline branding.
import { FOX_AVATAR } from './avatar.js';

const escapeHtml = (value) => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('\"', '&quot;').replaceAll("'", '&#39;');

export function loginPage(errorMessage = '', base = '') {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>北极狐 · 登录</title>
<meta name="theme-color" content="#111827">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:20px}
.card{position:relative;width:100%;max-width:420px;background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,0.08);border-radius:20px;padding:36px;box-shadow:0 25px 50px -12px rgba(0,0,0,0.5)}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:28px}
.brand img{width:48px;height:48px;border-radius:12px;background:rgba(255,255,255,0.05);padding:4px}
.brand h1{font-size:22px;font-weight:700;letter-spacing:-0.5px}
.brand p{font-size:12px;color:var(--muted);letter-spacing:4px;text-transform:uppercase}
.err{background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);color:#fca5a5;padding:10px 14px;border-radius:10px;font-size:13px;margin-bottom:20px}
label{display:block;font-size:13px;color:var(--muted);margin-bottom:8px;font-weight:500}
input[type=password],input[type=text]{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--border);background:#0f172a;color:var(--text);font-size:14px;outline:none;transition:border-color .2s}
input:focus{border-color:var(--accent)}
.btn{width:100%;padding:12px;background:linear-gradient(135deg,var(--accent),var(--accent-2));border:none;border-radius:10px;color:#fff;font-weight:600;font-size:15px;cursor:pointer;margin-top:20px;transition:opacity .2s}
.btn:hover{opacity:.9}
.card>.theme-toggle{position:absolute;top:14px;right:14px;border:1px solid var(--border);background:#1e293b;color:var(--text);border-radius:999px;padding:8px 12px;cursor:pointer;font-size:12px}
.btn-sm{padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:#1e293b;color:var(--text);font-size:12px;cursor:pointer}
.uuid-hint{margin-top:18px;padding-top:16px;border-top:1px dashed var(--border);font-size:12px;color:var(--muted);line-height:1.6}
.uuid-hint code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#cbd5e1}

.brand-avatar{width:54px!important;height:54px!important;padding:0!important;object-fit:cover;border-radius:50%!important;border:2px solid rgba(255,255,255,.72);box-shadow:0 8px 24px #fb923c44;flex:none}
.theme-toggle{font-weight:700;white-space:nowrap}
.uuid-tools{display:flex;align-items:center;gap:7px;margin-top:9px;flex-wrap:wrap}
.uuid-tools input{min-width:180px;flex:1;padding:9px 10px;border:1px solid var(--border);border-radius:8px;background:#0f172a;color:var(--text);font:12px ui-monospace,monospace}
.help-note{font-size:11px;color:var(--muted);margin-top:8px}
.card{box-shadow:0 22px 60px -25px rgba(0,0,0,.55);border-color:rgba(148,163,184,.18)}
.node-card,.meta-item,.tab-btn,.pill{transition:background .2s,border-color .2s,transform .2s}
.node-card:hover{transform:translateY(-1px);border-color:var(--accent)}
body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;--green:#059669;--yellow:#b45309;--red:#dc2626;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.9);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light .meta-item,body.theme-light .tab-btn,body.theme-light .pill,body.theme-light .node-card{background:#f5f7fb;color:var(--text);border-color:#dbe3ef}
body.theme-light input,body.theme-light textarea,body.theme-light pre{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .tag-proto{background:#eef2ff;color:#4338ca;border-color:#c7d2fe}
body.theme-light .tag-best{background:#fff7db;color:#92400e;border-color:#fde68a}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm,body.theme-light .card>.theme-toggle{background:#fff;color:#172033;border-color:#b8c5d8}body.theme-light .btn-sm:hover,body.theme-light .card>.theme-toggle:hover{background:#e9eff8;color:#111827}body.theme-light .btn-primary,body.theme-light .btn-primary:hover{background:linear-gradient(135deg,#4f46e5,#6d28d9);color:#fff;border-color:transparent}body.theme-light .err{background:#fff1f2;color:#9f1239;border-color:#fecdd3}.btn-sm:focus-visible,.tab-btn:focus-visible,.pill:focus-visible,.btn:focus-visible{outline:3px solid #a5b4fc;outline-offset:2px}.warp-result-grid{display:grid;grid-template-columns:minmax(0,1fr) 260px;gap:18px;align-items:start}.warp-qr-card{padding:14px;border:1px solid var(--border);border-radius:12px;background:rgba(15,23,42,.48);text-align:center}.warp-qr{display:block;width:min(100%,220px);aspect-ratio:1;margin:8px auto;padding:8px;border-radius:12px;background:#fff;image-rendering:pixelated}.local-proxy-grid{margin:14px 0}.proxy-explainer{font-size:13px;line-height:1.65;margin-bottom:14px}body.theme-light .warp-qr-card{background:#f5f7fb;border-color:#dbe3ef}@media(max-width:760px){.warp-result-grid{grid-template-columns:1fr}.warp-qr-card{max-width:320px;margin:0 auto;width:100%}}@media(max-width:640px){body{padding:14px}.card{padding:16px}.brand h1{font-size:17px}.node-card{align-items:flex-start;flex-direction:column}.node-actions{width:100%}.node-actions button{flex:1}.header-actions{gap:6px}}
</style>
</head>
<body>
<div class="card">
  <button class="theme-toggle" type="button" onclick="toggleTheme()" aria-label="切换日间或夜间模式">☼ / ☾</button>
  <div class="brand">
    <img class="brand-avatar" src="${FOX_AVATAR}" alt="北极狐头像">
    <div>
      <h1>北极狐</h1>
      <p>北 极 欢 迎 你</p>
    </div>
  </div>
  ${errorMessage ? `<div class="err">${errorMessage}</div>` : ''}
  <form method="POST" action="${base}/login">
    <label for="password">面板访问密码</label>
    <input id="password" name="password" type="password" required autofocus placeholder="输入密码后回车">
    <button class="btn" type="submit">登 录</button>
  </form>
  <div class="uuid-hint">
    <div>首次部署请生成 UUID，并将其设置为平台的 <code>UUID</code> 加密变量；登录密码设置为 <code>PASSWORD</code>。</div>
    <div class="uuid-tools"><input id="sampleUuid" type="text" readonly aria-label="新生成的 UUID"><button type="button" class="btn-sm" onclick="generateUuid()">重新生成</button><button type="button" class="btn-sm" onclick="copyUuid()">复制</button></div>
    <div class="help-note">生成 UUID 只会显示一次，不会自动修改服务端配置。更换后，旧订阅将不再通过鉴权。</div>
  </div>
</div>
<script>
function showToast(msg){let el=document.getElementById('bjh-toast');if(!el){el=document.createElement('div');el.id='bjh-toast';el.style.cssText='position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#1e293b;color:#f8fafc;border:1px solid rgba(148,163,184,0.3);padding:10px 16px;border-radius:10px;font-size:13px;z-index:9999;box-shadow:0 10px 25px rgba(0,0,0,0.4);transition:opacity .2s';document.body.appendChild(el);}el.textContent=msg;el.style.opacity='1';clearTimeout(el._t);el._t=setTimeout(()=>{el.style.opacity='0';},2200);}
function generateUuid(){document.getElementById('sampleUuid').value=crypto.randomUUID();}
async function copyUuid(){const input=document.getElementById('sampleUuid');try{await navigator.clipboard.writeText(input.value);showToast('UUID 已复制');}catch{input.select();document.execCommand('copy');showToast('UUID 已复制');}}
function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
generateUuid();
</script>
</body>
</html>`;
}

export function panelPage({ uuid, host, reqHost = '', wsPath = '', passwordBackend, base = '', subPrefix = '', runtimeSettings = {}, antiDetection = {} }) {
  const effectiveHost = String(host || reqHost || '');
  const isDefaultWorkersDomain = /\.(?:workers\.dev|pages\.dev)$/i.test(effectiveHost);
  const isLocalHost = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)$/i.test(effectiveHost);
  const domainAdvice = isDefaultWorkersDomain
    ? '⚠️ 当前使用默认 *.workers.dev / *.pages.dev 域名，在中国大陆几乎全网被 DNS 污染与 SNI 阻断！如需大陆可用，请务必绑定自定义域名并配合优选 IP。'
    : isLocalHost
      ? 'ℹ️ 当前为本地调试域名。正式上线到大陆网络使用前，请在 Cloudflare Workers 绑定自定义域名并配置优选入口。'
      : '✅ 已绑定自定义域名 (' + effectiveHost + ')，避免了 *.workers.dev 黑名单 SNI；搭配下方优选入口可进一步提升大陆连通性与速度。';
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>北极狐 · VLESS 节点中心</title>
<meta name="theme-color" content="#111827">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937;--green:#10b981;--yellow:#f59e0b;--red:#ef4444}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:24px}
.container{max-width:1160px;margin:0 auto}
header{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px;padding-bottom:16px;border-bottom:1px solid rgba(255,255,255,0.06)}
.brand{display:flex;align-items:center;gap:12px}
.brand img{width:42px;height:42px;border-radius:10px}
.brand h1{font-size:20px;font-weight:700}
.brand p{font-size:11px;color:var(--muted);letter-spacing:3px}
.header-actions{display:flex;gap:10px}
.btn-sm{padding:8px 14px;border-radius:8px;border:1px solid var(--border);background:#1e293b;color:var(--text);font-size:13px;cursor:pointer;text-decoration:none;transition:all .15s}
.btn-sm:hover{background:#334155}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent-2));border:none;color:#fff}

.card{background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:20px;margin-bottom:20px;box-shadow:0 15px 35px -10px rgba(0,0,0,0.4)}
.card-title{font-size:15px;font-weight:600;margin-bottom:14px;display:flex;align-items:center;justify-content:space-between}

.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}
.meta-item{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:12px}
.meta-label{font-size:12px;color:var(--muted);margin-bottom:6px}
.meta-value{font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}

.nav-tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.tab-btn{padding:8px 16px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--muted);font-size:13px;cursor:pointer;font-weight:500;transition:all .15s}
.tab-btn.active{background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff;border-color:transparent}

.filter-bar{display:flex;align-items:center;gap:10px;margin-bottom:14px;flex-wrap:wrap}
.pill{padding:5px 12px;border-radius:20px;font-size:12px;cursor:pointer;background:#1e293b;border:1px solid var(--border);color:var(--muted)}
.pill.active{background:var(--accent);color:#fff;border-color:var(--accent)}

.node-list{display:grid;grid-template-columns:1fr;gap:10px}
.node-card{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:14px;display:flex;align-items:center;justify-content:space-between;gap:14px}
.node-info{flex:1;min-width:0}
.node-name{font-size:14px;font-weight:600;margin-bottom:4px;display:flex;align-items:center;gap:8px}
.tag-badge{padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}
.tag-best{background:rgba(245,158,11,0.2);color:#fbbf24;border:1px solid rgba(245,158,11,0.4)}
.tag-proto{background:#1e293b;color:#a5b4fc;border:1px solid #3730a3}
.node-detail{font-size:12px;color:var(--muted);font-family:ui-monospace,monospace}
.node-actions{display:flex;align-items:center;gap:8px}

.status-dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:6px}
.dot-idle{background:var(--muted)}
.dot-ok{background:var(--green)}
.dot-err{background:var(--red)}

textarea,pre{width:100%;background:#0a0f1d;border:1px solid var(--border);border-radius:10px;padding:12px;color:#e2e8f0;font-family:ui-monospace,Menlo,monospace;font-size:12px;line-height:1.5;resize:vertical}
.sub-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}

footer{text-align:center;font-size:12px;color:var(--muted);margin-top:40px;padding-top:20px;border-top:1px solid rgba(255,255,255,0.06)}

.brand-avatar{width:54px!important;height:54px!important;padding:0!important;object-fit:cover;border-radius:50%!important;border:2px solid rgba(255,255,255,.72);box-shadow:0 8px 24px #fb923c44;flex:none}
.theme-toggle{font-weight:700;white-space:nowrap}
.uuid-tools{display:flex;align-items:center;gap:7px;margin-top:9px;flex-wrap:wrap}
.uuid-tools input{min-width:180px;flex:1;padding:9px 10px;border:1px solid var(--border);border-radius:8px;background:#0f172a;color:var(--text);font:12px ui-monospace,monospace}
.help-note{font-size:11px;color:var(--muted);margin-top:8px}
.card{box-shadow:0 22px 60px -25px rgba(0,0,0,.55);border-color:rgba(148,163,184,.18)}
.node-card,.meta-item,.tab-btn,.pill{transition:background .2s,border-color .2s,transform .2s}
.node-card:hover{transform:translateY(-1px);border-color:var(--accent)}
body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;--green:#059669;--yellow:#b45309;--red:#dc2626;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.9);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light .meta-item,body.theme-light .tab-btn,body.theme-light .pill,body.theme-light .node-card{background:#f5f7fb;color:var(--text);border-color:#dbe3ef}
body.theme-light input,body.theme-light textarea,body.theme-light pre{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .tag-proto{background:#eef2ff;color:#4338ca;border-color:#c7d2fe}
body.theme-light .tag-best{background:#fff7db;color:#92400e;border-color:#fde68a}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm,body.theme-light .card>.theme-toggle{background:#fff;color:#172033;border-color:#b8c5d8}body.theme-light .btn-sm:hover,body.theme-light .card>.theme-toggle:hover{background:#e9eff8;color:#111827}body.theme-light .btn-primary,body.theme-light .btn-primary:hover{background:linear-gradient(135deg,#4f46e5,#6d28d9);color:#fff;border-color:transparent}body.theme-light .err{background:#fff1f2;color:#9f1239;border-color:#fecdd3}.btn-sm:focus-visible,.tab-btn:focus-visible,.pill:focus-visible,.btn:focus-visible{outline:3px solid #a5b4fc;outline-offset:2px}.warp-result-grid{display:grid;grid-template-columns:minmax(0,1fr) 260px;gap:18px;align-items:start}.warp-qr-card{padding:14px;border:1px solid var(--border);border-radius:12px;background:rgba(15,23,42,.48);text-align:center}.warp-qr{display:block;width:min(100%,220px);aspect-ratio:1;margin:8px auto;padding:8px;border-radius:12px;background:#fff;image-rendering:pixelated}.local-proxy-grid{margin:14px 0}.proxy-explainer{font-size:13px;line-height:1.65;margin-bottom:14px}body.theme-light .warp-qr-card{background:#f5f7fb;border-color:#dbe3ef}.region-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}.region-card{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:12px}.region-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:13px;font-weight:600}.region-input{width:100%;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#090d16;color:var(--text);font:12px ui-monospace,monospace;margin-bottom:8px}.region-status{font-size:11px;color:var(--muted);line-height:1.5;min-height:18px}.sub-controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}select.btn-sm{appearance:auto}body.theme-light .region-card{background:#f5f7fb;border-color:#dbe3ef}@media(max-width:760px){.warp-result-grid{grid-template-columns:1fr}.warp-qr-card{max-width:320px;margin:0 auto;width:100%}}@media(max-width:640px){body{padding:14px}.card{padding:16px}.brand h1{font-size:17px}.node-card{align-items:flex-start;flex-direction:column}.node-actions{width:100%}.node-actions button{flex:1}.header-actions{gap:6px}}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <img class="brand-avatar" src="${FOX_AVATAR}" alt="北极狐头像">
      <div>
        <h1>北极狐 · VLESS 节点中心</h1>
        <p>VLESS over WebSocket · 在当前网络实测隧道</p>
      </div>
    </div>
    <div class="header-actions">
      <button class="btn-sm theme-toggle" type="button" onclick="toggleTheme()" aria-label="切换日间或夜间模式">☼ / ☾</button>
      <a class="btn-sm" href="${base}/logout">退出登录</a>
    </div>
  </header>

  <div class="card">
    <div class="card-title">
      <span>🔑 当前环境信息</span>
      <span style="font-size:12px;color:var(--muted);">密码后端: ${passwordBackend}</span>
    </div>
    <div class="meta-grid">
      <div class="meta-item">
        <div class="meta-label">用户 UUID</div>
        <div class="meta-value">${uuid}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">绑定域名 (SNI / Host)</div>
        <div class="meta-value">${escapeHtml(host)}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">VLESS 多国家订阅地址 (≥10 节点)</div>
        <div class="meta-value" style="display:flex;gap:8px;align-items:center;">
          <input type="text" id="subUrl" readonly value="${subPrefix}/sub/${uuid}?type=all&count=12" style="flex:1;background:transparent;border:none;color:var(--text);font-size:12px;">
          <button class="btn-sm btn-primary" onclick="copyFullSub()">复制订阅</button>
        </div>
      </div>
    </div>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes',this)">🌐 VLESS 节点 (<span id="nodeCountBadge">12</span>)</button>
    <button class="tab-btn" onclick="switchTab('china',this)">🇨🇳 大陆可用与真连接</button>
    <button class="tab-btn" onclick="switchTab('landing',this)">🌍 落地 IP 与防检测</button>
    <button class="tab-btn" onclick="switchTab('wireguard',this)">🛡️ WARP 账户</button>
    <button class="tab-btn" onclick="switchTab('clients',this)">📑 客户端配置 (sing-box / Clash)</button>
    <button class="tab-btn" onclick="switchTab('localproxies',this)">🔌 SOCKS 节点 (<span id="socksCountBadge">13</span>)</button>
    <button class="tab-btn" onclick="switchTab('guide',this)">📖 协议说明与抗探测</button>
    <button class="tab-btn" onclick="switchTab('settings',this)">⚙️ 设置</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>VLESS over WebSocket 多区域节点</span>
        <div class="sub-controls">
          <select id="nodeCountSelect" class="btn-sm" onchange="onSubConfigChange()" aria-label="订阅节点数量">
            <option value="10">10 节点</option>
            <option value="12" selected>12 节点（全热门国家）</option>
            <option value="24">24 节点</option>
            <option value="36">36 节点</option>
            <option value="50">50 节点</option>
          </select>
          <button class="btn-sm btn-primary" onclick="loadNodes()">🔄 重新生成</button>
          <button class="btn-sm" onclick="testAllLatency()">⚡ 从本机测试隧道</button>
          <button class="btn-sm" onclick="copyAllCurrent()">📋 复制当前节点</button>
        </div>
      </div>
      <div id="regionFilterBar" class="filter-bar">
        <span style="font-size:12px;color:var(--muted);">按国家/地区筛选：</span>
        <span class="pill active" onclick="filterRegion('ALL',this)">全部</span>
      </div>
      <div id="nodeList" class="node-list">加载中…</div>
      <p class="help-note">每个节点在 WebSocket 路径中携带独立 <code>region=国家代码</code> 路由参数，由服务端匹配对应国家的独立落地 IP（SOCKS5 / HTTP / ProxyIP）出站，不会把代理账密暴露在订阅链接中。</p>
    </div>
  </div>

  <!-- TAB 1.2: MAINLAND CHINA & TRUE CONNECTION DIAGNOSTICS -->
  <div id="tab-china" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🇨🇳 中国大陆可用性与「真连接」全链路诊断</span>
        <div class="sub-controls">
          <button class="btn-sm btn-primary" onclick="runTrueConnDiag()">🩺 一键执行真连接诊断</button>
        </div>
      </div>
      <div class="meta-item" style="margin-bottom:14px;">
        <div class="meta-label">是否需要配置自定义域名？（当前 SNI / Host 状态）</div>
        <div class="meta-value" style="font-family:inherit;line-height:1.6;">${escapeHtml(domainAdvice)}</div>
      </div>
      <div class="meta-grid" style="margin-bottom:14px;">
        <div class="meta-item">
          <div class="meta-label">阶段 1：常规网络真连接 (gstatic 204)</div>
          <div class="meta-value" id="diagGstatic">点击右上角按钮开始实测…</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">阶段 2：Cloudflare CDN 穿透 (cp.cloudflare.com)</div>
          <div class="meta-value" id="diagCfCdn">点击右上角按钮检测 PROXYIP/NAT64 是否生效…</div>
        </div>
      </div>
      <p class="help-note">说明：在 v2rayN / Clash 中出现「TCP 通但真连接失败(-1)」常见原因有二：① <strong>入口被墙</strong>（需绑定自定义域名 + 配置大陆优选 IP）；② <strong>访问了套用 Cloudflare CDN 的网站</strong>（如 ChatGPT / 1.1.1.1 / CF 官网），Workers 直连被 CF 拦截，必须配置可用的 <code>PROXYIP</code> 或开启 <code>NAT64</code> 兜底穿透。</p>
    </div>

    <div class="card">
      <div class="card-title">
        <span>⚙️ 大陆优化参数与 PROXYIP 实测保存</span>
        <button class="btn-sm btn-primary" onclick="saveChinaSettings()">💾 保存并刷新节点</button>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">自定义域名 (DOMAIN，作为客户端 Host / SNI)</div>
          <input class="region-input" style="margin:0;" id="cfgDomain" type="text" placeholder="例如 edge.yourdomain.com（留空用当前域名）" value="${escapeHtml(runtimeSettings.domain || '')}">
        </div>
        <div class="meta-item">
          <div class="meta-label">全局穿透兜底 PROXYIP（解决 CF 套壳站无真连接）</div>
          <div style="display:flex;gap:6px;">
            <input class="region-input" style="margin:0;flex:1;" id="cfgProxyIP" type="text" placeholder="ip:port 或 域名:443（多个用逗号分隔）" value="${escapeHtml(runtimeSettings.proxyIP || '')}">
            <button class="btn-sm" type="button" onclick="testCandidateProxyIP()">实测</button>
          </div>
          <div id="proxyIpDiagMsg" class="help-note"></div>
        </div>
      </div>
      <div class="meta-item" style="margin-bottom:12px;">
        <div class="meta-label">中国大陆优选接入入口 (PREFERRED_IPS，每行或逗号分隔：IP或优选域名:端口#备注)</div>
        <textarea id="cfgPreferredIPs" rows="4" placeholder="示例（请替换为你自己网络实测通的入口）:&#10;104.16.0.1:443#移动优选&#10;visa.cn:443#优选域名">${escapeHtml(runtimeSettings.preferredIPs || '')}</textarea>
        <div class="help-note">连接地址填写大陆可达的优选 IP / 优选域名，同时 TLS SNI 与 HTTP Host 自动保持为你上面绑定的自定义域名。</div>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">NAT64 IPv6 自动穿透兜底（无 PROXYIP 时推荐开启）</div>
          <input class="region-input" style="margin:0;" id="cfgNat64" type="text" placeholder="填 true 启用默认前缀，或自定义 IPv6 前缀" value="${escapeHtml(runtimeSettings.nat64 || '')}">
        </div>
        <div class="meta-item" style="display:flex;flex-direction:column;gap:8px;justify-content:center;">
          <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
            <input type="checkbox" id="cfgEnableFragment" ${runtimeSettings.enableFragment ? 'checked' : ''} style="width:auto;">
            <span>启用 TLS Fragment 抗 SNI 阻断（写入 vless:// 参数）</span>
          </label>
          <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
            <input type="checkbox" id="cfgIncludeNoTls" ${runtimeSettings.includeNoTls ? 'checked' : ''} style="width:auto;">
            <span>额外生成 80 端口免 TLS WS 备用节点（应对极端 SNI 干扰）</span>
          </label>
        </div>
      </div>
      <div id="chinaSaveMsg" class="help-note"></div>
    </div>
  </div>

  <!-- TAB 1.5: LANDING IP & ANTI-IP-CHECK -->
  <div id="tab-landing" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🌍 全球落地 IP 与防 IP 检测中心</span>
        <div class="sub-controls">
          <button class="btn-sm" onclick="checkCoreRegions()">🔍 一键检测核心 6 国出口 IP</button>
          <button class="btn-sm btn-primary" onclick="saveRegions()">💾 保存落地配置</button>
        </div>
      </div>
      <p class="help-note proxy-explainer">支持美国 (US)、日本 (JP)、新加坡 (SG)、香港 (HK)、英国 (GB)、埃及 (EG) 等 12 个热门国家/地区。为每个国家填入干净的住宅/ISP <code>socks5://user:pass@ip:port</code>、<code>http://...</code> 或 <code>proxyip:port</code> 后，该地区节点将<strong>优先通过该落地 IP 出站</strong>并由远端解析 DNS，避免网站检测到 Cloudflare 机房 IP 或跨区 DNS 泄露。</p>
      <div id="regionGrid" class="region-grid">加载地区配置中…</div>
      <div id="regionSaveMsg" class="help-note" style="margin-top:12px;"></div>
    </div>
  </div>

  <!-- TAB 2: WIREGUARD -->
  <div id="tab-wireguard" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🛡️ Cloudflare WARP (WireGuard) 配置申请</span>
        <button class="btn-sm btn-primary" onclick="genWarp()">立即免密注册并生成</button>
      </div>
      <p style="font-size:13px;color:var(--muted);margin-bottom:14px;">此操作通过 Cloudflare WARP 注册接口申请独立 WireGuard 配置。它与本项目的 VLESS Worker 隧道独立。Cloudflare WARP 使用 WireGuard reserved 字节辅助路由；标准 .conf 无法携带这些字节，面板另提供新版 sing-box endpoint 配置以保留它们。两种配置都不能替代真实网络 UDP 握手测试。</p>
      <div id="warpResult" style="display:none;">
        <div class="warp-result-grid">
          <div>
            <div class="meta-label">WireGuard 标准配置文件 (.conf)</div>
            <textarea id="warpConf" rows="10" readonly></textarea>
            <div class="sub-bar">
              <button class="btn-sm btn-primary" onclick="copyWarpConf()">一键复制 .conf</button>
              <button class="btn-sm" onclick="copyWarpLink()">复制分享链接</button>
            </div>
          </div>
          <div class="warp-qr-card">
            <div class="meta-label">WireGuard 客户端扫码导入</div>
            <img id="warpQr" class="warp-qr" alt="WireGuard 配置二维码" style="display:none;">
            <p id="warpQrNote" class="help-note">二维码编码标准 .conf，不含 WARP reserved 字节；该配置可用性需在目标网络验证。</p>
          </div>
        </div>
        <div class="card" style="margin:16px 0 0;padding:14px;">
          <div class="card-title"><span>新版 sing-box WireGuard endpoint 配置</span><button class="btn-sm btn-primary" onclick="copyText('warpSingbox')">复制 sing-box JSON</button></div>
          <textarea id="warpSingbox" rows="18" readonly>生成 WARP 配置后显示；包含 Cloudflare WARP reserved 字节。</textarea>
          <p class="help-note">保存为独立的 config.json 后运行 sing-box。使用支持 endpoint 格式的 sing-box 1.11+；旧版 wireguard outbound 已弃用，并会在 sing-box 1.13 移除。</p>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 3: CLIENTS -->
  <div id="tab-clients" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>sing-box VLESS Outbound 配置 (JSON)</span>
        <button class="btn-sm" onclick="copyText('singboxJson')">复制 JSON</button>
      </div>
      <textarea id="singboxJson" rows="8" readonly>点击生成后获取…</textarea>
    </div>
    <div class="card">
      <div class="card-title">
        <span>Clash Meta (Mihomo) VLESS Proxy 配置 (YAML)</span>
        <button class="btn-sm" onclick="copyText('clashYaml')">复制 YAML</button>
      </div>
      <textarea id="clashYaml" rows="8" readonly>点击生成后获取…</textarea>
    </div>
  </div>

  <!-- TAB 4: SOCKS5 NODES & LOCAL BRIDGE -->
  <div id="tab-localproxies" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🔌 SOCKS5 节点生成与多端口本机桥接</span>
        <div class="sub-controls">
          <button class="btn-sm" onclick="copySocksSub()">复制 SOCKS 订阅</button>
          <button class="btn-sm btn-primary" onclick="copyAllSocks()">📋 复制全部 socks5:// 节点</button>
        </div>
      </div>
      <p class="help-note proxy-explainer">Cloudflare Workers 本身只接收 HTTP/WebSocket 请求，无法直接在公网端口监听原生 SOCKS5。本面板通过<strong>两种真实方式</strong>为你提供可用的 SOCKS5 节点：① <strong>多国本机/局域网桥接节点</strong>（下方一键生成完整 <code>sing-box</code> 多端口配置，运行后自动在 <code>127.0.0.1:1080</code> 及 <code>1081–1092</code> 开启全球优选与美/日/新/港/英/埃及等 12 国独立 SOCKS5 入口，直接填入指纹浏览器、Telegram 或脚本即可）；② <strong>服务端已配置的远端 SOCKS5 落地节点</strong>（如有配置 <code>SOCKS5</code> 或 <code>EXIT_*</code> 将自动同步列出）。</p>
      <div class="meta-grid local-proxy-grid">
        <div class="meta-item"><div class="meta-label">HTTP 代理 (自动优选)</div><div class="meta-value">http://127.0.0.1:2080</div></div>
        <div class="meta-item"><div class="meta-label">SOCKS5 主入口 (自动优选)</div><div class="meta-value">127.0.0.1:1080</div></div>
        <div class="meta-item"><div class="meta-label">分国家独立 SOCKS5 端口</div><div class="meta-value">1081(US) ~ 1092(AU)</div></div>
      </div>
      <div class="meta-grid" style="margin-bottom:14px;">
        <div class="meta-item">
          <div class="meta-label">监听地址 (默认 127.0.0.1)</div>
          <input class="region-input" style="margin:0;" id="socksHostInput" type="text" value="127.0.0.1" placeholder="127.0.0.1">
        </div>
        <div class="meta-item">
          <div class="meta-label">起始端口 (默认 1080)</div>
          <input class="region-input" style="margin:0;" id="socksPortInput" type="number" min="1024" max="65000" value="1080">
        </div>
        <div class="meta-item">
          <div class="meta-label">SOCKS5 用户名 (可选，留空免密)</div>
          <input class="region-input" style="margin:0;" id="socksUserInput" type="text" placeholder="留空表示免认证">
        </div>
        <div class="meta-item">
          <div class="meta-label">SOCKS5 密码 (可选)</div>
          <input class="region-input" style="margin:0;" id="socksPassInput" type="text" placeholder="留空表示免认证">
        </div>
      </div>
      <div class="sub-bar" style="margin-bottom:14px;">
        <button class="btn-sm btn-primary" onclick="loadNodes()">🔄 应用参数并生成 SOCKS5 节点</button>
        <input type="text" id="socksSubUrl" readonly value="${subPrefix}/sub/${uuid}?type=socks" style="flex:1;min-width:220px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);font:12px ui-monospace,monospace;">
      </div>
      <div id="socksNodeList" class="node-list" style="margin-bottom:16px;">正在生成 SOCKS5 节点…</div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>sing-box 多国 SOCKS5 桥接完整配置 (config.json)</span>
        <div class="sub-controls">
          <button class="btn-sm" onclick="downloadLocalProxyConfig()">⬇️ 下载 config.json</button>
          <button class="btn-sm btn-primary" onclick="copyText('localProxyConfig')">复制 sing-box 配置</button>
        </div>
      </div>
      <textarea id="localProxyConfig" rows="16" readonly>正在读取配置…</textarea>
      <p class="help-note">安装 sing-box 后运行 <code>sing-box run -c config.json</code> 即可同时启用以上全部 13 个 SOCKS5 节点及 <code>127.0.0.1:2080</code> HTTP 代理，内置远程 DoH 防止 DNS 泄露。如需开放局域网请修改监听地址并务必设置用户名与密码。</p>
    </div>

    <div class="card">
      <div class="card-title">
        <span>SOCKS5 客户端导入格式 (Clash Meta YAML / sing-box Outbounds JSON)</span>
        <div class="sub-controls">
          <button class="btn-sm" onclick="copyText('socksClashYaml')">复制 Clash YAML</button>
          <button class="btn-sm" onclick="copyText('socksSingboxJson')">复制 sing-box JSON</button>
        </div>
      </div>
      <textarea id="socksClashYaml" rows="8" readonly style="margin-bottom:12px;">正在生成 Clash SOCKS5 配置…</textarea>
      <textarea id="socksSingboxJson" rows="8" readonly>正在生成 sing-box SOCKS5 出站…</textarea>
    </div>
  </div>

  <!-- TAB 5: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">🛡️ 当前部署抗侦测与防 IP 检测状态</div>
      <div class="meta-grid" style="margin-bottom:16px;">
        <div class="meta-item"><div class="meta-label">隐藏管理路径 (ADMIN_PATH)</div><div class="meta-value">${antiDetection.adminPathSet ? '✅ 已启用（根路径对外伪装）' : '⚠️ 未设置（建议配置 ADMIN_PATH）'}</div></div>
        <div class="meta-item"><div class="meta-label">主动伪装模式 (FAKE_WEBSITE / CAMOUFLAGE)</div><div class="meta-value">${escapeHtml(antiDetection.camouflageMode || 'blog')}</div></div>
        <div class="meta-item"><div class="meta-label">隐身 WebSocket 路径 (WS_PATH)</div><div class="meta-value">${antiDetection.wsPathSet ? '✅ 已启用自定义路径校验' : '默认 /?ed=2560'}</div></div>
        <div class="meta-item"><div class="meta-label">已配置独立落地国家数</div><div class="meta-value">${Number(antiDetection.configuredRegionCount || 0)} / 12 个热门国家</div></div>
        <div class="meta-item"><div class="meta-label">全局兜底 PROXYIP / 上游代理</div><div class="meta-value">${escapeHtml(antiDetection.globalProxyIP || '未配置')} · ${escapeHtml(antiDetection.globalUpstream || '未配置')}</div></div>
        <div class="meta-item"><div class="meta-label">严格锁区防泄露 (STRICT_REGION)</div><div class="meta-value">${antiDetection.strictRegion ? '✅ 已开启（禁止跨区回退）' : '自动故障转移（未通时回退兜底）'}</div></div>
      </div>
      <div style="font-size:13px;line-height:1.8;color:var(--text);">
        <p><strong>是否需要自定义域名：</strong>海外直连可直接使用默认域名；<strong>在中国大陆使用几乎必须绑定自己的自定义域名</strong>（<code>workers.dev</code> 已被污染/SNI 阻断），配合「🇨🇳 大陆可用与真连接」中的优选入口与 <code>PROXYIP</code>/<code>NAT64</code> 即可稳定真连接。</p>
        <p><strong>必配与存储说明：</strong>部署时<strong>必须配置</strong> <code>UUID</code> 与 <code>PASSWORD</code>（Secret）；<code>KV</code>（绑定名 <code>KV</code>）不是强制必选，但绑定后才能在面板在线修改密码与持久化保存各国落地 IP（不绑定仅当前实例内存生效）。</p>
        <p><strong>主动抗侦测：</strong>支持设置 <code>ADMIN_PATH</code> 隐藏后台、<code>WS_PATH</code> 校验合法隧道路径、<code>HIDE_SUB=true</code> 隐藏订阅入口，并对非授权访问、无效/不匹配 UUID、敏感探测路径（<code>/.env</code>/<code>/wp-login.php</code> 等）及扫描器 UA 统一返回 <code>FAKE_WEBSITE</code> 反代内容或完整伪装站点，同时内置登录防暴破限流与常量时间鉴权。</p>
        <p><strong>解决 IP 检测问题：</strong>Cloudflare Workers 直连出口属于机房 IP（AS13335）。在「🌍 落地 IP 与防检测」中为美国、日本、新加坡、香港、英国、埃及等地区绑定干净的住宅/ISP SOCKS5 或 ProxyIP 后，连接会优先走该地区落地出站并远端解析 DNS（Zero DNS Leak），并可通过一键出口检测实时核验归属地与 ASN。</p>
        <p><strong>SOCKS5 节点与客户端：</strong>面板可直接生成 13 个分国家 SOCKS5 节点（<code>socks5://</code>、<code>tg://socks</code>、Clash Meta、sing-box），搭配一键下载的多端口 <code>sing-box</code> 配置（<code>127.0.0.1:1080–1092</code> 与 HTTP <code>2080</code>）及内置远程 DoH，实现零 DNS 泄露。</p>
      </div>
    </div>
  </div>

  <!-- TAB 6: SETTINGS -->
  <div id="tab-settings" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">⚙️ 面板设置</div>
      <div class="uuid-hint" style="margin:0 0 20px;padding:0;border:0;">
        <div>当前节点 UUID：<code>${escapeHtml(uuid)}</code>。如需更换，请生成后在托管平台更新加密变量 <code>UUID</code> 并重新部署。</div>
        <div class="uuid-tools"><input id="newUuid" type="text" readonly aria-label="新生成的 UUID"><button class="btn-sm" type="button" onclick="generatePanelUuid()">生成 UUID</button><button class="btn-sm" type="button" onclick="copyPanelUuid()">复制 UUID</button></div>
        <div class="help-note">此处生成不会立即轮换服务端 UUID，避免当前节点和订阅突然失效。</div>
      </div>
      <div style="max-width:400px;">
        <div class="meta-label">在线修改面板密码</div>
        <input type="password" id="newPass" placeholder="输入新密码" style="width:100%;padding:10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);margin-bottom:10px;">
        <button class="btn-sm btn-primary" onclick="updatePassword()">保存密码</button>
        <div id="passMsg" style="font-size:12px;margin-top:8px;"></div>
      </div>
    </div>
  </div>

  <footer>
    &copy; 北极狐 · 北极欢迎你 · VLESS over WebSocket
  </footer>
</div>

<script>
const TEST_UUID=${JSON.stringify(uuid)};
const RAW_WS_PATH=${JSON.stringify(wsPath || '/?ed=2560')};
const TEST_WS_PATH=RAW_WS_PATH.startsWith('/')?RAW_WS_PATH:('/'+RAW_WS_PATH);
const SUB_PREFIX=${JSON.stringify(subPrefix)};
let allNodes = [];
let allSocksNodes = [];
let allRegions = [];
let currentRegionFilter = 'ALL';

function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
function showToast(msg){let el=document.getElementById('bjh-toast');if(!el){el=document.createElement('div');el.id='bjh-toast';el.style.cssText='position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#1e293b;color:#f8fafc;border:1px solid rgba(148,163,184,0.3);padding:10px 16px;border-radius:10px;font-size:13px;z-index:9999;box-shadow:0 10px 25px rgba(0,0,0,0.4);transition:opacity .2s';document.body.appendChild(el);}el.textContent=msg;el.style.opacity='1';clearTimeout(el._t);el._t=setTimeout(()=>{el.style.opacity='0';},2200);}
function generatePanelUuid(){document.getElementById('newUuid').value=crypto.randomUUID();}
async function copyPanelUuid(){const input=document.getElementById('newUuid');try{await navigator.clipboard.writeText(input.value);showToast('UUID 已复制');}catch{input.select();document.execCommand('copy');showToast('UUID 已复制');}}
generatePanelUuid();

function switchTab(name,button){
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');
  button.classList.add('active');
  const target = document.getElementById('tab-' + name);
  if(target) target.style.display = 'block';
}

function getSocksParams(){
  const socksHost = (document.getElementById('socksHostInput')?.value || '127.0.0.1').trim() || '127.0.0.1';
  const socksPort = (document.getElementById('socksPortInput')?.value || '1080').trim() || '1080';
  const socksUser = (document.getElementById('socksUserInput')?.value || '').trim();
  const socksPass = (document.getElementById('socksPassInput')?.value || '').trim();
  return { socksHost, socksPort, socksUser, socksPass };
}

function updateSubUrl(){
  const count = document.getElementById('nodeCountSelect')?.value || '12';
  const regionParam = currentRegionFilter !== 'ALL' ? '&region=' + encodeURIComponent(currentRegionFilter) : '';
  const el = document.getElementById('subUrl');
  if(el) el.value = SUB_PREFIX + '/sub/' + TEST_UUID + '?type=all&count=' + count + regionParam;

  const sp = getSocksParams();
  const socksUrlEl = document.getElementById('socksSubUrl');
  if(socksUrlEl){
    const qp = new URLSearchParams({ type: 'socks', socksHost: sp.socksHost, socksPort: sp.socksPort });
    if(sp.socksUser) qp.set('socksUser', sp.socksUser);
    if(sp.socksPass) qp.set('socksPass', sp.socksPass);
    if(currentRegionFilter !== 'ALL') qp.set('region', currentRegionFilter);
    socksUrlEl.value = SUB_PREFIX + '/sub/' + TEST_UUID + '?' + qp.toString();
  }
}

function onSubConfigChange(){
  updateSubUrl();
  loadNodes();
}

function filterRegion(code,button){
  currentRegionFilter = code;
  document.querySelectorAll('#regionFilterBar .pill').forEach(p => p.classList.remove('active'));
  if(button) button.classList.add('active');
  updateSubUrl();
  renderNodes();
  renderSocksNodes();
}

async function loadNodes(){
  const container = document.getElementById('nodeList');
  container.innerHTML = '正在生成多区域 VLESS 节点列表…';
  const count = document.getElementById('nodeCountSelect')?.value || '12';
  const sp = getSocksParams();
  const qs = new URLSearchParams({
    count,
    socksHost: sp.socksHost,
    socksPort: sp.socksPort,
    socksUser: sp.socksUser,
    socksPass: sp.socksPass,
  });
  updateSubUrl();
  try{
    const res = await fetch('${base}/api/nodes?' + qs.toString());
    const data = await res.json();
    allNodes = data.items || [];
    allSocksNodes = data.socks || [];
    allRegions = data.regions || [];
    const badge = document.getElementById('nodeCountBadge');
    if(badge) badge.textContent = String(allNodes.length);
    const socksBadge = document.getElementById('socksCountBadge');
    if(socksBadge) socksBadge.textContent = String(allSocksNodes.length);
    if(data.singbox) document.getElementById('singboxJson').value = data.singbox;
    if(data.clash) document.getElementById('clashYaml').value = data.clash;
    if(data.localProxyConfig) document.getElementById('localProxyConfig').value = data.localProxyConfig;
    if(data.socksSingbox) document.getElementById('socksSingboxJson').value = data.socksSingbox;
    if(data.socksClash) document.getElementById('socksClashYaml').value = data.socksClash;
    renderRegionFilters();
    renderRegionGrid();
    renderNodes();
    renderSocksNodes();
  }catch(e){
    container.innerHTML = '<div style="color:var(--red);">节点拉取失败: ' + e.message + '</div>';
  }
}

function escapeMarkup(value){return String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('\"','&quot;').replaceAll("'",'&#39;');}

function renderRegionFilters(){
  const bar = document.getElementById('regionFilterBar');
  if(!bar || !allRegions.length) return;
  const pills = ['<span style="font-size:12px;color:var(--muted);">按国家/地区筛选：</span>',
    \`<span class="pill \${currentRegionFilter==='ALL'?'active':''}" onclick="filterRegion('ALL',this)">全部 (\${allNodes.length})</span>\`];
  for(const r of allRegions){
    const active = currentRegionFilter === r.code ? 'active' : '';
    pills.push(\`<span class="pill \${active}" onclick="filterRegion('\${r.code}',this)">\${r.flag} \${escapeMarkup(r.name)}</span>\`);
  }
  bar.innerHTML = pills.join('');
}

function renderRegionGrid(){
  const grid = document.getElementById('regionGrid');
  if(!grid) return;
  if(!allRegions.length){
    grid.innerHTML = '<div style="color:var(--muted);">暂无地区数据</div>';
    return;
  }
  grid.innerHTML = allRegions.map(r => \`
    <div class="region-card">
      <div class="region-head">
        <span>\${r.flag} \${escapeMarkup(r.name)} (\${r.code})</span>
        <span class="tag-badge \${r.configured?'tag-best':'tag-proto'}">\${r.configured?('已绑定 '+escapeMarkup(r.exitType.toUpperCase())):'默认出口'}</span>
      </div>
      <input class="region-input" id="exit-\${r.code}" type="text" placeholder="socks5://user:pass@ip:port 或 proxyip:port" value="\${escapeMarkup(r.maskedExit && !r.maskedExit.includes('***') ? r.maskedExit : '')}" data-configured="\${r.configured?'1':'0'}">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
        <div class="region-status" id="ipstat-\${r.code}">\${r.configured ? ('当前: ' + escapeMarkup(r.maskedExit)) : '未设置独立落地 IP'}</div>
        <div style="display:flex;gap:6px;">
          \${r.configured ? \`<button class="btn-sm" type="button" onclick="clearRegionExit('\${r.code}')">清空</button>\` : ''}
          <button class="btn-sm" type="button" onclick="checkRegionIp('\${r.code}')">检测出口 IP</button>
        </div>
      </div>
    </div>
  \`).join('');
}

function clearRegionExit(code){
  const input = document.getElementById('exit-' + code);
  if(input){
    input.value = '';
    input.dataset.touched = '1';
  }
  const stat = document.getElementById('ipstat-' + code);
  if(stat){
    stat.style.color = 'var(--yellow)';
    stat.textContent = '待保存：将清除该国家独立落地配置';
  }
}

async function saveRegions(){
  const exits = {};
  for(const r of allRegions){
    const input = document.getElementById('exit-' + r.code);
    if(!input) continue;
    const val = input.value.trim();
    if(val || input.dataset.configured === '0' || input.dataset.touched === '1'){
      if(val || input.dataset.touched === '1') exits[r.code] = val;
    }
  }
  const msg = document.getElementById('regionSaveMsg');
  try{
    const res = await fetch('${base}/api/regions', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ exits }),
    });
    const d = await res.json();
    if(d.ok){
      msg.style.color = 'var(--green)';
      msg.textContent = '已保存地区落地配置 (存储于 ' + d.backend + ')，节点与订阅已更新。';
      showToast('落地配置已保存');
      await loadNodes();
    }else{
      msg.style.color = 'var(--red)';
      msg.textContent = d.error || '保存失败';
    }
  }catch(e){
    msg.style.color = 'var(--red)';
    msg.textContent = '保存失败: ' + e.message;
  }
}

document.addEventListener('input', (ev) => {
  if(ev.target && ev.target.id && ev.target.id.startsWith('exit-')){
    ev.target.dataset.touched = '1';
  }
});

async function checkRegionIp(code){
  const el = document.getElementById('ipstat-' + code);
  if(el){el.style.color='var(--muted)';el.textContent='正在通过该地区链路检测真实出口 IP…';}
  try{
    const res = await fetch('${base}/api/ip-check?region=' + encodeURIComponent(code));
    const d = await res.json();
    if(d.ok){
      const risk = d.hosting || d.proxy ? '机房/代理IP' : '纯净住宅/ISP';
      const match = d.countryCode === code ? '✅ 地区一致' : ('⚠️ 实际地区 ' + d.countryCode);
      el.style.color = d.countryCode === code && !d.hosting ? 'var(--green)' : 'var(--yellow)';
      el.textContent = d.ip + ' · ' + d.countryCode + ' (' + (d.isp || d.asn || '') + ') · ' + risk + ' · ' + match + ' · ' + d.latencyMs + 'ms';
    }else{
      el.style.color = 'var(--red)';
      el.textContent = '检测失败: ' + (d.error || '未知错误');
    }
  }catch(e){
    if(el){el.style.color='var(--red)';el.textContent='检测异常: ' + e.message;}
  }
}

function checkCoreRegions(){
  ['US','JP','SG','HK','GB','EG'].forEach(c => checkRegionIp(c));
}

function renderNodes(){
  const container = document.getElementById('nodeList');
  let filtered = allNodes;
  if(currentRegionFilter !== 'ALL'){
    filtered = filtered.filter(n => n.region === currentRegionFilter);
  }

  if(filtered.length === 0){
    container.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;">暂无匹配节点</div>';
    return;
  }

  container.innerHTML = filtered.map((n, i) => \`
    <div class="node-card" data-idx="\${i}" data-wspath="\${escapeMarkup(n.wsPath || TEST_WS_PATH)}">
      <div class="node-info">
        <div class="node-name">
          <span class="status-dot dot-idle" id="dot-\${i}"></span>
          <span class="tag-badge tag-proto">\${escapeMarkup((n.regionFlag || '') + ' ' + (n.region || 'VLESS'))}</span>
          \${n.landingConfigured ? '<span class="tag-badge tag-best">🌍 ' + escapeMarkup((n.landingType || 'PROXY').toUpperCase()) + ' 落地</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">入口: \${escapeMarkup(n.address)}:\${n.port} · 路径: \${escapeMarkup(n.wsPath || TEST_WS_PATH)} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="testTunnel(\${i})">本机测试</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制节点</button>
      </div>
    </div>
  \`).join('');
}

async function testTunnel(idx){
  const card = document.querySelector('.node-card[data-idx="' + idx + '"]');
  const nodePath = (card && card.dataset.wspath) ? card.dataset.wspath : TEST_WS_PATH;
  const dot=document.getElementById('dot-'+idx),lat=document.getElementById('lat-'+idx);
  if(lat){lat.innerText='正在发起 HTTP 204 真连接实测…';lat.style.color='var(--muted)';}
  const wsUrl=new URL(nodePath.startsWith('/')?nodePath:('/'+nodePath),location.href);
  wsUrl.protocol=location.protocol==='https:'?'wss:':'ws:';
  const startedAt=performance.now();
  const ws=new WebSocket(wsUrl);ws.binaryType='arraybuffer';
  let settled=false;let rx=new Uint8Array(0);
  const finish=(ok,msg)=>{if(settled)return;settled=true;clearTimeout(timer);if(dot)dot.className='status-dot '+(ok?'dot-ok':'dot-err');if(lat){lat.innerText=msg;lat.style.color=ok?'var(--green)':'var(--red)';}try{ws.close();}catch{}};
  const timer=setTimeout(()=>finish(false,'真连接超时/当前网络不可达'),10000);
  ws.onopen=()=>{
    const id=TEST_UUID.replaceAll('-','').match(/../g).map(x=>parseInt(x,16));
    const target=new TextEncoder().encode('www.gstatic.com');
    const req=new TextEncoder().encode('GET /generate_204 HTTP/1.1\\r\\nHost: www.gstatic.com\\r\\nConnection: close\\r\\n\\r\\n');
    const packet=new Uint8Array(1+16+1+1+2+1+1+target.length+req.length);let i=0;
    packet[i++]=0;packet.set(id,i);i+=16;packet[i++]=0;packet[i++]=1;packet[i++]=0;packet[i++]=80;packet[i++]=2;packet[i++]=target.length;packet.set(target,i);i+=target.length;packet.set(req,i);ws.send(packet);
  };
  ws.onmessage=(event)=>{
    const chunk=new Uint8Array(event.data);
    const merged=new Uint8Array(rx.length+chunk.length);merged.set(rx,0);merged.set(chunk,rx.length);rx=merged;
    if(rx.length<=2)return;
    const text=new TextDecoder().decode(rx.slice(2));
    if(text.includes('HTTP/1.1 204')||text.includes('HTTP/1.0 ')||text.includes('HTTP/1.1 ')){
      const ms=Math.round(performance.now()-startedAt);
      finish(true,'真连接 204 正常 ('+ms+'ms)');
    }else if(rx.length>256){
      finish(false,'隧道未返回有效 HTTP 响应');
    }
  };
  ws.onclose=()=>{if(!settled)finish(false,'隧道连接已关闭（建议配置 PROXYIP 或开启 NAT64）');};
  ws.onerror=()=>finish(false,'WebSocket 建连失败');
}
function testAllLatency(){document.querySelectorAll('.node-card').forEach((_,i)=>testTunnel(i));}

async function runTrueConnDiag(){
  const gEl = document.getElementById('diagGstatic');
  const cEl = document.getElementById('diagCfCdn');
  if(gEl){ gEl.style.color='var(--muted)'; gEl.textContent='实测中…'; }
  if(cEl){ cEl.style.color='var(--muted)'; cEl.textContent='实测中…'; }
  try{
    const res = await fetch('${base}/api/diag');
    const d = await res.json();
    const g = d.directGstatic || {};
    const c = d.cfCdnCheck || {};
    if(gEl){
      gEl.style.color = g.ok ? 'var(--green)' : 'var(--red)';
      gEl.textContent = g.ok ? ('✅ HTTP ' + g.statusCode + ' via ' + g.via + ' (' + g.latencyMs + 'ms)') : ('❌ ' + (g.error || '失败'));
    }
    if(cEl){
      cEl.style.color = c.ok ? 'var(--green)' : 'var(--yellow)';
      cEl.textContent = c.ok
        ? ('✅ 已穿透 CF CDN (HTTP ' + c.statusCode + ' via ' + c.via + ' ' + (c.viaTarget || '') + ', ' + c.latencyMs + 'ms)')
        : ('⚠️ 未穿透 CF CDN（需配置 PROXYIP 或开启 NAT64）: ' + (c.error || ''));
    }
  }catch(e){
    if(gEl){ gEl.style.color='var(--red)'; gEl.textContent='诊断异常: ' + e.message; }
  }
}

async function testCandidateProxyIP(){
  const val = (document.getElementById('cfgProxyIP')?.value || '').trim();
  const msg = document.getElementById('proxyIpDiagMsg');
  if(!val){ showToast('请先输入待测的 PROXYIP'); return; }
  if(msg){ msg.style.color='var(--muted)'; msg.textContent='正在通过该 PROXYIP 测试穿透 cp.cloudflare.com…'; }
  try{
    const res = await fetch('${base}/api/diag', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ testProxyIP: val }),
    });
    const d = await res.json();
    if(msg){
      msg.style.color = d.ok ? 'var(--green)' : 'var(--red)';
      msg.textContent = (d.ok ? '✅ ' : '❌ ') + (d.note || d.error || '测试完成');
    }
  }catch(e){
    if(msg){ msg.style.color='var(--red)'; msg.textContent='测试失败: ' + e.message; }
  }
}

async function saveChinaSettings(){
  const msg = document.getElementById('chinaSaveMsg');
  const payload = {
    domain: (document.getElementById('cfgDomain')?.value || '').trim(),
    preferredIPs: (document.getElementById('cfgPreferredIPs')?.value || '').trim(),
    proxyIP: (document.getElementById('cfgProxyIP')?.value || '').trim(),
    nat64: (document.getElementById('cfgNat64')?.value || '').trim(),
    enableFragment: Boolean(document.getElementById('cfgEnableFragment')?.checked),
    includeNoTls: Boolean(document.getElementById('cfgIncludeNoTls')?.checked),
  };
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const d = await res.json();
    if(d.ok){
      msg.style.color = 'var(--green)';
      msg.textContent = '已保存大陆优化配置 (存储于 ' + d.backend + ')，节点与订阅已即时刷新！';
      showToast('配置已保存并刷新节点');
      await loadNodes();
    }else{
      msg.style.color = 'var(--red)';
      msg.textContent = d.error || '保存失败';
    }
  }catch(e){
    msg.style.color = 'var(--red)';
    msg.textContent = '保存异常: ' + e.message;
  }
}

async function copyRawText(text, successMsg){
  try{
    await navigator.clipboard.writeText(text);
    showToast(successMsg);
    return true;
  }catch{
    const ta=document.createElement('textarea');
    ta.value=text;
    ta.style.cssText='position:fixed;left:-9999px;top:0';
    document.body.appendChild(ta);
    ta.focus();ta.select();
    const ok=document.execCommand('copy');
    document.body.removeChild(ta);
    showToast(ok?successMsg:'复制失败，请长按或手动选择文本');
    return ok;
  }
}

function renderSocksNodes(){
  const container = document.getElementById('socksNodeList');
  if(!container) return;
  let filtered = allSocksNodes;
  if(currentRegionFilter !== 'ALL'){
    filtered = filtered.filter(n => n.region === currentRegionFilter || n.region === 'AUTO' || n.region === 'GLOBAL');
  }
  if(!filtered.length){
    container.innerHTML = '<div style="color:var(--muted);padding:16px;text-align:center;">暂无匹配 SOCKS5 节点</div>';
    return;
  }
  container.innerHTML = filtered.map(n => \`
    <div class="node-card">
      <div class="node-info">
        <div class="node-name">
          <span class="tag-badge \${n.mode==='remote'?'tag-best':'tag-proto'}">\${n.mode==='remote'?'远端落地 SOCKS5':'本地桥接 SOCKS5'}</span>
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">地址: \${escapeMarkup(n.address)}:\${n.port} · \${n.hasAuth ? '已启用账密认证' : '免密本地使用'}\${n.landingConfigured ? ' · 已绑定国家落地' : ''}</div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="copyRawText(decodeURIComponent('\${encodeURIComponent(n.tgLink || '')}'),'tg://socks 链接已复制！')">Telegram 导入</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制 socks5://</button>
      </div>
    </div>
  \`).join('');
}

function copyLink(encLink){
  copyRawText(decodeURIComponent(encLink), '节点链接已复制到剪贴板！');
}

function copyAllCurrent(){
  let filtered = allNodes;
  if(currentRegionFilter !== 'ALL') filtered = filtered.filter(n => n.region === currentRegionFilter);
  const links = filtered.map(n => n.link).join('\\n');
  copyRawText(links, '已复制当前筛选的 ' + filtered.length + ' 个节点！');
}

function copyAllSocks(){
  let filtered = allSocksNodes;
  if(currentRegionFilter !== 'ALL') filtered = filtered.filter(n => n.region === currentRegionFilter || n.region === 'AUTO' || n.region === 'GLOBAL');
  const links = filtered.map(n => n.link).join('\\n');
  copyRawText(links, '已复制 ' + filtered.length + ' 个 SOCKS5 节点链接！');
}

function copySocksSub(){
  const subUrl = window.location.origin + document.getElementById('socksSubUrl').value;
  copyRawText(subUrl, 'SOCKS5 订阅地址已复制：' + subUrl);
}

function downloadLocalProxyConfig(){
  const text = document.getElementById('localProxyConfig')?.value || '';
  if(!text || text.startsWith('正在')){ showToast('配置尚未加载完成'); return; }
  const blob = new Blob([text], { type: 'application/json;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'beijihu-singbox-socks5-config.json';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(a.href);
  showToast('已开始下载 config.json');
}

function copyFullSub(){
  const subUrl = window.location.origin + document.getElementById('subUrl').value;
  copyRawText(subUrl, 'VLESS 订阅地址已复制：' + subUrl);
}

async function copyText(elemId){
  const field = document.getElementById(elemId);
  await copyRawText(field.value, '配置已复制！');
}

let warpLinkCache = '';
async function genWarp(){
  const resultDiv = document.getElementById('warpResult');
  const confArea = document.getElementById('warpConf');
  resultDiv.style.display = 'block';
  confArea.value = '正在向 Cloudflare 申请全新 WARP 节点凭证…';
  document.getElementById('warpSingbox').value = '正在申请 WARP 配置…';
  warpLinkCache = '';
  document.getElementById('warpQr').removeAttribute('src');
  document.getElementById('warpQr').style.display = 'none';
  document.getElementById('warpQrNote').innerText = '正在生成配置二维码…';
  try{
    const res = await fetch('${base}/api/warp');
    const data = await res.json();
    if(data.ok){
      const conf = data.wireguardConf || data.conf || '';
      confArea.value = conf || '生成响应中缺少 WireGuard 配置，请重试。';
      document.getElementById('warpSingbox').value = data.singbox || '响应中缺少新版 sing-box 配置。';
      warpLinkCache = data.wireguardLink || data.link || '';
      const qr = document.getElementById('warpQr');
      const note = document.getElementById('warpQrNote');
      if(data.qrSvg){
        qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qrSvg);
        qr.style.display = 'block';
        note.innerText = '二维码编码标准 .conf，不含 WARP reserved 字节；需在目标网络测试握手。';
      }else{
        qr.removeAttribute('src');
        qr.style.display = 'none';
        note.innerText = '二维码生成失败，请复制 .conf 文件导入。';
      }
    }else{
      confArea.value = '生成失败: ' + (data.error || '未知错误');
      document.getElementById('warpSingbox').value = '生成失败，请查看上方错误信息并重试。';
    }
  }catch(e){
    confArea.value = '请求出错: ' + e.message;
    document.getElementById('warpSingbox').value = '请求失败，请检查网络后重试。';
  }
}

function copyWarpConf(){
  if(!warpLinkCache){showToast('请先成功生成 WireGuard 配置');return;}
  copyText('warpConf');
}

function copyWarpLink(){
  if(warpLinkCache){
    copyRawText(warpLinkCache, 'wireguard:// 链接已复制！');
  }else{
    showToast('请先生成节点');
  }
}

async function updatePassword(){
  const pass = document.getElementById('newPass').value;
  const msg = document.getElementById('passMsg');
  if(!pass){ showToast('请输入密码'); return; }
  try{
    const res = await fetch('${base}/api/password', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ password: pass }),
    });
    const d = await res.json();
    if(d.ok){
      msg.style.color = 'var(--green)';
      msg.innerText = '密码修改成功 (存储于 ' + d.backend + ')';
    }else{
      msg.style.color = 'var(--red)';
      msg.innerText = d.error || '修改失败';
    }
  }catch(e){
    msg.style.color = 'var(--red)';
    msg.innerText = '请求失败: ' + e.message;
  }
}

loadNodes();
</script>
</body>
</html>`;
}
