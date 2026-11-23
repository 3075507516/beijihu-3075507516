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
function generateUuid(){document.getElementById('sampleUuid').value=crypto.randomUUID();}
async function copyUuid(){const input=document.getElementById('sampleUuid');try{await navigator.clipboard.writeText(input.value);alert('UUID 已复制');}catch{input.select();document.execCommand('copy');alert('UUID 已复制');}}
function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
generateUuid();
</script>
</body>
</html>`;
}

export function panelPage({ uuid, host, wsPath = '', passwordBackend, base = '' }) {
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
body.theme-light .btn-sm,body.theme-light .card>.theme-toggle{background:#fff;color:#172033;border-color:#b8c5d8}body.theme-light .btn-sm:hover,body.theme-light .card>.theme-toggle:hover{background:#e9eff8;color:#111827}body.theme-light .btn-primary,body.theme-light .btn-primary:hover{background:linear-gradient(135deg,#4f46e5,#6d28d9);color:#fff;border-color:transparent}body.theme-light .err{background:#fff1f2;color:#9f1239;border-color:#fecdd3}.btn-sm:focus-visible,.tab-btn:focus-visible,.pill:focus-visible,.btn:focus-visible{outline:3px solid #a5b4fc;outline-offset:2px}.warp-result-grid{display:grid;grid-template-columns:minmax(0,1fr) 260px;gap:18px;align-items:start}.warp-qr-card{padding:14px;border:1px solid var(--border);border-radius:12px;background:rgba(15,23,42,.48);text-align:center}.warp-qr{display:block;width:min(100%,220px);aspect-ratio:1;margin:8px auto;padding:8px;border-radius:12px;background:#fff;image-rendering:pixelated}.local-proxy-grid{margin:14px 0}.proxy-explainer{font-size:13px;line-height:1.65;margin-bottom:14px}body.theme-light .warp-qr-card{background:#f5f7fb;border-color:#dbe3ef}@media(max-width:760px){.warp-result-grid{grid-template-columns:1fr}.warp-qr-card{max-width:320px;margin:0 auto;width:100%}}@media(max-width:640px){body{padding:14px}.card{padding:16px}.brand h1{font-size:17px}.node-card{align-items:flex-start;flex-direction:column}.node-actions{width:100%}.node-actions button{flex:1}.header-actions{gap:6px}}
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
        <div class="meta-label">VLESS 订阅地址</div>
        <div class="meta-value" style="display:flex;gap:8px;align-items:center;">
          <input type="text" id="subUrl" readonly value="${base}/sub/${uuid}?type=all" style="flex:1;background:transparent;border:none;color:var(--text);font-size:12px;">
          <button class="btn-sm btn-primary" onclick="copyFullSub()">复制订阅</button>
        </div>
      </div>
    </div>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes',this)">🌐 VLESS 节点</button>
    <button class="tab-btn" onclick="switchTab('wireguard',this)">🛡️ WARP 账户</button>
    <button class="tab-btn" onclick="switchTab('clients',this)">📑 客户端配置 (sing-box / Clash)</button>
    <button class="tab-btn" onclick="switchTab('localproxies',this)">🔌 HTTP / SOCKS 本机代理</button>
    <button class="tab-btn" onclick="switchTab('guide',this)">📖 协议说明与抗探测</button>
    <button class="tab-btn" onclick="switchTab('settings',this)">⚙️ 设置</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>VLESS over WebSocket 节点</span>
        <div style="display:flex;gap:8px;">
          <button class="btn-sm btn-primary" onclick="loadNodes()">🔄 重新生成</button>
          <button class="btn-sm" onclick="testAllLatency()">⚡ 从本机测试隧道</button>
          <button class="btn-sm" onclick="copyAllCurrent()">📋 复制当前协议节点</button>
        </div>
      </div>
      <div class="filter-bar">
        <span style="font-size:12px;color:var(--muted);">当前 Worker 实现协议：VLESS over WebSocket</span>
        <span class="pill active" onclick="filterProto('vless',this)">[VLESS]</span>
      </div>
      <div id="nodeList" class="node-list">加载中…</div><p class="help-note">测试会从当前浏览器实际建立 VLESS 隧道并请求 example.com，因此可反映当前网络到此 Worker 的链路；仍需用目标客户端和当地运营商复测。</p><p class="help-note">注意：探测使用浏览器所在网络，经当前部署域名建立真实 VLESS 隧道并请求 example.com；这比服务器侧 TCP 探测更能反映你当前运营商的访问情况。大陆网络表现仍需在实际使用地点测试。</p>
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

  <!-- TAB 4: LOCAL HTTP/SOCKS -->
  <div id="tab-localproxies" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title"><span>🔌 HTTP / SOCKS5 本机代理</span><button class="btn-sm btn-primary" onclick="copyText('localProxyConfig')">复制 sing-box 配置</button></div>
      <p class="help-note proxy-explainer">此配置在你自己的设备上由 sing-box 启动本机 HTTP 与 SOCKS5 监听，并通过本项目的 VLESS 节点出站。监听地址仅绑定 127.0.0.1，不会公开到互联网，也不是额外的远端节点。</p>
      <div class="meta-grid local-proxy-grid">
        <div class="meta-item"><div class="meta-label">HTTP 代理</div><div class="meta-value">http://127.0.0.1:2080</div></div>
        <div class="meta-item"><div class="meta-label">SOCKS5 代理</div><div class="meta-value">127.0.0.1:1080</div></div>
      </div>
      <textarea id="localProxyConfig" rows="18" readonly>正在读取配置…</textarea>
      <p class="help-note">先安装兼容版本的 sing-box，将以上完整 JSON 保存为 config.json 并启动 sing-box。若需让局域网其他设备访问，请自行配置防火墙和认证，不要直接暴露无密码代理。</p>
    </div>
  </div>

  <!-- TAB 5: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">📖 协议能力与网络说明</div>
      <div style="font-size:13px;line-height:1.8;color:var(--text);">
        <p><strong>当前实际实现：</strong>本 Worker 的代理核心仅处理 VLESS over WebSocket。节点地址默认使用你部署的域名；不会再将无关的公共 Anycast IP 或第三方域名伪装成可用节点。</p>
        <p><strong>大陆网络：</strong>Workers/Pages 默认域名和全球边缘线路不保证在所有大陆运营商网络可达。优先绑定你控制的自定义域名；域名接入/备案及中国大陆加速需符合当地规定。必须从实际使用的电信、联通、移动网络分别导入配置并测试。将域名换成任意 Cloudflare IP 不会自动解决阻断。</p>
        <p><strong>候选地址：</strong><code>PREFERRED_IPS</code> 只应填写你自己测得可达、且 TLS SNI/Host 仍能路由到此 Worker 的地址。控制台中的本机隧道测试测当前部署域名，不会证明列表里的每个候选 IP 都可用。</p>
        <p><strong>HTTP / SOCKS：</strong>本面板可生成 sing-box 本机 HTTP 和 SOCKS5 监听配置，由本机 sing-box 转发到 VLESS；Cloudflare Worker 不会因此变成可远程直连的 HTTP/SOCKS 服务器。</p>
        <p><strong>WireGuard：</strong>本面板申请的是独立 Cloudflare WARP WireGuard 配置，不是本 Worker 的入站 WireGuard 服务。WARP 走 UDP，实际网络可能屏蔽 UDP 或相关端口，请用客户端导入并检查握手。</p>
        <p><strong>未实现协议：</strong>本 Worker 不提供独立 VMess、Trojan、Shadowsocks、TUIC 或 Hysteria2 服务；不会生成这些协议的伪节点。</p>
        <p><strong>隐藏管理入口：</strong>可通过 <code>ADMIN_PATH</code> 配置入口路径；它是降低无意暴露的措施，不替代强密码与访问控制。</p>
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
const TEST_WS_PATH=${JSON.stringify(wsPath || '/?ed=2560')};
let allNodes = [];
function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
function generatePanelUuid(){document.getElementById('newUuid').value=crypto.randomUUID();}
async function copyPanelUuid(){const input=document.getElementById('newUuid');try{await navigator.clipboard.writeText(input.value);alert('UUID 已复制');}catch{input.select();document.execCommand('copy');alert('UUID 已复制');}}
generatePanelUuid();
let currentProto = 'all';

function switchTab(name,button){
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');
  button.classList.add('active');
  const target = document.getElementById('tab-' + name);
  if(target) target.style.display = 'block';
}

function filterProto(proto,button){
  currentProto = proto;
  document.querySelectorAll('.filter-bar .pill').forEach(p => {
    p.classList.remove('active');
  });
  button.classList.add('active');
  renderNodes();
}


async function loadNodes(){
  const container = document.getElementById('nodeList');
  container.innerHTML = '正在拉取最新高可用节点列表…';
  try{
    const res = await fetch('${base}/api/nodes');
    const data = await res.json();
    allNodes = data.items || [];
    if(data.singbox) document.getElementById('singboxJson').value = data.singbox;
    if(data.clash) document.getElementById('clashYaml').value = data.clash;
    if(data.localProxyConfig) document.getElementById('localProxyConfig').value = data.localProxyConfig;
    renderNodes();
  }catch(e){
    container.innerHTML = '<div style="color:var(--red);">节点拉取失败: ' + e.message + '</div>';
  }
}

function escapeMarkup(value){return String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('\"','&quot;').replaceAll("'",'&#39;');}

function renderNodes(){
  const container = document.getElementById('nodeList');
  let filtered = allNodes;
  if(currentProto !== 'all'){
    filtered = filtered.filter(n => n.type === currentProto);
  }

  if(filtered.length === 0){
    container.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;">暂无匹配节点</div>';
    return;
  }

  container.innerHTML = filtered.map((n, i) => \`
    <div class="node-card">
      <div class="node-info">
        <div class="node-name">
          <span class="status-dot dot-idle" id="dot-\${i}"></span>
          <span class="tag-badge tag-proto">\${escapeMarkup(n.type.toUpperCase())}</span>
          \${n.isBest ? '<span class="tag-badge tag-best">⭐ 最佳推荐</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">地址: \${escapeMarkup(n.address)}:\${n.port} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="testTunnel(\${i})">本机测试</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制节点</button>
      </div>
    </div>
  \`).join('');
}

async function testTunnel(idx){
  const dot=document.getElementById('dot-'+idx),lat=document.getElementById('lat-'+idx);
  if(lat)lat.innerText='正在从本机建立隧道…';
  const wsUrl=new URL(TEST_WS_PATH,location.href);
  wsUrl.protocol=location.protocol==='https:'?'wss:':'ws:';
  const ws=new WebSocket(wsUrl);ws.binaryType='arraybuffer';
  const timer=setTimeout(()=>{ws.close();if(lat){lat.innerText='超时/当前网络不可达';lat.style.color='var(--red)';}if(dot)dot.className='status-dot dot-err';},10000);
  ws.onopen=()=>{
    const id=TEST_UUID.replaceAll('-','').match(/../g).map(x=>parseInt(x,16));
    const target=new TextEncoder().encode('example.com');
    const req=new TextEncoder().encode('GET / HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\n\\r\\n');
    const packet=new Uint8Array(1+16+1+1+2+1+1+target.length+req.length);let i=0;
    packet[i++]=0;packet.set(id,i);i+=16;packet[i++]=0;packet[i++]=1;packet[i++]=0;packet[i++]=80;packet[i++]=2;packet[i++]=target.length;packet.set(target,i);i+=target.length;packet.set(req,i);ws.send(packet);
  };
  ws.onmessage=(event)=>{clearTimeout(timer);const text=new TextDecoder().decode(new Uint8Array(event.data).slice(2));const ok=text.includes('HTTP/1.0 ')||text.includes('HTTP/1.1 ');if(dot)dot.className='status-dot '+(ok?'dot-ok':'dot-err');if(lat){lat.innerText=ok?'隧道与目标站响应正常':'隧道未返回有效响应';lat.style.color=ok?'var(--green)':'var(--red)';}ws.close();};
  ws.onerror=()=>{clearTimeout(timer);if(dot)dot.className='status-dot dot-err';if(lat){lat.innerText='WebSocket 建连失败';lat.style.color='var(--red)';}};
}
function testAllLatency(){document.querySelectorAll('.node-card').forEach((_,i)=>testTunnel(i));}

function copyLink(encLink){
  navigator.clipboard.writeText(decodeURIComponent(encLink)).then(() => alert('节点链接已复制到剪贴板！'));
}

function copyAllCurrent(){
  let filtered = allNodes;
  if(currentProto !== 'all') filtered = filtered.filter(n => n.type === currentProto);
  const links = filtered.map(n => n.link).join('\\n');
  navigator.clipboard.writeText(links).then(() => alert('已复制当前筛选的 ' + filtered.length + ' 个节点！'));
}

function copyFullSub(){
  const subUrl = window.location.origin + document.getElementById('subUrl').value;
  navigator.clipboard.writeText(subUrl).then(() => alert('VLESS 订阅地址已复制：' + subUrl));
}

async function copyText(elemId){
  const field = document.getElementById(elemId);
  const text = field.value;
  try{
    await navigator.clipboard.writeText(text);
  }catch{
    field.focus();field.select();
    if(!document.execCommand('copy')){alert('复制失败，请长按或手动选择文本');return;}
  }
  alert('配置已复制！');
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
  if(!warpLinkCache){alert('请先成功生成 WireGuard 配置');return;}
  copyText('warpConf');
}

function copyWarpLink(){
  if(warpLinkCache){
    navigator.clipboard.writeText(warpLinkCache).then(() => alert('wireguard:// 链接已复制！'));
  }else{
    alert('请先生成节点');
  }
}

async function updatePassword(){
  const pass = document.getElementById('newPass').value;
  const msg = document.getElementById('passMsg');
  if(!pass){ alert('请输入密码'); return; }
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
