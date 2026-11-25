// HTML templates for login & admin panel.
// Accessible glass UI with local theme preference and inline branding.
import { FOX_AVATAR } from './avatar.js';
import { sha224Hex, evpBytesToKey } from './vless-core.js';
import { BUILTIN_PROXYIPS, POPULAR_REGIONS } from './regions.js';
import { DEFAULT_PREFERRED, buildXrayVisionTemplate } from './nodes.js';
import { WARP_ENDPOINTS } from './warp.js';

const escapeHtml = (value) => String(value).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('\"', '&quot;').replaceAll("'", '&#39;');
const bytesToHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');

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

export function panelPage({ uuid, trojanPassword = '', ssPassword = '', host, reqHost = '', wsPath = '', passwordBackend, base = '', subPrefix = '', runtimeSettings = {}, storageHealth = {}, antiDetection = {}, platform = 'cloudflare', udpRelaySupported = false }) {
  const effectiveHost = String(host || reqHost || '');
  const isDefaultWorkersDomain = /\.(?:workers\.dev|pages\.dev)$/i.test(effectiveHost);
  const isLocalHost = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)$/i.test(effectiveHost);
  const domainAdvice = isDefaultWorkersDomain
    ? '⚠️ 当前使用默认 *.workers.dev / *.pages.dev 域名，在中国大陆几乎全网被 DNS 污染与 SNI 阻断！如需大陆可用，请务必绑定自定义域名并配合优选 IP。'
    : isLocalHost
      ? 'ℹ️ 当前为本地调试域名。正式上线到大陆网络使用前，请绑定自定义域名并配置优选入口。'
      : '✅ 已绑定自定义域名 (' + effectiveHost + ')，避免了 *.workers.dev 黑名单 SNI；搭配下方优选入口可进一步提升大陆连通性与速度。';
  const defaultPreferredText = DEFAULT_PREFERRED.map((p) => `${p.addr}:${p.port}#${p.note}`).join('\n');
  const kvHealth = storageHealth?.kv || { bound: false, ok: false, state: 'unbound', kind: 'KV 存储', label: '未绑定（使用环境变量/内存）' };
  const dbHealth = storageHealth?.db || { bound: false, ok: false, state: 'unbound', kind: 'D1 数据库', label: '未绑定（可选）' };
  const healthDotClass = (h) => (h?.state === 'connected' ? 'dot-ok' : h?.state === 'error' ? 'dot-err' : 'dot-idle');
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
        <h1>北极狐 · VLESS / Trojan / Shadowsocks 节点中心</h1>
        <p>VLESS · Trojan · Shadowsocks (WS + TLS 1.3) · 多平台部署</p>
      </div>
    </div>
    <div class="header-actions">
      <button class="btn-sm theme-toggle" type="button" onclick="toggleTheme()" aria-label="切换日间或夜间模式">☼ / ☾</button>
      <a class="btn-sm" href="${base}/logout">退出登录</a>
    </div>
  </header>

  <div class="card">
    <div class="card-title">
      <span>🔑 当前环境信息 (${escapeHtml(String(platform).toUpperCase())})</span>
      <div class="sub-controls">
        <span style="font-size:12px;color:var(--muted);">存储后端: ${escapeHtml(passwordBackend)}</span>
        <button class="btn-sm" type="button" onclick="refreshStorageHealth()">🔄 刷新存储状态</button>
      </div>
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
        <div class="meta-label">KV / 数据库真实连接状态</div>
        <div class="meta-value" style="font-family:inherit;display:flex;flex-direction:column;gap:6px;">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="status-dot ${healthDotClass(kvHealth)}" id="kvStatusDot" style="margin-right:2px;"></span>
            <span style="font-weight:600;font-size:12px;">KV：</span>
            <span id="kvStatusText" style="font-size:12px;color:${kvHealth.state === 'connected' ? 'var(--green)' : kvHealth.state === 'error' ? 'var(--red)' : 'var(--muted)'};">${escapeHtml(kvHealth.label)}</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="status-dot ${healthDotClass(dbHealth)}" id="dbStatusDot" style="margin-right:2px;"></span>
            <span style="font-weight:600;font-size:12px;">数据库：</span>
            <span id="dbStatusText" style="font-size:12px;color:${dbHealth.state === 'connected' ? 'var(--green)' : dbHealth.state === 'error' ? 'var(--red)' : 'var(--muted)'};">${escapeHtml(dbHealth.label)}</span>
          </div>
        </div>
      </div>
      <div class="meta-item">
        <div class="meta-label">多协议 / 多 CDN 订阅地址 (VLESS / Trojan / SS)</div>
        <div class="meta-value" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <select id="subTypeSelect" class="btn-sm" onchange="updateSubUrl()" aria-label="订阅协议类型">
            <option value="all" selected>综合 (VLESS + Trojan + SS)</option>
            <option value="vless">仅 VLESS</option>
            <option value="trojan">仅 Trojan</option>
            <option value="ss">仅 Shadowsocks</option>
          </select>
          <select id="subCdnSelect" class="btn-sm" onchange="onSubCdnChange()" aria-label="订阅 CDN 平台">
            <option value="" ${!runtimeSettings.cdnMode || runtimeSettings.cdnMode === 'cloudflare' ? 'selected' : ''}>默认 CDN 策略</option>
            <option value="cloudflare">Cloudflare</option>
            <option value="tencent" ${runtimeSettings.cdnMode === 'tencent' ? 'selected' : ''}>腾讯云 CDN/EdgeOne</option>
            <option value="aliyun" ${runtimeSettings.cdnMode === 'aliyun' ? 'selected' : ''}>阿里云 CDN/ESA</option>
            <option value="all" ${runtimeSettings.cdnMode === 'all' ? 'selected' : ''}>全 CDN 融合</option>
          </select>
          <input type="text" id="subUrl" readonly value="${subPrefix}/sub/${uuid}?type=all&count=12" style="flex:1;min-width:160px;background:transparent;border:none;color:var(--text);font-size:12px;">
          <button class="btn-sm btn-primary" onclick="copyFullSub()">复制订阅</button>
        </div>
      </div>
    </div>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes',this)">🌐 全部节点 (<span id="nodeCountBadge">36</span>)</button>
    <button class="tab-btn" onclick="switchTab('ss',this)">🔐 Shadowsocks (<span id="ssCountBadge">12</span>)</button>
    <button class="tab-btn" onclick="switchTab('china',this)">🇨🇳 大陆优选与 PROXYIP</button>
    <button class="tab-btn" onclick="switchTab('landing',this)">🌍 国家落地 IP 切换</button>
    <button class="tab-btn" onclick="switchTab('wireguard',this)">🛡️ WireGuard / WARP 隧道</button>
    <button class="tab-btn" onclick="switchTab('clients',this)">📑 客户端配置 (sing-box / Clash)</button>
    <button class="tab-btn" onclick="switchTab('guide',this)">📖 部署与使用指南</button>
    <button class="tab-btn" onclick="switchTab('settings',this)">⚙️ 设置</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>VLESS / Trojan / Shadowsocks over WebSocket + TLS 多区域节点</span>
        <div class="sub-controls">
          <select id="nodeCountSelect" class="btn-sm" onchange="onSubConfigChange()" aria-label="订阅节点数量">
            <option value="10">每协议 10 节点（10 个优选 IP）</option>
            <option value="12" selected>每协议 12 节点（10 优选 IP + 12 国）</option>
            <option value="24">每协议 24 节点</option>
            <option value="36">每协议 36 节点</option>
            <option value="50">每协议 50 节点</option>
          </select>
          <button class="btn-sm btn-primary" onclick="loadNodes()">🔄 重新生成</button>
          <button class="btn-sm" onclick="testAllLatency()">⚡ 从本机测试隧道</button>
          <button class="btn-sm" onclick="copyAllCurrent()">📋 复制当前节点</button>
        </div>
      </div>
      <div id="protoFilterBar" class="filter-bar" style="margin-bottom:8px;">
        <span style="font-size:12px;color:var(--muted);">按协议筛选：</span>
        <span class="pill active" onclick="filterProto('ALL',this)">全部协议</span>
        <span class="pill" onclick="filterProto('vless',this)">VLESS (WS+TLS)</span>
        <span class="pill" onclick="filterProto('trojan',this)">Trojan (WS+TLS)</span>
        <span class="pill" onclick="filterProto('ss',this)">Shadowsocks (WS+TLS)</span>
      </div>
      <div id="cdnFilterBar" class="filter-bar" style="margin-bottom:8px;">
        <span style="font-size:12px;color:var(--muted);">按 CDN 平台筛选：</span>
        <span class="pill active" onclick="filterCdn('ALL',this)">全部 CDN</span>
        <span class="pill" onclick="filterCdn('cloudflare',this)">☁️ Cloudflare</span>
        <span class="pill" onclick="filterCdn('tencent',this)">🟦 腾讯云 CDN</span>
        <span class="pill" onclick="filterCdn('aliyun',this)">🟧 阿里云 CDN</span>
      </div>
      <div id="regionFilterBar" class="filter-bar">
        <span style="font-size:12px;color:var(--muted);">按国家/地区筛选：</span>
        <span class="pill active" onclick="filterRegion('ALL',this)">全部</span>
      </div>
      <div id="nodeList" class="node-list">加载中…</div>
      <p class="help-note">默认已为 VLESS / Trojan / Shadowsocks 内置 <strong>10 个 Cloudflare 优选 IP</strong> 并自动分配 12 个热门国家标签，也可在「🇨🇳 大陆优选与 PROXYIP」切换生成 <strong>腾讯云 CDN / EdgeOne</strong> 与 <strong>阿里云 CDN / ESA</strong> 节点（自动兼容国内 CDN WAF）。如需切换单个国家的真实出站 IP，请前往「🌍 国家落地 IP 切换」绑定该国出口。</p>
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
        <div class="card-title" style="margin-bottom:8px;">
          <span style="font-size:13px;">中国大陆优选接入入口 (PREFERRED_IPS，留空自动使用 10 个内置 Cloudflare 优选 IP)</span>
          <div class="sub-controls">
            <button class="btn-sm" type="button" onclick="fillDefaultPreferred()">✨ 填入 10 个默认优选 IP</button>
            <button class="btn-sm" type="button" onclick="setDirectPreferred()">🔗 设为直连原域名 (direct)</button>
          </div>
        </div>
        <textarea id="cfgPreferredIPs" rows="5" placeholder="留空默认自动生成 10 个 CF 优选 IP；若为 Docker/VPS 不套 Cloudflare CDN 请点击右上角「设为直连原域名」">${escapeHtml(runtimeSettings.preferredIPs || '')}</textarea>
        <div class="help-note">连接地址决定客户端第一步连到哪个 CDN 入口 IP；TLS SNI 与 HTTP Host 自动保持为你上面绑定的域名。</div>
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

    <div class="card">
      <div class="card-title">
        <span>☁️ 多 CDN 真连接代理生成（Cloudflare / 腾讯云 CDN·EdgeOne / 阿里云 CDN·ESA）</span>
        <button class="btn-sm btn-primary" onclick="saveChinaSettings()">💾 保存 CDN 配置并生成节点</button>
      </div>
      <p class="help-note" style="margin-top:0;margin-bottom:12px;">支持 VLESS / Trojan / Shadowsocks 直接生成经由 <strong>腾讯云 CDN / EdgeOne</strong> 与 <strong>阿里云 CDN / DCDN / ESA</strong> 加速的有效真连接节点。程序会自动将腾讯云与阿里云节点的 <code>Host/SNI</code> 指向下方域名，并自动移除会触发国内 CDN WAF 拦截的 <code>?ed=2560</code>（<code>Sec-WebSocket-Protocol</code> 大头），让三协议稳定握手通过。</p>
      <div class="meta-item" style="margin-bottom:12px;">
        <div class="meta-label">默认节点生成 CDN 模式 (CDN_MODE)</div>
        <select id="cfgCdnMode" class="btn-sm" style="width:100%;max-width:360px;">
          <option value="cloudflare" ${!runtimeSettings.cdnMode || runtimeSettings.cdnMode === 'cloudflare' ? 'selected' : ''}>仅 Cloudflare CDN（默认 10 优选 IP）</option>
          <option value="tencent" ${runtimeSettings.cdnMode === 'tencent' ? 'selected' : ''}>腾讯云 CDN / EdgeOne 专用节点</option>
          <option value="aliyun" ${runtimeSettings.cdnMode === 'aliyun' ? 'selected' : ''}>阿里云 CDN / DCDN / ESA 专用节点</option>
          <option value="all" ${runtimeSettings.cdnMode === 'all' ? 'selected' : ''}>全平台 CDN 融合生成（CF + 腾讯云 + 阿里云）</option>
        </select>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item" style="border-color:rgba(59,130,246,0.4);">
          <div class="meta-label">🟦 腾讯云 CDN / EdgeOne 加速域名 (TENCENT_CDN_DOMAIN)</div>
          <input class="region-input" id="cfgTencentDomain" type="text" placeholder="例如 tx.yourdomain.com（回源到本服务域名）" value="${escapeHtml(runtimeSettings.tencentDomain || '')}">
          <div class="meta-label" style="margin-top:6px;">可选腾讯云优选接入 IP / CNAME（留空则直连上方腾讯云加速域名:443）</div>
          <textarea id="cfgTencentPreferredIPs" rows="3" placeholder="格式：IP:443#腾讯云优选01（逗号或换行分隔，留空自动直连域名）">${escapeHtml(runtimeSettings.tencentPreferredIPs || '')}</textarea>
        </div>
        <div class="meta-item" style="border-color:rgba(249,115,22,0.4);">
          <div class="meta-label">🟧 阿里云 CDN / ESA / DCDN 加速域名 (ALIYUN_CDN_DOMAIN)</div>
          <input class="region-input" id="cfgAliyunDomain" type="text" placeholder="例如 ali.yourdomain.com（回源到本服务域名）" value="${escapeHtml(runtimeSettings.aliyunDomain || '')}">
          <div class="meta-label" style="margin-top:6px;">可选阿里云优选接入 IP / CNAME（留空则直连上方阿里云加速域名:443）</div>
          <textarea id="cfgAliyunPreferredIPs" rows="3" placeholder="格式：IP:443#阿里云优选01（逗号或换行分隔，留空自动直连域名）">${escapeHtml(runtimeSettings.aliyunPreferredIPs || '')}</textarea>
        </div>
      </div>
      <div class="help-note">💡 <strong>腾讯云 / 阿里云 CDN 控制台真连接配置要点：</strong>① 控制台开启 <strong>HTTPS (TLS 1.2/1.3)</strong> 与 <strong>WebSocket</strong> 转发；② 回源 Host 保持为你的源站域名（如 Worker/Docker 域名）；③ 若开启了 URL 参数过滤/缓存去参，请设置为「保留全部 Query/Path」，确保 <code>/region=JP</code> 正常透传。</div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>🛡️ 10 个内置可选 PROXYIP 池（一键测速并解决 Cloudflare CDN 穿透）</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="selectAllBuiltinProxyIPs(true)">全选</button>
          <button class="btn-sm" type="button" onclick="batchTestBuiltinProxyIPs()">⚡ 一键批量实测</button>
          <button class="btn-sm btn-primary" type="button" onclick="applySelectedProxyIPs()">✅ 应用选中到 PROXYIP</button>
        </div>
      </div>
      <p class="help-note" style="margin-top:0;margin-bottom:10px;">勾选下方任意内置 PROXYIP 后点击「应用选中到 PROXYIP」再保存即可；建议先点击「一键批量实测」挑绿色延迟最低的 2–3 个使用。</p>
      <div id="builtinProxyIpGrid" class="region-grid"></div>
    </div>

    <div class="card">
      <div class="card-title"><span>📘 详细易懂教程：如何获取自己的 PROXYIP？</span></div>
      <div style="font-size:13px;line-height:1.8;color:var(--text);">
        <p><strong>1. 什么是 PROXYIP？和「优选 IP」有什么区别？</strong><br>
        • <strong>优选 IP（PREFERRED_IPS）</strong>：决定「你的手机/电脑 → Cloudflare 边缘」这段路更快、不被墙，决定客户端连接地址。<br>
        • <strong>PROXYIP</strong>：决定「Cloudflare Workers → 目标网站（尤其是套了 Cloudflare CDN 的网站如 ChatGPT、1.1.1.1、部分测速站）」这后半段路怎么绕开 CF 内网限制。没有 PROXYIP，访问 CF CDN 站点就会直接返回 0 字节（表现为“有延迟无真连接”）。</p>
        <p style="margin-top:8px;"><strong>2. 四种最简单获取 PROXYIP 的途径（由简到难）：</strong><br>
        ① <strong>直接使用上方 10 个内置 PROXYIP（零门槛推荐）</strong>：已经覆盖通用、美/新/日/港/韩与阿里云/甲骨文/DO 线路，实测绿色即可直接用。<br>
        ② <strong>网络空间测绘搜索（FOFA / Hunter / Quake）</strong>：搜索开放了 443/80 端口的 Cloudflare 反代节点，例如 FOFA 搜索语句：<br>
        <code>server=="cloudflare" &amp;&amp; port=="443" &amp;&amp; header="Forbidden" &amp;&amp; country!="CN"</code> 或 <code>body="Direct IP access not allowed" &amp;&amp; port=="443" &amp;&amp; country!="CN"</code>。把搜到的 <code>IP:端口</code> 填进上方输入框点「实测」，显示 ✅ 即为有效 PROXYIP。<br>
        ③ <strong>用开源测速工具批量筛选</strong>：在电脑或海外机器运行 CloudflareST / CheckProxyIP 等工具，对 AWS / Oracle / DigitalOcean / Hetzner IP 段做批量 <code>cp.cloudflare.com</code> 连通性筛选。<br>
        ④ <strong>1 分钟自建独享永不失效 PROXYIP（最稳）</strong>：如果你有一台便宜的海外小鸡 VPS，在 VPS 上装好 Nginx（启用 stream 模块）做 443/80 SNI 透明转发，把这台 VPS 的 IP 填入 <code>PROXYIP</code>，全网只有你一个人用，永远不会被 CF 封锁或限速。</p>
        <p style="margin-top:8px;"><strong>3. 临时懒人保底方案：</strong>如果一时没有好用的 PROXYIP，直接在上面「NAT64」填 <code>true</code> 并保存，可自动通过 IPv6 NAT64 网关穿透大部分仅支持 IPv4 的目标。</p>
      </div>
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
      <div class="meta-item" style="margin-bottom:14px;">
        <div class="meta-label" style="color:var(--accent);">🔄 VLESS / Trojan / SS 节点如何更换国家落地 IP？（详细操作说明）</div>
        <div style="font-size:12.5px;line-height:1.7;">
          <strong>方法 A · 客户端直接切换国家节点：</strong>订阅默认生成 12 个国家/地区节点（路径分别带有 <code>?region=US</code>、<code>region=JP</code>、<code>region=EG</code> 等），在客户端直接点选对应国家名字的节点即可按国家标签路由。<br>
          <strong>方法 B · 真正把出口 IP 换成指定国家的纯净住宅 IP（推荐）：</strong>在下方对应国家卡片（如 🇺🇸美国、🇯🇵日本、🇸🇬新加坡、🇭🇰香港、🇬🇧英国、🇪🇬埃及）填入你准备好的该国出口：<br>
          • <code>socks5://用户名:密码@IP:端口</code>（推荐住宅/ISP SOCKS5，解锁流媒体与防风控最佳）<br>
          • <code>http://用户名:密码@IP:端口</code> 或 <code>IP:端口</code>（该国可用 ProxyIP）或 <code>nat64:IPv6前缀</code><br>
          填入后点击右上角 <strong>「💾 保存落地配置」</strong>（建议平台绑定 <code>KV</code> 以永久保存），再点卡片上的 <strong>「检测出口 IP」</strong> 验证归属地与 ASN。如需强制只走该国不回退，请设置环境变量 <code>LANDING_FIRST=true</code> 与 <code>STRICT_REGION=true</code>。<br>
          <strong>方法 C · 单条节点路径临时覆盖（免改后台）：</strong>在客户端编辑任意节点的 WebSocket <code>path</code>，改为 <code>/?ed=2560&amp;region=JP&amp;strict=1</code>（切换预设国家），或直接写 <code>/?ed=2560&amp;socks5=user:pass@1.2.3.4:1080</code> / <code>/?ed=2560&amp;proxyip=1.2.3.4:443</code> 即可单节点独立出站！
        </div>
      </div>
      <div id="regionGrid" class="region-grid">加载地区配置中…</div>
      <div id="regionSaveMsg" class="help-note" style="margin-top:12px;"></div>
    </div>
  </div>

  <!-- TAB 2: WIREGUARD / WARP -->
  <div id="tab-wireguard" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🛡️ Cloudflare WARP WireGuard 注册与多国落地隧道</span>
        <span style="font-size:12px;color:var(--muted);">先选模式/避开国家 → 下方配置文件框一键注册生成</span>
      </div>

      <div class="meta-grid" style="margin-bottom:14px;">
        <div class="meta-item" style="border-color:rgba(16,185,129,0.4);">
          <label style="display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600;color:var(--text);cursor:pointer;margin-bottom:6px;">
            <input type="checkbox" id="cfgWgWssTunnel" ${runtimeSettings.wgWssTunnel !== false ? 'checked' : ''} onchange="onWarpOptionChange()" style="width:auto;">
            <span>全部 WireGuard 流量走 HTTPS/TLS 1.3 + WebSocket (TCP 443) 隧道</span>
          </label>
          <div style="font-size:12px;color:var(--muted);line-height:1.6;">开启后，导出的 <code>sing-box</code> 会把 WireGuard 套入标准 <code>VLESS + WS + TLS 1.3 (TCP 443 / alpn: http/1.1)</code> 隧道中，伪装为普通网页 HTTPS 访问，彻底解决原生 WireGuard UDP 端口被封锁的问题。</div>
          <div style="margin-top:8px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="font-size:12px;color:var(--muted);">对端接入地址 (Endpoint)：</span>
            <select id="warpEndpointSelect" class="btn-sm" onchange="onWarpOptionChange()" aria-label="选择 WARP Endpoint">
              ${WARP_ENDPOINTS.map((ep, idx) => `<option value="${escapeHtml(ep)}">${escapeHtml(ep)}${idx === 0 ? ' (默认域名)' : ' (优选 Anycast IP · 免 DNS)'}</option>`).join('')}
            </select>
          </div>
        </div>
        <div id="warpRegionSection" class="meta-item" style="border-color:rgba(99,102,241,0.45);">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;flex-wrap:wrap;">
            <span style="font-size:13px;font-weight:600;">🌍 WARP 节点落地国家/地区选择</span>
            <select id="warpRegionSelect" class="btn-sm" onchange="selectWarpRegion(this.value)" aria-label="选择 WARP 落地国家">
              <option value="">🌐 WARP 默认智能调度 (Cloudflare)</option>
              ${POPULAR_REGIONS.map((r) => `<option value="${r.code}" ${runtimeSettings.warpRegion === r.code ? 'selected' : ''}>${r.flag} ${escapeHtml(r.name)} (${r.code})</option>`).join('')}
            </select>
          </div>
          <label style="display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--text);cursor:pointer;margin-bottom:8px;">
            <input type="checkbox" id="warpStrictRegion" onchange="onWarpOptionChange()" style="width:auto;">
            <span>严格锁区：仅走所选国家落地出口，不通时不回退到其它地区（防止 IP 漂移）</span>
          </label>
          <div id="warpRegionStatus" class="help-note" style="margin-top:0;font-size:12px;"></div>
        </div>
      </div>

      <div id="warpAvoidSection" class="meta-item" style="margin-bottom:14px;border-color:rgba(245,158,11,0.45);">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <span style="font-size:13px;font-weight:600;">🚫 WARP 默认智能调度 · 避开指定国家落地 IP</span>
          <div class="sub-controls">
            <button class="btn-sm" type="button" onclick="clearAvoidRegions()">清空避开列表</button>
            <button class="btn-sm btn-primary" type="button" onclick="saveAvoidRegions()">💾 保存避开国家</button>
          </div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
          <input class="region-input" style="margin:0;flex:1;min-width:200px;" id="warpAvoidRegionsInput" type="text" placeholder="输入需避开的两位国家代码，逗号分隔，例如：CN,HK,RU" value="${escapeHtml((runtimeSettings.warpAvoidRegions || []).join(','))}">
        </div>
        <div id="warpAvoidPills" class="filter-bar" style="margin-bottom:8px;"></div>
        <div id="warpAvoidSaveMsg" class="help-note" style="margin-top:0;margin-bottom:6px;"></div>
        <div class="help-note" style="margin-top:0;line-height:1.65;">
          <strong>生效原理：</strong>在「🌐 WARP 默认智能调度」模式下，保存避开国家（如 <code>CN,HK</code>）后，生成的 <code>sing-box</code> 隧道路径会自动附带 <code>/avoid=CN,HK</code> 参数（自动过滤归属被避开国家的 PROXYIP，并优先通过未避开的已配置国家落地出站）。<br>
          <strong>是否需要绑定 KV 和数据库？</strong><strong>不强制需要</strong>：未绑定 KV/D1 时可保存在当前浏览器本地与运行期内存（或环境变量 <code>WARP_AVOID_REGIONS</code>）；但<strong>如需永久保存、避免重启/重新部署丢失，并在多台设备间同步「历史记录」与「避开国家配置」，则必须绑定 Cloudflare <code>KV</code> 或 <code>D1 数据库 (DB)</code></strong>（Docker 部署挂载 <code>/data</code> 卷即可）。
        </div>
      </div>

      <div id="warpRegionPills" class="filter-bar" style="margin-bottom:12px;"></div>

      <div class="meta-item" style="margin-bottom:14px;">
        <div class="meta-label" style="color:var(--accent);">📘 使用说明：如何让注册的 WireGuard / WARP 节点使用多国落地 IP？</div>
        <div style="font-size:12.5px;line-height:1.75;color:var(--text);">
          <strong>1. 原生 WARP 调度（默认）：</strong>点击 WireGuard 标准配置文件框下方的 <strong>「⚡ 注册 / 生成 WARP 节点」</strong>，即可免费申请独立 WARP 凭证（含标准 <code>.conf</code>、<code>.zip</code>、二维码及新版 <code>sing-box</code> 1.12/1.13/1.14+ JSON），并自动存入下方历史记录。<br>
          <strong>2. 像 VLESS 一样切换指定国家落地：</strong>先在 <strong>「🌍 国家落地 IP 切换」</strong> 页为对应国家填好代理出口（SOCKS5/HTTP/ProxyIP），再在上方下拉框或快捷标签中点选目标国家，并保持开启 <strong>「TCP 443 HTTPS/TLS 1.3 + WS 隧道」</strong>！<br>
          <strong>3. 切换原理与免重注册：</strong>已注册或从历史载入凭证后，点选任意国家标签、调整避开国家或更换 Endpoint 会<strong>直接秒切配置</strong>，无需重新向 Cloudflare 注册，也不会丢失原密钥。
        </div>
      </div>

      <div id="warpResult">
        <div class="warp-result-grid">
          <div>
            <div class="meta-label">WireGuard 标准配置文件 (.conf / .zip)</div>
            <textarea id="warpConf" rows="10" readonly placeholder="点击下方「⚡ 注册 / 生成 WARP 节点」即可免费向 Cloudflare 申请全新 WireGuard 凭证，或从下方历史记录一键载入旧配置…"></textarea>
            <div class="sub-bar">
              <button class="btn-sm btn-primary" onclick="genWarp()">⚡ 注册 / 生成 WARP 节点</button>
              <button class="btn-sm" onclick="copyWarpConf()">一键复制 .conf</button>
              <button class="btn-sm" onclick="downloadWarpConf()">⬇️ 下载 .conf 文件</button>
              <button class="btn-sm" onclick="downloadWarpZip()">📦 下载 .zip 压缩包</button>
              <button class="btn-sm" onclick="copyWarpLink()">复制分享链接</button>
            </div>
            <p class="help-note" style="margin-top:8px;">导出文件采用 <code>bjh-warp.conf</code> 短文件名（≤ 15 字符 ASCII，符合官方 WireGuard 安卓版接口命名规范），可在官方 WireGuard 客户端直接选择「从文件或压缩包导入」。</p>
          </div>
          <div class="warp-qr-card">
            <div class="meta-label">WireGuard 客户端扫码导入</div>
            <img id="warpQr" class="warp-qr" alt="WireGuard 配置二维码" style="display:none;">
            <p id="warpQrNote" class="help-note">生成节点或载入历史后自动显示二维码（编码标准 .conf，不含 WARP reserved 字节；如需防 UDP 封锁及国家落地切换请使用下方 sing-box 配置）。</p>
          </div>
        </div>
        <div class="card" style="margin:16px 0 0;padding:14px;">
          <div class="card-title">
            <span>新版 sing-box WireGuard 配置（兼容 1.12 / 1.13 / 1.14+ 与 Android SFA 导入）</span>
            <div class="sub-controls">
              <button class="btn-sm" onclick="downloadWarpSingbox()">⬇️ 下载 sing-box 配置 (.json)</button>
              <button class="btn-sm btn-primary" onclick="copyText('warpSingbox')">复制 sing-box JSON</button>
            </div>
          </div>
          <textarea id="warpSingbox" rows="18" readonly>生成 WARP 配置后显示；包含新版 typed DNS (type: https / local)、default_domain_resolver、WARP reserved 字节、Android TUN 与多国/避开国家路径切换。</textarea>
          <p class="help-note"><strong>安卓手机 (sing-box for Android / SFA 1.12–1.14+) 导入步骤：</strong>点击「⬇️ 下载 sing-box 配置 (.json)」→ 打开 <strong>sing-box (SFA)</strong> → <strong>Profiles → New → Local → Import File</strong> 选择该 <code>.json</code> 文件即可连接。配置已升级为新版规范：<code>type: https</code> + <code>type: local</code> DNS（移除已废弃 <code>address</code>、<code>outbound: ["any"]</code> 与空 <code>direct</code> detour）、<code>route.default_domain_resolver</code>、<code>hijack-dns</code> 及 WireGuard <code>domain_resolver</code>。${udpRelaySupported ? '当前运行环境支持完整 UDP-over-WSS 转发，WireGuard UDP 流量将直接通过 443 WSS TLS 1.3 隧道穿透。' : '当前处于 Cloudflare Workers/Pages 无原生 UDP Socket 环境，配置已自动附带「切换控制」选择组，支持在原生 WARP 与 TCP 443 VLESS WSS 多国落地间一键切换（防止出错断连）。'}</p>
        </div>
      </div>

      <div class="card" style="margin:16px 0 0;padding:14px;">
        <div class="card-title">
          <span>🕘 WireGuard &amp; 新版 sing-box 历史记录（保存 / 删除 / 跨设备同步）</span>
          <div class="sub-controls">
            <span id="warpHistorySyncBadge" style="font-size:12px;color:var(--muted);">读取历史中…</span>
            <button class="btn-sm" type="button" onclick="saveCurrentWarpToHistory()">💾 保存当前配置</button>
            <button class="btn-sm btn-primary" type="button" onclick="syncWarpHistoryNow(true)">🔄 立即云端同步</button>
            <button class="btn-sm" type="button" onclick="clearWarpHistoryAll()">🧹 清空历史</button>
          </div>
        </div>
        <p class="help-note" style="margin-top:0;margin-bottom:10px;">每次注册新 WARP 节点会自动保存该组凭证、标准 <code>.conf</code> 与新版 <code>sing-box JSON</code>；可随时<strong>一键载入恢复</strong>、单独下载 <code>.conf</code>/<code>.json</code> 或<strong>删除</strong>。绑定 Cloudflare <code>KV</code> / <code>D1 数据库</code>（或 Docker <code>/data</code>）后自动多设备云端同步。</p>
        <div id="warpHistoryList" class="node-list">正在加载历史记录…</div>
      </div>
    </div>
  </div>

  <!-- TAB 3: CLIENTS -->
  <div id="tab-clients" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>sing-box 完整多协议配置 (config.json，含本地 1080/2080 + 远程 DoH 防泄露)</span>
        <div class="sub-controls">
          <button class="btn-sm" onclick="downloadClientConfig()">⬇️ 下载 config.json</button>
          <button class="btn-sm btn-primary" onclick="copyText('singboxClientJson')">复制完整配置</button>
        </div>
      </div>
      <textarea id="singboxClientJson" rows="12" readonly>点击生成后获取…</textarea>
    </div>
    <div class="card">
      <div class="card-title">
        <span>sing-box Outbounds 节点列表 (JSON)</span>
        <button class="btn-sm" onclick="copyText('singboxJson')">复制 JSON</button>
      </div>
      <textarea id="singboxJson" rows="8" readonly>点击生成后获取…</textarea>
    </div>
    <div class="card">
      <div class="card-title">
        <span>Clash Meta (Mihomo) 多协议 Proxy 配置 (YAML)</span>
        <button class="btn-sm" onclick="copyText('clashYaml')">复制 YAML</button>
      </div>
      <textarea id="clashYaml" rows="8" readonly>点击生成后获取…</textarea>
    </div>
    <div class="card">
      <div class="card-title">
        <span>⚡ 可选增强：自建独立 VPS VLESS + XTLS-Vision 客户端模板 (JSON)</span>
        <button class="btn-sm" onclick="copyText('xrayVisionJson')">复制模板</button>
      </div>
      <textarea id="xrayVisionJson" rows="12" readonly>${escapeHtml(buildXrayVisionTemplate({ uuid, domain: effectiveHost }))}</textarea>
      <p class="help-note">说明：Cloudflare Pages / Workers CDN（<code>_worker.js</code>）由 Cloudflare 边缘终止 TLS 1.3 后以 WebSocket 转发，因此原生 CDN 节点默认使用 <strong>VLESS / Trojan / Shadowsocks + WS + TLS 1.3</strong>；若你另有独立海外 VPS（直连不套 Cloudflare CDN），可使用上方 <code>flow: xtls-rprx-vision</code> 消除 TLS-in-TLS 嵌套特征。</p>
    </div>
  </div>

  <!-- TAB 4: SHADOWSOCKS NODES -->
  <div id="tab-ss" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🔐 Shadowsocks (AEAD aes-128-gcm + v2ray-plugin WS + TLS 1.3) 节点</span>
        <div class="sub-controls">
          <button class="btn-sm" onclick="copySsSub()">复制 Shadowsocks 订阅</button>
          <button class="btn-sm btn-primary" onclick="copyAllSs()">📋 复制全部 ss:// 节点</button>
        </div>
      </div>
      <p class="help-note proxy-explainer">已由旧版 SOCKS 全面升级为边缘直连 <strong>Shadowsocks (AEAD <code>aes-128-gcm</code> + <code>v2ray-plugin</code> WebSocket + TLS 1.3)</strong>！无需本地运行桥接进程，直接复制下方 <code>ss://</code> 链接或订阅导入 <strong>Clash Meta (Mihomo)、Shadowrocket、v2rayN、NekoBox、sing-box</strong> 即可直连使用，同样享受 10 个优选 IP、10 个内置 PROXYIP 穿透与分国家落地出站。</p>
      <div class="meta-grid local-proxy-grid">
        <div class="meta-item"><div class="meta-label">加密协议 (Cipher)</div><div class="meta-value">aes-128-gcm (AEAD)</div></div>
        <div class="meta-item"><div class="meta-label">传输插件 (SIP003 Plugin)</div><div class="meta-value">v2ray-plugin (WebSocket + TLS 1.3)</div></div>
        <div class="meta-item"><div class="meta-label">连接密码 (SS_PASSWORD)</div><div class="meta-value">${escapeHtml(ssPassword || uuid)}</div></div>
      </div>
      <div class="sub-bar" style="margin-bottom:14px;">
        <input type="text" id="ssSubUrl" readonly value="${subPrefix}/sub/${uuid}?type=ss&count=12" style="flex:1;min-width:220px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);font:12px ui-monospace,monospace;">
        <button class="btn-sm" onclick="testAllSs()">⚡ 本机实测全部 SS</button>
      </div>
      <div id="ssNodeList" class="node-list" style="margin-bottom:16px;">正在生成 Shadowsocks 节点…</div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Shadowsocks 客户端导入配置 (Clash Meta YAML / sing-box Outbounds JSON)</span>
        <div class="sub-controls">
          <button class="btn-sm" onclick="copyText('ssClashYaml')">复制 Clash YAML</button>
          <button class="btn-sm" onclick="copyText('ssSingboxJson')">复制 sing-box JSON</button>
        </div>
      </div>
      <textarea id="ssClashYaml" rows="10" readonly style="margin-bottom:12px;">正在生成 Clash Shadowsocks 配置…</textarea>
      <textarea id="ssSingboxJson" rows="10" readonly>正在生成 sing-box Shadowsocks 出站…</textarea>
    </div>
  </div>

  <!-- TAB 5: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">🛡️ 当前部署抗侦测与多平台支持状态</div>
      <div class="meta-grid" style="margin-bottom:16px;">
        <div class="meta-item"><div class="meta-label">隐藏管理路径 (ADMIN_PATH)</div><div class="meta-value">${antiDetection.adminPathSet ? '✅ 已启用（根路径对外伪装）' : '⚠️ 未设置（建议配置 ADMIN_PATH）'}</div></div>
        <div class="meta-item"><div class="meta-label">主动伪装模式 (FAKE_WEBSITE / CAMOUFLAGE)</div><div class="meta-value">${escapeHtml(antiDetection.camouflageMode || 'blog')}</div></div>
        <div class="meta-item"><div class="meta-label">隐身 WebSocket 路径 (WS_PATH)</div><div class="meta-value">${antiDetection.wsPathSet ? '✅ 已启用自定义路径校验' : '默认 /?ed=2560'}</div></div>
        <div class="meta-item"><div class="meta-label">已配置独立落地国家数</div><div class="meta-value">${Number(antiDetection.configuredRegionCount || 0)} / 12 个热门国家</div></div>
        <div class="meta-item"><div class="meta-label">全局兜底 PROXYIP / 上游代理</div><div class="meta-value">${escapeHtml(antiDetection.globalProxyIP || '内置默认')} · ${escapeHtml(antiDetection.globalUpstream || '未配置')}</div></div>
        <div class="meta-item"><div class="meta-label">严格锁区防泄露 (STRICT_REGION)</div><div class="meta-value">${antiDetection.strictRegion ? '✅ 已开启（禁止跨区回退）' : '自动故障转移（未通时回退兜底）'}</div></div>
      </div>
      <div style="font-size:13px;line-height:1.85;color:var(--text);">
        <p><strong>🚀 多平台部署支持一览：</strong><br>
        • <strong>Cloudflare Workers</strong>（<code>wrangler.toml</code> + <code>npm run deploy</code>）：原生支持 VLESS / Trojan / Shadowsocks 三协议 WS+TLS、KV/D1 持久化与 <code>PROXYIP</code> 穿透。<br>
        • <strong>Cloudflare Pages</strong>（构建 <code>npm run build</code> → 输出目录 <code>public</code>，含 <code>public/_worker.js</code> 与 <code>public/_routes.json</code>）：已修复 <code>Sec-WebSocket-Protocol</code> 大头回显与 static 路由拦截问题，与 Workers 享有完全一致的 VLESS / Trojan / Shadowsocks 三协议真连接能力。</p>
        <p style="margin-top:8px;">• <strong>Docker / Docker Compose (+ Caddy 自动 HTTPS)</strong>：采用轻量级原生 <code>node server.mjs</code>（<code>Dockerfile</code>、<code>docker-compose.yml</code>、<code>docker-compose.caddy.yml</code>），完整支持三协议 WebSocket，挂载 <code>/data</code> 卷持久化配置；若不用 CF CDN 直连 VPS，可将 <code>PREFERRED_IPS=direct</code>。<br>
        • <strong>Vercel</strong>（<code>vercel.json</code> + <code>api/index.js</code>）：可一键部署控制面板、<code>/sub/&lt;UUID&gt;</code> 订阅中心、WARP 注册与真连接/出口 IP 检测接口；因 Vercel 无服务器函数平台不开放入站长期 WebSocket 升级，建议在面板 <code>DOMAIN</code> 填写你绑定的 Cloudflare Workers/Pages 或 Docker 域名共同使用。<br>
        • <strong>Render / Railway / Fly.io / Zeabur / Node VPS</strong>：已内置 <code>render.yaml</code>、<code>railway.json</code>、<code>fly.toml</code>，均直接运行 <code>node server.mjs</code>（端口默认 <code>8787</code>）。</p>
        <p style="margin-top:8px;"><strong>🔐 三协议真连接与抗封锁内核：</strong>同端口自动识别 <strong>VLESS</strong>（0-RTT Early Data）、<strong>Trojan</strong>（SHA-224）与 <strong>Shadowsocks</strong>（AEAD <code>aes-128-gcm</code> + <code>v2ray-plugin</code> 分片保护），内置 <code>PROXYIP</code> DoH 多 IP 池展开与 Cloudflare IPv4 直连快速切线；WARP 选区支持 <strong>HTTPS/TLS 1.3 + WebSocket 443</strong> 封装与一键切换 12 国落地 IP。</p>
        <p style="margin-top:8px;"><strong>必配与 KV/数据库指示灯说明：</strong>部署时<strong>必须配置</strong> <code>UUID</code> 与 <code>PASSWORD</code>（Secret）；顶部状态指示灯会实时探测 <code>KV</code> 与 <code>D1 数据库</code> 是否真正连通（绿色代表可用，灰色表示未绑定可免库运行，绑定后可永久保存改密、优选配置与国家落地 IP）。</p>
      </div>
    </div>

    <div class="card">
      <div class="card-title">🛡️ WireGuard / WARP 详细使用说明（官方端 + 安卓手机 sing-box 文件导入）</div>
      <div style="font-size:13px;line-height:1.85;color:var(--text);">
        <p><strong>1. 官方 WireGuard 客户端导入（<code>.conf</code> / <code>.zip</code> / 扫码）：</strong><br>
        • 进入 <strong>「🛡️ WireGuard / WARP 隧道」</strong> 页签 → 点击 <strong>「⚡ 注册 / 生成 WARP 节点」</strong>。<br>
        • 点击 <strong>「⬇️ 下载 .conf 文件」</strong> 或 <strong>「📦 下载 .zip 压缩包」</strong>（压缩包内固定使用符合 Android 内核 15 字符上限的 <code>bjh-warp.conf</code> 命名），在安卓官方 WireGuard App 中点击右下角 <strong>「+ → 从文件或压缩包导入」</strong> 即可；电脑端也可直接导入或微信/相机扫码。<br>
        • <em>适用提醒：</em>官方 WireGuard 客户端只走原生 UDP 2408 端口，不识别 WARP <code>reserved</code> 字节及 WebSocket TLS 伪装，在部分运营商晚高峰或高审查网络下可能被 UDP 限速/屏蔽。</p>
        <p style="margin-top:10px;"><strong>2. 安卓手机 sing-box for Android (SFA) 文件导入（强烈推荐）：</strong><br>
        • 在 WireGuard 文本框下方点击注册后，可选先切换上方 <strong>「🌍 WARP 节点落地国家/地区选择」</strong> 或配置 <strong>「🚫 避开指定国家落地 IP」</strong>，再点击 <strong>「⬇️ 下载 sing-box 配置 (.json)」</strong>。<br>
        • 打开安卓端 <strong>sing-box (SFA 1.12 / 1.13 / 1.14+)</strong> → 底部切到 <strong>Profiles</strong> → 点击 <strong>New → Type: Local → Import File</strong> 选择下载的 <code>beijihu-warp-singbox*.json</code>。<br>
        • 该文件严格按新版 <code>sing-box 1.12–1.14+</code> 架构生成：采用 Typed DNS（<code>type: https</code> + <code>type: local</code>）、<code>route.default_domain_resolver</code>、<code>hijack-dns</code>、WireGuard <code>domain_resolver</code>、无冲突 Android TUN（省略 <code>interface_name</code>、<code>stack: mixed</code>）以及 WARP <code>reserved</code> 字节；完全移除了已废弃/删除的旧版 <code>address</code>、<code>outbound: ["any"]</code> 与 <code>dns-out</code>。</p>
        <p style="margin-top:10px;"><strong>3. 历史记录同步、避开国家与多 CDN 生成说明：</strong><br>
        • <strong>历史记录与避开国家是否需要 KV / 数据库？</strong>未绑定 KV/D1 时可保存在当前浏览器本地与运行期内存；<strong>若需跨设备云端同步 WireGuard/sing-box 历史记录、删除记录同步或永久保存避开国家规则</strong>，建议绑定 Cloudflare <code>KV</code> 或 <code>D1 数据库 (DB)</code>（Docker 挂载 <code>/data</code> 即可）。<br>
        • <strong>多 CDN 真连接节点（Cloudflare / 腾讯云 CDN·EdgeOne / 阿里云 CDN·ESA）：</strong>在「🇨🇳 大陆优选与 PROXYIP」填入腾讯云或阿里云加速域名（推荐把源站设为你的 Worker/Docker 域名并开启 WebSocket + HTTPS + 保留回源 Host），系统会自动为腾讯云/阿里云节点去掉易触发国内 WAF 拦截的 <code>?ed=2560</code>，生成 VLESS / Trojan / Shadowsocks 三协议真连接节点。</p>
      </div>
    </div>

    <div class="card">
      <div class="card-title">⚡ WireGuard vs. VLESS 性能、穿透与适用场景对比</div>
      <div style="overflow-x:auto;">
        <table style="width:100%;border-collapse:collapse;font-size:12.5px;line-height:1.7;">
          <thead>
            <tr style="border-bottom:1px solid var(--border);text-align:left;color:var(--muted);">
              <th style="padding:8px 10px;">对比维度</th>
              <th style="padding:8px 10px;">WireGuard (原生 UDP / WARP)</th>
              <th style="padding:8px 10px;">VLESS + WS + TLS 1.3 (含 Trojan / SS)</th>
            </tr>
          </thead>
          <tbody>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">传输与加密开销</td>
              <td style="padding:8px 10px;">UDP + ChaCha20-Poly1305，内核级零拷贝、协议头极简</td>
              <td style="padding:8px 10px;">TCP 443 + TLS 1.3 + WebSocket 帧封装，浏览器标准特征</td>
            </tr>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">峰值吞吐量与 CPU</td>
              <td style="padding:8px 10px;">极高（千兆级接近线速，手机与路由器 CPU 占用极低）</td>
              <td style="padding:8px 10px;">高（4K/8K 视频与日常跑满带宽轻松，TLS 加解密开销略高）</td>
            </tr>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">握手延迟与漫游</td>
              <td style="padding:8px 10px;">极快（0-RTT/1-RTT），Wi-Fi 与 4G/5G 切换无感漫游</td>
              <td style="padding:8px 10px;">配合 <code>?ed=2560</code> 支持 0-RTT 首包，切网需重建 TLS 连接</td>
            </tr>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">手机续航与耗电</td>
              <td style="padding:8px 10px;">无数据时几乎静默（仅可选 Keepalive），续航最佳</td>
              <td style="padding:8px 10px;">需保持 WebSocket 长连接与心跳，中重度场景续航略逊</td>
            </tr>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">大陆抗封锁与穿墙</td>
              <td style="padding:8px 10px;">原生 UDP 特征显著，易遭运营商 UDP QoS 或防火墙阻断</td>
              <td style="padding:8px 10px;"><strong>极强</strong>：经 Cloudflare CDN + 10 优选 IP，伪装为普通 HTTPS 流量</td>
            </tr>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">多国纯净落地 IP</td>
              <td style="padding:8px 10px;">仅由 Cloudflare 就近调度（需配合本面板 sing-box 切换组借道 WSS）</td>
              <td style="padding:8px 10px;"><strong>原生支持 12 国</strong>独立住宅 SOCKS5/HTTP/PROXYIP 精确出站</td>
            </tr>
            <tr>
              <td style="padding:8px 10px;font-weight:600;">选型建议</td>
              <td style="padding:8px 10px;">海外办公/直连低延迟/省电续航；大陆请下载 <strong>sing-box JSON</strong> 套 WSS 443 隧道</td>
              <td style="padding:8px 10px;"><strong>中国大陆主力穿墙、ChatGPT/TikTok 解锁、固定国家 IP 首选</strong></td>
            </tr>
          </tbody>
        </table>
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
    &copy; 北极狐 · 北极欢迎你 · VLESS / Trojan + WebSocket + TLS
  </footer>
</div>

<script>
const TEST_UUID=${JSON.stringify(uuid)};
const TROJAN_HASH=${JSON.stringify(sha224Hex(trojanPassword || uuid))};
const SS_KEY_HEX=${JSON.stringify(bytesToHex(evpBytesToKey(ssPassword || trojanPassword || uuid, 16)))};
const BUILTIN_PROXYIPS=${JSON.stringify(BUILTIN_PROXYIPS)};
const DEFAULT_PREFERRED_TEXT=${JSON.stringify(defaultPreferredText)};
const RAW_WS_PATH=${JSON.stringify(wsPath || '/?ed=2560')};
const TEST_WS_PATH=RAW_WS_PATH.startsWith('/')?RAW_WS_PATH:('/'+RAW_WS_PATH);
const SUB_PREFIX=${JSON.stringify(subPrefix)};
const WARP_REGIONS=${JSON.stringify(POPULAR_REGIONS)};
const WARP_UDP_RELAY_SUPPORTED=${JSON.stringify(Boolean(udpRelaySupported))};
const WARP_AVOID_PRESETS=['CN','HK','MO','TW','RU','US','JP','SG','KR','DE','GB'];
const WARP_HISTORY_STORAGE_KEY='bjh-warp-history-v1';
let selectedWarpRegion=${JSON.stringify(runtimeSettings.warpRegion || '')};
let avoidWarpRegions=${JSON.stringify(runtimeSettings.warpAvoidRegions || [])};
let lastWarpProfile = null;
let lastWarpFiles = { conf: 'bjh-warp.conf', zip: 'bjh-warp.zip', singbox: 'beijihu-warp-singbox.json' };
let warpHistoryItems = [];
let allNodes = [];
let allSsNodes = [];
let allRegions = [];
let currentRegionFilter = 'ALL';
let currentProtoFilter = 'ALL';
let currentCdnFilter = 'ALL';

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

function updateSubUrl(){
  const count = document.getElementById('nodeCountSelect')?.value || '12';
  const subType = document.getElementById('subTypeSelect')?.value || 'all';
  const subCdn = document.getElementById('subCdnSelect')?.value || '';
  const regionParam = currentRegionFilter !== 'ALL' ? '&region=' + encodeURIComponent(currentRegionFilter) : '';
  const cdnParam = subCdn ? '&cdn=' + encodeURIComponent(subCdn) : '';
  const el = document.getElementById('subUrl');
  if(el) el.value = SUB_PREFIX + '/sub/' + TEST_UUID + '?type=' + encodeURIComponent(subType) + '&count=' + count + regionParam + cdnParam;

  const ssUrlEl = document.getElementById('ssSubUrl');
  if(ssUrlEl){
    ssUrlEl.value = SUB_PREFIX + '/sub/' + TEST_UUID + '?type=ss&count=' + count + regionParam + cdnParam;
  }
}

function onSubCdnChange(){
  updateSubUrl();
  loadNodes();
}

function onSubConfigChange(){
  updateSubUrl();
  loadNodes();
}

function filterProto(proto,button){
  currentProtoFilter = proto;
  document.querySelectorAll('#protoFilterBar .pill').forEach(p => p.classList.remove('active'));
  if(button) button.classList.add('active');
  renderNodes();
}

function filterCdn(cdn,button){
  currentCdnFilter = cdn;
  document.querySelectorAll('#cdnFilterBar .pill').forEach(p => p.classList.remove('active'));
  if(button) button.classList.add('active');
  renderNodes();
  renderSsNodes();
}

function filterRegion(code,button){
  currentRegionFilter = code;
  document.querySelectorAll('#regionFilterBar .pill').forEach(p => p.classList.remove('active'));
  if(button) button.classList.add('active');
  updateSubUrl();
  renderNodes();
  renderSsNodes();
}

function applyStorageHealth(health){
  if(!health || typeof health !== 'object') return;
  const setIndicator = (dotId, textId, item) => {
    const dot = document.getElementById(dotId);
    const txt = document.getElementById(textId);
    if(!item) return;
    if(dot){
      dot.className = 'status-dot ' + (item.state === 'connected' ? 'dot-ok' : item.state === 'error' ? 'dot-err' : 'dot-idle');
    }
    if(txt){
      txt.textContent = item.label || '未知状态';
      txt.style.color = item.state === 'connected' ? 'var(--green)' : item.state === 'error' ? 'var(--red)' : 'var(--muted)';
    }
  };
  setIndicator('kvStatusDot', 'kvStatusText', health.kv);
  setIndicator('dbStatusDot', 'dbStatusText', health.db);
}

async function refreshStorageHealth(){
  try{
    const res = await fetch('${base}/api/storage-health');
    const data = await res.json();
    if(data && data.ok){
      applyStorageHealth(data);
      showToast('KV / 数据库状态已刷新');
    }
  }catch(e){
    showToast('存储状态探测失败: ' + e.message);
  }
}

async function loadNodes(){
  const container = document.getElementById('nodeList');
  container.innerHTML = '正在生成多区域 VLESS / Trojan / Shadowsocks 节点列表…';
  const count = document.getElementById('nodeCountSelect')?.value || '12';
  const subCdn = document.getElementById('subCdnSelect')?.value || '';
  const qs = new URLSearchParams({ count, ...(subCdn ? { cdn: subCdn } : {}) });
  updateSubUrl();
  try{
    const res = await fetch('${base}/api/nodes?' + qs.toString());
    const data = await res.json();
    allNodes = [...(data.items || []), ...(data.trojan || []), ...(data.shadowsocks || [])];
    allSsNodes = data.shadowsocks || [];
    allRegions = data.regions || [];
    if(data.storageHealth) applyStorageHealth(data.storageHealth);
    const badge = document.getElementById('nodeCountBadge');
    if(badge) badge.textContent = String(allNodes.length);
    const ssBadge = document.getElementById('ssCountBadge');
    if(ssBadge) ssBadge.textContent = String(allSsNodes.length);
    if(data.singbox) document.getElementById('singboxJson').value = data.singbox;
    if(data.clash) document.getElementById('clashYaml').value = data.clash;
    if(data.singboxClientConfig) document.getElementById('singboxClientJson').value = data.singboxClientConfig;
    if(data.ssSingbox) document.getElementById('ssSingboxJson').value = data.ssSingbox;
    if(data.ssClash) document.getElementById('ssClashYaml').value = data.ssClash;
    renderRegionFilters();
    renderRegionGrid();
    renderBuiltinProxyIPs();
    renderWarpRegionPills();
    renderWarpAvoidPills();
    renderNodes();
    renderSsNodes();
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

function getFilteredNodes(){
  let filtered = allNodes;
  if(currentProtoFilter !== 'ALL'){
    filtered = filtered.filter(n => n.type === currentProtoFilter);
  }
  if(currentCdnFilter !== 'ALL'){
    filtered = filtered.filter(n => (n.cdn || 'cloudflare') === currentCdnFilter);
  }
  if(currentRegionFilter !== 'ALL'){
    filtered = filtered.filter(n => n.region === currentRegionFilter);
  }
  return filtered;
}

function renderNodes(){
  const container = document.getElementById('nodeList');
  const filtered = getFilteredNodes();

  if(filtered.length === 0){
    container.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;">暂无匹配节点</div>';
    return;
  }

  container.innerHTML = filtered.map((n, i) => \`
    <div class="node-card" data-idx="\${i}" data-proto="\${escapeMarkup(n.type || 'vless')}" data-wspath="\${escapeMarkup(n.wsPath || TEST_WS_PATH)}">
      <div class="node-info">
        <div class="node-name">
          <span class="status-dot dot-idle" id="dot-\${i}"></span>
          <span class="tag-badge tag-proto">\${escapeMarkup((n.type || 'vless').toUpperCase())}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup(n.cdnLabel || 'Cloudflare')}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup((n.regionFlag || '') + ' ' + (n.region || ''))}</span>
          \${n.landingConfigured ? '<span class="tag-badge tag-best">🌍 ' + escapeMarkup((n.landingType || 'PROXY').toUpperCase()) + ' 落地</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">入口: \${escapeMarkup(n.address)}:\${n.port} · SNI: \${escapeMarkup(n.sniHost || '')} · TLS: \${n.tls === false ? '无(80)' : 'TLS 1.3'} · 路径: \${escapeMarkup(n.wsPath || TEST_WS_PATH)} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="testTunnel(\${i})">本机测试</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制节点</button>
      </div>
    </div>
  \`).join('');
}

function hexToBytes(hex){const out=new Uint8Array(hex.length/2);for(let i=0;i<out.length;i++)out[i]=parseInt(hex.slice(i*2,i*2+2),16);return out;}
function incNonceLE(n){for(let i=0;i<n.length;i++){n[i]=(n[i]+1)&0xff;if(n[i]!==0)break;}}
async function ssDeriveKey(salt,usage){const ikm=await crypto.subtle.importKey('raw',hexToBytes(SS_KEY_HEX),'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-1',salt,info:new TextEncoder().encode('ss-subkey')},ikm,{name:'AES-GCM',length:128},false,[usage]);}

async function runWsProbe({ nodePath, proto, onResult }){
  const wsUrl=new URL(nodePath.startsWith('/')?nodePath:('/'+nodePath),location.href);
  wsUrl.protocol=location.protocol==='https:'?'wss:':'ws:';
  const startedAt=performance.now();
  const ws=new WebSocket(wsUrl);ws.binaryType='arraybuffer';
  let settled=false;let rx=new Uint8Array(0);
  let ssRxKey=null;let ssRxNonce=new Uint8Array(12);let ssRxStage=0;let ssRxTargetLen=0;let ssPlain='';
  const finish=(ok,msg)=>{if(settled)return;settled=true;clearTimeout(timer);try{ws.close();}catch{}onResult(ok,msg);};
  const timer=setTimeout(()=>finish(false,'真连接超时/当前网络不可达'),10000);
  ws.onopen=async()=>{
    const enc=new TextEncoder();
    const target=enc.encode('www.gstatic.com');
    const req=enc.encode('GET /generate_204 HTTP/1.1\\r\\nHost: www.gstatic.com\\r\\nConnection: close\\r\\n\\r\\n');
    if(proto==='trojan'){
      const hash=enc.encode(TROJAN_HASH);
      const packet=new Uint8Array(hash.length+2+1+1+1+target.length+2+2+req.length);let i=0;
      packet.set(hash,i);i+=hash.length;
      packet[i++]=13;packet[i++]=10;
      packet[i++]=1;packet[i++]=3;packet[i++]=target.length;
      packet.set(target,i);i+=target.length;
      packet[i++]=0;packet[i++]=80;
      packet[i++]=13;packet[i++]=10;
      packet.set(req,i);
      ws.send(packet);
    }else if(proto==='ss'){
      try{
        const salt=crypto.getRandomValues(new Uint8Array(16));
        const txKey=await ssDeriveKey(salt,'encrypt');
        const txNonce=new Uint8Array(12);
        const plain=new Uint8Array(1+1+target.length+2+req.length);let i=0;
        plain[i++]=3;plain[i++]=target.length;plain.set(target,i);i+=target.length;plain[i++]=0;plain[i++]=80;plain.set(req,i);
        const lenBuf=new Uint8Array([(plain.length>>8)&0xff,plain.length&0xff]);
        const encLen=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:txNonce},txKey,lenBuf));incNonceLE(txNonce);
        const encPay=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:txNonce},txKey,plain));
        const out=new Uint8Array(16+encLen.length+encPay.length);
        out.set(salt,0);out.set(encLen,16);out.set(encPay,16+encLen.length);
        ws.send(out);
      }catch(err){finish(false,'SS 加密失败: '+err.message);}
    }else{
      const id=TEST_UUID.replaceAll('-','').match(/../g).map(x=>parseInt(x,16));
      const packet=new Uint8Array(1+16+1+1+2+1+1+target.length+req.length);let i=0;
      packet[i++]=0;packet.set(id,i);i+=16;packet[i++]=0;packet[i++]=1;packet[i++]=0;packet[i++]=80;packet[i++]=2;packet[i++]=target.length;packet.set(target,i);i+=target.length;packet.set(req,i);
      ws.send(packet);
    }
  };
  ws.onmessage=async(event)=>{
    const chunk=new Uint8Array(event.data);
    const merged=new Uint8Array(rx.length+chunk.length);merged.set(rx,0);merged.set(chunk,rx.length);rx=merged;
    if(proto==='ss'){
      try{
        while(true){
          if(ssRxStage===0){
            if(rx.length<16)return;
            ssRxKey=await ssDeriveKey(rx.subarray(0,16),'decrypt');
            rx=rx.subarray(16);ssRxStage=1;
          }else if(ssRxStage===1){
            if(rx.length<18)return;
            const lb=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:ssRxNonce},ssRxKey,rx.subarray(0,18)));
            incNonceLE(ssRxNonce);
            ssRxTargetLen=((lb[0]<<8)|lb[1])&0x3fff;
            rx=rx.subarray(18);ssRxStage=2;
          }else{
            if(rx.length<ssRxTargetLen+16)return;
            const pb=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:ssRxNonce},ssRxKey,rx.subarray(0,ssRxTargetLen+16)));
            incNonceLE(ssRxNonce);
            rx=rx.subarray(ssRxTargetLen+16);ssRxStage=1;
            ssPlain+=new TextDecoder().decode(pb);
            if(/^HTTP\\/1\\.[01]\\s+(200|204|30[12])\\b/.test(ssPlain)){
              finish(true,'SS 真连接 204 正常 ('+Math.round(performance.now()-startedAt)+'ms)');
              return;
            }
          }
        }
      }catch{finish(false,'SS 响应解密失败');}
      return;
    }
    const minLen=proto==='trojan'?12:14;
    if(rx.length<minLen)return;
    const text=new TextDecoder().decode(proto==='trojan'?rx:rx.slice(2));
    const statusMatch=text.match(/^HTTP\\/1\\.[01]\\s+(\\d{3})/);
    if(statusMatch){
      const code=Number(statusMatch[1]);
      if(code===200||code===204||code===301||code===302){
        const ms=Math.round(performance.now()-startedAt);
        finish(true,proto.toUpperCase()+' 真连接 '+code+' 正常 ('+ms+'ms)');
      }else{
        finish(false,proto.toUpperCase()+' 远端返回 HTTP '+code+'（请更换 PROXYIP）');
      }
    }else if(rx.length>256){
      finish(false,'隧道未返回有效 HTTP 响应');
    }
  };
  ws.onclose=()=>{if(!settled)finish(false,'隧道连接已关闭（建议配置 PROXYIP 或开启 NAT64）');};
  ws.onerror=()=>finish(false,'WebSocket 建连失败');
}

async function testTunnel(idx){
  const card = document.querySelector('.node-card[data-idx="' + idx + '"]');
  const nodePath = (card && card.dataset.wspath) ? card.dataset.wspath : TEST_WS_PATH;
  const proto = (card && card.dataset.proto) ? card.dataset.proto : 'vless';
  const dot=document.getElementById('dot-'+idx),lat=document.getElementById('lat-'+idx);
  if(lat){lat.innerText='正在发起 ' + proto.toUpperCase() + ' HTTP 204 真连接实测…';lat.style.color='var(--muted)';}
  runWsProbe({
    nodePath,
    proto,
    onResult:(ok,msg)=>{
      if(dot)dot.className='status-dot '+(ok?'dot-ok':'dot-err');
      if(lat){lat.innerText=msg;lat.style.color=ok?'var(--green)':'var(--red)';}
    }
  });
}
function testAllLatency(){document.querySelectorAll('#nodeList .node-card').forEach((el)=>{const idx=el.dataset.idx;if(idx!==undefined)testTunnel(Number(idx));});}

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
  const cdnMode = document.getElementById('cfgCdnMode')?.value || 'cloudflare';
  const payload = {
    domain: (document.getElementById('cfgDomain')?.value || '').trim(),
    preferredIPs: (document.getElementById('cfgPreferredIPs')?.value || '').trim(),
    proxyIP: (document.getElementById('cfgProxyIP')?.value || '').trim(),
    nat64: (document.getElementById('cfgNat64')?.value || '').trim(),
    enableFragment: Boolean(document.getElementById('cfgEnableFragment')?.checked),
    includeNoTls: Boolean(document.getElementById('cfgIncludeNoTls')?.checked),
    cdnMode,
    tencentDomain: (document.getElementById('cfgTencentDomain')?.value || '').trim(),
    tencentPreferredIPs: (document.getElementById('cfgTencentPreferredIPs')?.value || '').trim(),
    aliyunDomain: (document.getElementById('cfgAliyunDomain')?.value || '').trim(),
    aliyunPreferredIPs: (document.getElementById('cfgAliyunPreferredIPs')?.value || '').trim(),
  };
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const d = await res.json();
    if(d.ok){
      const subCdn = document.getElementById('subCdnSelect');
      if(subCdn) subCdn.value = cdnMode === 'cloudflare' ? '' : cdnMode;
      msg.style.color = 'var(--green)';
      msg.textContent = '已保存大陆与多 CDN 配置 (存储于 ' + d.backend + ')，节点与订阅已即时刷新！';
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

function renderBuiltinProxyIPs(){
  const grid = document.getElementById('builtinProxyIpGrid');
  if(!grid) return;
  const current = (document.getElementById('cfgProxyIP')?.value || '').split(/[\\n,;]+/).map(s=>s.trim()).filter(Boolean);
  grid.innerHTML = BUILTIN_PROXYIPS.map((item) => {
    const checked = current.includes(item.value) ? 'checked' : '';
    return \`
      <div class="region-card">
        <div class="region-head">
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin:0;color:var(--text);font-size:13px;">
            <input type="checkbox" class="builtin-proxyip-cb" value="\${escapeMarkup(item.value)}" \${checked} style="width:auto;">
            <span>\${escapeMarkup(item.label)}</span>
          </label>
          <button class="btn-sm" type="button" onclick="testSingleBuiltinProxyIP('\${escapeMarkup(item.id)}','\${escapeMarkup(item.value)}')">实测</button>
        </div>
        <div class="node-detail" style="margin-bottom:4px;">\${escapeMarkup(item.value)}</div>
        <div class="region-status" id="pipstat-\${escapeMarkup(item.id)}">\${escapeMarkup(item.note)}</div>
      </div>
    \`;
  }).join('');
}

function selectAllBuiltinProxyIPs(flag){
  document.querySelectorAll('.builtin-proxyip-cb').forEach((cb) => { cb.checked = flag; });
}

function applySelectedProxyIPs(){
  const selected = [...document.querySelectorAll('.builtin-proxyip-cb:checked')].map((cb) => cb.value);
  const input = document.getElementById('cfgProxyIP');
  if(input) input.value = selected.join(',');
  showToast('已填入 ' + selected.length + ' 个内置 PROXYIP，请点击「保存并刷新节点」');
}

async function testSingleBuiltinProxyIP(id, value){
  const el = document.getElementById('pipstat-' + id);
  if(el){ el.style.color = 'var(--muted)'; el.textContent = '穿透实测中…'; }
  try{
    const res = await fetch('${base}/api/diag', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ testProxyIP: value }),
    });
    const d = await res.json();
    if(el){
      el.style.color = d.ok ? 'var(--green)' : 'var(--red)';
      el.textContent = d.ok ? ('✅ 可用 · HTTP ' + d.statusCode + ' (' + d.latencyMs + 'ms)') : ('❌ 不可用: ' + (d.error || '超时'));
    }
    return d.ok;
  }catch(e){
    if(el){ el.style.color = 'var(--red)'; el.textContent = '❌ 请求异常: ' + e.message; }
    return false;
  }
}

async function batchTestBuiltinProxyIPs(){
  showToast('正在并行实测 10 个内置 PROXYIP…');
  await Promise.all(BUILTIN_PROXYIPS.map((item) => testSingleBuiltinProxyIP(item.id, item.value)));
  showToast('10 个内置 PROXYIP 实测完成');
}

function fillDefaultPreferred(){
  const ta = document.getElementById('cfgPreferredIPs');
  if(ta) ta.value = DEFAULT_PREFERRED_TEXT;
  showToast('已填入 10 个默认 Cloudflare 优选 IP');
}

function setDirectPreferred(){
  const ta = document.getElementById('cfgPreferredIPs');
  if(ta) ta.value = 'direct';
  showToast('已设为 direct（直连当前域名，适用于 Docker/无 CF VPS）');
}

function renderSsNodes(){
  const container = document.getElementById('ssNodeList');
  if(!container) return;
  let filtered = allSsNodes;
  if(currentCdnFilter !== 'ALL'){
    filtered = filtered.filter(n => (n.cdn || 'cloudflare') === currentCdnFilter);
  }
  if(currentRegionFilter !== 'ALL'){
    filtered = filtered.filter(n => n.region === currentRegionFilter);
  }
  if(!filtered.length){
    container.innerHTML = '<div style="color:var(--muted);padding:16px;text-align:center;">暂无匹配 Shadowsocks 节点</div>';
    return;
  }
  container.innerHTML = filtered.map((n, i) => \`
    <div class="node-card" data-ss-idx="\${i}" data-wspath="\${escapeMarkup(n.wsPath || TEST_WS_PATH)}">
      <div class="node-info">
        <div class="node-name">
          <span class="status-dot dot-idle" id="ss-dot-\${i}"></span>
          <span class="tag-badge tag-proto">SS · \${escapeMarkup((n.method || 'aes-128-gcm').toUpperCase())}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup(n.cdnLabel || 'Cloudflare')}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup((n.regionFlag || '') + ' ' + (n.region || ''))}</span>
          \${n.landingConfigured ? '<span class="tag-badge tag-best">🌍 ' + escapeMarkup((n.landingType || 'PROXY').toUpperCase()) + ' 落地</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">入口: \${escapeMarkup(n.address)}:\${n.port} · SNI: \${escapeMarkup(n.sniHost || '')} · 插件: v2ray-plugin (\${n.tls === false ? 'WS 明文 80' : 'WSS TLS 1.3'}) <span id="ss-lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="testSsNode(\${i})">本机测试</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制 ss://</button>
      </div>
    </div>
  \`).join('');
}

function testSsNode(idx){
  const card = document.querySelector('.node-card[data-ss-idx="' + idx + '"]');
  const nodePath = (card && card.dataset.wspath) ? card.dataset.wspath : TEST_WS_PATH;
  const dot = document.getElementById('ss-dot-' + idx);
  const lat = document.getElementById('ss-lat-' + idx);
  if(lat){ lat.innerText = '正在发起 Shadowsocks AEAD 真连接 204 实测…'; lat.style.color = 'var(--muted)'; }
  runWsProbe({
    nodePath,
    proto: 'ss',
    onResult: (ok, msg) => {
      if(dot) dot.className = 'status-dot ' + (ok ? 'dot-ok' : 'dot-err');
      if(lat){ lat.innerText = msg; lat.style.color = ok ? 'var(--green)' : 'var(--red)'; }
    },
  });
}

function testAllSs(){
  document.querySelectorAll('#ssNodeList .node-card').forEach((el) => {
    const idx = el.dataset.ssIdx;
    if(idx !== undefined) testSsNode(Number(idx));
  });
}

function copyLink(encLink){
  copyRawText(decodeURIComponent(encLink), '节点链接已复制到剪贴板！');
}

function copyAllCurrent(){
  const filtered = getFilteredNodes();
  const links = filtered.map(n => n.link).join('\\n');
  copyRawText(links, '已复制当前筛选的 ' + filtered.length + ' 个节点！');
}

function copyAllSs(){
  let filtered = allSsNodes;
  if(currentRegionFilter !== 'ALL') filtered = filtered.filter(n => n.region === currentRegionFilter);
  const links = filtered.map(n => n.link).join('\\n');
  copyRawText(links, '已复制 ' + filtered.length + ' 个 Shadowsocks 节点链接！');
}

function copySsSub(){
  const subUrl = window.location.origin + document.getElementById('ssSubUrl').value;
  copyRawText(subUrl, 'Shadowsocks 订阅地址已复制：' + subUrl);
}

function zipCrc32(bytes){
  if(!zipCrc32._table){
    const t=new Uint32Array(256);
    for(let i=0;i<256;i++){
      let c=i;
      for(let k=0;k<8;k++)c=(c&1)!==0?(0xedb88320^(c>>>1)):(c>>>1);
      t[i]=c>>>0;
    }
    zipCrc32._table=t;
  }
  const table=zipCrc32._table;
  let crc=0xffffffff;
  for(let i=0;i<bytes.length;i++)crc=table[(crc^bytes[i])&0xff]^(crc>>>8);
  return (crc^0xffffffff)>>>0;
}

function buildClientZipArchive(entries){
  const enc=new TextEncoder();
  const now=new Date();
  const dosTime=((now.getHours()&0x1f)<<11)|((now.getMinutes()&0x3f)<<5)|((now.getSeconds()>>1)&0x1f);
  const dosDate=(((Math.max(1980,now.getFullYear())-1980)&0x7f)<<9)|(((now.getMonth()+1)&0x0f)<<5)|(now.getDate()&0x1f);
  const localParts=[];
  const centralParts=[];
  let offset=0;
  let centralSize=0;
  let count=0;
  for(const entry of entries){
    if(!entry||!entry.name)continue;
    const nameBytes=enc.encode(String(entry.name));
    const dataBytes=entry.data instanceof Uint8Array?entry.data:enc.encode(String(entry.data??''));
    const sum=zipCrc32(dataBytes);
    const size=dataBytes.length;
    const lh=new Uint8Array(30+nameBytes.length);
    const lv=new DataView(lh.buffer);
    lv.setUint32(0,0x04034b50,true);
    lv.setUint16(4,20,true);
    lv.setUint16(6,0x0800,true);
    lv.setUint16(8,0,true);
    lv.setUint16(10,dosTime,true);
    lv.setUint16(12,dosDate,true);
    lv.setUint32(14,sum,true);
    lv.setUint32(18,size,true);
    lv.setUint32(22,size,true);
    lv.setUint16(26,nameBytes.length,true);
    lv.setUint16(28,0,true);
    lh.set(nameBytes,30);
    localParts.push(lh,dataBytes);
    const ch=new Uint8Array(46+nameBytes.length);
    const cv=new DataView(ch.buffer);
    cv.setUint32(0,0x02014b50,true);
    cv.setUint16(4,20,true);
    cv.setUint16(6,20,true);
    cv.setUint16(8,0x0800,true);
    cv.setUint16(10,0,true);
    cv.setUint16(12,dosTime,true);
    cv.setUint16(14,dosDate,true);
    cv.setUint32(16,sum,true);
    cv.setUint32(20,size,true);
    cv.setUint32(24,size,true);
    cv.setUint16(28,nameBytes.length,true);
    cv.setUint16(30,0,true);
    cv.setUint16(32,0,true);
    cv.setUint16(34,0,true);
    cv.setUint16(36,0,true);
    cv.setUint32(38,0,true);
    cv.setUint32(42,offset,true);
    ch.set(nameBytes,46);
    centralParts.push(ch);
    offset+=lh.length+size;
    centralSize+=ch.length;
    count+=1;
  }
  const end=new Uint8Array(22);
  const ev=new DataView(end.buffer);
  ev.setUint32(0,0x06054b50,true);
  ev.setUint16(4,0,true);
  ev.setUint16(6,0,true);
  ev.setUint16(8,count,true);
  ev.setUint16(10,count,true);
  ev.setUint32(12,centralSize,true);
  ev.setUint32(16,offset,true);
  ev.setUint16(20,0,true);
  const out=new Uint8Array(offset+centralSize+end.length);
  let cursor=0;
  for(const p of localParts){out.set(p,cursor);cursor+=p.length;}
  for(const p of centralParts){out.set(p,cursor);cursor+=p.length;}
  out.set(end,cursor);
  return out;
}

function downloadBlob(blob, filename){
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}

function downloadClientConfig(){
  const text = document.getElementById('singboxClientJson')?.value || '';
  if(!text || text.startsWith('点击')){ showToast('配置尚未加载完成'); return; }
  downloadBlob(new Blob([text], { type: 'application/json;charset=utf-8' }), 'beijihu-singbox-config.json');
  showToast('已开始下载 config.json');
}

function copyFullSub(){
  const subUrl = window.location.origin + document.getElementById('subUrl').value;
  copyRawText(subUrl, '订阅地址已复制：' + subUrl);
}

async function copyText(elemId){
  const field = document.getElementById(elemId);
  await copyRawText(field.value, '配置已复制！');
}

let warpLinkCache = '';

function parseAvoidCodeList(raw){
  const list = Array.isArray(raw) ? raw : String(raw || '').split(/[\\s,;]+/);
  const seen = new Set();
  const out = [];
  for(const item of list){
    let cc = String(item || '').trim().toUpperCase();
    if(cc === 'UK') cc = 'GB';
    if(!/^[A-Z]{2}$/.test(cc) || seen.has(cc)) continue;
    seen.add(cc);
    out.push(cc);
  }
  return out;
}

function renderWarpAvoidPills(){
  const input = document.getElementById('warpAvoidRegionsInput');
  const box = document.getElementById('warpAvoidPills');
  if(!box) return;
  const active = new Set(parseAvoidCodeList(input ? input.value : avoidWarpRegions));
  avoidWarpRegions = Array.from(active);
  const pills = ['<span style="font-size:12px;color:var(--muted);">快捷避开/排除国家代码：</span>'];
  for(const cc of WARP_AVOID_PRESETS){
    const on = active.has(cc) ? 'active' : '';
    const meta = WARP_REGIONS.find((r) => r.code === cc);
    const label = cc === 'CN' ? '🇨🇳 CN 中国' : cc === 'RU' ? '🇷🇺 RU 俄罗斯' : cc === 'MO' ? '🇲🇴 MO 澳门' : (meta ? (meta.flag + ' ' + cc + ' ' + meta.name) : cc);
    pills.push(\`<span class="pill \${on}" onclick="toggleAvoidRegion('\${cc}')">\${escapeMarkup(label)}</span>\`);
  }
  box.innerHTML = pills.join('');
}

function toggleAvoidRegion(cc){
  const input = document.getElementById('warpAvoidRegionsInput');
  const current = parseAvoidCodeList(input ? input.value : avoidWarpRegions);
  const next = current.includes(cc) ? current.filter((c) => c !== cc) : [...current, cc];
  avoidWarpRegions = next;
  if(input) input.value = next.join(',');
  renderWarpAvoidPills();
  updateWarpStatusBanner();
}

function clearAvoidRegions(){
  avoidWarpRegions = [];
  const input = document.getElementById('warpAvoidRegionsInput');
  if(input) input.value = '';
  renderWarpAvoidPills();
  saveAvoidRegions();
}

async function saveAvoidRegions(){
  const input = document.getElementById('warpAvoidRegionsInput');
  const msg = document.getElementById('warpAvoidSaveMsg');
  avoidWarpRegions = parseAvoidCodeList(input ? input.value : avoidWarpRegions);
  if(input) input.value = avoidWarpRegions.join(',');
  renderWarpAvoidPills();
  updateWarpStatusBanner();
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ warpAvoidRegions: avoidWarpRegions }),
    });
    const d = await res.json();
    if(d.ok){
      if(msg){
        msg.style.color = 'var(--green)';
        msg.textContent = (avoidWarpRegions.length ? ('✅ 已保存避开国家: ' + avoidWarpRegions.join(', ')) : '✅ 已清空避开国家过滤') + '（存储于 ' + d.backend + '）';
      }
      showToast('WARP 避开国家配置已保存');
      await rebuildWarpProfile();
    }else if(msg){
      msg.style.color = 'var(--red)';
      msg.textContent = d.error || '保存失败';
    }
  }catch(e){
    if(msg){
      msg.style.color = 'var(--red)';
      msg.textContent = '保存异常: ' + e.message;
    }
  }
}

document.addEventListener('input', (ev) => {
  if(ev.target && ev.target.id === 'warpAvoidRegionsInput'){
    renderWarpAvoidPills();
    updateWarpStatusBanner();
  }
});

function updateWarpStatusBanner(){
  const el = document.getElementById('warpRegionStatus');
  if(!el) return;
  const wssEnabled = document.getElementById('cfgWgWssTunnel')?.checked !== false;
  const strictEnabled = Boolean(document.getElementById('warpStrictRegion')?.checked);
  const avoidList = parseAvoidCodeList(document.getElementById('warpAvoidRegionsInput')?.value || avoidWarpRegions);
  const meta = WARP_REGIONS.find((r) => r.code === selectedWarpRegion);
  const configuredMap = new Map(allRegions.map((r) => [r.code, r]));
  const regInfo = selectedWarpRegion ? configuredMap.get(selectedWarpRegion) : null;
  if(!meta){
    el.style.color = avoidList.length ? 'var(--green)' : 'var(--muted)';
    el.textContent = '当前模式：Cloudflare WARP 默认就近调度' +
      (avoidList.length ? (' · 🚫 避开 ' + avoidList.join(',')) : '') +
      (wssEnabled ? ' + TCP 443 WSS TLS 1.3 封装' : '（原生 UDP 2408）');
    return;
  }
  const hasExit = Boolean(regInfo && regInfo.configured);
  el.style.color = hasExit ? 'var(--green)' : 'var(--yellow)';
  el.textContent = '已选落地：' + meta.flag + ' ' + meta.name + ' (' + meta.code + ') · ' +
    (hasExit ? ('已复用 ' + regInfo.exitType.toUpperCase() + ' 独立落地') : '未绑定独立落地（可前往「🌍 国家落地 IP 切换」绑定）') +
    (strictEnabled ? ' · 严格锁区' : '') +
    (wssEnabled ? ' · WSS 443 隧道' : '');
}

function renderWarpRegionPills(){
  const container = document.getElementById('warpRegionPills');
  if(!container) return;
  const configuredSet = new Set(allRegions.filter((r) => r.configured).map((r) => r.code));
  const pills = [
    '<span style="font-size:12px;color:var(--muted);">WARP 快捷切换国家：</span>',
    \`<span class="pill \${selectedWarpRegion===''?'active':''}" onclick="selectWarpRegion('')">🌐 WARP 自动</span>\`
  ];
  for(const r of WARP_REGIONS){
    const active = selectedWarpRegion === r.code ? 'active' : '';
    const mark = configuredSet.has(r.code) ? ' · 已配落地' : '';
    pills.push(\`<span class="pill \${active}" onclick="selectWarpRegion('\${r.code}')">\${r.flag} \${escapeMarkup(r.name)}\${mark}</span>\`);
  }
  container.innerHTML = pills.join('');
  const sel = document.getElementById('warpRegionSelect');
  if(sel) sel.value = selectedWarpRegion;
  updateWarpStatusBanner();
}

function readLocalWarpHistory(){
  try{
    const raw = localStorage.getItem(WARP_HISTORY_STORAGE_KEY);
    if(!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  }catch{
    return [];
  }
}

function writeLocalWarpHistory(items){
  try{
    localStorage.setItem(WARP_HISTORY_STORAGE_KEY, JSON.stringify((items || []).slice(0, 30)));
  }catch{}
}

function buildWarpHistoryPayload(data){
  const avoidList = parseAvoidCodeList(data.avoidRegions || avoidWarpRegions);
  const now = new Date().toISOString();
  const v4Short = String(data.v4 || '').split('/')[0].replace(/[^0-9a-z]/gi, '').slice(-6) || 'node';
  const regionSuffix = data.region ? ('-' + data.region) : '';
  return {
    id: data.historyId || ('warp-' + Date.now().toString(36) + '-' + v4Short),
    label: data.name || ('北极狐-WARP' + (regionSuffix || '-Cloudflare')),
    createdAt: now,
    updatedAt: now,
    profile: {
      privateKey: data.privateKey,
      v4: data.v4,
      v6: data.v6,
      peerPublicKey: data.peerPublicKey,
      reserved: data.reserved,
      endpoint: data.endpoint,
    },
    options: {
      region: data.region || '',
      strictRegion: Boolean(document.getElementById('warpStrictRegion')?.checked),
      wssTunnel: Boolean(data.wssTunnel),
      avoidRegions: avoidList,
      endpoint: data.endpoint || '',
    },
    wireguardConf: data.wireguardConf || data.conf || '',
    singbox: data.singbox || '',
    wireguardLink: data.wireguardLink || data.link || '',
    confFileName: data.confFileName || 'bjh-warp.conf',
    zipFileName: data.zipFileName || 'bjh-warp.zip',
    singboxFileName: data.singboxFileName || 'beijihu-warp-singbox.json',
  };
}

function renderWarpHistory(){
  const container = document.getElementById('warpHistoryList');
  if(!container) return;
  if(!warpHistoryItems.length){
    container.innerHTML = '<div style="color:var(--muted);padding:14px;text-align:center;">暂无 WireGuard / sing-box 历史记录；点击上方「⚡ 注册 / 生成 WARP 节点」后会自动保存。</div>';
    return;
  }
  container.innerHTML = warpHistoryItems.map((item, idx) => {
    const opts = item.options || {};
    const timeStr = item.createdAt ? new Date(item.createdAt).toLocaleString('zh-CN', { hour12: false }) : '未知时间';
    const regionTag = opts.region ? opts.region : 'WARP 智能';
    const avoidTag = Array.isArray(opts.avoidRegions) && opts.avoidRegions.length ? (' · 避开 ' + opts.avoidRegions.join(',')) : '';
    const v4Addr = (item.profile && item.profile.v4) ? item.profile.v4 : '';
    return \`
      <div class="node-card">
        <div class="node-info">
          <div class="node-name">
            <span class="tag-badge tag-proto">WG + sing-box</span>
            <span class="tag-badge tag-best">\${escapeMarkup(regionTag)}\${escapeMarkup(avoidTag)}</span>
            <span>\${escapeMarkup(item.label || '北极狐-WARP')}</span>
          </div>
          <div class="node-detail">时间: \${escapeMarkup(timeStr)} · Endpoint: \${escapeMarkup(opts.endpoint || item.profile?.endpoint || '')} · IPv4: \${escapeMarkup(v4Addr)} · \${opts.wssTunnel !== false ? 'TCP 443 WSS' : '原生 UDP'}</div>
        </div>
        <div class="node-actions" style="flex-wrap:wrap;">
          <button class="btn-sm btn-primary" type="button" onclick="loadWarpHistoryItem(\${idx})">📥 载入</button>
          <button class="btn-sm" type="button" onclick="downloadWarpHistoryConf(\${idx})">⬇️ .conf</button>
          <button class="btn-sm" type="button" onclick="downloadWarpHistorySingbox(\${idx})">⬇️ sing-box</button>
          <button class="btn-sm" type="button" onclick="deleteWarpHistoryByIndex(\${idx})">🗑️ 删除</button>
        </div>
      </div>
    \`;
  }).join('');
}

async function syncWarpHistoryNow(showFeedback = false){
  const badge = document.getElementById('warpHistorySyncBadge');
  const localItems = readLocalWarpHistory();
  try{
    const res = await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'sync', items: localItems }),
    });
    const d = await res.json();
    if(d.ok){
      warpHistoryItems = Array.isArray(d.items) ? d.items : localItems;
      writeLocalWarpHistory(warpHistoryItems);
      renderWarpHistory();
      if(badge){
        badge.style.color = d.persistent ? 'var(--green)' : 'var(--yellow)';
        badge.textContent = d.persistent ? ('✅ 已与云端 ' + d.backend + ' 双向同步 (' + warpHistoryItems.length + ' 条)') : ('⚠️ ' + d.backend + ' (' + warpHistoryItems.length + ' 条)');
      }
      if(showFeedback) showToast('历史记录已双向同步（共 ' + warpHistoryItems.length + ' 条）');
    }
  }catch(e){
    warpHistoryItems = localItems;
    renderWarpHistory();
    if(badge){
      badge.style.color = 'var(--yellow)';
      badge.textContent = '仅本地浏览器缓存 (' + warpHistoryItems.length + ' 条)';
    }
    if(showFeedback) showToast('云端同步失败，已显示本地缓存');
  }
}

async function persistWarpHistoryRecord(entry, silent = false){
  const mergedLocal = [entry, ...readLocalWarpHistory().filter((x) => x.id !== entry.id)].slice(0, 30);
  warpHistoryItems = mergedLocal;
  writeLocalWarpHistory(mergedLocal);
  renderWarpHistory();
  try{
    const res = await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'save', item: entry }),
    });
    const d = await res.json();
    if(d.ok && Array.isArray(d.items)){
      warpHistoryItems = d.items;
      writeLocalWarpHistory(warpHistoryItems);
      renderWarpHistory();
      const badge = document.getElementById('warpHistorySyncBadge');
      if(badge){
        badge.style.color = d.persistent ? 'var(--green)' : 'var(--yellow)';
        badge.textContent = d.persistent ? ('✅ 已与云端 ' + d.backend + ' 双向同步 (' + warpHistoryItems.length + ' 条)') : ('⚠️ ' + d.backend + ' (' + warpHistoryItems.length + ' 条)');
      }
      if(!silent) showToast('已保存当前 WireGuard 与 sing-box 配置到历史');
    }
  }catch{
    if(!silent) showToast('已保存到本地浏览器历史');
  }
}

async function saveCurrentWarpToHistory(){
  if(!lastWarpProfile || !warpLinkCache){
    showToast('请先注册/生成或载入一份 WARP 配置');
    return;
  }
  const conf = document.getElementById('warpConf')?.value || '';
  const singbox = document.getElementById('warpSingbox')?.value || '';
  const entry = buildWarpHistoryPayload({
    ...lastWarpProfile,
    name: selectedWarpRegion ? ('北极狐-WARP-' + selectedWarpRegion) : '北极狐-WARP-Cloudflare',
    region: selectedWarpRegion,
    avoidRegions: avoidWarpRegions,
    wssTunnel: document.getElementById('cfgWgWssTunnel')?.checked !== false,
    wireguardConf: conf,
    singbox,
    wireguardLink: warpLinkCache,
    confFileName: lastWarpFiles.conf,
    zipFileName: lastWarpFiles.zip,
    singboxFileName: lastWarpFiles.singbox,
  });
  await persistWarpHistoryRecord(entry, false);
}

async function loadWarpHistoryItem(idx){
  const item = warpHistoryItems[idx];
  if(!item || !item.profile) return;
  const opts = item.options || {};
  selectedWarpRegion = opts.region || '';
  avoidWarpRegions = parseAvoidCodeList(opts.avoidRegions || []);
  const avoidInput = document.getElementById('warpAvoidRegionsInput');
  if(avoidInput) avoidInput.value = avoidWarpRegions.join(',');
  const wssBox = document.getElementById('cfgWgWssTunnel');
  if(wssBox && opts.wssTunnel !== undefined) wssBox.checked = Boolean(opts.wssTunnel);
  const strictBox = document.getElementById('warpStrictRegion');
  if(strictBox) strictBox.checked = Boolean(opts.strictRegion);
  const epSel = document.getElementById('warpEndpointSelect');
  if(epSel && (opts.endpoint || item.profile.endpoint)) epSel.value = opts.endpoint || item.profile.endpoint;

  lastWarpProfile = { ...item.profile };
  lastWarpFiles = {
    conf: item.confFileName || 'bjh-warp.conf',
    zip: item.zipFileName || 'bjh-warp.zip',
    singbox: item.singboxFileName || 'beijihu-warp-singbox.json',
  };
  warpLinkCache = item.wireguardLink || '';
  const confArea = document.getElementById('warpConf');
  if(confArea) confArea.value = item.wireguardConf || '';
  const sbArea = document.getElementById('warpSingbox');
  if(sbArea) sbArea.value = item.singbox || '';
  renderWarpAvoidPills();
  renderWarpRegionPills();
  // Also regenerate fresh QR/configs via server /api/warp so current tunnel settings match cleanly
  try{
    const res = await fetch('${base}/api/warp', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        profile: lastWarpProfile,
        ...(epSel?.value ? { endpoint: epSel.value } : {}),
        region: selectedWarpRegion,
        avoidRegions: avoidWarpRegions,
        strictRegion: Boolean(strictBox?.checked),
        wssTunnel: wssBox?.checked !== false,
      }),
    });
    const data = await res.json();
    if(data.ok) applyWarpBundle(data);
  }catch{}
  showToast('已载入历史记录：' + (item.label || item.id));
}

function downloadWarpHistoryConf(idx){
  const item = warpHistoryItems[idx];
  if(!item || !item.wireguardConf){ showToast('该记录缺少 .conf 内容'); return; }
  const filename = item.confFileName || 'bjh-warp.conf';
  downloadBlob(new Blob([item.wireguardConf], { type: 'text/plain;charset=utf-8' }), filename);
  showToast('已开始下载 ' + filename);
}

function downloadWarpHistorySingbox(idx){
  const item = warpHistoryItems[idx];
  if(!item || !item.singbox){ showToast('该记录缺少 sing-box 内容'); return; }
  const filename = item.singboxFileName || 'beijihu-warp-singbox.json';
  downloadBlob(new Blob([item.singbox], { type: 'application/json;charset=utf-8' }), filename);
  showToast('已开始下载 ' + filename);
}

async function deleteWarpHistoryByIndex(idx){
  const item = warpHistoryItems[idx];
  if(!item) return;
  warpHistoryItems = warpHistoryItems.filter((_, i) => i !== idx);
  writeLocalWarpHistory(warpHistoryItems);
  renderWarpHistory();
  try{
    const res = await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'delete', id: item.id }),
    });
    const d = await res.json();
    if(d.ok && Array.isArray(d.items)){
      warpHistoryItems = d.items;
      writeLocalWarpHistory(warpHistoryItems);
      renderWarpHistory();
    }
  }catch{}
  showToast('已删除并同步该条历史记录');
}

async function clearWarpHistoryAll(){
  warpHistoryItems = [];
  writeLocalWarpHistory([]);
  renderWarpHistory();
  try{
    await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'clear' }),
    });
  }catch{}
  showToast('已清空 WireGuard 与 sing-box 历史记录');
}

function applyWarpBundle(data){
  lastWarpProfile = {
    endpoint: data.endpoint,
    v4: data.v4,
    v6: data.v6,
    peerPublicKey: data.peerPublicKey,
    privateKey: data.privateKey,
    reserved: data.reserved,
  };
  lastWarpFiles = {
    conf: data.confFileName || 'bjh-warp.conf',
    zip: data.zipFileName || 'bjh-warp.zip',
    singbox: data.singboxFileName || 'beijihu-warp-singbox.json',
  };
  const confArea = document.getElementById('warpConf');
  const conf = data.wireguardConf || data.conf || '';
  if(confArea) confArea.value = conf || '生成响应中缺少 WireGuard 配置，请重试。';
  const sbArea = document.getElementById('warpSingbox');
  if(sbArea) sbArea.value = data.singbox || '响应中缺少新版 sing-box 配置。';
  warpLinkCache = data.wireguardLink || data.link || '';
  const qr = document.getElementById('warpQr');
  const note = document.getElementById('warpQrNote');
  if(data.qrSvg && qr){
    qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qrSvg);
    qr.style.display = 'block';
    if(note) note.innerText = '二维码编码标准 .conf，不含 WARP reserved 字节；如需 TCP 443 WSS 抗封锁与多国落地切换请使用下方 sing-box 配置。';
  }else if(qr){
    qr.removeAttribute('src');
    qr.style.display = 'none';
    if(note) note.innerText = '二维码生成失败，请复制 .conf 文件导入。';
  }
  updateWarpStatusBanner();
}

async function rebuildWarpProfile(){
  const wssTunnel = document.getElementById('cfgWgWssTunnel')?.checked !== false;
  const strictRegion = Boolean(document.getElementById('warpStrictRegion')?.checked);
  const endpoint = document.getElementById('warpEndpointSelect')?.value || '';
  const avoidList = parseAvoidCodeList(document.getElementById('warpAvoidRegionsInput')?.value || avoidWarpRegions);
  if(!lastWarpProfile){
    try{
      await fetch('${base}/api/settings', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({ wgWssTunnel: wssTunnel, warpRegion: selectedWarpRegion, warpAvoidRegions: avoidList }),
      });
    }catch{}
    updateWarpStatusBanner();
    return;
  }
  try{
    const res = await fetch('${base}/api/warp', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        profile: lastWarpProfile,
        ...(endpoint ? { endpoint } : {}),
        region: selectedWarpRegion,
        avoidRegions: avoidList,
        strictRegion,
        wssTunnel,
      }),
    });
    const data = await res.json();
    if(data.ok){
      applyWarpBundle(data);
      const meta = WARP_REGIONS.find((r) => r.code === selectedWarpRegion);
      showToast(meta ? ('已切换 WARP 落地为 ' + meta.flag + ' ' + meta.name) : '已更新 WARP sing-box 配置');
    }
  }catch(e){
    showToast('切换 WARP 落地失败: ' + e.message);
  }
}

function selectWarpRegion(code){
  selectedWarpRegion = code || '';
  renderWarpRegionPills();
  rebuildWarpProfile();
}

function onWarpOptionChange(){
  updateWarpStatusBanner();
  rebuildWarpProfile();
}

async function genWarp(){
  const confArea = document.getElementById('warpConf');
  confArea.value = '正在向 Cloudflare 申请全新 WARP 节点凭证…';
  document.getElementById('warpSingbox').value = '正在申请 WARP 配置…';
  warpLinkCache = '';
  document.getElementById('warpQr').removeAttribute('src');
  document.getElementById('warpQr').style.display = 'none';
  document.getElementById('warpQrNote').innerText = '正在生成配置二维码…';
  try{
    const wssEnabled = document.getElementById('cfgWgWssTunnel')?.checked !== false;
    const strictEnabled = Boolean(document.getElementById('warpStrictRegion')?.checked);
    const endpoint = document.getElementById('warpEndpointSelect')?.value || '';
    const avoidList = parseAvoidCodeList(document.getElementById('warpAvoidRegionsInput')?.value || avoidWarpRegions);
    const qs = new URLSearchParams({
      wss: wssEnabled ? '1' : '0',
      region: selectedWarpRegion || '',
      avoid: avoidList.join(','),
      strict: strictEnabled ? '1' : '0',
      ...(endpoint ? { endpoint } : {}),
    });
    const res = await fetch('${base}/api/warp?' + qs.toString());
    const data = await res.json();
    if(data.ok){
      applyWarpBundle(data);
      const entry = buildWarpHistoryPayload(data);
      await persistWarpHistoryRecord(entry, true);
      showToast('已生成 WARP 与新版 sing-box 配置并保存到历史记录');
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

function downloadWarpConf(){
  const text = document.getElementById('warpConf')?.value || '';
  if(!warpLinkCache || !text || !text.includes('[Interface]')){
    showToast('请先成功生成 WireGuard 配置');
    return;
  }
  const filename = lastWarpFiles.conf || 'bjh-warp.conf';
  downloadBlob(new Blob([text], { type: 'text/plain;charset=utf-8' }), filename);
  showToast('已开始下载 ' + filename);
}

function downloadWarpZip(){
  const text = document.getElementById('warpConf')?.value || '';
  if(!warpLinkCache || !text || !text.includes('[Interface]')){
    showToast('请先成功生成 WireGuard 配置');
    return;
  }
  const confName = lastWarpFiles.conf || 'bjh-warp.conf';
  const zipName = lastWarpFiles.zip || 'bjh-warp.zip';
  const zipBytes = buildClientZipArchive([{ name: confName, data: text }]);
  downloadBlob(new Blob([zipBytes], { type: 'application/zip' }), zipName);
  showToast('已开始下载 ' + zipName + '（内含 ' + confName + '）');
}

function downloadWarpSingbox(){
  const text = document.getElementById('warpSingbox')?.value || '';
  if(!text || !text.trim().startsWith('{')){
    showToast('请先成功生成 sing-box WARP 配置');
    return;
  }
  const filename = lastWarpFiles.singbox || 'beijihu-warp-singbox.json';
  downloadBlob(new Blob([text], { type: 'application/json;charset=utf-8' }), filename);
  showToast('已开始下载 ' + filename + '，可在安卓 SFA 直接导入');
}

function copyWarpLink(){
  if(warpLinkCache){
    copyRawText(warpLinkCache, 'wireguard:// 链接已复制！');
  }else{
    showToast('请先生成节点');
  }
}

renderWarpAvoidPills();
renderWarpRegionPills();
syncWarpHistoryNow(false);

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
