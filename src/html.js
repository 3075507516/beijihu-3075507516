// HTML templates for login & admin panel.
// Accessible mobile-friendly glass UI with collapsible panels, separated Android client JSON views,
// ECH & network-aware random preferred IP switches, and local theme preference.
import { FOX_AVATAR } from './avatar.js';
import { evpBytesToKey } from './vless-core.js';
import {
  BUILTIN_PROXYIPS,
  POPULAR_REGIONS,
  TIMEZONE_OPTIONS,
  REGION_TIMEZONES,
  resolveEffectiveTimezone,
} from './regions.js';
import { DEFAULT_PREFERRED, buildXrayVisionTemplate } from './nodes.js';
import { WARP_ENDPOINTS } from './warp.js';

const escapeHtml = (value) =>
  String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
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
body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.9);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light input{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm,body.theme-light .card>.theme-toggle{background:#fff;color:#172033;border-color:#b8c5d8}
body.theme-light .err{background:#fff1f2;color:#9f1239;border-color:#fecdd3}
@media(max-width:640px){body{padding:14px}.card{padding:20px}.brand h1{font-size:18px}}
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
  ${errorMessage ? `<div class="err">${escapeHtml(errorMessage)}</div>` : ''}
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

export function panelPage({
  uuid,
  ssPassword = '',
  host,
  reqHost = '',
  wsPath = '',
  passwordBackend,
  base = '',
  subPrefix = '',
  runtimeSettings = {},
  storageHealth = {},
  tlsDiagnostics = {},
  routeDiagnostics = { ok: true, warnings: [] },
  serverEpochMs = Date.now(),
  antiDetection = {},
  platform = 'cloudflare',
  tcpSupported = platform !== 'vercel',
  udpRelaySupported = false,
}) {
  const effectiveHost = String(host || reqHost || '');
  const isDefaultWorkersDomain = /\.(?:workers\.dev|pages\.dev)$/i.test(effectiveHost);
  const isLocalHost = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)$/i.test(effectiveHost);
  const domainAdvice = isDefaultWorkersDomain
    ? '⚠️ 当前使用默认 *.workers.dev / *.pages.dev 域名，在中国大陆几乎全网被 DNS 污染与 SNI 阻断（易导致客户端真连接 -1ms / 超时）！如需大陆可用，请务必绑定自定义域名并配合优选 IP（Pages 设置 → Custom domains 绑定域名后，在下方填入 DOMAIN 并保存）。'
    : isLocalHost
      ? 'ℹ️ 当前为本地调试域名。正式上线到大陆网络使用前，请绑定自定义域名并配置优选入口。'
      : '✅ 已绑定自定义域名 (' + effectiveHost + ')，避免了 *.workers.dev 黑名单 SNI；搭配下方优选入口可进一步提升大陆连通性与速度。';
  const defaultPreferredText = DEFAULT_PREFERRED.map((p) => `${p.addr}:${p.port}#${p.note}`).join('\n');
  const kvHealth = storageHealth?.kv || { bound: false, ok: false, state: 'unbound', kind: 'KV 存储', label: '未绑定（使用环境变量/内存）' };
  const dbHealth = storageHealth?.db || { bound: false, ok: false, state: 'unbound', kind: 'D1 数据库', label: '未绑定（可选）' };
  const healthDotClass = (h) => (h?.state === 'connected' ? 'dot-ok' : h?.state === 'error' ? 'dot-err' : 'dot-idle');
  const activeTimezone = runtimeSettings.timezone || '';
  const resolvedTz = resolveEffectiveTimezone(activeTimezone, runtimeSettings.warpRegion || '');
  const tlsModeVal = runtimeSettings.tlsMode || 'auto';
  const tlsStatusText = tlsDiagnostics?.mismatchWarning
    ? `⚠️ ${tlsDiagnostics.mismatchWarning}`
    : `✅ ${tlsDiagnostics?.directTls === false ? `明文 HTTP/WS (端口 ${tlsDiagnostics?.directPort || 80})` : `TLS 1.3 (端口 ${tlsDiagnostics?.directPort || 443})`} · 探测源协议: ${String(tlsDiagnostics?.detectedProto || 'https').toUpperCase()}`;
  const routeStatusText = routeDiagnostics?.ok !== false
    ? `✅ 路由无冲突 (管理前缀: ${routeDiagnostics?.adminBase || base || '/'} · WS前缀: ${routeDiagnostics?.wsPrefix || '/'})`
    : `⚠️ ${(routeDiagnostics.warnings || []).join('；')}`;

  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>北极狐 · VLESS / Shadowsocks / WireGuard 节点中心</title>
<meta name="theme-color" content="#111827">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937;--green:#10b981;--yellow:#f59e0b;--red:#ef4444}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:20px;overflow-x:hidden}
.container{max-width:1160px;margin:0 auto;width:100%}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid rgba(255,255,255,0.06);flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px;min-width:0}
.brand h1{font-size:19px;font-weight:700;line-height:1.3}
.brand p{font-size:11px;color:var(--muted);letter-spacing:1.5px;margin-top:2px}
.header-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.btn-sm{padding:8px 13px;min-height:38px;border-radius:9px;border:1px solid var(--border);background:#1e293b;color:var(--text);font-size:13px;cursor:pointer;text-decoration:none;transition:all .15s;display:inline-flex;align-items:center;justify-content:center;gap:5px;white-space:nowrap}
.btn-sm:hover{background:#334155}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent-2));border:none;color:#fff}

.card{background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(148,163,184,.18);border-radius:16px;padding:18px;margin-bottom:18px;box-shadow:0 22px 60px -25px rgba(0,0,0,.55)}
.card-title{font-size:15px;font-weight:600;margin-bottom:14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}

details.collapsible-card>summary.collapsible-summary,
details.collapsible-sub>summary.sub-summary{list-style:none;cursor:pointer;user-select:none;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
details.collapsible-card>summary::-webkit-details-marker,
details.collapsible-sub>summary::-webkit-details-marker{display:none}
details.collapsible-card>summary.collapsible-summary{margin-bottom:0;font-size:15px;font-weight:600}
details.collapsible-card[open]>summary.collapsible-summary{margin-bottom:14px}
details.collapsible-sub>summary.sub-summary{font-size:13.5px;font-weight:600;margin-bottom:0}
details.collapsible-sub[open]>summary.sub-summary{margin-bottom:10px;padding-bottom:8px;border-bottom:1px dashed rgba(148,163,184,0.18)}
.chev-hint{font-size:12px;color:var(--muted);font-weight:500}
details[open]>summary .chev-open{display:none}
details:not([open])>summary .chev-close{display:none}

.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.meta-item{background:#0f172a;border:1px solid var(--border);border-radius:12px;padding:12px;min-width:0}
.meta-label{font-size:12px;color:var(--muted);margin-bottom:6px;font-weight:500}
.meta-value{font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}

.nav-tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.tab-btn{padding:9px 14px;min-height:40px;border-radius:10px;border:1px solid var(--border);background:#0f172a;color:var(--muted);font-size:13px;cursor:pointer;font-weight:500;transition:all .15s;white-space:nowrap}
.tab-btn.active{background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff;border-color:transparent}

.filter-bar{display:flex;align-items:center;gap:8px;margin-bottom:12px;flex-wrap:wrap}
.pill{padding:6px 12px;min-height:32px;border-radius:20px;font-size:12px;cursor:pointer;background:#1e293b;border:1px solid var(--border);color:var(--muted);display:inline-flex;align-items:center;gap:4px}
.pill.active{background:var(--accent);color:#fff;border-color:var(--accent)}

.quick-switch-bar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:12px;border-radius:12px;background:rgba(15,23,42,.72);border:1px solid rgba(99,102,241,.28);margin-bottom:14px}
.switch-chip{display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:10px;border:1px solid var(--border);background:#0f172a;cursor:pointer;font-size:13px;color:var(--text)}
.refresh-alert{display:none;margin-bottom:14px;padding:12px 14px;border-radius:12px;background:rgba(245,158,11,0.16);border:1px solid rgba(245,158,11,0.55);color:#fcd34d;font-size:13px;line-height:1.6;font-weight:600}
.refresh-alert.show{display:block}

.node-list{display:grid;grid-template-columns:1fr;gap:10px}
.node-card{background:#0f172a;border:1px solid var(--border);border-radius:12px;padding:14px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.node-info{flex:1;min-width:0}
.node-name{font-size:14px;font-weight:600;margin-bottom:4px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.tag-badge{padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}
.tag-best{background:rgba(245,158,11,0.2);color:#fbbf24;border:1px solid rgba(245,158,11,0.4)}
.tag-proto{background:#1e293b;color:#a5b4fc;border:1px solid #3730a3}
.node-detail{font-size:12px;color:var(--muted);font-family:ui-monospace,monospace;word-break:break-all;line-height:1.5}
.node-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}

.status-dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:4px}
.dot-idle{background:var(--muted)}
.dot-ok{background:var(--green)}
.dot-err{background:var(--red)}

textarea,pre{width:100%;background:#0a0f1d;border:1px solid var(--border);border-radius:10px;padding:12px;color:#e2e8f0;font-family:ui-monospace,Menlo,monospace;font-size:12px;line-height:1.5;resize:vertical}
.sub-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}

footer{text-align:center;font-size:12px;color:var(--muted);margin-top:32px;padding-top:18px;border-top:1px solid rgba(255,255,255,0.06)}
.brand-avatar{width:48px!important;height:48px!important;padding:0!important;object-fit:cover;border-radius:50%!important;border:2px solid rgba(255,255,255,.72);box-shadow:0 8px 24px #fb923c44;flex:none}
.theme-toggle{font-weight:700;white-space:nowrap}
.uuid-tools{display:flex;align-items:center;gap:7px;margin-top:9px;flex-wrap:wrap}
.uuid-tools input{min-width:160px;flex:1;padding:9px 10px;border:1px solid var(--border);border-radius:8px;background:#0f172a;color:var(--text);font:12px ui-monospace,monospace}
.help-note{font-size:11.5px;color:var(--muted);margin-top:8px;line-height:1.6}
.node-card,.meta-item,.tab-btn,.pill{transition:background .2s,border-color .2s,transform .2s}
.node-card:hover{border-color:var(--accent)}

.warp-result-grid{display:grid;grid-template-columns:minmax(0,1fr) 250px;gap:16px;align-items:start}
.warp-qr-card{padding:14px;border:1px solid var(--border);border-radius:12px;background:rgba(15,23,42,.48);text-align:center}
.warp-qr{display:block;width:min(100%,210px);aspect-ratio:1;margin:8px auto;padding:8px;border-radius:12px;background:#fff;image-rendering:pixelated}
.local-proxy-grid{margin:14px 0}
.proxy-explainer{font-size:13px;line-height:1.65;margin-bottom:14px}
.region-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:12px}
.region-card{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:12px}
.region-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:13px;font-weight:600;gap:8px;flex-wrap:wrap}
.region-input{width:100%;padding:9px 10px;border-radius:8px;border:1px solid var(--border);background:#090d16;color:var(--text);font:12px ui-monospace,monospace;margin-bottom:8px}
.region-status{font-size:11px;color:var(--muted);line-height:1.5;min-height:18px}
.sub-controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
select.btn-sm{appearance:auto}
.client-selector-bar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}

body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;--green:#059669;--yellow:#b45309;--red:#dc2626;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.92);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light .meta-item,body.theme-light .tab-btn,body.theme-light .pill,body.theme-light .node-card,body.theme-light .region-card,body.theme-light .quick-switch-bar,body.theme-light .switch-chip{background:#f5f7fb;color:var(--text);border-color:#dbe3ef}
body.theme-light input,body.theme-light textarea,body.theme-light pre{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .tag-proto{background:#eef2ff;color:#4338ca;border-color:#c7d2fe}
body.theme-light .tag-best{background:#fff7db;color:#92400e;border-color:#fde68a}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm{background:#fff;color:#172033;border-color:#b8c5d8}
body.theme-light .btn-sm:hover{background:#e9eff8;color:#111827}
body.theme-light .btn-primary,body.theme-light .btn-primary:hover{background:linear-gradient(135deg,#4f46e5,#6d28d9);color:#fff;border-color:transparent}
body.theme-light .warp-qr-card{background:#f5f7fb;border-color:#dbe3ef}
body.theme-light .refresh-alert{background:#fffbeb;color:#92400e;border-color:#f59e0b}
.btn-sm:focus-visible,.tab-btn:focus-visible,.pill:focus-visible{outline:3px solid #a5b4fc;outline-offset:2px}

@media(max-width:760px){
  .warp-result-grid{grid-template-columns:1fr}
  .warp-qr-card{max-width:300px;margin:0 auto;width:100%}
  .nav-tabs{flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;padding-bottom:6px;scrollbar-width:thin}
}
@media(max-width:640px){
  body{padding:10px}
  .card{padding:14px;border-radius:14px;margin-bottom:14px}
  header{margin-bottom:12px;padding-bottom:10px}
  .brand h1{font-size:16px}
  .brand p{font-size:10px;letter-spacing:1px}
  .card-title{flex-direction:column;align-items:flex-start}
  .sub-controls,.sub-bar,.quick-switch-bar{width:100%}
  .sub-controls>*,.sub-bar>*{flex:1 1 auto}
  .node-card{align-items:flex-start;flex-direction:column}
  .node-actions{width:100%}
  .node-actions button{flex:1}
  select.btn-sm,.region-input{width:100%!important;max-width:none!important}
  .meta-grid,.region-grid{grid-template-columns:1fr}
}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <img class="brand-avatar" src="${FOX_AVATAR}" alt="北极狐头像">
      <div>
        <h1>北极狐 · VLESS / Shadowsocks / WARP 节点中心</h1>
        <p>VLESS · Shadowsocks (WS + TLS 1.3 + ECH) · 多平台多客户端</p>
      </div>
    </div>
    <div class="header-actions">
      <button class="btn-sm theme-toggle" type="button" onclick="toggleTheme()" aria-label="切换日间或夜间模式">☼ / ☾</button>
      <a class="btn-sm" href="${base}/logout">退出登录</a>
    </div>
  </header>

  <details class="card collapsible-card" id="envInfoDetails" open>
    <summary class="card-title collapsible-summary">
      <span>🔑 当前环境信息 (${escapeHtml(String(platform).toUpperCase())})</span>
      <span class="chev-hint">
        <span style="margin-right:8px;">存储: ${escapeHtml(passwordBackend)}</span>
        <span class="chev-open">点击收起 ▴</span>
        <span class="chev-close">点击展开 ▾</span>
      </span>
    </summary>
    <div class="collapsible-body">
      <div class="sub-bar" style="margin-top:0;margin-bottom:12px;">
        <button class="btn-sm" type="button" onclick="refreshStorageHealth()">🔄 刷新 KV / 数据库状态</button>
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
          <div class="meta-label">多协议 / 多 CDN 订阅地址 (VLESS / Shadowsocks)</div>
          <div class="meta-value" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <select id="subTypeSelect" class="btn-sm" onchange="updateSubUrl()" aria-label="订阅协议类型">
              <option value="all" selected>综合 (VLESS + Shadowsocks)</option>
              <option value="vless">仅 VLESS</option>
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
            <button class="btn-sm btn-primary" type="button" onclick="copyFullSub()">复制订阅</button>
          </div>
        </div>
      </div>
    </div>
  </details>

  <div id="subRefreshNotice" class="refresh-alert" role="status">
    ⚠️ <strong>历史节点已过有效期，请在对应软件（v2rayNG / Karing / NekoBox / sing-box / Clash）刷新订阅。</strong>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes',this)">🌐 全部节点 (<span id="nodeCountBadge">24</span>)</button>
    <button class="tab-btn" onclick="switchTab('ss',this)">🔐 Shadowsocks (<span id="ssCountBadge">12</span>)</button>
    <button class="tab-btn" onclick="switchTab('china',this)">🇨🇳 大陆优选与 PROXYIP</button>
    <button class="tab-btn" onclick="switchTab('landing',this)">🌍 国家落地 IP 切换</button>
    <button class="tab-btn" onclick="switchTab('wireguard',this)">🛡️ WireGuard / WARP 隧道</button>
    <button class="tab-btn" onclick="switchTab('clients',this)">📑 客户端 JSON / Clash</button>
    <button class="tab-btn" onclick="switchTab('guide',this)">📖 部署与使用指南</button>
    <button class="tab-btn" onclick="switchTab('settings',this)">⚙️ 设置</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>VLESS / Shadowsocks over WebSocket + TLS 多区域节点</span>
        <div class="sub-controls">
          <select id="nodeCountSelect" class="btn-sm" onchange="onSubConfigChange()" aria-label="订阅节点数量">
            <option value="10">每协议 10 节点（10 个优选 IP）</option>
            <option value="12" selected>每协议 12 节点（10 优选 IP + 12 国）</option>
            <option value="24">每协议 24 节点</option>
            <option value="36">每协议 36 节点</option>
            <option value="50">每协议 50 节点</option>
          </select>
          <button class="btn-sm btn-primary" type="button" onclick="loadNodes()">🔄 重新生成</button>
          <button class="btn-sm" type="button" onclick="testAllLatency()">⚡ 从本机测试隧道</button>
          <button class="btn-sm" type="button" onclick="copyAllCurrent()">📋 复制当前节点</button>
        </div>
      </div>

      <div class="quick-switch-bar">
        <label class="switch-chip">
          <input type="checkbox" id="quickEchToggle" ${runtimeSettings.enableEch ? 'checked' : ''} onchange="toggleEchQuick(this.checked)" style="width:auto;">
          <span>🔐 ECH 开关 (Encrypted Client Hello)</span>
        </label>
        <label class="switch-chip">
          <input type="checkbox" id="quickRandomToggle" ${runtimeSettings.randomPreferred ? 'checked' : ''} onchange="toggleRandomPreferredQuick(this.checked)" style="width:auto;">
          <span>🎲 一键开启随机优选（按订阅网络自动下发官方优选）</span>
        </label>
        <button class="btn-sm btn-primary" type="button" onclick="toggleRandomPreferredQuick(!document.getElementById('quickRandomToggle').checked, true)">⚡ 一键切换随机优选并保存</button>
        <span id="detectedNetBadge" style="font-size:12px;color:var(--muted);">当前探测网络: 自动</span>
      </div>

      <div id="protoFilterBar" class="filter-bar" style="margin-bottom:8px;">
        <span style="font-size:12px;color:var(--muted);">按协议筛选：</span>
        <span class="pill active" onclick="filterProto('ALL',this)">全部协议</span>
        <span class="pill" onclick="filterProto('vless',this)">VLESS (WS+TLS)</span>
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
      <div class="meta-item" style="margin-top:12px;border-color:${tcpSupported ? 'rgba(16,185,129,0.45)' : 'rgba(245,158,11,0.5)'};">
        <div class="meta-label" style="color:${tcpSupported ? 'var(--green)' : 'var(--yellow)'};">
          ${tcpSupported ? `✅ 当前平台 (${escapeHtml(String(platform).toUpperCase())}) 支持产生有效 TCP 真连接节点` : '⚠️ 当前为 Vercel Serverless：仅托管面板与订阅，不支持入站 TCP/WS 隧道'}
        </div>
        <div style="font-size:12px;color:var(--muted);line-height:1.65;">
          • <strong>支持产生有效 TCP 节点的平台：</strong><strong>Cloudflare Workers / Pages</strong>、<strong>Docker / 独立 VPS</strong>、<strong>cloady.io / ClawCloud / Zeabur / Koyeb</strong>、<strong>Render / Railway / Fly.io</strong>、<strong>独角鲸等 Node.js 容器平台</strong>（非 CF 平台未设置 <code>PREFERRED_IPS</code> 时会自动切为 <code>direct</code> 直连本机域名/IP，避免误连 CF Anycast 导致无真连接）。<br>
          • 默认已为 VLESS / Shadowsocks 内置 <strong>10 个 Cloudflare 优选 IP</strong>（开启上方「随机优选」后按运营商动态下发）。如需切换单个国家的真实出站 IP，请前往「🌍 国家落地 IP 切换」绑定该国出口。
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 1.2: MAINLAND CHINA & TRUE CONNECTION DIAGNOSTICS -->
  <div id="tab-china" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🇨🇳 中国大陆可用性与「真连接」全链路诊断</span>
        <div class="sub-controls">
          <button class="btn-sm btn-primary" type="button" onclick="runTrueConnDiag()">🩺 一键执行真连接诊断</button>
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
        <div class="meta-item">
          <div class="meta-label">阶段 3：全球时区与协议时间戳校验</div>
          <div class="meta-value" id="diagClockStatus" style="font-family:inherit;line-height:1.55;">✅ VLESS / Shadowsocks AEAD 无时间戳窗口限制，全球时区通用；当前生效时区: <strong>${escapeHtml(resolvedTz)}</strong></div>
        </div>
        <div class="meta-item">
          <div class="meta-label">阶段 4：SSL/TLS 加密模式匹配检测</div>
          <div class="meta-value" id="diagTlsStatus" style="font-family:inherit;line-height:1.55;color:${tlsDiagnostics?.mismatchWarning ? 'var(--yellow)' : 'var(--green)'};">${escapeHtml(tlsStatusText)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">阶段 5：Worker 路由隔离与前缀冲突检测</div>
          <div class="meta-value" id="diagRouteStatus" style="font-family:inherit;line-height:1.55;color:${routeDiagnostics?.ok === false ? 'var(--yellow)' : 'var(--green)'};">${escapeHtml(routeStatusText)}</div>
        </div>
      </div>
      <p class="help-note">说明：① <strong>VLESS / Shadowsocks AEAD 不对时间戳加窗口校验</strong>，跨时区不会断开，但系统时差过大（&gt;60s）会影响 TLS 1.3 证书与地区防风控；② 若 SSL/TLS 模式与反代不匹配（如 Cloudflare 选 <code>Flexible</code> 而源站强制 HTTPS），会造成重定向循环或真连接失败；③ <strong>访问套 CF 站</strong>（如 ChatGPT / <code>cp.cloudflare.com</code>）需配合 <code>PROXYIP</code>（默认已内置 6 组多区容灾池 + 健康记忆）或 <code>NAT64</code>；④ <strong>Cloudflare Pages 部署必看</strong>：务必通过 <code>npm run build</code> 生成 <code>public/_worker.js</code> 与 <code>public/_routes.json</code>（全量路由 <code>/*</code>），并绑定自定义域名避免 <code>*.pages.dev</code> 被 SNI 阻断。</p>
    </div>

    <div class="card">
      <div class="card-title">
        <span>⚙️ 大陆优化、全局时区、SSL/TLS 模式与 WebSocket 路径设置</span>
        <button class="btn-sm btn-primary" type="button" onclick="saveChinaSettings()">💾 保存并刷新节点</button>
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
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">自定义 WebSocket 路径 (WS_PATH，例如 /vless 或留空默认)</div>
          <input class="region-input" style="margin:0;" id="cfgWsPath" type="text" placeholder="例如 /vless（留空则默认 /?ed=2560）" value="${escapeHtml(runtimeSettings.wsPath || '')}">
          <div class="help-note">推荐与「关闭 Early Data (?ed=2560)」搭配使用，生成标准干净路径：<code>path=%2Fvless&amp;security=tls&amp;encryption=none&amp;insecure=0&amp;allowInsecure=0</code>。</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">NAT64 IPv6 自动穿透兜底（无 PROXYIP 时推荐开启）</div>
          <input class="region-input" style="margin:0;" id="cfgNat64" type="text" placeholder="填 true 启用默认前缀，或自定义 IPv6 前缀" value="${escapeHtml(runtimeSettings.nat64 || '')}">
        </div>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">🕰️ 全局时区切换 (TIMEZONE，确保地区 TCP 真连接与时间同步)</div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <select id="cfgTimezone" class="btn-sm" style="flex:1;min-width:200px;" onchange="onTimezoneChanged(this.value)">
              ${TIMEZONE_OPTIONS.map((tz) => `<option value="${escapeHtml(tz.value)}" ${activeTimezone === tz.value ? 'selected' : ''}>${escapeHtml(tz.label)}</option>`).join('')}
            </select>
            <button class="btn-sm" type="button" onclick="autoMatchRegionTimezone()">🔄 按地区自动匹配时区</button>
          </div>
          <div id="timezonePreview" class="help-note">当前时区 (${escapeHtml(resolvedTz)})：加载中…</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">🔒 SSL/TLS 加密模式 (TLS_MODE，防止 525/526/重定向循环)</div>
          <select id="cfgTlsMode" class="btn-sm" style="width:100%;">
            <option value="auto" ${tlsModeVal === 'auto' ? 'selected' : ''}>🤖 自动匹配（HTTPS 走 443 TLS；直连 HTTP 端口自动免 TLS）</option>
            <option value="tls" ${tlsModeVal === 'tls' ? 'selected' : ''}>🔒 强制 Full / Full (Strict) TLS 443（有证书反代 / CF 推荐）</option>
            <option value="flexible" ${tlsModeVal === 'flexible' ? 'selected' : ''}>⚠️ Cloudflare Flexible 灵活模式（边缘 HTTPS · 回源 HTTP）</option>
            <option value="none" ${tlsModeVal === 'none' ? 'selected' : ''}>🌐 明文 WebSocket 无 TLS（纯 HTTP 端口 / 独角鲸免证书）</option>
          </select>
          <div class="help-note">若在 CF 控制台使用 Flexible 而源站强制 HTTPS 会导致重定向循环；小鸡/独角鲸平台直接用分配的 HTTP 端口时选「自动匹配」或「明文 WS」。</div>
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
      <div class="meta-item" style="margin-bottom:12px;display:flex;flex-direction:column;gap:10px;">
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgEnableEch" ${runtimeSettings.enableEch ? 'checked' : ''} style="width:auto;">
          <span>🔐 启用 ECH (Encrypted Client Hello)：隐藏真实 SNI，写入 <code>ech=cloudflare-ech.com+https://dns.alidns.com/dns-query</code>（v2rayNG / sing-box / Karing / Clash）</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgRandomPreferred" ${runtimeSettings.randomPreferred ? 'checked' : ''} style="width:auto;">
          <span>🎲 启用订阅「随机优选」：每次拉取订阅根据请求端网络（电信 / 联通 / 移动 / 全球）自动随机分配对应官方 Cloudflare 优选 IP</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgDisableEarlyData" ${runtimeSettings.disableEarlyData ? 'checked' : ''} style="width:auto;">
          <span>🧹 关闭 Early Data (?ed=2560)：消除 <code>Sec-WebSocket-Protocol</code> 大头，使路径干净兼容国内严格网关与所有 Xray/sing-box 客户端</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgEnableFragment" ${runtimeSettings.enableFragment ? 'checked' : ''} style="width:auto;">
          <span>🧩 启用 TLS Fragment 抗 SNI 阻断（写入 vless:// 参数）</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgIncludeNoTls" ${runtimeSettings.includeNoTls ? 'checked' : ''} style="width:auto;">
          <span>🌐 额外生成 80 端口免 TLS WS 备用节点（应对极端 SNI 干扰）</span>
        </label>
      </div>
      <div id="chinaSaveMsg" class="help-note"></div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>☁️ 多 CDN 真连接代理生成（Cloudflare / 腾讯云 CDN·EdgeOne / 阿里云 CDN·ESA）</span>
        <button class="btn-sm btn-primary" type="button" onclick="saveChinaSettings()">💾 保存 CDN 配置并生成节点</button>
      </div>
      <p class="help-note" style="margin-top:0;margin-bottom:12px;">支持 VLESS / Shadowsocks 直接生成经由 <strong>腾讯云 CDN / EdgeOne</strong> 与 <strong>阿里云 CDN / DCDN / ESA</strong> 加速的有效真连接节点。程序会自动将腾讯云与阿里云节点的 <code>Host/SNI</code> 指向下方域名，并自动移除会触发国内 CDN WAF 拦截的 <code>?ed=2560</code>。</p>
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

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>📘 详细易懂教程：如何获取自己的 PROXYIP？</span>
        <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开阅读 ▾</span></span>
      </summary>
      <div style="font-size:13px;line-height:1.8;color:var(--text);">
        <p><strong>1. 什么是 PROXYIP？和「优选 IP」有什么区别？</strong><br>
        • <strong>优选 IP（PREFERRED_IPS）</strong>：决定「你的手机/电脑 → Cloudflare 边缘」这段路更快、不被墙，决定客户端连接地址。<br>
        • <strong>PROXYIP</strong>：决定「Cloudflare Workers → 目标网站（尤其是套了 Cloudflare CDN 的网站如 ChatGPT、1.1.1.1）」这后半段路怎么绕开 CF 内网限制。没有 PROXYIP，访问 CF CDN 站点就会直接返回 0 字节（表现为“有延迟无真连接”）。</p>
        <p style="margin-top:8px;"><strong>2. 四种最简单获取 PROXYIP 的途径：</strong><br>
        ① <strong>直接使用上方 10 个内置 PROXYIP（零门槛推荐）</strong>。<br>
        ② <strong>网络空间测绘搜索（FOFA / Hunter / Quake）</strong>：搜索 <code>server=="cloudflare" &amp;&amp; port=="443" &amp;&amp; header="Forbidden" &amp;&amp; country!="CN"</code> 并粘贴进上方实测。<br>
        ③ <strong>用开源测速工具批量筛选</strong>（CloudflareST / CheckProxyIP）。<br>
        ④ <strong>1 分钟在海外 VPS 自建独享 PROXYIP</strong>：Nginx stream 443 转发（<code>proxy_pass $ssl_preread_server_name:443</code>）。</p>
      </div>
    </details>
  </div>

  <!-- TAB 1.5: LANDING IP & ANTI-IP-CHECK -->
  <div id="tab-landing" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🌍 全球落地 IP 与防 IP 检测中心</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="checkCoreRegions()">🔍 一键检测核心 6 国出口 IP</button>
          <button class="btn-sm btn-primary" type="button" onclick="saveRegions()">💾 保存落地配置</button>
        </div>
      </div>
      <div class="meta-item" style="margin-bottom:14px;">
        <div class="meta-label" style="color:var(--accent);">🔄 VLESS / Shadowsocks / WARP 节点如何更换国家落地 IP？（详细操作说明）</div>
        <div style="font-size:12.5px;line-height:1.7;">
          <strong>方法 A · 在下方国家卡片填写该国代理（SOCKS5/HTTP/ProxyIP）：</strong><br>
          • <code>socks5://用户名:密码@IP:端口</code>（推荐住宅/ISP SOCKS5，解锁流媒体与防风控最佳）<br>
          • <code>http://用户名:密码@IP:端口</code> 或 <code>IP:端口</code>（该国可用 ProxyIP）或 <code>nat64:IPv6前缀</code><br>
          填入后点击右上角 <strong>「💾 保存落地配置」</strong>（如要在面板重启/跨设备持久留存需绑定 <code>KV</code> 或 <code>D1 数据库</code>；不绑定时可通过环境变量 <code>EXIT_US</code> / <code>EXIT_JP</code> 等永久生效），再点 <strong>「检测出口 IP」</strong> 核验真实归属地与 ASN。<br>
          <strong>方法 B · 切换后同步生效于 WireGuard / sing-box / Karing / NekoBox / v2rayNG：</strong>所有节点路径会自动带上 <code>/region=国家代码</code> 指向对应国家出口。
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
        <span style="font-size:12px;color:var(--muted);">所有选区支持手机一键展开/收拢</span>
      </div>

      <div class="meta-grid" style="margin-bottom:14px;">
        <details class="meta-item collapsible-sub" style="border-color:rgba(16,185,129,0.4);" open>
          <summary class="sub-summary">
            <span>🔒 HTTPS / TLS 1.3 + WebSocket 隧道与接入地址</span>
            <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
          </summary>
          <label style="display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600;color:var(--text);cursor:pointer;margin-bottom:8px;">
            <input type="checkbox" id="cfgWgWssTunnel" ${runtimeSettings.wgWssTunnel !== false ? 'checked' : ''} onchange="onWarpOptionChange()" style="width:auto;">
            <span>全部流量走 HTTPS/TLS 1.3 + WebSocket (TCP 443) 隧道</span>
          </label>
          <div style="font-size:12px;color:var(--muted);line-height:1.6;">开启后，导出的安卓 JSON（sing-box / Karing / NekoBox / v2rayNG）会封装为标准 <code>VLESS + WS + TLS 1.3 (TCP 443 / alpn: http/1.1)</code>，伪装为普通网页 HTTPS 访问并支持真正切换 12 国落地 IP，解决原生 WireGuard UDP 端口被封锁与国家不生效的问题。</div>
          <div style="margin-top:10px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="font-size:12px;color:var(--muted);">对端接入地址 (Endpoint)：</span>
            <select id="warpEndpointSelect" class="btn-sm" onchange="onWarpOptionChange()" aria-label="选择 WARP Endpoint">
              ${WARP_ENDPOINTS.map((ep, idx) => `<option value="${escapeHtml(ep)}">${escapeHtml(ep)}${idx === 0 ? ' (默认域名)' : ' (优选 Anycast IP · 免 DNS)'}</option>`).join('')}
            </select>
          </div>
        </details>

        <details id="warpRegionSection" class="meta-item collapsible-sub" style="border-color:rgba(99,102,241,0.45);" open>
          <summary class="sub-summary">
            <span>🌍 WARP 节点落地国家/地区选择</span>
            <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
          </summary>
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
            <select id="warpRegionSelect" class="btn-sm" onchange="selectWarpRegion(this.value)" aria-label="选择 WARP 落地国家" style="width:100%;">
              <option value="">🌐 WARP 默认智能调度 (Cloudflare)</option>
              ${POPULAR_REGIONS.map((r) => `<option value="${r.code}" ${runtimeSettings.warpRegion === r.code ? 'selected' : ''}>${r.flag} ${escapeHtml(r.name)} (${r.code})</option>`).join('')}
            </select>
          </div>
          <div id="warpRegionQuickPills" class="filter-bar" style="margin-bottom:8px;"></div>
          <label style="display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--text);cursor:pointer;margin-bottom:8px;">
            <input type="checkbox" id="warpStrictRegion" onchange="onWarpOptionChange()" style="width:auto;">
            <span>严格锁区：仅走所选国家落地出口，不通时不回退到其它地区（防止 IP 漂移）</span>
          </label>
          <div id="warpRegionStatus" class="help-note" style="margin-top:0;font-size:12px;"></div>
          <div class="help-note" style="margin-top:6px;">
            <strong>💾 是否需要 KV 或数据库？</strong>环境变量（<code>EXIT_US</code>、<code>EXIT_JP</code>、<code>WARP_REGION</code> 等）<strong>无需 KV/数据库即可永久生效</strong>；但如果在网页端<strong>在线编辑保存各国家落地 IP、保存默认选中/避开国家并在多设备同步</strong>，必须绑定 <code>KV</code> 或 <code>D1 数据库</code>（Docker 挂载 <code>/data</code> 卷即可）。
          </div>
        </details>
      </div>

      <details id="warpAvoidSection" class="meta-item collapsible-sub" style="margin-bottom:14px;border-color:rgba(245,158,11,0.45);">
        <summary class="sub-summary">
          <span>🚫 WARP 默认智能调度 · 避开指定国家落地 IP</span>
          <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
        </summary>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
          <input class="region-input" style="margin:0;flex:1;min-width:180px;" id="warpAvoidRegionsInput" type="text" placeholder="输入需避开的两位国家代码，逗号分隔，例如：CN,HK,RU" value="${escapeHtml((runtimeSettings.warpAvoidRegions || []).join(','))}">
          <button class="btn-sm" type="button" onclick="clearAvoidRegions()">清空</button>
          <button class="btn-sm btn-primary" type="button" onclick="saveAvoidRegions()">💾 保存避开国家</button>
        </div>
        <div id="warpAvoidPills" class="filter-bar" style="margin-bottom:8px;"></div>
        <div id="warpAvoidSaveMsg" class="help-note" style="margin-top:0;margin-bottom:6px;"></div>
        <div class="help-note" style="margin-top:0;line-height:1.65;">
          <strong>生效原理：</strong>在「🌐 WARP 默认智能调度」模式下，保存避开国家（如 <code>CN,HK</code>）后，隧道路径自动附带 <code>/avoid=CN,HK</code>，过滤被避开国家的 PROXYIP 并优选其他可用出站。<br>
          <strong>是否需要绑定 KV / 数据库？</strong><strong>不强制</strong>（环境变量 <code>WARP_AVOID_REGIONS</code> 或当前浏览器缓存也可生效）；如需网页端跨设备永久保存与同步，请绑定 <code>KV</code> 或 <code>D1 数据库 (DB)</code>。
        </div>
      </details>

      <div class="meta-item" style="margin-bottom:14px;border-color:${udpRelaySupported ? 'rgba(16,185,129,0.5)' : 'rgba(245,158,11,0.55)'};">
        <div class="meta-label" style="color:${udpRelaySupported ? 'var(--green)' : 'var(--yellow)'};">
          ${udpRelaySupported ? '✅ 当前处于支持原生 UDP 转发的 VPS / Docker 运行时：WireGuard 节点指定国家落地 IP 真实有效' : '⚠️ 实验性选项提示：Cloudflare Workers/Pages 及无 UDP 平台 (如 Vercel) 限制'}
        </div>
        <div style="font-size:12.5px;line-height:1.75;color:var(--text);">
          • <strong>部署在 Cloudflare (Workers / Pages) 与不适配平台（如 Vercel）时：</strong>由于平台禁止非 DNS 出站 UDP 套接字（或不支持长连接 WS），<strong>WireGuard 原生链路指定落地 IP 仅为实验性选项，不一定有效</strong>——导出的原生 <code>.conf</code> 仍由 WARP 就近出站，安卓客户端选择指定国家后实际通过 <code>VLESS + WS + TLS 1.3</code> 出站。<br>
          • <strong>部署在独立 VPS / Docker (<code>server.mjs</code>，含原生 UDP 转发) 时：</strong>WireGuard 节点的指定国家落地 IP <strong>真实有效</strong>！具体操作：① 在「🌍 国家落地 IP 切换」为目标国填入 <strong>支持 UDP 转发的 SOCKS5 节点</strong>（<code>socks5://user:pass@ip:port</code>，或由 VPS 直连出站）；② 在上方选中目标国家并开启 <code>TLS + WebSocket</code> 封装（确保防火墙/Nginx/Caddy 已正确放行端口与 WS Upgrade）；③ 导出 <code>sing-box</code> / <code>Karing</code> / <code>NekoBox</code> JSON（VPS 端 <code>nodeUdpConnect</code> 自动承接非 53 端口 WireGuard UDP 数据报并优先通过 IPv4 出口完成握手）。
        </div>
      </div>

      <details class="meta-item collapsible-sub" style="margin-bottom:14px;">
        <summary class="sub-summary" style="color:var(--accent);">
          <span>📘 使用说明：如何让 WireGuard / 新版 sing-box 真正使用选定国家落地 IP？</span>
          <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开阅读 ▾</span></span>
        </summary>
        <div style="font-size:12.5px;line-height:1.75;color:var(--text);">
          <strong>1. 原生 WARP 调度（默认）：</strong>展开下方 WireGuard 配置文件框并点击 <strong>「⚡ 注册 / 生成 WARP 节点」</strong>，系统会自动生成完整凭证并<strong>追加保存到下方历史记录（不会覆盖旧节点）</strong>。<br>
          <strong>2. 为什么之前开启落地 IP 后不能用？本版已彻底修复：</strong><br>
          • 修复了旧版把 WARP UDP 套进国家 VLESS WSS（造成回环或回退 Cloudflare WARP 本机 IP、且 Cloudflare Workers 不支持 UDP 转发）的问题；选择指定国家时，导出的配置会默认直连对应的 <strong><code>北极狐-WSS-TLS13-443-&lt;国家代码&gt;</code></strong>（或直连下串联 <code>落地-&lt;国家&gt;-出口</code>），真正切换到你在 <strong>「🌍 国家落地 IP 切换」</strong> 绑定好的该国出口 IP！<br>
          • 修复了 <code>wg-doh</code> 指向 <code>1.1.1.1</code> 在无 PROXYIP 时被 CF 拦截导致无网的问题，现统一升级为 <strong><code>8.8.8.8/dns-query</code></strong>。<br>
          <strong>3. 安卓多客户端独立 JSON 支持：</strong>下方提供 <strong>sing-box / Karing / NekoBox / v2rayNG</strong> 独立显示选区与一键下载，四种客户端结构互不混淆。
        </div>
      </details>

      <div id="warpResult">
        <details class="meta-item collapsible-sub" style="margin-bottom:14px;" open>
          <summary class="sub-summary">
            <span>📄 WireGuard 标准配置文件 (.conf / .zip) 与注册生成</span>
            <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
          </summary>
          <div class="warp-result-grid">
            <div>
              <textarea id="warpConf" rows="10" readonly placeholder="点击下方「⚡ 注册 / 生成 WARP 节点」即可免费向 Cloudflare 申请全新 WireGuard 凭证，或从下方历史记录一键载入旧配置…"></textarea>
              <div class="sub-bar">
                <button class="btn-sm btn-primary" type="button" onclick="genWarp()">⚡ 注册 / 生成 WARP 节点</button>
                <button class="btn-sm" type="button" onclick="copyWarpConf()">一键复制 .conf</button>
                <button class="btn-sm" type="button" onclick="downloadWarpConf()">⬇️ 下载 .conf</button>
                <button class="btn-sm" type="button" onclick="downloadWarpZip()">📦 下载 .zip</button>
                <button class="btn-sm" type="button" onclick="copyWarpLink()">复制分享链接</button>
              </div>
              <p class="help-note" style="margin-top:8px;">导出文件采用 <code>bjh-warp.conf</code> 短文件名（≤ 15 字符 ASCII，符合官方 WireGuard 安卓版导入规范）。</p>
            </div>
            <div class="warp-qr-card">
              <div class="meta-label">WireGuard 客户端扫码导入</div>
              <img id="warpQr" class="warp-qr" alt="WireGuard 配置二维码" style="display:none;">
              <p id="warpQrNote" class="help-note">生成节点或载入历史后自动显示二维码（标准 .conf 仅支持原生 UDP 2408；如需过墙与指定国家 IP，请用下方安卓 JSON 选区）。</p>
            </div>
          </div>
        </details>

        <details class="card collapsible-sub" style="margin:0 0 14px;padding:14px;" open>
          <summary class="sub-summary">
            <span>📱 安卓客户端 JSON 专属配置选区（绝不混放 · 一键切换与下载）</span>
            <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
          </summary>
          <div id="warpClientSelectorBar" class="client-selector-bar">
            <button class="tab-btn active" type="button" data-client="singbox" onclick="selectWarpClientFormat('singbox', this)">sing-box (SFA 1.12–1.14+)</button>
            <button class="tab-btn" type="button" data-client="karing" onclick="selectWarpClientFormat('karing', this)">Karing (安卓/全平台)</button>
            <button class="tab-btn" type="button" data-client="nekobox" onclick="selectWarpClientFormat('nekobox', this)">NekoBox (安卓 NB4A)</button>
            <button class="tab-btn" type="button" data-client="v2rayng" onclick="selectWarpClientFormat('v2rayng', this)">v2rayNG (Xray JSON)</button>
          </div>
          <div class="card-title" style="margin-bottom:8px;">
            <span id="warpClientTitle" style="font-size:13px;">当前显示：sing-box (SFA 1.12–1.14+) 独立配置文件</span>
            <div class="sub-controls">
              <button class="btn-sm" type="button" onclick="downloadActiveWarpClientJson()">⬇️ 下载 <span id="warpClientFileNameBadge">beijihu-warp-singbox.json</span></button>
              <button class="btn-sm btn-primary" type="button" onclick="copyText('warpClientViewer')">📋 复制当前 JSON</button>
            </div>
          </div>
          <textarea id="warpClientViewer" rows="16" readonly>生成 WARP 配置后在此单独显示所选客户端的完整 JSON（绝不与其他软件配置混淆）。</textarea>
          <p id="warpClientHelp" class="help-note"><strong>sing-box (SFA 1.12–1.14+)：</strong>下载后在安卓 sing-box → Profiles → New → Local → Import File 导入即可；已修复 DNS <code>8.8.8.8</code> 与多国落地直达路由。</p>
        </details>
      </div>

      <details class="card collapsible-sub" style="margin:0;padding:14px;" open>
        <summary class="sub-summary">
          <span>🕘 WireGuard &amp; 多客户端历史记录（生成新节点不丢失旧记录）</span>
          <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
        </summary>
        <div class="sub-bar" style="margin-top:0;margin-bottom:10px;">
          <span id="warpHistorySyncBadge" style="font-size:12px;color:var(--muted);">读取历史中…</span>
          <button class="btn-sm" type="button" onclick="saveCurrentWarpToHistory()">💾 保存当前配置</button>
          <button class="btn-sm btn-primary" type="button" onclick="syncWarpHistoryNow(true)">🔄 立即云端同步</button>
          <button class="btn-sm" type="button" onclick="clearWarpHistoryAll()">🧹 清空历史</button>
        </div>
        <p class="help-note" style="margin-top:0;margin-bottom:10px;">每次注册生成新 WARP 节点时会自动追加保存（最多保留 30 条），再也不会清空历史老节点！绑定 Cloudflare <code>KV</code> / <code>D1 数据库</code>（或 Docker <code>/data</code>）后自动跨设备云端双向同步。</p>
        <div id="warpHistoryList" class="node-list">正在加载历史记录…</div>
      </details>
    </div>

    <div class="card" id="vpsWgSection" style="border-color:${udpRelaySupported ? 'rgba(16,185,129,0.5)' : 'rgba(245,158,11,0.55)'};">
      <div class="card-title">
        <span>🖥️ VPS / Docker 一键注册自建 WireGuard 节点（X25519 + PSK + UDP Relay）</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="loadVpsWgState(true)">🔄 刷新状态</button>
          <button class="btn-sm" type="button" onclick="resetVpsWgAll()">🗑️ 重置服务端密钥</button>
        </div>
      </div>

      <div class="meta-item" style="margin-bottom:12px;border-color:${udpRelaySupported ? 'rgba(16,185,129,0.45)' : 'rgba(245,158,11,0.5)'};">
        <div class="meta-label" style="color:${udpRelaySupported ? 'var(--green)' : 'var(--yellow)'};">
          ${udpRelaySupported
            ? `✅ 当前运行在支持原生 UDP 的平台 (${escapeHtml(String(platform).toUpperCase())})：可一键注册 VPS WireGuard 节点并生成 wg0.conf`
            : `⚠️ 当前平台 (${escapeHtml(String(platform).toUpperCase())}) 不支持出站 UDP：无法启用 VPS 一键 WireGuard，请改用 Docker / 独立 VPS 或支持 UDP 的容器平台`}
        </div>
        <div id="vpsWgStatusBanner" style="font-size:12px;color:var(--muted);line-height:1.65;">
          ${udpRelaySupported
            ? '点击下方「⚡ 一键注册 VPS WireGuard 节点」会自动为你的服务器分配 X25519 密钥对、PresharedKey 与唯一隧道内网 IP（10.66.66.x/32），同时输出客户端 .conf / 四端 JSON（支持 WSS 443 封装穿过 VPS UDP Relay）和服务端 wg0.conf 部署命令。'
            : '在 Cloudflare Workers / Pages 或 Vercel Serverless 上运行时禁止发起普通 UDP 连接，因此仅保留上方 Cloudflare WARP 注册与 VLESS WSS 多国出站；部署到 Docker / VPS 后该区域自动解锁。'}
        </div>
      </div>

      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">设备备注名称 (Peer Name)</div>
          <input class="region-input" style="margin:0;" id="vpsWgPeerName" type="text" placeholder="例如 iphone-15 或 home-router" value="bjh-device-1">
        </div>
        <div class="meta-item">
          <div class="meta-label">服务器连接地址 (公网 IP 或域名 Endpoint)</div>
          <input class="region-input" style="margin:0;" id="vpsWgEndpointHost" type="text" placeholder="例如 ${escapeHtml(effectiveHost)}" value="${escapeHtml(effectiveHost)}">
        </div>
        <div class="meta-item">
          <div class="meta-label">WireGuard 监听端口 (UDP Port)</div>
          <input class="region-input" style="margin:0;" id="vpsWgListenPort" type="number" min="1" max="65535" value="51820">
        </div>
        <div class="meta-item">
          <div class="meta-label">已有 VPS wg0 公钥（可选，留空自动生成服务端密钥对）</div>
          <input class="region-input" style="margin:0;" id="vpsWgCustomPub" type="text" placeholder="如已有 wg0 可填 wg show wg0 public-key 输出">
        </div>
      </div>

      <div class="sub-bar" style="margin-bottom:12px;">
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;flex:1;min-width:220px;">
          <input type="checkbox" id="vpsWgWssTunnel" checked style="width:auto;">
          <span>🔒 四端 JSON 同时封装走 <code>VLESS WSS 443</code> + VPS <code>UDP Relay</code>（免暴露 UDP 51820 防墙）</span>
        </label>
        <button class="btn-sm btn-primary" type="button" onclick="registerVpsWgNode()">⚡ 一键注册 VPS WireGuard 节点</button>
      </div>

      <div class="warp-result-grid" style="margin-bottom:14px;">
        <div>
          <textarea id="vpsWgConf" rows="9" readonly placeholder="点击上方「⚡ 一键注册 VPS WireGuard 节点」后在此生成专属 .conf 配置文件…"></textarea>
          <div class="sub-bar">
            <button class="btn-sm" type="button" onclick="copyText('vpsWgConf')">复制 .conf</button>
            <button class="btn-sm" type="button" onclick="downloadVpsWgConf()">⬇️ 下载 .conf</button>
            <button class="btn-sm" type="button" onclick="downloadVpsWgZip()">📦 下载 .zip</button>
            <button class="btn-sm" type="button" onclick="copyVpsWgLink()">复制 wireguard:// 链接</button>
          </div>
        </div>
        <div class="warp-qr-card">
          <div class="meta-label">VPS WireGuard 扫码导入</div>
          <img id="vpsWgQr" class="warp-qr" alt="VPS WireGuard 二维码" style="display:none;">
          <p id="vpsWgQrNote" class="help-note">注册成功后生成二维码，可用官方 WireGuard App 直接扫码导入。</p>
        </div>
      </div>

      <details class="meta-item collapsible-sub" style="margin-bottom:14px;">
        <summary class="sub-summary">
          <span>📱 VPS WireGuard · 四端 JSON 独立选区 (sing-box / Karing / NekoBox / v2rayNG)</span>
          <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
        </summary>
        <div id="vpsWgClientSelectorBar" class="client-selector-bar">
          <button class="tab-btn active" type="button" data-client="singbox" onclick="selectVpsWgClientFormat('singbox', this)">sing-box</button>
          <button class="tab-btn" type="button" data-client="karing" onclick="selectVpsWgClientFormat('karing', this)">Karing</button>
          <button class="tab-btn" type="button" data-client="nekobox" onclick="selectVpsWgClientFormat('nekobox', this)">NekoBox</button>
          <button class="tab-btn" type="button" data-client="v2rayng" onclick="selectVpsWgClientFormat('v2rayng', this)">v2rayNG</button>
        </div>
        <div class="sub-controls" style="margin-bottom:8px;">
          <button class="btn-sm" type="button" onclick="downloadActiveVpsWgClientJson()">⬇️ 下载当前 JSON</button>
          <button class="btn-sm btn-primary" type="button" onclick="copyText('vpsWgClientViewer')">📋 复制当前 JSON</button>
        </div>
        <textarea id="vpsWgClientViewer" rows="12" readonly>一键注册 VPS WireGuard 节点后在此生成四款安卓客户端专属配置。</textarea>
      </details>

      <details class="meta-item collapsible-sub" style="margin-bottom:14px;">
        <summary class="sub-summary">
          <span>🛠️ 服务端 /etc/wireguard/wg0.conf 与增量 wg set 生效命令（复制到 VPS 执行）</span>
          <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
        </summary>
        <div class="sub-controls" style="margin-bottom:8px;">
          <button class="btn-sm" type="button" onclick="copyText('vpsWgAddCmd')">复制增量 wg set 命令</button>
          <button class="btn-sm btn-primary" type="button" onclick="copyText('vpsWgServerConf')">复制完整 wg0.conf</button>
        </div>
        <div class="meta-label">已运行 wg0 时直接追加新设备命令：</div>
        <input class="region-input" id="vpsWgAddCmd" type="text" readonly placeholder="注册设备后生成 wg set wg0 peer ... 命令">
        <div class="meta-label">全新 VPS 完整 /etc/wireguard/wg0.conf 模板：</div>
        <textarea id="vpsWgServerConf" rows="9" readonly placeholder="注册设备后自动汇总所有 Peer 生成完整 wg0.conf"></textarea>
        <p class="help-note">Docker 部署时请确保宿主机或 WireGuard 容器放行 UDP 端口（如 <code>-p 51820:51820/udp</code>）；若开启了上方的 WSS 443 封装，客户端经由 443 HTTPS 隧道接入本服务，再由本机 <code>nodeUdpConnect</code> 中继到 <code>51820/udp</code>。</p>
      </details>

      <details class="meta-item collapsible-sub" open>
        <summary class="sub-summary">
          <span>📋 已注册的 VPS WireGuard 设备列表 (Peers)</span>
          <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开 ▾</span></span>
        </summary>
        <div id="vpsWgPeerList" class="node-list">正在读取设备列表…</div>
      </details>
    </div>
  </div>

  <!-- TAB 3: CLIENTS -->
  <div id="tab-clients" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>📱 安卓 / 桌面客户端独立 JSON 选区（sing-box / Karing / NekoBox / v2rayNG 绝不混放）</span>
      </div>
      <div id="nodesClientSelectorBar" class="client-selector-bar">
        <button class="tab-btn active" type="button" data-client="singbox" onclick="selectNodesClientFormat('singbox', this)">sing-box (1.12+ 完整配置)</button>
        <button class="tab-btn" type="button" data-client="karing" onclick="selectNodesClientFormat('karing', this)">Karing (TUN + Mixed)</button>
        <button class="tab-btn" type="button" data-client="nekobox" onclick="selectNodesClientFormat('nekobox', this)">NekoBox (安卓 NB4A)</button>
        <button class="tab-btn" type="button" data-client="v2rayng" onclick="selectNodesClientFormat('v2rayng', this)">v2rayNG (Xray-core)</button>
      </div>
      <div class="card-title" style="margin-bottom:8px;">
        <span id="nodesClientTitle" style="font-size:13px;">当前显示：sing-box 完整配置 (config.json)</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="downloadActiveNodesClientJson()">⬇️ 下载 <span id="nodesClientFileNameBadge">beijihu-singbox-config.json</span></button>
          <button class="btn-sm btn-primary" type="button" onclick="copyText('nodesClientViewer')">📋 复制当前 JSON</button>
        </div>
      </div>
      <textarea id="nodesClientViewer" rows="16" readonly>正在生成客户端配置…</textarea>
      <p id="nodesClientHelp" class="help-note">不同安卓软件核心格式差异极大，请只下载与自己 App 匹配的 JSON 文件导入（NekoBox 用旧版 DNS 字段，v2rayNG 用 Xray JSON，sing-box / Karing 用新版 Typed DNS）。</p>
    </div>

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>Clash Meta (Mihomo) YAML &amp; sing-box Outbounds 片段</span>
        <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开查看 ▾</span></span>
      </summary>
      <div class="sub-controls" style="margin-bottom:8px;">
        <button class="btn-sm" type="button" onclick="copyText('clashYaml')">复制 Clash YAML</button>
        <button class="btn-sm" type="button" onclick="copyText('singboxJson')">复制 sing-box Outbounds</button>
      </div>
      <div class="meta-label">Clash Meta (Mihomo) 配置 (YAML)</div>
      <textarea id="clashYaml" rows="8" readonly style="margin-bottom:12px;">点击生成后获取…</textarea>
      <div class="meta-label">sing-box Outbounds 片段 (JSON)</div>
      <textarea id="singboxJson" rows="8" readonly>点击生成后获取…</textarea>
    </details>

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>⚡ 可选增强：自建独立 VPS VLESS + XTLS-Vision 客户端模板 (JSON)</span>
        <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开查看 ▾</span></span>
      </summary>
      <div class="sub-controls" style="margin-bottom:8px;">
        <button class="btn-sm" type="button" onclick="copyText('xrayVisionJson')">复制模板</button>
      </div>
      <textarea id="xrayVisionJson" rows="12" readonly>${escapeHtml(buildXrayVisionTemplate({ uuid, domain: effectiveHost }))}</textarea>
      <p class="help-note">Cloudflare Pages / Workers CDN（<code>_worker.js</code>）使用 <strong>VLESS / Shadowsocks + WS + TLS 1.3</strong>；独立海外 VPS（直连不套 Cloudflare CDN）可使用上方 <code>xtls-rprx-vision</code>。</p>
    </details>
  </div>

  <!-- TAB 4: SHADOWSOCKS NODES -->
  <div id="tab-ss" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🔐 Shadowsocks (AEAD aes-128-gcm + v2ray-plugin WS + TLS 1.3) 节点</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="copySsSub()">复制 Shadowsocks 订阅</button>
          <button class="btn-sm btn-primary" type="button" onclick="copyAllSs()">📋 复制全部 ss:// 节点</button>
        </div>
      </div>
      <p class="help-note proxy-explainer">直接复制下方 <code>ss://</code> 链接或订阅导入 <strong>Clash Meta (Mihomo)、Karing、Shadowrocket、v2rayN、NekoBox、sing-box</strong> 即可直连使用，支持优选 IP、随机优选、PROXYIP 穿透与 12 国独立落地。</p>
      <div class="meta-grid local-proxy-grid">
        <div class="meta-item"><div class="meta-label">加密协议 (Cipher)</div><div class="meta-value">aes-128-gcm (AEAD)</div></div>
        <div class="meta-item"><div class="meta-label">传输插件 (SIP003 Plugin)</div><div class="meta-value">v2ray-plugin (WebSocket + TLS 1.3)</div></div>
        <div class="meta-item"><div class="meta-label">连接密码 (SS_PASSWORD)</div><div class="meta-value">${escapeHtml(ssPassword || uuid)}</div></div>
      </div>
      <div class="sub-bar" style="margin-bottom:14px;">
        <input type="text" id="ssSubUrl" readonly value="${subPrefix}/sub/${uuid}?type=ss&count=12" style="flex:1;min-width:180px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);font:12px ui-monospace,monospace;">
        <button class="btn-sm" type="button" onclick="testAllSs()">⚡ 本机实测全部 SS</button>
      </div>
      <div id="ssNodeList" class="node-list" style="margin-bottom:16px;">正在生成 Shadowsocks 节点…</div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Shadowsocks 客户端导入配置 (Clash Meta YAML / sing-box Outbounds JSON)</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="copyText('ssClashYaml')">复制 Clash YAML</button>
          <button class="btn-sm" type="button" onclick="copyText('ssSingboxJson')">复制 sing-box JSON</button>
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
        <p><strong>🚀 支持产生有效 TCP 节点的适配平台一览：</strong><br>
        • <strong>Cloudflare Workers / Pages</strong>：✅ 完整支持 <strong>VLESS / Shadowsocks TCP 真连接</strong>（已启用 <code>ctx.waitUntil</code> 异步保活、6 组内置 <code>PROXYIP</code> 健康记忆容灾、CF IPv4/IPv6 与 DoH 极速识别、<code>_routes.json</code> 全量接管与 10 个优选 IP；大陆使用 <code>*.pages.dev</code> 需绑定自定义域名避免 SNI 阻断）。<em>WireGuard 指定落地 IP 在 CF 仅为实验性选项（平台禁止普通 UDP）</em>。<br>
        • <strong>独立 VPS / Docker / Docker Compose (+ Caddy / Nginx)</strong>：✅ 完整支持 <strong>TCP 节点直连 + 原生 UDP Relay + 一键注册 VPS WireGuard 节点</strong>（未配 <code>PREFERRED_IPS</code> 时自动直连原域名/IP，无需找 PROXYIP）。<br>
        • <strong>cloady.io / ClawCloud / Zeabur / Koyeb / Render / Railway / Fly.io</strong>：✅ 支持 <strong>TCP 节点直连</strong>（非 CF 访问自动走 <code>direct</code>；支持粘贴 Docker 镜像名 <code>ghcr.io/&lt;用户名&gt;/&lt;仓库名&gt;:latest</code> 一键运行，容器 <code>/data</code> 已开放非 root 写入权限）。<br>
        • <strong>独角鲸平台等小型服务器</strong>：✅ 支持 <strong>TCP 节点直连</strong>（Node.js 20/22 运行 <code>npm start</code>，自动匹配分配端口与 <code>TLS_MODE</code>）。<br>
        • <strong>Vercel Serverless</strong>：❌ <strong>不支持产生 TCP/WS 代理节点</strong>（Serverless 无长连接 WS/UDP），仅托管管理面板与 <code>/sub/&lt;UUID&gt;</code> 订阅中心。</p>
        <p style="margin-top:8px;"><strong>🐳 GitHub Actions 自动构建 Docker 镜像 + cloady.io 一键粘贴部署（已修复无法部署与工作流问题）：</strong><br>
        1. <strong>已修复常见部署报错：</strong><code>docker-compose.yml</code> 与 <code>docker-compose.image.yml</code> 已统一改为命名卷 <code>beijihu_data:/data</code>（带 <code>driver: local</code>）、移除硬编码 <code>container_name</code> 并修复 <code>image:</code> 字面量解析；<code>server.mjs</code> 已兼容 PaaS 注入的 <code>HOST</code>/<code>wss</code> 头与只读卷回退，并支持 <code>SIGTERM</code> 优雅退出。<br>
        2. <strong>已修复工作流构建与标签问题：</strong><code>.github/workflows/docker-publish.yml</code> 支持任意分支手动触发均生成 <code>:latest</code>、可选单架构极速编译，并修复未配 Token 时的 Docker Hub 登录报错；<code>Dockerfile</code> 精简层并新增安装重试。<br>
        3. <strong>拉取镜像是否需要公开？建议设为 Public：</strong>GitHub Packages 默认私有，不公开会导致 <code>cloady.io</code> 匿名拉取报错；镜像内<strong>不含任何密码/UUID</strong>，打开仓库右侧 <strong>Packages → Package settings → Change visibility → Public</strong> 即可免密拉取（若坚持私有，需配置 <code>ghcr.io</code> + <code>read:packages</code> PAT）。若工作流推送报权限错误，请在仓库 <strong>Settings → Actions → General → Workflow permissions</strong> 勾选 <strong>Read and write permissions</strong>。</p>
        <p style="margin-top:8px;"><strong>🕰️ 全局时区、SSL/TLS 匹配与独角鲸平台 4 步部署：</strong><br>
        • <strong>协议时间戳：</strong>VLESS 与 Shadowsocks AEAD 不依赖时间戳校验，全球任意时区均可直接真连接；在「🇨🇳 大陆优选」或「⚙️ 设置」中切换时区可同步校准时间。<br>
        • <strong>独角鲸平台部署：</strong>① 选 Node.js 20/22 环境并上传/拉取代码；② 设环境变量 <code>UUID</code>、<code>PASSWORD</code>、<code>PREFERRED_IPS=direct</code>、<code>DATA_DIR=./data</code>、<code>DEPLOY_PLATFORM=docker</code>；③ 构建命令 <code>npm install --omit=dev</code>，启动命令 <code>npm start</code>；④ 有 HTTPS 域名设 <code>TLS_MODE=tls</code>，仅平台 HTTP 端口设 <code>TLS_MODE=auto</code> 或 <code>none</code>，登录后进「真连接诊断」核验。</p>
      </div>
    </div>

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>🐳 Docker 工作流 (.github/workflows/docker-publish.yml) 与纯镜像 Compose 一键生成器</span>
        <span class="chev-hint"><span class="chev-open">收起 ▴</span><span class="chev-close">展开生成 ▾</span></span>
      </summary>
      <p class="help-note" style="margin-top:0;margin-bottom:10px;">如果仓库导入时因 Token 缺少 <code>workflow</code> 权限导致 Actions 中没有工作流文件，可在 GitHub 仓库点击 <strong>Add file → Create new file</strong>，路径填 <code>.github/workflows/docker-publish.yml</code> 并一键复制下方工作流保存；随后输入你的 GitHub 用户名与仓库名，即可复制专属小写镜像名与纯镜像 <code>docker-compose.yml</code> 粘贴到 <code>cloady.io</code> 部署。</p>
      <div class="meta-grid" style="margin-bottom:10px;">
        <div class="meta-item">
          <div class="meta-label">GitHub 用户名（自动转小写）</div>
          <input class="region-input" style="margin:0;" id="dockerGhOwner" type="text" placeholder="例如 your-name" oninput="updateDockerTemplates()">
        </div>
        <div class="meta-item">
          <div class="meta-label">GitHub 仓库名（自动转小写）</div>
          <input class="region-input" style="margin:0;" id="dockerGhRepo" type="text" value="beijihu" placeholder="例如 beijihu" oninput="updateDockerTemplates()">
        </div>
      </div>
      <div class="sub-bar" style="margin-bottom:10px;">
        <input type="text" id="dockerImageOut" readonly style="flex:1;min-width:200px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);font:12px ui-monospace,monospace;">
        <button class="btn-sm btn-primary" type="button" onclick="copyText('dockerImageOut')">📋 复制镜像名称</button>
      </div>
      <div class="meta-item" style="margin-bottom:10px;">
        <div class="card-title" style="margin-bottom:6px;">
          <span style="font-size:13px;">纯镜像 <code>docker-compose.yml</code>（适配 cloady.io / ClawCloud / Zeabur / 1Panel）</span>
          <button class="btn-sm" type="button" onclick="copyText('dockerComposeOut')">📋 复制 Compose YAML</button>
        </div>
        <textarea id="dockerComposeOut" rows="10" readonly></textarea>
      </div>
      <div class="meta-item">
        <div class="card-title" style="margin-bottom:6px;">
          <span style="font-size:13px;">GitHub Actions 工作流 <code>.github/workflows/docker-publish.yml</code></span>
          <button class="btn-sm" type="button" onclick="copyText('dockerWorkflowOut')">📋 复制工作流 YAML</button>
        </div>
        <textarea id="dockerWorkflowOut" rows="12" readonly></textarea>
      </div>
    </details>

    <div class="card">
      <div class="card-title">⚡ WireGuard vs. VLESS 性能、穿透与适用场景对比</div>
      <div style="overflow-x:auto;">
        <table style="width:100%;border-collapse:collapse;font-size:12.5px;line-height:1.7;">
          <thead>
            <tr style="border-bottom:1px solid var(--border);text-align:left;color:var(--muted);">
              <th style="padding:8px 10px;">对比维度</th>
              <th style="padding:8px 10px;">WireGuard (原生 <code>.conf</code>/<code>.zip</code> / WARP)</th>
              <th style="padding:8px 10px;">VLESS / Shadowsocks + WS + TLS 1.3 + ECH</th>
            </tr>
          </thead>
          <tbody>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">传输与抗阻断</td>
              <td style="padding:8px 10px;">原生 UDP 2408 极易被限速阻断；CF/不适配平台指定落地仅为实验性选项；<strong>VPS 上配合 WSS/UDP Relay 真正有效</strong></td>
              <td style="padding:8px 10px;"><strong>极强</strong>：Cloudflare / 腾讯云 / 阿里云 CDN HTTPS 伪装 + ECH 隐藏 SNI + 随机优选 + 全球任意时区真连接</td>
            </tr>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">多国纯净落地 IP</td>
              <td style="padding:8px 10px;">VPS 部署时有效；CF 下选中「🌍 WARP 节点落地国家/地区选择」导出的 JSON 会切换至 VLESS WSS 出口</td>
              <td style="padding:8px 10px;"><strong>原生支持 12 国</strong>独立住宅 SOCKS5/HTTP/PROXYIP 精确出站</td>
            </tr>
            <tr>
              <td style="padding:8px 10px;font-weight:600;">选型建议</td>
              <td style="padding:8px 10px;">海外低延迟/省电续航；VPS 上可搭配 WSS 隐藏源站并切区</td>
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
      <div class="card-title">⚙️ 面板设置与时区校准</div>
      <div class="uuid-hint" style="margin:0 0 20px;padding:0;border:0;">
        <div>当前节点 UUID：<code>${escapeHtml(uuid)}</code>。如需更换，请生成后在托管平台更新加密变量 <code>UUID</code> 并重新部署。</div>
        <div class="uuid-tools"><input id="newUuid" type="text" readonly aria-label="新生成的 UUID"><button class="btn-sm" type="button" onclick="generatePanelUuid()">生成 UUID</button><button class="btn-sm" type="button" onclick="copyPanelUuid()">复制 UUID</button></div>
        <div class="help-note">此处生成不会立即轮换服务端 UUID，避免当前节点和订阅突然失效。</div>
      </div>
      <div style="max-width:480px;margin-bottom:22px;">
        <div class="meta-label">全局时区快速设定（跨设备持久化同步）</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
          <select id="settingsTimezone" class="btn-sm" style="flex:1;min-width:210px;" onchange="syncTimezoneFromSettings(this.value)">
            ${TIMEZONE_OPTIONS.map((tz) => `<option value="${escapeHtml(tz.value)}" ${activeTimezone === tz.value ? 'selected' : ''}>${escapeHtml(tz.label)}</option>`).join('')}
          </select>
          <button class="btn-sm btn-primary" type="button" onclick="saveTimezoneQuick()">💾 保存时区</button>
        </div>
        <div class="help-note">切换后即时更新历史时间显示、导出 ZIP 时间戳及地区出口真连接时区上下文。</div>
      </div>
      <div style="max-width:400px;">
        <div class="meta-label">在线修改面板密码</div>
        <input type="password" id="newPass" placeholder="输入新密码" style="width:100%;padding:10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);margin-bottom:10px;">
        <button class="btn-sm btn-primary" type="button" onclick="updatePassword()">保存密码</button>
        <div id="passMsg" style="font-size:12px;margin-top:8px;"></div>
      </div>
    </div>
  </div>

  <footer>
    &copy; 北极狐 · 北极欢迎你 · VLESS / Shadowsocks / WireGuard + WebSocket + TLS 1.3
  </footer>
</div>

<script>
const TEST_UUID=${JSON.stringify(uuid)};
const SS_KEY_HEX=${JSON.stringify(bytesToHex(evpBytesToKey(ssPassword || uuid, 16)))};
const BUILTIN_PROXYIPS=${JSON.stringify(BUILTIN_PROXYIPS)};
const DEFAULT_PREFERRED_TEXT=${JSON.stringify(defaultPreferredText)};
const RAW_WS_PATH=${JSON.stringify(wsPath || '/?ed=2560')};
const TEST_WS_PATH=RAW_WS_PATH.startsWith('/')?RAW_WS_PATH:('/'+RAW_WS_PATH);
const SUB_PREFIX=${JSON.stringify(subPrefix)};
const WARP_REGIONS=${JSON.stringify(POPULAR_REGIONS)};
const REGION_TIMEZONES=${JSON.stringify(REGION_TIMEZONES)};
const SERVER_CLOCK_OFFSET_MS=${Number(serverEpochMs || Date.now())} - Date.now();
const DEPLOY_PLATFORM=${JSON.stringify(String(platform || 'cloudflare'))};
const TCP_SUPPORTED=${Boolean(tcpSupported)};
const UDP_RELAY_SUPPORTED=${Boolean(udpRelaySupported)};
const WARP_AVOID_PRESETS=['CN','HK','MO','TW','RU','US','JP','SG','KR','DE','GB'];
const WARP_HISTORY_STORAGE_KEY='bjh-warp-history-v1';

let activeTimezoneSetting=${JSON.stringify(runtimeSettings.timezone || '')};
let selectedWarpRegion=${JSON.stringify(runtimeSettings.warpRegion || '')};
let avoidWarpRegions=${JSON.stringify(runtimeSettings.warpAvoidRegions || [])};
let lastWarpProfile = null;
let lastWarpBundle = null;
let activeWarpClientFormat = 'singbox';
let activeNodesClientFormat = 'singbox';
let nodesClientPayloads = {
  singbox: { text: '', filename: 'beijihu-singbox-config.json', title: 'sing-box 完整配置 (config.json)', help: 'sing-box 1.12–1.14+ / SFA：Profiles → New → Local → Import File 导入即可。' },
  karing: { text: '', filename: 'beijihu-karing-config.json', title: 'Karing 专属配置 (JSON)', help: 'Karing：设置 → 配置管理 → 从文件导入该 JSON（含 TUN + Mixed 2080 入站）。' },
  nekobox: { text: '', filename: 'beijihu-nekobox-config.json', title: 'NekoBox (安卓 NB4A) 专属配置 (JSON)', help: 'NekoBox：右上角「+」→ 手动输入或从文件导入自定义 sing-box 配置（已适配旧版 address DNS 与 dns-out）。' },
  v2rayng: { text: '', filename: 'beijihu-v2rayng-config.json', title: 'v2rayNG (Xray-core) 专属配置 (JSON)', help: 'v2rayNG：右上角「+」→ 导入本地自定义配置（纯 Xray JSON 格式，含 10808/10809 入站与 VLESS 节点）。' }
};
let lastWarpFiles = {
  conf: 'bjh-warp.conf',
  zip: 'bjh-warp.zip',
  singbox: 'beijihu-warp-singbox.json',
  karing: 'beijihu-warp-karing.json',
  nekobox: 'beijihu-warp-nekobox.json',
  v2rayng: 'beijihu-warp-v2rayng.json'
};
let warpHistoryItems = [];
let allNodes = [];
let allSsNodes = [];
let allRegions = [];
let currentRegionFilter = 'ALL';
let currentProtoFilter = 'ALL';
let currentCdnFilter = 'ALL';

function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
function showToast(msg){let el=document.getElementById('bjh-toast');if(!el){el=document.createElement('div');el.id='bjh-toast';el.style.cssText='position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#1e293b;color:#f8fafc;border:1px solid rgba(148,163,184,0.3);padding:10px 16px;border-radius:10px;font-size:13px;z-index:9999;box-shadow:0 10px 25px rgba(0,0,0,0.4);transition:opacity .2s';document.body.appendChild(el);}el.textContent=msg;el.style.opacity='1';clearTimeout(el._t);el._t=setTimeout(()=>{el.style.opacity='0';},2600);}
function generatePanelUuid(){document.getElementById('newUuid').value=crypto.randomUUID();}
async function copyPanelUuid(){const input=document.getElementById('newUuid');try{await navigator.clipboard.writeText(input.value);showToast('UUID 已复制');}catch{input.select();document.execCommand('copy');showToast('UUID 已复制');}}
generatePanelUuid();

function showExpiryRefreshAlert(detailText){
  const banner = document.getElementById('subRefreshNotice');
  if(banner){
    banner.innerHTML = '⚠️ <strong>历史节点已过有效期，请在对应软件（v2rayNG / Karing / NekoBox / sing-box / Clash）刷新订阅。</strong>' + (detailText ? ('<div style="margin-top:4px;font-weight:500;">' + escapeMarkup(detailText) + '</div>') : '');
    banner.classList.add('show');
  }
  showToast('历史节点已过有效期，请在对应软件刷新订阅');
}

function switchTab(name,button){
  document.querySelectorAll('.tab-btn').forEach(b => {
    if(b.closest('.nav-tabs')) b.classList.remove('active');
  });
  document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');
  if(button) button.classList.add('active');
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

function onSubCdnChange(){ updateSubUrl(); loadNodes(); }
function onSubConfigChange(){ updateSubUrl(); loadNodes(); }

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

function renderActiveNodesClientViewer(){
  const info = nodesClientPayloads[activeNodesClientFormat] || nodesClientPayloads.singbox;
  const title = document.getElementById('nodesClientTitle');
  const badge = document.getElementById('nodesClientFileNameBadge');
  const ta = document.getElementById('nodesClientViewer');
  const help = document.getElementById('nodesClientHelp');
  if(title) title.textContent = '当前显示：' + info.title;
  if(badge) badge.textContent = info.filename;
  if(ta) ta.value = info.text || '点击「重新生成」后在此查看该客户端专属 JSON…';
  if(help) help.textContent = info.help;
}

function selectNodesClientFormat(fmt, button){
  activeNodesClientFormat = fmt;
  document.querySelectorAll('#nodesClientSelectorBar .tab-btn').forEach(b => b.classList.remove('active'));
  if(button) button.classList.add('active');
  renderActiveNodesClientViewer();
}

function downloadActiveNodesClientJson(){
  const info = nodesClientPayloads[activeNodesClientFormat] || nodesClientPayloads.singbox;
  if(!info.text || !info.text.trim().startsWith('{')){
    showToast('当前客户端配置尚未加载完成');
    return;
  }
  downloadBlob(new Blob([info.text], { type: 'application/json;charset=utf-8' }), info.filename);
  showToast('已开始下载 ' + info.filename);
}

async function toggleEchQuick(enabled){
  const cfgBox = document.getElementById('cfgEnableEch');
  if(cfgBox) cfgBox.checked = Boolean(enabled);
  const quickBox = document.getElementById('quickEchToggle');
  if(quickBox) quickBox.checked = Boolean(enabled);
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ enableEch: Boolean(enabled) }),
    });
    const d = await res.json();
    if(d.ok){
      showExpiryRefreshAlert('ECH 状态已切换为：' + (enabled ? '已开启' : '已关闭') + '（存储于 ' + d.backend + '）。');
      await loadNodes();
      if(lastWarpProfile) await rebuildWarpProfile();
    }
  }catch(e){
    showToast('切换 ECH 失败: ' + e.message);
  }
}

async function toggleRandomPreferredQuick(enabled, forceToast){
  const cfgBox = document.getElementById('cfgRandomPreferred');
  if(cfgBox) cfgBox.checked = Boolean(enabled);
  const quickBox = document.getElementById('quickRandomToggle');
  if(quickBox) quickBox.checked = Boolean(enabled);
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ randomPreferred: Boolean(enabled) }),
    });
    const d = await res.json();
    if(d.ok){
      showExpiryRefreshAlert('「随机优选」已切换为：' + (enabled ? '开启（订阅按客户端运营商网络随机下发官方优选 IP）' : '关闭（使用固定 10 个优选 IP / 自定义列表）') + '。');
      await loadNodes();
    }
  }catch(e){
    if(forceToast) showToast('切换随机优选失败: ' + e.message);
  }
}

async function loadNodes(){
  const container = document.getElementById('nodeList');
  container.innerHTML = '正在生成多区域 VLESS / Shadowsocks 节点列表…';
  const count = document.getElementById('nodeCountSelect')?.value || '12';
  const subCdn = document.getElementById('subCdnSelect')?.value || '';
  const qs = new URLSearchParams({ count, ...(subCdn ? { cdn: subCdn } : {}) });
  updateSubUrl();
  try{
    const res = await fetch('${base}/api/nodes?' + qs.toString());
    const data = await res.json();
    allNodes = [...(data.items || []), ...(data.shadowsocks || [])];
    allSsNodes = data.shadowsocks || [];
    allRegions = data.regions || [];
    if(data.storageHealth) applyStorageHealth(data.storageHealth);
    const netBadge = document.getElementById('detectedNetBadge');
    if(netBadge && data.detectedNetwork){
      netBadge.textContent = '当前探测网络: ' + (data.detectedNetwork.label || '全球随机优选');
    }
    const badge = document.getElementById('nodeCountBadge');
    if(badge) badge.textContent = String(allNodes.length);
    const ssBadge = document.getElementById('ssCountBadge');
    if(ssBadge) ssBadge.textContent = String(allSsNodes.length);

    if(data.singbox) document.getElementById('singboxJson').value = data.singbox;
    if(data.clash) document.getElementById('clashYaml').value = data.clash;
    nodesClientPayloads.singbox.text = data.singboxClientConfig || '';
    nodesClientPayloads.karing.text = data.karingClientConfig || '';
    nodesClientPayloads.nekobox.text = data.nekoboxClientConfig || '';
    nodesClientPayloads.v2rayng.text = data.v2rayngClientConfig || '';
    renderActiveNodesClientViewer();

    if(data.ssSingbox) document.getElementById('ssSingboxJson').value = data.ssSingbox;
    if(data.ssClash) document.getElementById('ssClashYaml').value = data.ssClash;
    renderRegionFilters();
    renderRegionGrid();
    renderBuiltinProxyIPs();
    renderWarpRegionQuickPills();
    renderWarpAvoidPills();
    renderNodes();
    renderSsNodes();
  }catch(e){
    container.innerHTML = '<div style="color:var(--red);">节点拉取失败: ' + e.message + '</div>';
  }
}

function escapeMarkup(value){return String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');}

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
      if(lastWarpProfile) await rebuildWarpProfile();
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
          \${n.enableEch ? '<span class="tag-badge tag-best">ECH</span>' : ''}
          \${n.landingConfigured ? '<span class="tag-badge tag-best">🌍 ' + escapeMarkup((n.landingType || 'PROXY').toUpperCase()) + ' 落地</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">入口: \${escapeMarkup(n.address)}:\${n.port} · SNI: \${escapeMarkup(n.sniHost || '')} · TLS: \${n.tls === false ? '无(80)' : 'TLS 1.3'} · 路径: \${escapeMarkup(n.wsPath || TEST_WS_PATH)} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" type="button" onclick="testTunnel(\${i})">本机测试</button>
        <button class="btn-sm btn-primary" type="button" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制节点</button>
      </div>
    </div>
  \`).join('');
}

function hexToBytes(hex){const out=new Uint8Array(hex.length/2);for(let i=0;i<out.length;i++)out[i]=parseInt(hex.slice(i*2,i*2+2),16);return out;}
function incNonceLE(n){for(let i=0;i<n.length;i++){n[i]=(n[i]+1)&0xff;if(n[i]!==0)break;}}
async function ssDeriveKey(salt,usage){const ikm=await crypto.subtle.importKey('raw',hexToBytes(SS_KEY_HEX),'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-1',salt,info:new TextEncoder().encode('ss-subkey')},ikm,{name:'AES-GCM',length:128},false,[usage]);}

async function runWsProbe({ nodePath, proto, onResult }){
  if(!TCP_SUPPORTED){
    onResult(false,'⚠️ 当前平台 (' + DEPLOY_PLATFORM + ') 不支持入站 WebSocket 隧道，请部署到 Workers / Docker / VPS 进行真连接测速');
    return;
  }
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
    if(proto==='ss'){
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
    if(rx.length<14)return;
    const text=new TextDecoder().decode(rx.slice(2));
    const statusMatch=text.match(/^HTTP\\/1\\.[01]\\s+(\\d{3})/);
    if(statusMatch){
      const code=Number(statusMatch[1]);
      if(code===200||code===204||code===301||code===302){
        const ms=Math.round(performance.now()-startedAt);
        finish(true,'VLESS 真连接 '+code+' 正常 ('+ms+'ms)');
      }else{
        finish(false,'VLESS 远端返回 HTTP '+code+'（请更换 PROXYIP）');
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

function resolveActiveTimezone(){
  if(activeTimezoneSetting) return activeTimezoneSetting;
  const code = (selectedWarpRegion || (currentRegionFilter !== 'ALL' ? currentRegionFilter : '') || '').toUpperCase();
  return REGION_TIMEZONES[code] || Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
}

function formatDateInActiveTz(isoOrDate){
  const tz = resolveActiveTimezone();
  const d = isoOrDate ? new Date(isoOrDate) : new Date();
  if(Number.isNaN(d.getTime())) return '未知时间';
  try{
    return new Intl.DateTimeFormat('zh-CN', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(d) + ' (' + tz + ')';
  }catch{
    return d.toLocaleString('zh-CN', { hour12: false });
  }
}

function updateTimezonePreview(){
  const tz = resolveActiveTimezone();
  const prev = document.getElementById('timezonePreview');
  const skewSec = Math.round(Math.abs(SERVER_CLOCK_OFFSET_MS) / 1000);
  if(prev){
    prev.textContent = '生效时区 ' + tz + ' · 当前时间: ' + formatDateInActiveTz(Date.now() + SERVER_CLOCK_OFFSET_MS) + '（端云时差约 ' + skewSec + 's）';
  }
}

function syncTimezoneSelectors(val){
  activeTimezoneSetting = val || '';
  const a = document.getElementById('cfgTimezone');
  const b = document.getElementById('settingsTimezone');
  if(a && a.value !== activeTimezoneSetting) a.value = activeTimezoneSetting;
  if(b && b.value !== activeTimezoneSetting) b.value = activeTimezoneSetting;
  updateTimezonePreview();
  renderWarpHistory();
}

function onTimezoneChanged(val){ syncTimezoneSelectors(val); }
function syncTimezoneFromSettings(val){ syncTimezoneSelectors(val); }

function autoMatchRegionTimezone(){
  const regionCode = (selectedWarpRegion || (currentRegionFilter !== 'ALL' ? currentRegionFilter : '') || '').toUpperCase();
  const matched = REGION_TIMEZONES[regionCode] || '';
  syncTimezoneSelectors(matched);
  showToast(matched ? ('已匹配地区 ' + regionCode + ' 时区：' + matched + '（点击保存生效）') : '已切换为按节点地区/浏览器自动匹配');
}

async function saveTimezoneQuick(){
  const tz = document.getElementById('settingsTimezone')?.value ?? activeTimezoneSetting;
  syncTimezoneSelectors(tz);
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ timezone: tz }),
    });
    const d = await res.json();
    if(d.ok){
      showToast('已保存全局时区：' + (tz || '自动匹配') + '（存储于 ' + d.backend + '）');
    }else{
      showToast(d.error || '保存时区失败');
    }
  }catch(e){
    showToast('保存时区异常: ' + e.message);
  }
}

async function runTrueConnDiag(){
  const gEl = document.getElementById('diagGstatic');
  const cEl = document.getElementById('diagCfCdn');
  const clkEl = document.getElementById('diagClockStatus');
  const tlsEl = document.getElementById('diagTlsStatus');
  const rtEl = document.getElementById('diagRouteStatus');
  if(gEl){ gEl.style.color='var(--muted)'; gEl.textContent='实测中…'; }
  if(cEl){ cEl.style.color='var(--muted)'; cEl.textContent='实测中…'; }
  try{
    const res = await fetch('${base}/api/diag?region=' + encodeURIComponent(selectedWarpRegion || ''));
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
    if(clkEl){
      const skewMs = d.serverEpochMs ? Math.abs(Date.now() - Number(d.serverEpochMs)) : 0;
      const tzLabel = d.effectiveTimezone || resolveActiveTimezone();
      clkEl.style.color = skewMs > 60000 ? 'var(--yellow)' : 'var(--green)';
      clkEl.textContent = (skewMs > 60000 ? '⚠️ 时差偏大 (' + Math.round(skewMs / 1000) + 's，建议校时) · ' : '✅ 时差正常 (' + Math.round(skewMs / 1000) + 's) · ') +
        'VLESS/SS 全球时区通用 · 当前时区: ' + tzLabel;
    }
    if(tlsEl && d.tlsDiagnostics){
      const td = d.tlsDiagnostics;
      tlsEl.style.color = td.mismatchWarning ? 'var(--yellow)' : 'var(--green)';
      tlsEl.textContent = td.mismatchWarning
        ? ('⚠️ ' + td.mismatchWarning)
        : ('✅ ' + (td.directTls === false ? ('明文 HTTP/WS 端口 ' + td.directPort) : ('TLS 1.3 端口 ' + td.directPort)) + ' · 模式: ' + td.tlsMode + ' · 探测协议: ' + String(td.detectedProto || 'https').toUpperCase());
    }
    if(rtEl && d.routeDiagnostics){
      const rd = d.routeDiagnostics;
      rtEl.style.color = rd.ok ? 'var(--green)' : 'var(--yellow)';
      rtEl.textContent = rd.ok
        ? ('✅ 路由精准匹配无冲突 (管理: ' + rd.adminBase + ' · WS: ' + rd.wsPrefix + ')')
        : ('⚠️ ' + (rd.warnings || []).join('；'));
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
  const enableEch = Boolean(document.getElementById('cfgEnableEch')?.checked);
  const randomPreferred = Boolean(document.getElementById('cfgRandomPreferred')?.checked);
  const disableEarlyData = Boolean(document.getElementById('cfgDisableEarlyData')?.checked);
  const timezone = (document.getElementById('cfgTimezone')?.value || '').trim();
  const tlsMode = (document.getElementById('cfgTlsMode')?.value || 'auto').trim();
  const payload = {
    domain: (document.getElementById('cfgDomain')?.value || '').trim(),
    wsPath: (document.getElementById('cfgWsPath')?.value || '').trim(),
    preferredIPs: (document.getElementById('cfgPreferredIPs')?.value || '').trim(),
    proxyIP: (document.getElementById('cfgProxyIP')?.value || '').trim(),
    nat64: (document.getElementById('cfgNat64')?.value || '').trim(),
    enableEch,
    randomPreferred,
    disableEarlyData,
    enableFragment: Boolean(document.getElementById('cfgEnableFragment')?.checked),
    includeNoTls: Boolean(document.getElementById('cfgIncludeNoTls')?.checked),
    cdnMode,
    tencentDomain: (document.getElementById('cfgTencentDomain')?.value || '').trim(),
    tencentPreferredIPs: (document.getElementById('cfgTencentPreferredIPs')?.value || '').trim(),
    aliyunDomain: (document.getElementById('cfgAliyunDomain')?.value || '').trim(),
    aliyunPreferredIPs: (document.getElementById('cfgAliyunPreferredIPs')?.value || '').trim(),
    timezone,
    tlsMode,
  };
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const d = await res.json();
    if(d.ok){
      syncTimezoneSelectors(timezone);
      const subCdn = document.getElementById('subCdnSelect');
      if(subCdn) subCdn.value = cdnMode === 'cloudflare' ? '' : cdnMode;
      const qe = document.getElementById('quickEchToggle');
      if(qe) qe.checked = enableEch;
      const qr = document.getElementById('quickRandomToggle');
      if(qr) qr.checked = randomPreferred;
      msg.style.color = 'var(--green)';
      msg.textContent = '已保存设置 (存储于 ' + d.backend + ')，节点与订阅已即时刷新！';
      showExpiryRefreshAlert('配置已更新保存（存储于 ' + d.backend + '）。');
      await loadNodes();
      if(lastWarpProfile) await rebuildWarpProfile();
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
        <button class="btn-sm" type="button" onclick="testSsNode(\${i})">本机测试</button>
        <button class="btn-sm btn-primary" type="button" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制 ss://</button>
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

function copyLink(encLink){ copyRawText(decodeURIComponent(encLink), '节点链接已复制到剪贴板！'); }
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

function getDosDatePartsInTz(date, tz){
  try{
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz || 'UTC',
      year: 'numeric',
      month: 'numeric',
      day: 'numeric',
      hour: 'numeric',
      minute: 'numeric',
      second: 'numeric',
      hour12: false,
    }).formatToParts(date);
    const map = {};
    for(const p of parts){ if(p.type !== 'literal') map[p.type] = Number(p.value); }
    return {
      year: map.year || date.getFullYear(),
      month: map.month || (date.getMonth() + 1),
      day: map.day || date.getDate(),
      hours: (map.hour || 0) % 24,
      minutes: map.minute || 0,
      seconds: map.second || 0,
    };
  }catch{
    return {
      year: date.getFullYear(),
      month: date.getMonth() + 1,
      day: date.getDate(),
      hours: date.getHours(),
      minutes: date.getMinutes(),
      seconds: date.getSeconds(),
    };
  }
}

function buildClientZipArchive(entries, options){
  const enc=new TextEncoder();
  const now=new Date();
  const dp=getDosDatePartsInTz(now, (options && options.timezone) || resolveActiveTimezone());
  const dosTime=((dp.hours&0x1f)<<11)|((dp.minutes&0x3f)<<5)|((dp.seconds>>1)&0x1f);
  const dosDate=(((Math.max(1980,dp.year)-1980)&0x7f)<<9)|((dp.month&0x0f)<<5)|(dp.day&0x1f);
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
    lv.setUint32(0,0x04034b50,true);lv.setUint16(4,20,true);lv.setUint16(6,0x0800,true);lv.setUint16(8,0,true);
    lv.setUint16(10,dosTime,true);lv.setUint16(12,dosDate,true);lv.setUint32(14,sum,true);
    lv.setUint32(18,size,true);lv.setUint32(22,size,true);lv.setUint16(26,nameBytes.length,true);lv.setUint16(28,0,true);
    lh.set(nameBytes,30);
    localParts.push(lh,dataBytes);
    const ch=new Uint8Array(46+nameBytes.length);
    const cv=new DataView(ch.buffer);
    cv.setUint32(0,0x02014b50,true);cv.setUint16(4,20,true);cv.setUint16(6,20,true);cv.setUint16(8,0x0800,true);
    cv.setUint16(10,0,true);cv.setUint16(12,dosTime,true);cv.setUint16(14,dosDate,true);cv.setUint32(16,sum,true);
    cv.setUint32(20,size,true);cv.setUint32(24,size,true);cv.setUint16(28,nameBytes.length,true);
    cv.setUint16(30,0,true);cv.setUint16(32,0,true);cv.setUint16(34,0,true);cv.setUint16(36,0,true);cv.setUint32(38,0,true);
    cv.setUint32(42,offset,true);
    ch.set(nameBytes,46);
    centralParts.push(ch);
    offset+=lh.length+size;centralSize+=ch.length;count+=1;
  }
  const end=new Uint8Array(22);
  const ev=new DataView(end.buffer);
  ev.setUint32(0,0x06054b50,true);ev.setUint16(4,0,true);ev.setUint16(6,0,true);
  ev.setUint16(8,count,true);ev.setUint16(10,count,true);ev.setUint32(12,centralSize,true);ev.setUint32(16,offset,true);ev.setUint16(20,0,true);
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
  const pills = ['<span style="font-size:12px;color:var(--muted);">快捷避开国家代码：</span>'];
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
    (hasExit ? ('已直连 ' + regInfo.exitType.toUpperCase() + ' 独立落地（JSON 将默认走 /region=' + meta.code + '）') : '未绑定独立落地（请先前往「🌍 国家落地 IP 切换」为 ' + meta.code + ' 绑定出口）') +
    (strictEnabled ? ' · 严格锁区' : '') +
    (wssEnabled ? ' · WSS 443 隧道' : '');
}

// Country quick-switch inside #warpRegionSection ("WARP 节点落地国家/地区选择") ONLY
function renderWarpRegionQuickPills(){
  const container = document.getElementById('warpRegionQuickPills');
  if(!container) return;
  const configuredSet = new Set(allRegions.filter((r) => r.configured).map((r) => r.code));
  const pills = [
    '<span style="font-size:12px;color:var(--muted);">快捷切换：</span>',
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

const WARP_CLIENT_META = {
  singbox: {
    title: 'sing-box (SFA 1.12–1.14+) 独立配置文件',
    help: 'sing-box (SFA 1.12–1.14+)：下载后打开 Profiles → New → Local → Import File 选择此 .json（使用 Typed DNS 8.8.8.8，已解决多国落地切换）。',
    fileKey: 'singbox',
    defaultFile: 'beijihu-warp-singbox.json',
  },
  karing: {
    title: 'Karing 专属配置文件 (JSON)',
    help: 'Karing：点击下载后在 Karing 设置 → 配置管理 → 导入本地 JSON 文件即可（含 TUN + Mixed 2080 入站）。',
    fileKey: 'karing',
    defaultFile: 'beijihu-warp-karing.json',
  },
  nekobox: {
    title: 'NekoBox (安卓 NB4A) 专属配置文件 (JSON)',
    help: 'NekoBox (NB4A)：在 NekoBox 点击「+」→ 导入自定义 sing-box 配置（将 WireGuard 放在 outbounds 并使用兼容旧版 DNS 结构）。',
    fileKey: 'nekobox',
    defaultFile: 'beijihu-warp-nekobox.json',
  },
  v2rayng: {
    title: 'v2rayNG (Xray-core) 专属配置文件 (JSON)',
    help: 'v2rayNG：点击下载后在 v2rayNG 右上角「+」→ 导入本地自定义配置 JSON（原生 Xray JSON，支持 WireGuard 与多国 VLESS WSS 切换）。',
    fileKey: 'v2rayng',
    defaultFile: 'beijihu-warp-v2rayng.json',
  },
};

function renderActiveWarpClientViewer(){
  const meta = WARP_CLIENT_META[activeWarpClientFormat] || WARP_CLIENT_META.singbox;
  const titleEl = document.getElementById('warpClientTitle');
  const badgeEl = document.getElementById('warpClientFileNameBadge');
  const ta = document.getElementById('warpClientViewer');
  const helpEl = document.getElementById('warpClientHelp');
  const filename = lastWarpFiles[meta.fileKey] || meta.defaultFile;
  if(titleEl) titleEl.textContent = '当前显示：' + meta.title;
  if(badgeEl) badgeEl.textContent = filename;
  if(helpEl) helpEl.textContent = meta.help;
  if(ta){
    const content = lastWarpBundle ? (lastWarpBundle[activeWarpClientFormat] || '') : '';
    ta.value = content || '请先点击上方「⚡ 注册 / 生成 WARP 节点」或从下方历史记录载入；此处仅独立显示所选客户端的 JSON。';
  }
}

function selectWarpClientFormat(fmt, button){
  activeWarpClientFormat = fmt;
  document.querySelectorAll('#warpClientSelectorBar .tab-btn').forEach(b => b.classList.remove('active'));
  if(button) button.classList.add('active');
  renderActiveWarpClientViewer();
}

function downloadActiveWarpClientJson(){
  const meta = WARP_CLIENT_META[activeWarpClientFormat] || WARP_CLIENT_META.singbox;
  const text = document.getElementById('warpClientViewer')?.value || '';
  if(!text || !text.trim().startsWith('{')){
    showToast('请先生成或载入 WARP 配置');
    return;
  }
  const filename = lastWarpFiles[meta.fileKey] || meta.defaultFile;
  downloadBlob(new Blob([text], { type: 'application/json;charset=utf-8' }), filename);
  showToast('已开始下载 ' + filename);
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

function mergeClientHistoryArrays(primaryList, secondaryList){
  const map = new Map();
  for(const list of [secondaryList || [], primaryList || []]){
    for(const item of list){
      if(!item || !item.id) continue;
      map.set(item.id, item);
    }
  }
  return Array.from(map.values())
    .sort((a, b) => Date.parse(b.updatedAt || b.createdAt || 0) - Date.parse(a.updatedAt || a.createdAt || 0))
    .slice(0, 30);
}

function buildWarpHistoryPayload(data){
  const avoidList = parseAvoidCodeList(data.avoidRegions || avoidWarpRegions);
  const now = new Date().toISOString();
  const v4Short = String(data.v4 || '').split('/')[0].replace(/[^0-9a-z]/gi, '').slice(-6) || 'node';
  const regionSuffix = data.region ? ('-' + data.region) : '';
  return {
    id: data.historyId || ('warp-' + Date.now().toString(36) + '-' + v4Short + '-' + Math.random().toString(36).slice(2, 6)),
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
    karing: data.karing || '',
    nekobox: data.nekobox || '',
    v2rayng: data.v2rayng || '',
    wireguardLink: data.wireguardLink || data.link || '',
    confFileName: data.confFileName || 'bjh-warp.conf',
    zipFileName: data.zipFileName || 'bjh-warp.zip',
    singboxFileName: data.singboxFileName || 'beijihu-warp-singbox.json',
    karingFileName: data.karingFileName || 'beijihu-warp-karing.json',
    nekoboxFileName: data.nekoboxFileName || 'beijihu-warp-nekobox.json',
    v2rayngFileName: data.v2rayngFileName || 'beijihu-warp-v2rayng.json',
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
    const timeStr = item.createdAt ? formatDateInActiveTz(item.createdAt) : '未知时间';
    const regionTag = opts.region ? opts.region : 'WARP 智能';
    const avoidTag = Array.isArray(opts.avoidRegions) && opts.avoidRegions.length ? (' · 避开 ' + opts.avoidRegions.join(',')) : '';
    const v4Addr = (item.profile && item.profile.v4) ? item.profile.v4 : '';
    return \`
      <div class="node-card">
        <div class="node-info">
          <div class="node-name">
            <span class="tag-badge tag-proto">WG + 4端JSON</span>
            <span class="tag-badge tag-best">\${escapeMarkup(regionTag)}\${escapeMarkup(avoidTag)}</span>
            <span>\${escapeMarkup(item.label || '北极狐-WARP')}</span>
          </div>
          <div class="node-detail">时间: \${escapeMarkup(timeStr)} · Endpoint: \${escapeMarkup(opts.endpoint || item.profile?.endpoint || '')} · IPv4: \${escapeMarkup(v4Addr)} · \${opts.wssTunnel !== false ? 'TCP 443 WSS' : '原生 UDP'}</div>
        </div>
        <div class="node-actions" style="flex-wrap:wrap;">
          <button class="btn-sm btn-primary" type="button" onclick="loadWarpHistoryItem(\${idx})">📥 载入</button>
          <button class="btn-sm" type="button" onclick="downloadWarpHistoryConf(\${idx})">⬇️ .conf</button>
          <button class="btn-sm" type="button" onclick="downloadWarpHistorySingbox(\${idx})">⬇️ JSON</button>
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
      const serverItems = Array.isArray(d.items) ? d.items : [];
      warpHistoryItems = d.persistent ? serverItems : mergeClientHistoryArrays(localItems, serverItems);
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
  const existingLocal = readLocalWarpHistory();
  const mergedLocal = mergeClientHistoryArrays([entry], existingLocal);
  warpHistoryItems = mergedLocal;
  writeLocalWarpHistory(mergedLocal);
  renderWarpHistory();
  try{
    const res = await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'save', item: entry, items: mergedLocal }),
    });
    const d = await res.json();
    if(d.ok && Array.isArray(d.items)){
      warpHistoryItems = d.persistent ? d.items : mergeClientHistoryArrays(d.items, mergedLocal);
      writeLocalWarpHistory(warpHistoryItems);
      renderWarpHistory();
      const badge = document.getElementById('warpHistorySyncBadge');
      if(badge){
        badge.style.color = d.persistent ? 'var(--green)' : 'var(--yellow)';
        badge.textContent = d.persistent ? ('✅ 已与云端 ' + d.backend + ' 双向同步 (' + warpHistoryItems.length + ' 条)') : ('⚠️ ' + d.backend + ' (' + warpHistoryItems.length + ' 条)');
      }
      if(!silent) showToast('已保存当前 WireGuard 与客户端配置到历史（共 ' + warpHistoryItems.length + ' 条）');
    }
  }catch{
    if(!silent) showToast('已保存到本地浏览器历史（共 ' + warpHistoryItems.length + ' 条）');
  }
}

async function saveCurrentWarpToHistory(){
  if(!lastWarpProfile || !warpLinkCache){
    showToast('请先注册/生成或载入一份 WARP 配置');
    return;
  }
  const conf = document.getElementById('warpConf')?.value || '';
  const entry = buildWarpHistoryPayload({
    ...lastWarpProfile,
    name: selectedWarpRegion ? ('北极狐-WARP-' + selectedWarpRegion) : '北极狐-WARP-Cloudflare',
    region: selectedWarpRegion,
    avoidRegions: avoidWarpRegions,
    wssTunnel: document.getElementById('cfgWgWssTunnel')?.checked !== false,
    wireguardConf: conf,
    singbox: lastWarpBundle?.singbox || '',
    karing: lastWarpBundle?.karing || '',
    nekobox: lastWarpBundle?.nekobox || '',
    v2rayng: lastWarpBundle?.v2rayng || '',
    wireguardLink: warpLinkCache,
    ...lastWarpFiles,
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
  lastWarpBundle = {
    singbox: item.singbox || '',
    karing: item.karing || '',
    nekobox: item.nekobox || '',
    v2rayng: item.v2rayng || '',
  };
  lastWarpFiles = {
    conf: item.confFileName || 'bjh-warp.conf',
    zip: item.zipFileName || 'bjh-warp.zip',
    singbox: item.singboxFileName || 'beijihu-warp-singbox.json',
    karing: item.karingFileName || 'beijihu-warp-karing.json',
    nekobox: item.nekoboxFileName || 'beijihu-warp-nekobox.json',
    v2rayng: item.v2rayngFileName || 'beijihu-warp-v2rayng.json',
  };
  warpLinkCache = item.wireguardLink || '';
  const confArea = document.getElementById('warpConf');
  if(confArea) confArea.value = item.wireguardConf || '';
  renderActiveWarpClientViewer();
  renderWarpAvoidPills();
  renderWarpRegionQuickPills();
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
  if(!item){ showToast('历史记录不存在'); return; }
  const fmt = activeWarpClientFormat || 'singbox';
  const content = item[fmt] || item.singbox || '';
  if(!content){ showToast('该记录缺少当前客户端 JSON 内容（请先点「载入」生成）'); return; }
  const meta = WARP_CLIENT_META[fmt] || WARP_CLIENT_META.singbox;
  const filename = item[meta.fileKey + 'FileName'] || meta.defaultFile;
  downloadBlob(new Blob([content], { type: 'application/json;charset=utf-8' }), filename);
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
    if(d.ok && Array.isArray(d.items) && d.persistent){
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
  showToast('已清空 WireGuard 与客户端历史记录');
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
  lastWarpBundle = {
    singbox: data.singbox || '',
    karing: data.karing || '',
    nekobox: data.nekobox || '',
    v2rayng: data.v2rayng || '',
  };
  lastWarpFiles = {
    conf: data.confFileName || 'bjh-warp.conf',
    zip: data.zipFileName || 'bjh-warp.zip',
    singbox: data.singboxFileName || 'beijihu-warp-singbox.json',
    karing: data.karingFileName || 'beijihu-warp-karing.json',
    nekobox: data.nekoboxFileName || 'beijihu-warp-nekobox.json',
    v2rayng: data.v2rayngFileName || 'beijihu-warp-v2rayng.json',
  };
  const confArea = document.getElementById('warpConf');
  const conf = data.wireguardConf || data.conf || '';
  if(confArea) confArea.value = conf || '生成响应中缺少 WireGuard 配置，请重试。';
  renderActiveWarpClientViewer();
  warpLinkCache = data.wireguardLink || data.link || '';
  const qr = document.getElementById('warpQr');
  const note = document.getElementById('warpQrNote');
  if(data.qrSvg && qr){
    qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qrSvg);
    qr.style.display = 'block';
    if(note) note.innerText = '二维码编码标准 .conf，不含 WARP reserved 字节；如需抗封锁与多国落地切换请使用下方安卓 JSON 选区。';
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
      showToast(meta ? ('已切换 WARP 落地为 ' + meta.flag + ' ' + meta.name) : '已更新 WARP 多客户端配置');
    }
  }catch(e){
    showToast('切换 WARP 落地失败: ' + e.message);
  }
}

function selectWarpRegion(code){
  selectedWarpRegion = code || '';
  renderWarpRegionQuickPills();
  rebuildWarpProfile();
}

function onWarpOptionChange(){
  updateWarpStatusBanner();
  rebuildWarpProfile();
}

async function genWarp(){
  const confArea = document.getElementById('warpConf');
  const clientTa = document.getElementById('warpClientViewer');
  confArea.value = '正在向 Cloudflare 申请全新 WARP 节点凭证…';
  if(clientTa) clientTa.value = '正在生成四款安卓客户端专属配置…';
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
      showToast('已生成 WARP 与全部客户端 JSON，并追加保存到历史（不覆盖旧节点）');
    }else{
      confArea.value = '生成失败: ' + (data.error || '未知错误');
      if(clientTa) clientTa.value = '生成失败，请查看上方错误信息并重试。';
    }
  }catch(e){
    confArea.value = '请求出错: ' + e.message;
    if(clientTa) clientTa.value = '请求失败，请检查网络后重试。';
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
  const zipBytes = buildClientZipArchive([{ name: confName, data: text }], { timezone: resolveActiveTimezone() });
  downloadBlob(new Blob([zipBytes], { type: 'application/zip' }), zipName);
  showToast('已开始下载 ' + zipName + '（内含 ' + confName + '）');
}

function copyWarpLink(){
  if(warpLinkCache){
    copyRawText(warpLinkCache, 'wireguard:// 链接已复制！');
  }else{
    showToast('请先生成节点');
  }
}

updateTimezonePreview();
renderWarpAvoidPills();
renderWarpRegionQuickPills();
renderActiveWarpClientViewer();
renderActiveNodesClientViewer();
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

let activeVpsWgClientFormat = 'singbox';
let lastVpsWgBundle = null;
let vpsWgPeersList = [];

function renderActiveVpsWgClientViewer(){
  const ta = document.getElementById('vpsWgClientViewer');
  if(!ta) return;
  const text = lastVpsWgBundle ? (lastVpsWgBundle[activeVpsWgClientFormat] || '') : '';
  ta.value = text || '一键注册 VPS WireGuard 节点后在此生成四款安卓客户端专属配置。';
}

function selectVpsWgClientFormat(fmt, button){
  activeVpsWgClientFormat = fmt;
  document.querySelectorAll('#vpsWgClientSelectorBar .tab-btn').forEach(b => b.classList.remove('active'));
  if(button) button.classList.add('active');
  renderActiveVpsWgClientViewer();
}

function downloadActiveVpsWgClientJson(){
  const text = document.getElementById('vpsWgClientViewer')?.value || '';
  if(!text || !text.trim().startsWith('{')){
    showToast('请先注册一个 VPS WireGuard 节点');
    return;
  }
  const fname = (lastVpsWgBundle && lastVpsWgBundle[activeVpsWgClientFormat + 'FileName']) || ('beijihu-vpswg-' + activeVpsWgClientFormat + '.json');
  downloadBlob(new Blob([text], { type: 'application/json;charset=utf-8' }), fname);
  showToast('已开始下载 ' + fname);
}

function renderVpsWgPeers(){
  const box = document.getElementById('vpsWgPeerList');
  if(!box) return;
  if(!vpsWgPeersList.length){
    box.innerHTML = '<div style="color:var(--muted);padding:12px;text-align:center;">暂无已注册 VPS WireGuard 设备；在支持的 VPS / Docker 平台点击上方「⚡ 一键注册 VPS WireGuard 节点」即可分配。</div>';
    return;
  }
  box.innerHTML = vpsWgPeersList.map((p) => \`
    <div class="node-card">
      <div class="node-info">
        <div class="node-name">
          <span class="tag-badge tag-best">VPS WG</span>
          <span>\${escapeMarkup(p.name || p.id)}</span>
        </div>
        <div class="node-detail">内网 IP: \${escapeMarkup(p.v4 || '')} · IPv6: \${escapeMarkup(p.v6 || '')} · 公钥: \${escapeMarkup((p.publicKey || '').slice(0, 16))}… · 时间: \${escapeMarkup(p.createdAt ? formatDateInActiveTz(p.createdAt) : '')}</div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" type="button" onclick="deleteVpsWgPeer('\${escapeMarkup(p.id)}')">🗑️ 删除设备</button>
      </div>
    </div>
  \`).join('');
}

async function loadVpsWgState(showFeedback){
  try{
    const res = await fetch('${base}/api/vps-wg?setup=1');
    const d = await res.json();
    if(d && d.ok){
      vpsWgPeersList = Array.isArray(d.peers) ? d.peers : [];
      renderVpsWgPeers();
      const epInput = document.getElementById('vpsWgEndpointHost');
      if(epInput && d.endpointHost && !epInput.value) epInput.value = d.endpointHost;
      const portInput = document.getElementById('vpsWgListenPort');
      if(portInput && d.listenPort) portInput.value = String(d.listenPort);
      if(d.serverSetup && d.serverSetup.wg0Conf){
        const sc = document.getElementById('vpsWgServerConf');
        if(sc && !sc.value) sc.value = d.serverSetup.wg0Conf;
      }
      if(showFeedback) showToast('已刷新 VPS WireGuard 状态（共 ' + vpsWgPeersList.length + ' 台设备）');
    }
  }catch(e){
    if(showFeedback) showToast('刷新 VPS WireGuard 状态失败: ' + e.message);
  }
}

async function registerVpsWgNode(){
  const confArea = document.getElementById('vpsWgConf');
  const qr = document.getElementById('vpsWgQr');
  const note = document.getElementById('vpsWgQrNote');
  if(!UDP_RELAY_SUPPORTED){
    showToast('当前平台不支持出站 UDP，请在 Docker / VPS 平台运行一键注册');
    return;
  }
  const peerName = (document.getElementById('vpsWgPeerName')?.value || '').trim();
  const endpointHost = (document.getElementById('vpsWgEndpointHost')?.value || '').trim();
  const listenPort = Number(document.getElementById('vpsWgListenPort')?.value || 51820) || 51820;
  const serverPublicKey = (document.getElementById('vpsWgCustomPub')?.value || '').trim();
  const wssTunnel = Boolean(document.getElementById('vpsWgWssTunnel')?.checked);
  if(confArea) confArea.value = '正在生成 X25519 密钥对与分配 WireGuard Peer…';
  try{
    const res = await fetch('${base}/api/vps-wg', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        action: 'register',
        peerName,
        endpointHost,
        listenPort,
        serverPublicKey,
        wssTunnel,
        region: selectedWarpRegion || '',
        strictRegion: Boolean(document.getElementById('warpStrictRegion')?.checked),
      }),
    });
    const d = await res.json();
    if(!d.ok){
      if(confArea) confArea.value = '注册失败: ' + (d.error || '未知错误');
      showToast(d.error || '注册失败');
      return;
    }
    lastVpsWgBundle = d;
    if(confArea) confArea.value = d.conf || d.wireguardConf || '';
    if(qr && d.qrSvg){
      qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(d.qrSvg);
      qr.style.display = 'block';
    }
    if(note) note.textContent = '已生成 ' + (d.v4 || '') + ' 专属配置，可扫码或导出四端 JSON（含 PSK 与 WSS UDP Relay 支持）。';
    renderActiveVpsWgClientViewer();
    if(d.serverSetup){
      const addCmd = document.getElementById('vpsWgAddCmd');
      const srvConf = document.getElementById('vpsWgServerConf');
      if(addCmd) addCmd.value = d.serverSetup.wgAddPeerCmd || '';
      if(srvConf) srvConf.value = d.serverSetup.wg0Conf || '';
    }
    vpsWgPeersList = Array.isArray(d.peers) ? d.peers : vpsWgPeersList;
    renderVpsWgPeers();
    showToast('已一键注册 VPS WireGuard 节点：' + (d.v4 || ''));
  }catch(e){
    if(confArea) confArea.value = '请求异常: ' + e.message;
    showToast('注册异常: ' + e.message);
  }
}

async function deleteVpsWgPeer(id){
  try{
    const res = await fetch('${base}/api/vps-wg', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'delete', id }),
    });
    const d = await res.json();
    if(d.ok){
      vpsWgPeersList = Array.isArray(d.peers) ? d.peers : [];
      renderVpsWgPeers();
      showToast('已删除 WireGuard Peer 设备');
    }
  }catch(e){
    showToast('删除失败: ' + e.message);
  }
}

async function resetVpsWgAll(){
  try{
    const res = await fetch('${base}/api/vps-wg', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'reset' }),
    });
    const d = await res.json();
    if(d.ok){
      lastVpsWgBundle = null;
      vpsWgPeersList = [];
      renderVpsWgPeers();
      renderActiveVpsWgClientViewer();
      const confArea = document.getElementById('vpsWgConf');
      if(confArea) confArea.value = '';
      const addCmd = document.getElementById('vpsWgAddCmd');
      if(addCmd) addCmd.value = '';
      const srvConf = document.getElementById('vpsWgServerConf');
      if(srvConf) srvConf.value = '';
      showToast('已重置 VPS WireGuard 服务端密钥与设备列表');
    }
  }catch(e){
    showToast('重置失败: ' + e.message);
  }
}

function downloadVpsWgConf(){
  const text = document.getElementById('vpsWgConf')?.value || '';
  if(!text || !text.includes('[Interface]')){ showToast('请先注册 VPS WireGuard 节点'); return; }
  const fname = (lastVpsWgBundle && lastVpsWgBundle.confFileName) || 'bjh-vps.conf';
  downloadBlob(new Blob([text], { type: 'text/plain;charset=utf-8' }), fname);
  showToast('已开始下载 ' + fname);
}

function downloadVpsWgZip(){
  const text = document.getElementById('vpsWgConf')?.value || '';
  if(!text || !text.includes('[Interface]')){ showToast('请先注册 VPS WireGuard 节点'); return; }
  const cname = (lastVpsWgBundle && lastVpsWgBundle.confFileName) || 'bjh-vps.conf';
  const zname = (lastVpsWgBundle && lastVpsWgBundle.zipFileName) || 'bjh-vps.zip';
  const zipBytes = buildClientZipArchive([{ name: cname, data: text }], { timezone: resolveActiveTimezone() });
  downloadBlob(new Blob([zipBytes], { type: 'application/zip' }), zname);
  showToast('已开始下载 ' + zname);
}

function copyVpsWgLink(){
  const link = (lastVpsWgBundle && (lastVpsWgBundle.wireguardLink || lastVpsWgBundle.link)) || '';
  if(!link){ showToast('请先注册 VPS WireGuard 节点'); return; }
  copyRawText(link, 'VPS WireGuard 分享链接已复制！');
}

function updateDockerTemplates(){
  const rawOwner = (document.getElementById('dockerGhOwner')?.value || 'your-github-username').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '-') || 'your-github-username';
  const rawRepo = (document.getElementById('dockerGhRepo')?.value || 'beijihu').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '-') || 'beijihu';
  const img = 'ghcr.io/' + rawOwner + '/' + rawRepo + ':latest';
  const imgInput = document.getElementById('dockerImageOut');
  if(imgInput) imgInput.value = img;
  const composeEl = document.getElementById('dockerComposeOut');
  if(composeEl){
    composeEl.value = [
      'services:',
      '  beijihu:',
      '    image: ' + img,
      '    restart: unless-stopped',
      '    ports:',
      '      - "8787:8787"',
      '    volumes:',
      '      - beijihu_data:/data',
      '    environment:',
      '      UUID: "请替换为你的36位UUID"',
      '      PASSWORD: "请替换为高强度密码"',
      '      DEPLOY_PLATFORM: "docker"',
      '      PREFERRED_IPS: "direct"',
      '      TLS_MODE: "auto"',
      '      TIMEZONE: "Asia/Shanghai"',
      '      WS_PATH: "/vless"',
      '      DISABLE_EARLY_DATA: "true"',
      '      DATA_DIR: "/data"',
      '      PORT: "8787"',
      '',
      'volumes:',
      '  beijihu_data:',
      '    driver: local',
    ].join('\\n');
  }
  const wfEl = document.getElementById('dockerWorkflowOut');
  if(wfEl && !wfEl.dataset.initialized){
    wfEl.dataset.initialized = '1';
    const d = String.fromCharCode(36);
    wfEl.value = [
      'name: Build and Publish Docker Image',
      '',
      'on:',
      '  workflow_dispatch:',
      '    inputs:',
      '      tag:',
      '        description: "Image tag (default latest)"',
      '        required: false',
      '        default: "latest"',
      '        type: string',
      '      platforms:',
      '        description: "Target platforms"',
      '        required: false',
      '        default: "linux/amd64,linux/arm64"',
      '        type: choice',
      '        options:',
      '          - "linux/amd64,linux/arm64"',
      '          - "linux/amd64"',
      '          - "linux/arm64"',
      '  push:',
      '    branches: [main, master]',
      '    tags: ["v*"]',
      '',
      'permissions:',
      '  contents: read',
      '  packages: write',
      '',
      'jobs:',
      '  docker:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - uses: docker/setup-qemu-action@v3',
      '      - uses: docker/setup-buildx-action@v3',
      '      - id: meta_name',
      '        run: |',
      '          FULL_REPO=' + d + '(echo "' + d + '{{ github.repository }}" | tr "[:upper:]" "[:lower:]")',
      '          echo "ghcr_image=ghcr.io/' + d + '{FULL_REPO}" >> "' + d + 'GITHUB_OUTPUT"',
      '      - uses: docker/login-action@v3',
      '        with:',
      '          registry: ghcr.io',
      '          username: ' + d + '{{ github.actor }}',
      '          password: ' + d + '{{ secrets.GITHUB_TOKEN }}',
      '      - id: meta',
      '        uses: docker/metadata-action@v5',
      '        with:',
      '          images: ' + d + '{{ steps.meta_name.outputs.ghcr_image }}',
      '          tags: |',
      '            type=raw,value=latest,enable={{is_default_branch}}',
      '            type=raw,value=' + d + "{{ inputs.tag || 'latest' }},enable=" + d + "{{ github.event_name == 'workflow_dispatch' }}",
      '            type=ref,event=branch',
      '            type=semver,pattern={{version}}',
      '            type=sha,prefix=sha-',
      '      - uses: docker/build-push-action@v6',
      '        with:',
      '          context: .',
      '          file: ./Dockerfile',
      '          platforms: ' + d + "{{ inputs.platforms || 'linux/amd64,linux/arm64' }}",
      '          push: true',
      '          provenance: false',
      '          sbom: false',
      '          tags: ' + d + '{{ steps.meta.outputs.tags }}',
      '          labels: ' + d + '{{ steps.meta.outputs.labels }}',
      '          cache-from: type=gha',
      '          cache-to: type=gha,mode=max',
    ].join('\\n');
  }
}

updateDockerTemplates();
loadVpsWgState(false);
loadNodes();
</script>
</body>
</html>`;
}
