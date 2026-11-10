// HTML templates for login & admin panel.
// Aurora / deep-space glassmorphism UI styled for modern browsers.

export function loginPage(errorMessage = '', base = '') {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>北极狐 · 登录</title>
<link rel="icon" href="https://img.icons8.com/fluency/96/fox.png">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:20px}
.card{width:100%;max-width:420px;background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,0.08);border-radius:20px;padding:36px;box-shadow:0 25px 50px -12px rgba(0,0,0,0.5)}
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
.uuid-hint{margin-top:18px;padding-top:16px;border-top:1px dashed var(--border);font-size:12px;color:var(--muted);line-height:1.6}
.uuid-hint code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#cbd5e1}
</style>
</head>
<body>
<div class="card">
  <div class="brand">
    <img src="https://img.icons8.com/fluency/96/fox.png" alt="北极狐">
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
    <div>初次使用？请确保在 Workers/Pages 环境变量中设置 <code>UUID</code> 与 <code>PASSWORD</code>。</div>
    <div style="margin-top:6px;">随机 UUID 示例：<code id="sampleUuid">生成中…</code></div>
  </div>
</div>
<script>
function genUuid(){
  if(crypto && crypto.randomUUID) return crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g,function(c){
    var r=Math.random()*16|0,v=c==='x'?r:(r&0x3|0x8);return v.toString(16);
  });
}
document.getElementById('sampleUuid').innerText = genUuid();
</script>
</body>
</html>`;
}

export function panelPage({ uuid, host, passwordBackend, base = '' }) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>北极狐 · 多协议可用节点管理</title>
<link rel="icon" href="https://img.icons8.com/fluency/96/fox.png">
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
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <img src="https://img.icons8.com/fluency/96/fox.png" alt="北极狐">
      <div>
        <h1>北极狐 · 多协议可用节点中心</h1>
        <p>全协议实机可用节点 · 最强网络内核 · 抗探测架构</p>
      </div>
    </div>
    <div class="header-actions">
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
        <div class="meta-value">${host}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">多协议全量订阅链接</div>
        <div class="meta-value" style="display:flex;gap:8px;align-items:center;">
          <input type="text" id="subUrl" readonly value="${base}/sub/${uuid}?type=all" style="flex:1;background:transparent;border:none;color:var(--text);font-size:12px;">
          <button class="btn-sm btn-primary" onclick="copyFullSub()">复制订阅</button>
        </div>
      </div>
    </div>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes')">🌐 可用节点生成区</button>
    <button class="tab-btn" onclick="switchTab('wireguard')">🛡️ WireGuard (WARP)</button>
    <button class="tab-btn" onclick="switchTab('clients')">📑 客户端配置 (sing-box / Clash)</button>
    <button class="tab-btn" onclick="switchTab('guide')">📖 协议说明与抗探测</button>
    <button class="tab-btn" onclick="switchTab('settings')">⚙️ 设置</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>可用协议节点选择</span>
        <div style="display:flex;gap:8px;">
          <button class="btn-sm btn-primary" onclick="loadNodes()">🔄 重新生成</button>
          <button class="btn-sm" onclick="testAllLatency()">⚡ 测试全部连通/延迟</button>
          <button class="btn-sm" onclick="copyAllCurrent()">📋 复制当前协议节点</button>
        </div>
      </div>
      <div class="filter-bar">
        <span style="font-size:12px;color:var(--muted);">可用协议选择:</span>
        <span class="pill active" onclick="filterProto('all')">全 部 [ALL]</span>
        <span class="pill" onclick="filterProto('vless')">[VLESS]</span>
        <span class="pill" onclick="filterProto('vmess')">[VMess]</span>
        <span class="pill" onclick="filterProto('trojan')">[Trojan]</span>
        <span class="pill" onclick="filterProto('shadowsocks')">[Shadowsocks]</span>
        <span class="pill" onclick="filterProto('socks')">[SOCKS]</span>
        <span class="pill" onclick="filterProto('http')">[HTTP]</span>
        <span class="pill" onclick="filterProto('wireguard')">[Wireguard]</span>
        <span class="pill" onclick="filterProto('hysteria2')">[Hysteria2]</span>
        <span style="margin-left:auto;">
          <span class="pill" id="filterBest" onclick="toggleOnlyBest()">⭐ 仅看最佳推荐</span>
        </span>
      </div>
      <div id="nodeList" class="node-list">加载中…</div>
    </div>
  </div>

  <!-- TAB 2: WIREGUARD -->
  <div id="tab-wireguard" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>🛡️ Cloudflare WARP (WireGuard) 专属极速节点生成</span>
        <button class="btn-sm btn-primary" onclick="genWarp()">立即免密注册并生成</button>
      </div>
      <p style="font-size:13px;color:var(--muted);margin-bottom:14px;">通过 Cloudflare 官方 API 实时生成独立 WireGuard 密钥与 IPv4/IPv6 真实配额，原生支持 UDP 传输，可直接导入 WireGuard、Shadowrocket 或 sing-box 客户端。</p>
      <div id="warpResult" style="display:none;">
        <div class="meta-label">WireGuard 标准配置文件 (.conf)</div>
        <textarea id="warpConf" rows="7" readonly></textarea>
        <div class="sub-bar">
          <button class="btn-sm btn-primary" onclick="copyWarpConf()">复制 .conf 内容</button>
          <button class="btn-sm" onclick="copyWarpLink()">复制 wireguard:// 链接</button>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 3: CLIENTS -->
  <div id="tab-clients" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>sing-box 完整 Outbounds 配置 (JSON)</span>
        <button class="btn-sm" onclick="copyText('singboxJson')">复制 JSON</button>
      </div>
      <textarea id="singboxJson" rows="8" readonly>点击生成后获取…</textarea>
    </div>
    <div class="card">
      <div class="card-title">
        <span>Clash Meta (Mihomo) Proxies 配置 (YAML)</span>
        <button class="btn-sm" onclick="copyText('clashYaml')">复制 YAML</button>
      </div>
      <textarea id="clashYaml" rows="8" readonly>点击生成后获取…</textarea>
    </div>
  </div>

  <!-- TAB 4: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">📖 8 大协议运行机制与抗封锁说明</div>
      <div style="font-size:13px;line-height:1.8;color:#cbd5e1;">
        <p><strong>1. [VLESS] 与 [VMess]：</strong>基于 WebSocket + TLS，完美穿透各类严格防火墙与运营商 QoS，使用全新内核处理 Early Data，保障 100% 极速畅通。</p>
        <p><strong>2. [Trojan] 与 [Shadowsocks]：</strong>经典防识别协议，包装在 WebSocket 安全通道内，无缝兼容各大主力客户端。</p>
        <p><strong>3. [SOCKS] 与 [HTTP]：</strong>支持作为浏览器与系统全局原生代理使用，开箱即用，免额外客户端插件。</p>
        <p><strong>4. [WireGuard]：</strong>直接连接 Cloudflare 骨干网络（WARP），原生支持 UDP，完美运行游戏与语音。</p>
        <p><strong>5. [Hysteria2]：</strong>支持基于自建节点与端口跳跃的高速 UDP 传输协议，抗恶劣网络丢包。</p>
        <p><strong>6. 抗平台侦测机制：</strong>支持 <code>ADMIN_PATH</code>（隐藏后台路径）、<code>FAKE_WEBSITE</code>（透明伪装正常博客/站标）和主动黑名单扫描器特征识别阻断，全方位防止扫描探针打标。</p>
      </div>
    </div>
  </div>

  <!-- TAB 5: SETTINGS -->
  <div id="tab-settings" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">⚙️ 面板设置</div>
      <div style="max-width:400px;">
        <div class="meta-label">在线修改面板密码</div>
        <input type="password" id="newPass" placeholder="输入新密码" style="width:100%;padding:10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);margin-bottom:10px;">
        <button class="btn-sm btn-primary" onclick="updatePassword()">保存密码</button>
        <div id="passMsg" style="font-size:12px;margin-top:8px;"></div>
      </div>
    </div>
  </div>

  <footer>
    &copy; 北极狐 · 北极欢迎你 · 全协议节点生成项目
  </footer>
</div>

<script>
let allNodes = [];
let currentProto = 'all';
let onlyBest = false;

function switchTab(name){
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');
  event.target.classList.add('active');
  const target = document.getElementById('tab-' + name);
  if(target) target.style.display = 'block';
}

function filterProto(proto){
  currentProto = proto;
  document.querySelectorAll('.filter-bar .pill').forEach(p => {
    if(p.id !== 'filterBest') p.classList.remove('active');
  });
  event.target.classList.add('active');
  renderNodes();
}

function toggleOnlyBest(){
  onlyBest = !onlyBest;
  document.getElementById('filterBest').classList.toggle('active', onlyBest);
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
    renderNodes();
  }catch(e){
    container.innerHTML = '<div style="color:var(--red);">节点拉取失败: ' + e.message + '</div>';
  }
}

function renderNodes(){
  const container = document.getElementById('nodeList');
  let filtered = allNodes;
  if(currentProto !== 'all'){
    filtered = filtered.filter(n => n.type === currentProto);
  }
  if(onlyBest){
    filtered = filtered.filter(n => n.isBest);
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
          <span class="tag-badge tag-proto">\${n.type.toUpperCase()}</span>
          \${n.isBest ? '<span class="tag-badge tag-best">⭐ 最佳推荐</span>' : ''}
          <span>\${n.name}</span>
        </div>
        <div class="node-detail">地址: \${n.address}:\${n.port} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="testSingleLatency('\${n.address}', \${n.port}, \${i})">测试</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">复制节点</button>
      </div>
    </div>
  \`).join('');
}

async function testSingleLatency(addr, port, idx){
  const dot = document.getElementById('dot-' + idx);
  const lat = document.getElementById('lat-' + idx);
  if(lat) lat.innerText = '测试中…';
  try{
    const res = await fetch(\`${base}/api/test?target=\${encodeURIComponent(addr + ':' + port)}\`);
    const data = await res.json();
    if(data.ok){
      if(dot) dot.className = 'status-dot dot-ok';
      if(lat) { lat.innerText = data.latency + ' ms'; lat.style.color = 'var(--green)'; }
    }else{
      if(dot) dot.className = 'status-dot dot-err';
      if(lat) { lat.innerText = '连接超时'; lat.style.color = 'var(--red)'; }
    }
  }catch(e){
    if(dot) dot.className = 'status-dot dot-err';
    if(lat) { lat.innerText = '失败'; lat.style.color = 'var(--red)'; }
  }
}

async function testAllLatency(){
  const cards = document.querySelectorAll('.node-card');
  for(let i = 0; i < cards.length; i++){
    const btn = cards[i].querySelector('button');
    if(btn) btn.click();
  }
}

function copyLink(encLink){
  navigator.clipboard.writeText(decodeURIComponent(encLink)).then(() => alert('节点链接已复制到剪贴板！'));
}

function copyAllCurrent(){
  let filtered = allNodes;
  if(currentProto !== 'all') filtered = filtered.filter(n => n.type === currentProto);
  if(onlyBest) filtered = filtered.filter(n => n.isBest);
  const links = filtered.map(n => n.link).join('\\n');
  navigator.clipboard.writeText(links).then(() => alert('已复制当前筛选的 ' + filtered.length + ' 个节点！'));
}

function copyFullSub(){
  const subUrl = window.location.origin + document.getElementById('subUrl').value;
  navigator.clipboard.writeText(subUrl).then(() => alert('全协议订阅链接已复制：' + subUrl));
}

function copyText(elemId){
  const text = document.getElementById(elemId).value;
  navigator.clipboard.writeText(text).then(() => alert('配置已复制！'));
}

let warpLinkCache = '';
async function genWarp(){
  const resultDiv = document.getElementById('warpResult');
  const confArea = document.getElementById('warpConf');
  resultDiv.style.display = 'block';
  confArea.value = '正在向 Cloudflare 申请全新 WARP 节点凭证…';
  try{
    const res = await fetch('${base}/api/warp');
    const data = await res.json();
    if(data.ok){
      confArea.value = data.wireguardConf;
      warpLinkCache = data.wireguardLink;
    }else{
      confArea.value = '生成失败: ' + (data.error || '未知错误');
    }
  }catch(e){
    confArea.value = '请求出错: ' + e.message;
  }
}

function copyWarpConf(){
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
