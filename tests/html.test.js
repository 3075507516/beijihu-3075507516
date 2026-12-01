import test from 'node:test';
import assert from 'node:assert/strict';
import { loginPage, panelPage } from '../src/html.js';

function scriptsFrom(html) {
  return [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((match) => match[1]);
}

test('login and panel render the supplied avatar and accessible light-theme controls', () => {
  const login = loginPage();
  const panel = panelPage({
    uuid: '86c50e3a-5b87-49dd-bd20-03c7f2735e40',
    host: 'panel.example.com',
    passwordBackend: 'Environment variable',
  });
  for (const html of [login, panel]) {
    assert.match(html, /data:image\/jpeg;base64,/);
    assert.match(html, /北极狐头像/);
    assert.match(html, /body\.theme-light \.btn-sm/);
    assert.match(html, /切换日间或夜间模式/);
    for (const script of scriptsFrom(html)) assert.doesNotThrow(() => new Function(script));
  }
});

test('panel exposes Shadowsocks tab, separated Android client JSON viewers, and removes legacy SOCKS & Trojan UI', () => {
  const panel = panelPage({
    uuid: '86c50e3a-5b87-49dd-bd20-03c7f2735e40',
    host: 'panel.example.com',
    passwordBackend: 'Environment variable',
  });
  assert.match(panel, /id="warpQr"/);
  assert.match(panel, /一键复制 \.conf/);
  assert.match(panel, /id="tab-ss"/);
  assert.match(panel, /id="ssNodeList"/);
  assert.match(panel, /id="nodesClientSelectorBar"/);
  assert.match(panel, /id="nodesClientViewer"/);
  assert.match(panel, /id="warpClientSelectorBar"/);
  assert.match(panel, /id="warpClientViewer"/);
  assert.match(panel, /const SS_KEY_HEX=/);
  assert.doesNotMatch(panel, /const TROJAN_HASH=/);
  assert.doesNotMatch(panel, /socksNodeList/);
  assert.doesNotMatch(panel, /onlyBest/);
});

test('panel includes 10 built-in PROXYIPs, KV/DB health indicators, collapsible sections, ECH, random preferred, and WARP region selector', () => {
  const workersPanel = panelPage({
    uuid: '86c50e3a-5b87-49dd-bd20-03c7f2735e40',
    host: 'demo.workers.dev',
    reqHost: 'demo.workers.dev',
    passwordBackend: 'KV 存储',
    runtimeSettings: {
      domain: '',
      preferredIPs: '203.0.113.10:443#clean',
      proxyIP: '203.0.113.99:443',
      nat64: 'true',
      enableFragment: true,
      enableEch: true,
      randomPreferred: true,
      includeNoTls: true,
      warpRegion: 'JP',
    },
    storageHealth: {
      kv: { bound: true, ok: true, state: 'connected', kind: 'KV 存储', latencyMs: 3, label: 'KV 已连接 (3ms)' },
      db: { bound: false, ok: false, state: 'unbound', kind: 'D1 数据库', latencyMs: null, label: '未绑定（可选）' },
    },
  });
  assert.match(workersPanel, /id="tab-china"/);
  assert.match(workersPanel, /id="builtinProxyIpGrid"/);
  assert.match(workersPanel, /const BUILTIN_PROXYIPS=/);
  assert.match(workersPanel, /const DEFAULT_PREFERRED_TEXT=/);
  assert.match(workersPanel, /如何获取自己的 PROXYIP/);
  assert.match(workersPanel, /更换国家落地 IP/);
  assert.match(workersPanel, /Docker \/ Docker Compose/);
  assert.match(workersPanel, /Vercel/);
  assert.match(workersPanel, /runTrueConnDiag/);
  assert.match(workersPanel, /testCandidateProxyIP/);
  assert.match(workersPanel, /saveChinaSettings/);
  assert.match(workersPanel, /请务必绑定自定义域名/);
  assert.match(workersPanel, /203\.0\.113\.10:443#clean/);
  assert.match(workersPanel, /id="protoFilterBar"/);
  assert.match(workersPanel, /id="subTypeSelect"/);
  assert.match(workersPanel, /id="xrayVisionJson"/);
  assert.match(workersPanel, /id="cfgWgWssTunnel"/);
  assert.match(workersPanel, /id="kvStatusDot"/);
  assert.match(workersPanel, /id="dbStatusDot"/);
  assert.match(workersPanel, /KV 已连接 \(3ms\)/);
  assert.match(workersPanel, /refreshStorageHealth/);
  assert.match(workersPanel, /id="envInfoDetails"/);
  assert.match(workersPanel, /id="quickEchToggle"/);
  assert.match(workersPanel, /id="quickRandomToggle"/);
  assert.match(workersPanel, /id="subRefreshNotice"/);
  assert.match(workersPanel, /id="warpRegionSelect"/);
  assert.match(workersPanel, /id="warpRegionQuickPills"/);
  assert.match(workersPanel, /id="warpStrictRegion"/);
  assert.match(workersPanel, /selectWarpRegion/);
  assert.match(workersPanel, /downloadWarpConf/);
  assert.match(workersPanel, /downloadWarpZip/);
  assert.match(workersPanel, /downloadActiveWarpClientJson/);
  assert.match(workersPanel, /downloadActiveNodesClientJson/);
  assert.match(workersPanel, /buildClientZipArchive/);
  assert.match(workersPanel, /sing-box \(SFA 1\.12/);
  assert.match(workersPanel, /Karing/);
  assert.match(workersPanel, /NekoBox/);
  assert.match(workersPanel, /v2rayNG/);
  assert.match(workersPanel, /WireGuard vs\. VLESS/);
  assert.match(workersPanel, /id="cfgTimezone"/);
  assert.match(workersPanel, /id="settingsTimezone"/);
  assert.match(workersPanel, /id="cfgTlsMode"/);
  assert.match(workersPanel, /id="diagClockStatus"/);
  assert.match(workersPanel, /id="diagTlsStatus"/);
  assert.match(workersPanel, /id="diagRouteStatus"/);
  assert.match(workersPanel, /autoMatchRegionTimezone/);
  assert.match(workersPanel, /实验性选项/);
  assert.match(workersPanel, /独角鲸平台/);
  assert.match(workersPanel, /id="vpsWgSection"/);
  assert.match(workersPanel, /registerVpsWgNode/);
  assert.match(workersPanel, /cloady\.io/);
  assert.match(workersPanel, /ghcr\.io/);
  assert.match(workersPanel, /id="dockerWorkflowOut"/);
  assert.match(workersPanel, /id="dockerComposeOut"/);
  assert.match(workersPanel, /updateDockerTemplates/);
  assert.match(workersPanel, /const TCP_SUPPORTED=true/);
  assert.match(workersPanel, /const UDP_RELAY_SUPPORTED=false/);
  assert.doesNotMatch(workersPanel, /<option value="trojan"/);
  assert.doesNotMatch(workersPanel, /id="warpRegionPills"/);
  assert.doesNotMatch(workersPanel, /cfgWgMultiCountry/);
  assert.doesNotMatch(workersPanel, /wgMultiCountrySection/);
  assert.doesNotMatch(workersPanel, /saveWgPoolBundle/);
  for (const script of scriptsFrom(workersPanel)) assert.doesNotThrow(() => new Function(script));

  const dockerPanel = panelPage({
    uuid: '86c50e3a-5b87-49dd-bd20-03c7f2735e40',
    host: 'vps.example.com',
    platform: 'docker',
    tcpSupported: true,
    udpRelaySupported: true,
    passwordBackend: '磁盘 KV',
  });
  assert.match(dockerPanel, /const TCP_SUPPORTED=true/);
  assert.match(dockerPanel, /const UDP_RELAY_SUPPORTED=true/);
  assert.match(dockerPanel, /id="vpsWgClientSelectorBar"/);
  for (const script of scriptsFrom(dockerPanel)) assert.doesNotThrow(() => new Function(script));
});


