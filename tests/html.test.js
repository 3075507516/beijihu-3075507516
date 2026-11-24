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

test('panel exposes WireGuard QR import and accurate local proxy labels', () => {
  const panel = panelPage({
    uuid: '86c50e3a-5b87-49dd-bd20-03c7f2735e40',
    host: 'panel.example.com',
    passwordBackend: 'Environment variable',
  });
  assert.match(panel, /id="warpQr"/);
  assert.match(panel, /一键复制 \.conf/);
  assert.match(panel, /id="localProxyConfig"/);
  assert.match(panel, /id="socksNodeList"/);
  assert.match(panel, /id="socksHostInput"/);
  assert.match(panel, /127\.0\.0\.1:2080/);
  assert.match(panel, /127\.0\.0\.1:1080/);
  assert.doesNotMatch(panel, /onlyBest/);
});

test('panel includes China connectivity, True Connection diagnostics, and custom domain guidance', () => {
  const workersPanel = panelPage({
    uuid: '86c50e3a-5b87-49dd-bd20-03c7f2735e40',
    host: 'demo.workers.dev',
    reqHost: 'demo.workers.dev',
    passwordBackend: 'KV',
    runtimeSettings: {
      domain: '',
      preferredIPs: '203.0.113.10:443#clean',
      proxyIP: '203.0.113.99:443',
      nat64: 'true',
      enableFragment: true,
      includeNoTls: true,
    },
  });
  assert.match(workersPanel, /id="tab-china"/);
  assert.match(workersPanel, /runTrueConnDiag/);
  assert.match(workersPanel, /testCandidateProxyIP/);
  assert.match(workersPanel, /saveChinaSettings/);
  assert.match(workersPanel, /请务必绑定自定义域名/);
  assert.match(workersPanel, /203\.0\.113\.10:443#clean/);
  for (const script of scriptsFrom(workersPanel)) assert.doesNotThrow(() => new Function(script));
});
