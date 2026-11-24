import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const ENV_KEYS = [
  'UUID',
  'PASSWORD',
  'DOMAIN',
  'PROXYIP',
  'SOCKS5',
  'UPSTREAM_PROXY',
  'SOCKS5_RELAY',
  'NAT64',
  'DOH_URL',
  'PREFERRED_IPS',
  'TROJAN_PASSWORD',
  'SS_PASSWORD',
  'TUIC_PASSWORD',
  'ADMIN_PATH',
  'FAKE_WEBSITE',
  'WS_PATH',
  'DATA_DIR',
  'DEPLOY_PLATFORM',
  'LANDING_FIRST',
  'STRICT_REGION',
  'HIDE_SUB',
  'CAMOUFLAGE_MODE',
  'ENABLE_FRAGMENT',
  'INCLUDE_NOTLS',
  'ALLOW_REMOTE_SOCKS_SUB',
  'EXIT_PROXIES',
  'EXIT_US',
  'EXIT_JP',
  'EXIT_SG',
  'EXIT_HK',
  'EXIT_GB',
  'EXIT_UK',
  'EXIT_EG',
  'EXIT_DE',
  'EXIT_KR',
  'EXIT_TW',
  'EXIT_NL',
  'EXIT_CA',
  'EXIT_AU',
];

function parseEnvFile(filePath) {
  const vars = {};
  if (!existsSync(filePath)) return vars;
  const content = readFileSync(filePath, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (key) vars[key] = val;
  }
  return vars;
}

const fileVars = {
  ...parseEnvFile(resolve(process.cwd(), '.env')),
  ...parseEnvFile(resolve(process.cwd(), '.dev.vars')),
};

const resolved = {};
for (const key of ENV_KEYS) {
  const value = process.env[key] ?? fileVars[key];
  if (value !== undefined && value !== '') {
    resolved[key] = value;
  }
}

if (!resolved.UUID) {
  resolved.UUID = '86c50e3a-5b87-49dd-bd20-03c7f2735e40';
  console.warn('[dev] UUID not set — using local dev UUID. Set UUID in .dev.vars or environment for production.');
}
if (!resolved.PASSWORD) {
  resolved.PASSWORD = 'admin';
  console.warn('[dev] PASSWORD not set — using local dev PASSWORD ("admin"). Set PASSWORD in .dev.vars or environment for production.');
}

const port = process.env.DEV_PORT || '3000';
const args = [
  'wrangler',
  'dev',
  '--ip',
  '0.0.0.0',
  '--port',
  port,
  '--show-interactive-dev-session=false',
];

for (const [key, value] of Object.entries(resolved)) {
  args.push('--var', `${key}:${value}`);
}

const child = spawn('npx', args, {
  stdio: 'inherit',
  env: {
    ...process.env,
    WRANGLER_SEND_METRICS: 'false',
  },
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 0);
});
