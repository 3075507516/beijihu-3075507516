// Standalone Node.js production server for Docker, Render, Railway, Fly.io, Zeabur & VPS.
// Supports VLESS / Trojan / Shadowsocks over WebSocket, panel UI, subscriptions & disk KV persistence.
import http from 'node:http';
import path from 'node:path';
import { createApp } from './src/app.js';
import {
  nodeConnect,
  nodeUdpConnect,
  createNodeWebSocketBridge,
  createDiskKv,
  nodeRequestToWeb,
  sendWebResponseToNode,
  createNodeVpsWgHost,
} from './src/node-runtime.js';

const platform = process.env.DEPLOY_PLATFORM || 'docker';
const vpsWgHost = createNodeVpsWgHost();
const { handleFetch } = createApp({
  connect: nodeConnect,
  udpConnect: nodeUdpConnect,
  platform,
  vpsWgHost,
});

const dataDir = process.env.DATA_DIR || '';
const kvFile = process.env.KV_FILE || (dataDir ? path.join(dataDir, 'kv.json') : '');
const kvStore = kvFile ? createDiskKv(kvFile) : null;

function buildEnv() {
  return {
    ...process.env,
    ...(kvStore ? { KV: kvStore } : {}),
  };
}

const server = http.createServer(async (req, res) => {
  try {
    const webReq = await nodeRequestToWeb(req);
    const webRes = await handleFetch(webReq, buildEnv());
    await sendWebResponseToNode(res, webRes);
  } catch (err) {
    console.error('HTTP handler error:', err);
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'text/plain;charset=utf-8' });
    }
    res.end('Internal Server Error');
  }
});

server.on('upgrade', async (req, socket, head) => {
  socket.on('error', () => {
    if (!socket.destroyed) socket.destroy();
  });
  try {
    const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost').split(',')[0].trim();
    const proto = String(req.headers['x-forwarded-proto'] || (req.socket?.encrypted ? 'https' : 'http')).split(',')[0].trim();
    const url = `${proto}://${host}${req.url || '/'}`;
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers || {})) {
      if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
    }
    const webReq = new Request(url, { method: req.method || 'GET', headers });
    const bridge = createNodeWebSocketBridge(req, socket, head);
    const res = await handleFetch(webReq, buildEnv(), bridge);
    if (res && typeof res.status === 'number' && res.status !== 101) {
      socket.write(`HTTP/1.1 ${res.status} Forbidden\r\nConnection: close\r\n\r\n`);
      socket.destroy();
    }
  } catch (err) {
    console.error('WebSocket upgrade error:', err);
    if (!socket.destroyed) socket.destroy();
  }
});

const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || '0.0.0.0';
server.listen(port, host, () => {
  console.log(`[beijihu] Node.js proxy & panel server listening on http://${host}:${port} (platform=${platform})`);
});
