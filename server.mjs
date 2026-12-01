// Standalone Node.js production server for Docker, Render, Railway, Fly.io, Zeabur & VPS.
// Supports VLESS / Shadowsocks over WebSocket, panel UI, subscriptions & disk KV persistence.
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { createApp } from './src/app.js';
import {
  nodeConnect,
  nodeUdpConnect,
  createNodeWebSocketBridge,
  createDiskKv,
  nodeRequestToWeb,
  resolveRequestProto,
  sendWebResponseToNode,
  createNodeVpsWgHost,
} from './src/node-runtime.js';

export function resolveBindHost(rawHost, bindHost) {
  const explicit = String(bindHost || '').trim();
  if (explicit) return explicit;
  const candidate = String(rawHost || '').trim();
  if (!candidate) return '0.0.0.0';
  if (candidate === 'localhost' || net.isIP(candidate)) return candidate;
  // Some PaaS / container runtimes inject HOST=<container-hostname>; bind 0.0.0.0 so port mapping works.
  return '0.0.0.0';
}

export function resolveListenPort(rawPort) {
  const parsed = Number(rawPort);
  return Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535 ? parsed : 8787;
}

export function resolveWritableKvPath({ dataDir = '', kvFile = '', fallbackDir = path.resolve('data') } = {}) {
  if (kvFile) return kvFile;
  if (!dataDir) return '';
  const candidates = [dataDir, fallbackDir].filter(Boolean);
  for (const dir of candidates) {
    try {
      fs.mkdirSync(dir, { recursive: true });
      fs.accessSync(dir, fs.constants.W_OK);
      return path.join(dir, 'kv.json');
    } catch {
      // Try next writable directory when mounted volume is read-only / root-owned
    }
  }
  return '';
}

const isDirectMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectMain) {
  const platform = process.env.DEPLOY_PLATFORM || 'docker';
  const vpsWgHost = createNodeVpsWgHost();
  const { handleFetch } = createApp({
    connect: nodeConnect,
    udpConnect: nodeUdpConnect,
    platform,
    vpsWgHost,
  });

  const kvFile = resolveWritableKvPath({
    dataDir: process.env.DATA_DIR || '',
    kvFile: process.env.KV_FILE || '',
  });
  const kvStore = kvFile ? createDiskKv(kvFile) : null;
  if (process.env.DATA_DIR && !kvFile) {
    console.warn(`[beijihu] DATA_DIR=${process.env.DATA_DIR} is not writable; running without disk KV persistence`);
  }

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

  server.keepAliveTimeout = 65000;
  server.headersTimeout = 66000;

  server.on('upgrade', async (req, socket, head) => {
    socket.on('error', () => {
      if (!socket.destroyed) socket.destroy();
    });
    try {
      const host = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost').split(',')[0].trim();
      const proto = resolveRequestProto(req);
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

  const port = resolveListenPort(process.env.PORT);
  const host = resolveBindHost(process.env.HOST, process.env.BIND_HOST);
  server.listen(port, host, () => {
    console.log(`[beijihu] Node.js proxy & panel server listening on http://${host}:${port} (platform=${platform})`);
  });

  const shutdown = (signal) => {
    console.log(`[beijihu] Received ${signal}, shutting down gracefully...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}
