// Vercel Serverless Function adapter (routes all paths via vercel.json).
// Provides full control panel, /sub/<UUID> subscription hub, WARP registration,
// and real outbound True Connection / ProxyIP / Region Exit IP diagnostics.
import { createApp } from '../src/app.js';
import { nodeConnect, nodeRequestToWeb, sendWebResponseToNode } from '../src/node-runtime.js';

const { handleFetch } = createApp({ connect: nodeConnect, platform: 'vercel' });

export default async function handler(req, res) {
  try {
    const webReq = await nodeRequestToWeb(req);
    const webRes = await handleFetch(webReq, { ...process.env, DEPLOY_PLATFORM: 'vercel' });
    await sendWebResponseToNode(res, webRes);
  } catch (err) {
    console.error('Vercel handler error:', err);
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'text/plain;charset=utf-8' });
    }
    res.end('Internal Server Error');
  }
}
