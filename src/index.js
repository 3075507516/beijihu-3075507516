// Cloudflare Workers / Pages (_worker.js) entry point.
import { connect } from 'cloudflare:sockets';
import { createApp } from './app.js';

const { handleFetch } = createApp({ connect, platform: 'cloudflare' });

export default {
  async fetch(request, env, ctx) {
    try {
      const waitUntil =
        ctx && typeof ctx.waitUntil === 'function' ? (promise) => ctx.waitUntil(promise) : null;
      return await handleFetch(request, env, waitUntil ? { waitUntil } : null);
    } catch (err) {
      return new Response('Error: ' + (err && err.stack ? err.stack : err), { status: 500 });
    }
  },
};
