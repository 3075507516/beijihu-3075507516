// Anti-detection & active probing defense helpers.
// Requests that are not valid proxy, subscription, or admin traffic are either
// transparently reverse-proxied to FAKE_WEBSITE or served a coherent multi-page
// camouflage site (blog / docs / corporate / nginx) with scrubbed headers.

const SCANNER_UA_RE =
  /sqlmap|nikto|wappalyzer|censys|shodan|masscan|zgrab|nmap|acunetix|nuclei|httpx|gobuster|dirsearch|ffuf|feroxbuster|nessus|openvas|whatweb/i;

const PROBE_PATH_RE =
  /^\/(?:\.env|\.git|\.htaccess|\.svn|wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|adminer|actuator|v2\/_catalog|telescope|debug\/vars)/i;

const BLOG_INDEX = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Northstar Engineering Notes</title>
<style>
body{max-width:740px;margin:52px auto;padding:0 20px;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;line-height:1.65;color:#24292e}
nav{display:flex;gap:18px;font-size:0.9rem;margin-top:8px}
h1{font-size:1.9rem;margin-bottom:.4rem}
.date{color:#6a737d;font-size:0.9rem}
hr{border:0;border-top:1px solid #e1e4e8;margin:2rem 0}
a{color:#0366d6;text-decoration:none}
article{margin-bottom:2rem}
footer{margin-top:3rem;font-size:0.85rem;color:#586069}
</style></head><body>
<header>
<h1>Northstar Engineering Notes</h1>
<div class="date">Personal engineering journal on distributed caches and open web standards.</div>
<nav><a href="/">Articles</a><a href="/about">About</a><a href="/posts/edge-caching">Archive</a></nav>
</header>
<hr>
<article>
<h2><a href="/posts/edge-caching">Designing Resilient HTTP Cache Primitives at the Edge</a></h2>
<div class="date">Published on November 2025 · 6 min read</div>
<p>Modern edge runtimes minimize tail latency by keeping read-heavy state close to end users while isolating origin writes behind idempotent queues.</p>
</article>
<article>
<h2><a href="/posts/tls-session-resumption">Measuring TLS 1.3 Handshake Overhead Across Regions</a></h2>
<div class="date">Published on October 2025 · 4 min read</div>
<p>Empirical notes from comparing 0-RTT resumption hit rates and TCP congestion windows across transatlantic and APAC POPs.</p>
</article>
<footer><p>&copy; 2025 Northstar Notes. Built with static HTML.</p></footer>
</body></html>`;

const BLOG_ABOUT = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>About · Northstar Engineering Notes</title>
<style>body{max-width:740px;margin:52px auto;padding:0 20px;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;line-height:1.65;color:#24292e}a{color:#0366d6;text-decoration:none}</style>
</head><body>
<h1>About</h1>
<p>Independent systems engineering notebook covering HTTP caching, DNS observability, and reproducible builds.</p>
<p><a href="/">&larr; Back to Articles</a></p>
</body></html>`;

const BLOG_POST = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Designing Resilient HTTP Cache Primitives · Northstar Notes</title>
<style>body{max-width:740px;margin:52px auto;padding:0 20px;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;line-height:1.65;color:#24292e}a{color:#0366d6;text-decoration:none}</style>
</head><body>
<h1>Designing Resilient HTTP Cache Primitives at the Edge</h1>
<p>Using stale-while-revalidate directives alongside deterministic cache keys allows static documentation sites to absorb traffic spikes without overloading upstream origins.</p>
<p><a href="/">&larr; Back to Articles</a></p>
</body></html>`;

const DOCS_INDEX = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cloud Telemetry SDK Documentation</title>
<style>body{max-width:760px;margin:52px auto;padding:0 20px;font-family:system-ui,-apple-system,sans-serif;line-height:1.6;color:#1f2937}code{background:#f3f4f6;padding:2px 6px;border-radius:4px}</style>
</head><body>
<h1>Cloud Telemetry SDK v2.4</h1>
<p>Lightweight browser and worker instrumentation library for structured metrics ingestion.</p>
<h2>Quick Start</h2>
<pre><code>npm install @northstar/telemetry-sdk</code></pre>
<p>Configure your collection endpoint via standard environment variables and verify connectivity with <code>GET /health</code>.</p>
</body></html>`;

const NGINX_404 = `<!doctype html><html><head><meta charset="utf-8"><title>404 Not Found</title></head>
<body bgcolor="white"><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0 (Ubuntu)</center></body></html>`;

/**
 * Produce a camouflage response for non-sensitive requests.
 * @param {Request} request
 * @param {Record<string, any>} env
 * @param {URL} url
 */
export async function camouflage(request, env, url) {
  const userAgent = request.headers.get('user-agent') || '';
  if (SCANNER_UA_RE.test(userAgent) || PROBE_PATH_RE.test(url.pathname)) {
    return new Response(NGINX_404, {
      status: 404,
      headers: {
        'content-type': 'text/html;charset=utf-8',
        server: 'nginx/1.24.0',
      },
    });
  }

  const target = env.FAKE_WEBSITE;
  if (target) {
    try {
      const base = target.startsWith('http') ? target : `https://${target}`;
      const upstream = new URL(base);
      const proxied = new URL(url.pathname + url.search, upstream.origin);
      const res = await fetch(proxied.toString(), {
        method: request.method,
        headers: filterHeaders(request.headers, upstream.host),
        body: ['GET', 'HEAD'].includes(request.method) ? undefined : request.body,
        redirect: 'manual',
      });
      const headers = new Headers(res.headers);
      headers.delete('content-security-policy');
      headers.delete('content-security-policy-report-only');
      headers.delete('content-encoding');
      headers.delete('content-length');
      headers.delete('x-powered-by');
      // Rewrite upstream Location redirects back to our own origin so probes cannot spot FAKE_WEBSITE.
      const loc = headers.get('location');
      if (loc) {
        try {
          const parsedLoc = new URL(loc, upstream.origin);
          if (parsedLoc.origin === upstream.origin) {
            headers.set('location', parsedLoc.pathname + parsedLoc.search + parsedLoc.hash);
          }
        } catch {
          // keep original relative header
        }
      }
      headers.set('server', 'nginx/1.24.0');
      return new Response(res.body, { status: res.status, headers });
    } catch {
      // fall through to coherent local site
    }
  }

  if (url.pathname === '/robots.txt') {
    return new Response('User-agent: *\nAllow: /\n', {
      status: 200,
      headers: { 'content-type': 'text/plain;charset=utf-8', server: 'nginx/1.24.0' },
    });
  }

  if (url.pathname === '/favicon.ico') {
    return new Response(null, { status: 204, headers: { server: 'nginx/1.24.0' } });
  }

  const mode = String(env.CAMOUFLAGE_MODE || 'blog').toLowerCase();
  if (mode === 'nginx') {
    return new Response(NGINX_404, {
      status: 404,
      headers: { 'content-type': 'text/html;charset=utf-8', server: 'nginx/1.24.0' },
    });
  }

  if (mode === 'docs' && (url.pathname === '/' || url.pathname === '/index.html')) {
    return new Response(DOCS_INDEX, {
      status: 200,
      headers: {
        'content-type': 'text/html;charset=utf-8',
        server: 'nginx/1.24.0',
        'cache-control': 'public, max-age=3600',
      },
    });
  }

  let body = NGINX_404;
  let status = 404;
  if (url.pathname === '/' || url.pathname === '/index.html') {
    body = BLOG_INDEX;
    status = 200;
  } else if (url.pathname === '/about') {
    body = BLOG_ABOUT;
    status = 200;
  } else if (url.pathname.startsWith('/posts/')) {
    body = BLOG_POST;
    status = 200;
  }

  return new Response(body, {
    status,
    headers: {
      'content-type': 'text/html;charset=utf-8',
      server: 'nginx/1.24.0',
      'cache-control': 'public, max-age=3600',
    },
  });
}

function filterHeaders(headers, host) {
  const out = new Headers();
  for (const [k, v] of headers) {
    const lk = k.toLowerCase();
    if (
      lk === 'host' ||
      lk === 'cf-connecting-ip' ||
      lk.startsWith('cf-') ||
      lk === 'x-forwarded-for' ||
      lk === 'x-real-ip'
    ) {
      continue;
    }
    out.set(k, v);
  }
  out.set('host', host);
  return out;
}
