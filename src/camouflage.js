// Anti-detection helpers.
// To resist active probing, requests that are not proxy/subscription/admin
// traffic can be transparently reverse-proxied to a real website (FAKE_WEBSITE),
// so the deployment looks like an ordinary site. If no FAKE_WEBSITE is set we
// return a benign, generic page instead of revealing anything.

// Modern, realistic camouflage sites if FAKE_WEBSITE is not configured.
// Designed to mimic genuine personal blogs, docs or static landing pages to resist censors.
const DEFAULT_CAMOUFLAGE_TEMPLATES = [
  {
    title: 'Minimalist Blog - Tech Notes & Articles',
    body: `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tech Notes & Explorations</title>
<style>
body{max-width:720px;margin:50px auto;padding:0 20px;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;line-height:1.6;color:#24292e}
h1{font-size:2rem;margin-bottom:.5rem}
.date{color:#6a737d;font-size:0.9rem}
hr{border:0;border-top:1px solid #e1e4e8;margin:2rem 0}
a{color:#0366d6;text-decoration:none}
footer{margin-top:3rem;font-size:0.85rem;color:#586069}
</style></head><body>
<header><h1>Tech Notes & Explorations</h1><div class="date">Personal engineering journal and open source notes.</div></header>
<hr>
<article>
<h2>Understanding Modern Distributed Systems & Edge Runtimes</h2>
<div class="date">Published on November 2024 · 5 min read</div>
<p>Modern serverless and edge computing architectures have fundamentally shifted the way web services are delivered. By moving compute closer to end-users across global points of presence, latency is minimized and resilience is naturally maximized.</p>
<p>This space documents experiments in network routing, cache-control primitives, and minimal zero-dependency web applications.</p>
</article>
<footer><p>© 2024 Tech Notes. Powered by open web standards.</p></footer>
</body></html>`,
  },
  {
    title: '404 Not Found - Standard Nginx',
    body: `<!doctype html><html><head><meta charset="utf-8"><title>404 Not Found</title></head>
<body bgcolor="white"><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0 (Ubuntu)</center></body></html>`,
  },
];

/**
 * Produce a camouflage response for non-sensitive requests.
 * @param {Request} request
 * @param {Record<string, any>} env
 * @param {URL} url
 */
export async function camouflage(request, env, url) {
  // If request contains active scanner signatures (e.g. sqlmap, nikto, wappalyzer, censys, shodan)
  const userAgent = (request.headers.get('user-agent') || '').toLowerCase();
  const isScanner = /sqlmap|nikto|wappalyzer|censys|shodan|masscan|zgrab|nmap|acunetix/i.test(userAgent);
  if (isScanner) {
    return new Response(null, { status: 403 });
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
        redirect: 'follow',
      });
      const headers = new Headers(res.headers);
      headers.delete('content-security-policy');
      headers.delete('content-security-policy-report-only');
      // fetch() already decoded the body; drop stale encoding/length headers.
      headers.delete('content-encoding');
      headers.delete('content-length');
      // Emulate real web server headers
      headers.set('server', 'nginx/1.24.0');
      return new Response(res.body, { status: res.status, headers });
    } catch {
      // fall through to default page
    }
  }

  const tpl = url.pathname === '/' ? DEFAULT_CAMOUFLAGE_TEMPLATES[0] : DEFAULT_CAMOUFLAGE_TEMPLATES[1];
  const status = url.pathname === '/' ? 200 : 404;
  return new Response(tpl.body, {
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
