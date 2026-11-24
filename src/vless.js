// Edge-native VLESS over WebSocket proxy handler for Cloudflare Workers / Pages.
import { connect } from 'cloudflare:sockets';
import {
  isValidUUID,
  safeCloseWebSocket,
  toUint8Array,
  decodeEarlyData,
  processVlessHeader,
  createResilientTcpBridge,
  handleUdpDns,
  probeEgressIp,
  probeTrueConnection,
  parseProxyList,
  parseUpstreamProxy,
  maskUpstreamProxy,
  normalizeNat64Prefix,
} from './vless-core.js';
import { normalizeRegionCode, parseRegionExitSpec } from './regions.js';

export {
  isValidUUID,
  safeCloseWebSocket,
  processVlessHeader,
  parseProxyList,
  parseUpstreamProxy,
  maskUpstreamProxy,
  normalizeNat64Prefix,
};

function extractWsOverrides(requestUrl) {
  const out = {};
  try {
    const url = new URL(requestUrl);
    const qProxy = url.searchParams.get('proxyip') || url.searchParams.get('PROXYIP');
    if (qProxy) out.proxyIP = qProxy;

    const qSocks5 = url.searchParams.get('socks5') || url.searchParams.get('SOCKS5');
    const qHttp = url.searchParams.get('http') || url.searchParams.get('HTTP');
    if (qSocks5) out.upstreamProxy = qSocks5.includes('://') ? qSocks5 : `socks5://${qSocks5}`;
    else if (qHttp) out.upstreamProxy = qHttp.includes('://') ? qHttp : `http://${qHttp}`;

    const qRelay = url.searchParams.get('socks5relay');
    if (qRelay === '1' || qRelay === 'true') out.socks5Relay = true;

    const qNat64 = url.searchParams.get('nat64');
    if (qNat64) out.nat64 = qNat64;

    const qRegion = url.searchParams.get('region') || url.searchParams.get('country');
    if (qRegion) out.region = normalizeRegionCode(qRegion);

    const qStrict = url.searchParams.get('strict');
    if (qStrict === '1' || qStrict === 'true') out.strictRegion = true;

    const qLandingFirst = url.searchParams.get('landingFirst');
    if (qLandingFirst === '1' || qLandingFirst === 'true') out.landingFirst = true;

    // Support cmliu/edgetunnel style path parameters: /proxyip=1.2.3.4:443 or /region=US
    const path = decodeURIComponent(url.pathname);
    const proxyMatch = path.match(/\/proxyip=([^/]+)/i);
    if (proxyMatch && !out.proxyIP) out.proxyIP = proxyMatch[1];

    const regionMatch = path.match(/\/region=([a-z]{2})/i);
    if (regionMatch && !out.region) out.region = normalizeRegionCode(regionMatch[1]);

    const socksMatch = path.match(/\/socks5=([^/]+)/i);
    if (socksMatch && !out.upstreamProxy) {
      out.upstreamProxy = socksMatch[1].includes('://') ? socksMatch[1] : `socks5://${socksMatch[1]}`;
    }

    const httpMatch = path.match(/\/http=([^/]+)/i);
    if (httpMatch && !out.upstreamProxy) {
      out.upstreamProxy = httpMatch[1].includes('://') ? httpMatch[1] : `http://${httpMatch[1]}`;
    }
  } catch {
    // ignore malformed URL
  }
  return out;
}

export async function probeRegionEgress({
  region = '',
  regionExits = {},
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  landingFirst = false,
  strictRegion = false,
  dohUrl = '',
} = {}) {
  const cc = normalizeRegionCode(region);
  const rawSpec = cc && regionExits ? regionExits[cc] || '' : '';
  const regionSpec = parseRegionExitSpec(rawSpec);
  const dohUrls = dohUrl ? [dohUrl, 'https://1.1.1.1/dns-query', 'https://dns.google/dns-query'] : undefined;

  return probeEgressIp({
    connectFn: connect,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    regionProxyIP: regionSpec.proxyIP,
    regionUpstreamProxy: regionSpec.upstreamProxy,
    regionNat64: regionSpec.nat64,
    landingFirst,
    strictRegion,
    dohUrls,
  });
}

export async function runConnectionDiagnostics({
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  landingFirst = false,
  dohUrl = '',
  testProxyIP = '',
} = {}) {
  const dohUrls = dohUrl ? [dohUrl, 'https://1.1.1.1/dns-query', 'https://dns.google/dns-query'] : undefined;
  return probeTrueConnection({
    connectFn: connect,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    landingFirst,
    dohUrls,
    testProxyIP,
  });
}

export async function vlessOverWSHandler(request, expectedUUID, proxyOrOptions = '') {
  const baseOpts =
    typeof proxyOrOptions === 'string'
      ? { proxyIP: proxyOrOptions }
      : { ...(proxyOrOptions || {}) };
  const overrides = extractWsOverrides(request.url);
  const regionCode = overrides.region || normalizeRegionCode(baseOpts.region || '');
  const rawRegionSpec =
    regionCode && baseOpts.regionExits ? baseOpts.regionExits[regionCode] || '' : '';
  const regionSpec = parseRegionExitSpec(rawRegionSpec);

  const opts = {
    proxyIP: overrides.proxyIP || baseOpts.proxyIP || '',
    upstreamProxy: overrides.upstreamProxy || baseOpts.upstreamProxy || '',
    socks5Relay: overrides.socks5Relay ?? Boolean(baseOpts.socks5Relay),
    nat64: overrides.nat64 || baseOpts.nat64 || '',
    regionProxyIP: regionSpec.proxyIP,
    regionUpstreamProxy: regionSpec.upstreamProxy,
    regionNat64: regionSpec.nat64,
    landingFirst: overrides.landingFirst ?? Boolean(baseOpts.landingFirst),
    strictRegion: overrides.strictRegion ?? Boolean(baseOpts.strictRegion),
    dohUrls: baseOpts.dohUrl
      ? [baseOpts.dohUrl, 'https://1.1.1.1/dns-query', 'https://dns.google/dns-query']
      : undefined,
  };

  const [client, server] = Object.values(new WebSocketPair());
  server.accept();

  const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
  const earlyData = decodeEarlyData(earlyDataHeader);

  let tcpBridge = null;
  let isDnsQuery = false;
  let udpHeaderSent = false;
  let headerParsed = false;
  let vlessVersion = new Uint8Array([0, 0]);

  const inboundStream = new ReadableStream({
    start(controller) {
      if (earlyData) {
        controller.enqueue(earlyData);
      }
      server.addEventListener('message', (event) => {
        controller.enqueue(event.data);
      });
      server.addEventListener('close', () => {
        safeCloseWebSocket(server);
        try {
          controller.close();
        } catch {
          // already closed
        }
      });
      server.addEventListener('error', (err) => {
        console.error('Server WS Error:', err);
        try {
          controller.error(err);
        } catch {
          // already closed
        }
      });
    },
    cancel() {
      safeCloseWebSocket(server);
      if (tcpBridge) tcpBridge.close();
    },
  });

  (async () => {
    try {
      const reader = inboundStream.getReader();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value) continue;

        const chunk = toUint8Array(value);
        if (!chunk.byteLength) continue;

        if (!headerParsed) {
          const parsed = processVlessHeader(chunk, expectedUUID);
          if (parsed.hasError) {
            console.error('VLESS Header Error:', parsed.message);
            safeCloseWebSocket(server);
            return;
          }

          headerParsed = true;
          vlessVersion = parsed.version;
          const initialPayload = chunk.subarray(parsed.payloadIndex);

          if (parsed.isUDP) {
            if (parsed.remotePort === 53) {
              isDnsQuery = true;
              udpHeaderSent = await handleUdpDns(server, initialPayload, vlessVersion, opts.dohUrls, udpHeaderSent);
            } else {
              console.warn(`Non-DNS UDP requested: ${parsed.remoteAddress}:${parsed.remotePort}`);
              safeCloseWebSocket(server);
              return;
            }
            continue;
          }

          tcpBridge = await createResilientTcpBridge({
            connectFn: connect,
            server,
            targetHost: parsed.remoteAddress,
            targetPort: parsed.remotePort,
            initialPayload,
            version: vlessVersion,
            proxyIP: opts.proxyIP,
            upstreamProxy: opts.upstreamProxy,
            socks5Relay: opts.socks5Relay,
            nat64: opts.nat64,
            regionProxyIP: opts.regionProxyIP,
            regionUpstreamProxy: opts.regionUpstreamProxy,
            regionNat64: opts.regionNat64,
            landingFirst: opts.landingFirst,
            strictRegion: opts.strictRegion,
            dohUrls: opts.dohUrls,
          });
          if (!tcpBridge) {
            safeCloseWebSocket(server);
            return;
          }
        } else if (isDnsQuery) {
          udpHeaderSent = await handleUdpDns(server, chunk, vlessVersion, opts.dohUrls, udpHeaderSent);
        } else if (tcpBridge) {
          await tcpBridge.write(chunk);
        }
      }
    } catch (err) {
      console.error('Proxy loop exception:', err);
    } finally {
      safeCloseWebSocket(server);
      if (tcpBridge) tcpBridge.close();
    }
  })();

  const responseHeaders = new Headers();
  if (earlyDataHeader) {
    responseHeaders.set('Sec-WebSocket-Protocol', earlyDataHeader);
  }

  return new Response(null, {
    status: 101,
    webSocket: client,
    headers: responseHeaders,
  });
}
