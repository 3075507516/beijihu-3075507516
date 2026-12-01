// Runtime-agnostic VLESS / Trojan / Shadowsocks over WebSocket proxy handler.
// Accepts any `connectFn({ hostname, port })` implementing the Cloudflare Socket contract.
import {
  isValidUUID,
  safeCloseWebSocket,
  toUint8Array,
  decodeEarlyData,
  processVlessHeader,
  processTrojanHeader,
  detectProxyProtocol,
  buildShadowsocksKeySpecs,
  sha224Hex,
  createResilientTcpBridge,
  handleUdpDns,
  handleTrojanUdpDns,
  createVlessUdpRelay,
  createTrojanUdpRelay,
  probeEgressIp,
  probeTrueConnection,
  parseProxyList,
  parseUpstreamProxy,
  maskUpstreamProxy,
  normalizeNat64Prefix,
} from './vless-core.js';
import { normalizeRegionCode, parseAvoidRegions, parseRegionExitSpec } from './regions.js';

export {
  isValidUUID,
  safeCloseWebSocket,
  processVlessHeader,
  processTrojanHeader,
  sha224Hex,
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

    const qAvoid = url.searchParams.get('avoid') || url.searchParams.get('exclude');
    if (qAvoid) out.avoidRegions = parseAvoidRegions(qAvoid);

    const qStrict = url.searchParams.get('strict');
    if (qStrict === '1' || qStrict === 'true') out.strictRegion = true;

    const qLandingFirst = url.searchParams.get('landingFirst');
    if (qLandingFirst === '1' || qLandingFirst === 'true') out.landingFirst = true;

    const path = decodeURIComponent(url.pathname);
    const proxyMatch = path.match(/\/proxyip=([^/]+)/i);
    if (proxyMatch && !out.proxyIP) out.proxyIP = proxyMatch[1];

    const regionMatch = path.match(/\/region=([a-z]{2})/i);
    if (regionMatch && !out.region) out.region = normalizeRegionCode(regionMatch[1]);

    const avoidMatch = path.match(/\/avoid=([^/]+)/i);
    if (avoidMatch && !out.avoidRegions) out.avoidRegions = parseAvoidRegions(avoidMatch[1]);

    const strictMatch = path.match(/\/strict=(1|true)/i);
    if (strictMatch && out.strictRegion === undefined) out.strictRegion = true;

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

function selectSmartNonAvoidedExit(regionExits = {}, avoidRegions = []) {
  if (!regionExits || typeof regionExits !== 'object' || !avoidRegions.length) return '';
  const avoidSet = new Set(parseAvoidRegions(avoidRegions));
  for (const [code, spec] of Object.entries(regionExits)) {
    const cc = normalizeRegionCode(code);
    if (!cc || avoidSet.has(cc) || !spec) continue;
    return spec;
  }
  return '';
}

export function createProxyRuntime(connectFn, udpConnectFn = null) {
  async function probeRegionEgress({
    region = '',
    regionExits = {},
    proxyIP = '',
    upstreamProxy = '',
    socks5Relay = false,
    nat64 = '',
    avoidRegions = [],
    landingFirst = false,
    strictRegion = false,
    dohUrl = '',
  } = {}) {
    const cleanAvoid = parseAvoidRegions(avoidRegions);
    const cc = normalizeRegionCode(region);
    let rawSpec = cc && regionExits && !cleanAvoid.includes(cc) ? regionExits[cc] || '' : '';
    if (!rawSpec && !cc && cleanAvoid.length) {
      rawSpec = selectSmartNonAvoidedExit(regionExits, cleanAvoid);
    }
    const regionSpec = parseRegionExitSpec(rawSpec);
    const dohUrls = dohUrl ? [dohUrl, 'https://1.1.1.1/dns-query', 'https://dns.google/dns-query'] : undefined;

    return probeEgressIp({
      connectFn,
      proxyIP,
      upstreamProxy,
      socks5Relay,
      nat64,
      regionProxyIP: regionSpec.proxyIP,
      regionUpstreamProxy: regionSpec.upstreamProxy,
      regionNat64: regionSpec.nat64,
      avoidRegions: cleanAvoid,
      landingFirst,
      strictRegion,
      dohUrls,
    });
  }

  async function runConnectionDiagnostics({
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
      connectFn,
      proxyIP,
      upstreamProxy,
      socks5Relay,
      nat64,
      landingFirst,
      dohUrls,
      testProxyIP,
    });
  }

  async function vlessOverWSHandler(request, expectedUUID, proxyOrOptions = '') {
    const baseOpts =
      typeof proxyOrOptions === 'string'
        ? { proxyIP: proxyOrOptions }
        : { ...(proxyOrOptions || {}) };
    const overrides = extractWsOverrides(request.url);
    const avoidRegions = parseAvoidRegions(
      overrides.avoidRegions?.length ? overrides.avoidRegions : baseOpts.avoidRegions || [],
    );
    const regionCode = overrides.region || normalizeRegionCode(baseOpts.region || '');
    let rawRegionSpec =
      regionCode && baseOpts.regionExits && !avoidRegions.includes(regionCode)
        ? baseOpts.regionExits[regionCode] || ''
        : '';
    if (!rawRegionSpec && !regionCode && overrides.avoidRegions?.length) {
      rawRegionSpec = selectSmartNonAvoidedExit(baseOpts.regionExits, avoidRegions);
    }
    const regionSpec = parseRegionExitSpec(rawRegionSpec);

    const trojanPasswords =
      Array.isArray(baseOpts.trojanPasswords) && baseOpts.trojanPasswords.length
        ? baseOpts.trojanPasswords
        : [expectedUUID].filter(Boolean);
    const expectedTrojanHashes = [...new Set(trojanPasswords.filter(Boolean).map((pw) => sha224Hex(pw)))];

    const ssPasswords =
      Array.isArray(baseOpts.ssPasswords) && baseOpts.ssPasswords.length
        ? baseOpts.ssPasswords
        : trojanPasswords;
    const ssSpecs = buildShadowsocksKeySpecs(ssPasswords);

    const opts = {
      proxyIP: overrides.proxyIP || baseOpts.proxyIP || '',
      upstreamProxy: overrides.upstreamProxy || baseOpts.upstreamProxy || '',
      socks5Relay: overrides.socks5Relay ?? Boolean(baseOpts.socks5Relay),
      nat64: overrides.nat64 || baseOpts.nat64 || '',
      regionProxyIP: regionSpec.proxyIP,
      regionUpstreamProxy: regionSpec.upstreamProxy,
      regionNat64: regionSpec.nat64,
      avoidRegions,
      landingFirst: overrides.landingFirst ?? Boolean(baseOpts.landingFirst),
      strictRegion: overrides.strictRegion ?? Boolean(baseOpts.strictRegion),
      preferProxyOverCfIp: Boolean(baseOpts.preferProxyOverCfIp),
      dohUrls: baseOpts.dohUrl
        ? [baseOpts.dohUrl, 'https://1.1.1.1/dns-query', 'https://dns.google/dns-query']
        : undefined,
    };

    const wsPair =
      typeof baseOpts.createWebSocketPair === 'function'
        ? baseOpts.createWebSocketPair()
        : new WebSocketPair();
    const [client, server] = Object.values(wsPair);
    server.accept();

    const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
    const earlyData = decodeEarlyData(earlyDataHeader);

    let tcpBridge = null;
    let udpRelay = null;
    let ssCodec = null;
    let protocolMode = 'vless';
    let isDnsQuery = false;
    let udpHeaderSent = false;
    let headerParsed = false;
    let initialHeaderBuffer = new Uint8Array(0);
    let vlessVersion = new Uint8Array([0, 0]);

    const waitUntil = typeof baseOpts.waitUntil === 'function' ? baseOpts.waitUntil : null;

    const inboundStream = new ReadableStream({
      start(controller) {
        let streamClosed = false;
        const safeEnqueue = (data) => {
          if (streamClosed) return;
          try {
            controller.enqueue(data);
          } catch {
            streamClosed = true;
          }
        };
        if (earlyData) {
          safeEnqueue(earlyData);
        }
        server.addEventListener('message', (event) => {
          safeEnqueue(event.data);
        });
        server.addEventListener('close', () => {
          streamClosed = true;
          safeCloseWebSocket(server);
          try {
            controller.close();
          } catch {
            // already closed
          }
        });
        server.addEventListener('error', (err) => {
          streamClosed = true;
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
        if (udpRelay) udpRelay.close();
      },
    });

    const proxyLoopPromise = (async () => {
      try {
        const reader = inboundStream.getReader();
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value) continue;

          const chunk = toUint8Array(value);
          if (!chunk.byteLength) continue;

          if (!headerParsed) {
            const combined = new Uint8Array(initialHeaderBuffer.length + chunk.length);
            combined.set(initialHeaderBuffer, 0);
            combined.set(chunk, initialHeaderBuffer.length);
            initialHeaderBuffer = combined;

            const parsed = await detectProxyProtocol(initialHeaderBuffer, {
              expectedUUID,
              expectedTrojanHashes,
              ssSpecs,
            });
            if (parsed.hasError) {
              if (parsed.needMore && initialHeaderBuffer.byteLength < 4096) {
                continue;
              }
              console.error('Proxy Header Error:', parsed.message);
              safeCloseWebSocket(server);
              return;
            }

            headerParsed = true;
            protocolMode = parsed.protocol || 'vless';
            vlessVersion = parsed.version || new Uint8Array([0]);
            ssCodec = parsed.ssCodec || null;
            const initialPayload =
              protocolMode === 'shadowsocks'
                ? parsed.initialPayload || new Uint8Array(0)
                : initialHeaderBuffer.subarray(parsed.payloadIndex);
            initialHeaderBuffer = new Uint8Array(0);

            if (parsed.isUDP) {
              if (protocolMode === 'trojan') {
                if (parsed.remotePort === 53 || !udpConnectFn) {
                  if (parsed.remotePort !== 53 && !udpConnectFn) {
                    console.warn(`Non-DNS Trojan UDP requested on non-dgram runtime: ${parsed.remoteAddress}:${parsed.remotePort}`);
                    safeCloseWebSocket(server);
                    return;
                  }
                  isDnsQuery = true;
                  await handleTrojanUdpDns(server, initialPayload, opts.dohUrls);
                } else {
                  udpRelay = createTrojanUdpRelay({
                    udpConnectFn,
                    server,
                    remoteAddress: parsed.remoteAddress,
                    remotePort: parsed.remotePort,
                  });
                  await udpRelay.write(initialPayload);
                }
              } else if (parsed.remotePort === 53) {
                isDnsQuery = true;
                udpHeaderSent = await handleUdpDns(server, initialPayload, vlessVersion, opts.dohUrls, udpHeaderSent);
              } else if (udpConnectFn) {
                udpRelay = createVlessUdpRelay({
                  udpConnectFn,
                  server,
                  remoteAddress: parsed.remoteAddress,
                  remotePort: parsed.remotePort,
                  version: vlessVersion,
                  headerAlreadySent: udpHeaderSent,
                });
                await udpRelay.write(initialPayload);
              } else {
                console.warn(`Non-DNS UDP requested: ${parsed.remoteAddress}:${parsed.remotePort}`);
                safeCloseWebSocket(server);
                return;
              }
              continue;
            }

            tcpBridge = await createResilientTcpBridge({
              connectFn,
              server,
              targetHost: parsed.remoteAddress,
              targetPort: parsed.remotePort,
              initialPayload,
              version: vlessVersion,
              sendResponseHeader: protocolMode === 'vless',
              encodeDownstream: ssCodec ? (bytes) => ssCodec.encryptChunk(bytes) : null,
              proxyIP: opts.proxyIP,
              upstreamProxy: opts.upstreamProxy,
              socks5Relay: opts.socks5Relay,
              nat64: opts.nat64,
              regionProxyIP: opts.regionProxyIP,
              regionUpstreamProxy: opts.regionUpstreamProxy,
              regionNat64: opts.regionNat64,
              avoidRegions: opts.avoidRegions,
              landingFirst: opts.landingFirst,
              strictRegion: opts.strictRegion,
              preferProxyOverCfIp: opts.preferProxyOverCfIp,
              dohUrls: opts.dohUrls,
              waitUntil,
            });
            if (!tcpBridge) {
              safeCloseWebSocket(server);
              return;
            }
          } else if (isDnsQuery) {
            if (protocolMode === 'trojan') {
              await handleTrojanUdpDns(server, chunk, opts.dohUrls);
            } else {
              udpHeaderSent = await handleUdpDns(server, chunk, vlessVersion, opts.dohUrls, udpHeaderSent);
            }
          } else if (udpRelay) {
            await udpRelay.write(chunk);
          } else if (tcpBridge) {
            if (ssCodec) {
              const plain = await ssCodec.decryptChunk(chunk);
              if (plain.byteLength) await tcpBridge.write(plain);
            } else {
              await tcpBridge.write(chunk);
            }
          }
        }
      } catch (err) {
        console.error('Proxy loop exception:', err);
      } finally {
        safeCloseWebSocket(server);
        if (tcpBridge) tcpBridge.close();
        if (udpRelay) udpRelay.close();
      }
    })();

    if (waitUntil) {
      waitUntil(proxyLoopPromise.catch(() => {}));
    }

    const responseHeaders = new Headers();
    if (earlyDataHeader && !earlyData) {
      const firstProto = earlyDataHeader.split(',')[0].trim();
      if (firstProto && firstProto.length <= 32 && /^[a-zA-Z0-9._-]+$/.test(firstProto)) {
        responseHeaders.set('Sec-WebSocket-Protocol', firstProto);
      }
    }

    if (typeof baseOpts.onServerReady === 'function') {
      baseOpts.onServerReady({ client, server, responseHeaders });
      return { status: 101, client, server, headers: responseHeaders };
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: responseHeaders,
    });
  }

  return {
    vlessOverWSHandler,
    probeRegionEgress,
    runConnectionDiagnostics,
  };
}
