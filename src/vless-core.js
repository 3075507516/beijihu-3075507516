// Pure VLESS over WebSocket protocol core with resilient multi-stage failover
// inspired by cmliu/edgetunnel:
//   1. Direct TCP connect with dial timeout
//   2. hasIncomingData === false automatic retry failover
//   3. Multi-ProxyIP fallback (supports host, host:port, [ipv6]:port, comma/newline lists)
//   4. Upstream SOCKS5 / HTTP CONNECT proxy relay or fallback
//   5. Optional NAT64 IPv6 synthesis fallback via DoH
//   6. UDP DNS over HTTPS (DoH) with backup resolver

const WS_READY_STATE_OPEN = 1;
const DEFAULT_DIAL_TIMEOUT_MS = 5000;
const MAX_REPLAY_BYTES = 64 * 1024;
const DEFAULT_NAT64_PREFIX = '2602:fc59:b0:64::';
const DEFAULT_DOH_URLS = ['https://1.1.1.1/dns-query', 'https://dns.google/dns-query'];

export function isValidUUID(uuid) {
  const re = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return typeof uuid === 'string' && re.test(uuid);
}

export function safeCloseWebSocket(socket) {
  try {
    if (socket && socket.readyState === WS_READY_STATE_OPEN) {
      socket.close();
    }
  } catch {
    // Ignore errors on closing
  }
}

export function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof data === 'string') return new TextEncoder().encode(data);
  return new Uint8Array(0);
}

function stringifyUUID(arr, offset = 0) {
  const byteToHex = [];
  for (let i = 0; i < 256; ++i) {
    byteToHex.push((i + 256).toString(16).slice(1));
  }
  return (
    byteToHex[arr[offset + 0]] +
    byteToHex[arr[offset + 1]] +
    byteToHex[arr[offset + 2]] +
    byteToHex[arr[offset + 3]] +
    '-' +
    byteToHex[arr[offset + 4]] +
    byteToHex[arr[offset + 5]] +
    '-' +
    byteToHex[arr[offset + 6]] +
    byteToHex[arr[offset + 7]] +
    '-' +
    byteToHex[arr[offset + 8]] +
    byteToHex[arr[offset + 9]] +
    '-' +
    byteToHex[arr[offset + 10]] +
    byteToHex[arr[offset + 11]] +
    byteToHex[arr[offset + 12]] +
    byteToHex[arr[offset + 13]] +
    byteToHex[arr[offset + 14]] +
    byteToHex[arr[offset + 15]]
  ).toLowerCase();
}

/**
 * Decode Sec-WebSocket-Protocol early data only if it looks like a VLESS packet.
 * Prevents standard WebSocket subprotocols (e.g. "chat") from corrupting the header.
 */
export function decodeEarlyData(header) {
  if (!header || typeof header !== 'string') return null;
  const candidate = header.split(',')[0].trim();
  if (candidate.length < 32) return null;
  try {
    const sanitized = candidate.replace(/-/g, '+').replace(/_/g, '/');
    const padded = sanitized.padEnd(Math.ceil(sanitized.length / 4) * 4, '=');
    const binary = atob(padded);
    if (binary.length < 24) return null;
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    if (bytes[0] !== 0) return null;
    return bytes;
  } catch {
    return null;
  }
}

/**
 * Parse a ProxyIP string/list into [{ host, port }] entries.
 * Supports `host`, `host:port`, `[ipv6]:port`, `ipv6`, separated by comma/semicolon/newline.
 */
export function parseProxyList(raw) {
  if (!raw) return [];
  const entries = Array.isArray(raw) ? raw : String(raw).split(/[\n,;]+/);
  const seen = new Set();
  const out = [];

  for (const item of entries) {
    const trimmed = String(item || '').trim();
    if (!trimmed) continue;

    let host = trimmed;
    let port = null;

    if (trimmed.startsWith('[')) {
      const endBracket = trimmed.indexOf(']');
      if (endBracket === -1) continue;
      host = trimmed.slice(1, endBracket).trim();
      const rest = trimmed.slice(endBracket + 1).trim();
      if (rest.startsWith(':')) {
        const parsedPort = Number(rest.slice(1));
        if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
          port = parsedPort;
        }
      }
    } else {
      const firstColon = trimmed.indexOf(':');
      const lastColon = trimmed.lastIndexOf(':');
      if (firstColon !== -1 && firstColon === lastColon) {
        const maybeHost = trimmed.slice(0, firstColon).trim();
        const maybePort = Number(trimmed.slice(firstColon + 1).trim());
        if (maybeHost && Number.isInteger(maybePort) && maybePort >= 1 && maybePort <= 65535) {
          host = maybeHost;
          port = maybePort;
        }
      }
    }

    if (!host) continue;
    const key = `${host.toLowerCase()}:${port ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ host, port });
  }

  return out;
}

/**
 * Parse an upstream SOCKS5 or HTTP CONNECT proxy specification.
 * Accepts:
 *   socks5://user:pass@host:port
 *   http://user:pass@host:port
 *   user:pass@host:port
 *   host:port
 */
export function parseUpstreamProxy(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const hasScheme = /^[a-z0-9+.-]+:\/\//i.test(trimmed);
  const normalized = hasScheme ? trimmed : `socks5://${trimmed}`;

  try {
    const parsed = new URL(normalized);
    const scheme = parsed.protocol.replace(':', '').toLowerCase();
    const type = scheme === 'http' || scheme === 'https' ? 'http' : 'socks5';
    const host = parsed.hostname.replace(/^\[|\]$/g, '');
    const defaultPort = type === 'http' ? 8080 : 1080;
    const port = parsed.port ? Number(parsed.port) : defaultPort;
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;

    return {
      type,
      host,
      port,
      username: parsed.username ? decodeURIComponent(parsed.username) : '',
      password: parsed.password ? decodeURIComponent(parsed.password) : '',
    };
  } catch {
    return null;
  }
}

export function maskUpstreamProxy(raw) {
  const parsed = parseUpstreamProxy(raw);
  if (!parsed) return '';
  const hostPart = parsed.host.includes(':') ? `[${parsed.host}]` : parsed.host;
  return `${parsed.type}://${parsed.username ? '***@' : ''}${hostPart}:${parsed.port}`;
}

export function normalizeNat64Prefix(raw) {
  if (!raw) return '';
  const s = String(raw).trim();
  if (!s || s === 'false' || s === '0' || s === 'off') return '';
  if (s === 'true' || s === '1' || s === 'on') return DEFAULT_NAT64_PREFIX;
  if (s.includes(':')) return s.endsWith(':') ? s : `${s}:`;
  return '';
}

export function ipv4ToNat64(ipv4, prefix = DEFAULT_NAT64_PREFIX) {
  const parts = String(ipv4).trim().split('.');
  if (parts.length !== 4) return '';
  const nums = parts.map((n) => Number(n));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return '';
  const high = ((nums[0] << 8) | nums[1]).toString(16);
  const low = ((nums[2] << 8) | nums[3]).toString(16);
  const base = prefix.endsWith('::') ? prefix : prefix.replace(/:+$/, '') + '::';
  return `${base}${high}:${low}`;
}

/**
 * Parse and validate VLESS protocol header from an ArrayBuffer or Uint8Array.
 */
export function processVlessHeader(input, expectedUUID) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 24) {
    return { hasError: true, message: 'VLESS buffer too short' };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const version = bytes.slice(0, 1);
  const clientUUID = stringifyUUID(bytes, 1);

  if (expectedUUID && clientUUID !== expectedUUID.toLowerCase()) {
    return { hasError: true, message: `Invalid UUID: ${clientUUID}` };
  }

  const addonsLen = view.getUint8(17);
  let cursor = 18 + addonsLen;

  if (bytes.byteLength < cursor + 4) {
    return { hasError: true, message: 'Incomplete VLESS header' };
  }

  const command = view.getUint8(cursor);
  cursor += 1;

  const isUDP = command === 2;
  if (command !== 1 && command !== 2) {
    return { hasError: true, message: `Unsupported command: ${command}` };
  }

  const remotePort = view.getUint16(cursor);
  cursor += 2;

  const addressType = view.getUint8(cursor);
  cursor += 1;

  let remoteAddress = '';
  if (addressType === 1) {
    if (bytes.byteLength < cursor + 4) return { hasError: true, message: 'Malformed IPv4' };
    remoteAddress = Array.from(bytes.subarray(cursor, cursor + 4)).join('.');
    cursor += 4;
  } else if (addressType === 2) {
    if (bytes.byteLength < cursor + 1) return { hasError: true, message: 'Malformed domain' };
    const domainLen = view.getUint8(cursor);
    cursor += 1;
    if (bytes.byteLength < cursor + domainLen) return { hasError: true, message: 'Domain truncated' };
    remoteAddress = new TextDecoder().decode(bytes.subarray(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (addressType === 3) {
    if (bytes.byteLength < cursor + 16) return { hasError: true, message: 'Malformed IPv6' };
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(view.getUint16(cursor + i * 2).toString(16));
    }
    remoteAddress = parts.join(':');
    cursor += 16;
  } else {
    return { hasError: true, message: `Invalid address type: ${addressType}` };
  }

  return {
    hasError: false,
    version,
    isUDP,
    remoteAddress,
    remotePort,
    payloadIndex: cursor,
  };
}

async function openSocketWithTimeout(connectFn, hostname, port, timeoutMs = DEFAULT_DIAL_TIMEOUT_MS) {
  const socket = connectFn({ hostname, port });
  let timer;
  try {
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Dial timeout to ${hostname}:${port}`)), timeoutMs);
      }),
    ]);
    return socket;
  } catch (err) {
    try {
      socket.close();
    } catch {
      // ignore
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function encodeIPv6Bytes(addr) {
  const clean = addr.replace(/^\[|\]$/g, '');
  const [left, right] = clean.split('::');
  const leftParts = left ? left.split(':').filter(Boolean) : [];
  const rightParts = right !== undefined ? right.split(':').filter(Boolean) : [];
  const missing = 8 - (leftParts.length + rightParts.length);
  if (missing < 0) return null;
  const full = [...leftParts, ...Array(Math.max(0, missing)).fill('0'), ...rightParts];
  if (full.length !== 8) return null;
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    view.setUint16(i * 2, parseInt(full[i], 16) || 0);
  }
  return out;
}

class BufferedSocketReader {
  constructor(readable) {
    this.reader = readable.getReader();
    this.buf = new Uint8Array(0);
  }

  async fill() {
    const { value, done } = await this.reader.read();
    if (done || !value) return false;
    const chunk = toUint8Array(value);
    if (!chunk.byteLength) return this.fill();
    const merged = new Uint8Array(this.buf.length + chunk.length);
    merged.set(this.buf, 0);
    merged.set(chunk, this.buf.length);
    this.buf = merged;
    return true;
  }

  async readExact(n) {
    while (this.buf.length < n) {
      const ok = await this.fill();
      if (!ok) throw new Error('Unexpected EOF during proxy handshake');
    }
    const out = this.buf.slice(0, n);
    this.buf = this.buf.slice(n);
    return out;
  }

  async readUntil(delimiterBytes, maxBytes = 8192) {
    while (true) {
      for (let i = 0; i <= this.buf.length - delimiterBytes.length; i++) {
        let matched = true;
        for (let j = 0; j < delimiterBytes.length; j++) {
          if (this.buf[i + j] !== delimiterBytes[j]) {
            matched = false;
            break;
          }
        }
        if (matched) {
          const end = i + delimiterBytes.length;
          const out = this.buf.slice(0, end);
          this.buf = this.buf.slice(end);
          return out;
        }
      }
      if (this.buf.length >= maxBytes) {
        throw new Error('HTTP proxy response header too large');
      }
      const ok = await this.fill();
      if (!ok) throw new Error('Unexpected EOF during HTTP proxy handshake');
    }
  }

  release() {
    const leftover = this.buf;
    this.buf = new Uint8Array(0);
    this.reader.releaseLock();
    return leftover;
  }
}

async function withTimeout(promise, ms, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function encodeBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

async function dialSocks5(connectFn, proxy, targetHost, targetPort, timeoutMs) {
  const socket = await openSocketWithTimeout(connectFn, proxy.host, proxy.port, timeoutMs);
  const writer = socket.writable.getWriter();
  const buffered = new BufferedSocketReader(socket.readable);

  try {
    const hasAuth = Boolean(proxy.username || proxy.password);
    const greeting = hasAuth ? new Uint8Array([0x05, 0x02, 0x00, 0x02]) : new Uint8Array([0x05, 0x01, 0x00]);
    await withTimeout(writer.write(greeting), timeoutMs, 'SOCKS5 greeting write');

    const methodReply = await withTimeout(buffered.readExact(2), timeoutMs, 'SOCKS5 method reply');
    if (methodReply[0] !== 0x05) throw new Error('Invalid SOCKS5 version');
    if (methodReply[1] === 0xff) throw new Error('SOCKS5 no acceptable auth method');

    if (methodReply[1] === 0x02) {
      const userBytes = new TextEncoder().encode(proxy.username || '');
      const passBytes = new TextEncoder().encode(proxy.password || '');
      if (userBytes.length > 255 || passBytes.length > 255) {
        throw new Error('SOCKS5 username/password exceeds 255 bytes');
      }
      const authReq = new Uint8Array(3 + userBytes.length + passBytes.length);
      authReq[0] = 0x01;
      authReq[1] = userBytes.length;
      authReq.set(userBytes, 2);
      authReq[2 + userBytes.length] = passBytes.length;
      authReq.set(passBytes, 3 + userBytes.length);
      await withTimeout(writer.write(authReq), timeoutMs, 'SOCKS5 auth write');

      const authReply = await withTimeout(buffered.readExact(2), timeoutMs, 'SOCKS5 auth reply');
      if (authReply[1] !== 0x00) throw new Error('SOCKS5 authentication failed');
    }

    let atyp;
    let addrBytes;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(targetHost)) {
      atyp = 0x01;
      addrBytes = Uint8Array.from(targetHost.split('.').map(Number));
    } else if (targetHost.includes(':')) {
      const v6 = encodeIPv6Bytes(targetHost);
      if (!v6) throw new Error('Invalid IPv6 target for SOCKS5');
      atyp = 0x04;
      addrBytes = v6;
    } else {
      atyp = 0x03;
      const domainBytes = new TextEncoder().encode(targetHost);
      if (domainBytes.length > 255) throw new Error('SOCKS5 domain target exceeds 255 bytes');
      addrBytes = new Uint8Array(1 + domainBytes.length);
      addrBytes[0] = domainBytes.length;
      addrBytes.set(domainBytes, 1);
    }

    const req = new Uint8Array(4 + addrBytes.length + 2);
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    req[3] = atyp;
    req.set(addrBytes, 4);
    req[4 + addrBytes.length] = (targetPort >> 8) & 0xff;
    req[5 + addrBytes.length] = targetPort & 0xff;
    await withTimeout(writer.write(req), timeoutMs, 'SOCKS5 connect write');

    const head = await withTimeout(buffered.readExact(4), timeoutMs, 'SOCKS5 connect reply');
    if (head[0] !== 0x05 || head[1] !== 0x00) {
      throw new Error(`SOCKS5 connect failed (code ${head[1]})`);
    }
    if (head[3] === 0x01) {
      await withTimeout(buffered.readExact(6), timeoutMs, 'SOCKS5 bind IPv4');
    } else if (head[3] === 0x03) {
      const lenBuf = await withTimeout(buffered.readExact(1), timeoutMs, 'SOCKS5 bind domain len');
      await withTimeout(buffered.readExact(lenBuf[0] + 2), timeoutMs, 'SOCKS5 bind domain');
    } else if (head[3] === 0x04) {
      await withTimeout(buffered.readExact(18), timeoutMs, 'SOCKS5 bind IPv6');
    } else {
      throw new Error(`Unknown SOCKS5 address type ${head[3]}`);
    }

    writer.releaseLock();
    const leftover = buffered.release();
    return { socket, leftover };
  } catch (err) {
    try {
      writer.releaseLock();
    } catch {
      // ignore
    }
    try {
      buffered.release();
    } catch {
      // ignore
    }
    try {
      socket.close();
    } catch {
      // ignore
    }
    throw err;
  }
}

async function dialHttpConnect(connectFn, proxy, targetHost, targetPort, timeoutMs) {
  const socket = await openSocketWithTimeout(connectFn, proxy.host, proxy.port, timeoutMs);
  const writer = socket.writable.getWriter();
  const buffered = new BufferedSocketReader(socket.readable);

  try {
    const hostHeader = targetHost.includes(':') ? `[${targetHost}]` : targetHost;
    const lines = [
      `CONNECT ${hostHeader}:${targetPort} HTTP/1.1`,
      `Host: ${hostHeader}:${targetPort}`,
      'Proxy-Connection: Keep-Alive',
    ];
    if (proxy.username || proxy.password) {
      const creds = encodeBase64Utf8(`${proxy.username}:${proxy.password}`);
      lines.push(`Proxy-Authorization: Basic ${creds}`);
    }
    lines.push('', '');
    await withTimeout(writer.write(new TextEncoder().encode(lines.join('\r\n'))), timeoutMs, 'HTTP CONNECT write');

    const headerBytes = await withTimeout(
      buffered.readUntil(new Uint8Array([13, 10, 13, 10])),
      timeoutMs,
      'HTTP CONNECT reply',
    );
    const statusLine = new TextDecoder().decode(headerBytes).split('\r\n')[0] || '';
    if (!/^HTTP\/1\.[01]\s+2\d\d/.test(statusLine)) {
      throw new Error(`HTTP CONNECT rejected: ${statusLine}`);
    }

    writer.releaseLock();
    const leftover = buffered.release();
    return { socket, leftover };
  } catch (err) {
    try {
      writer.releaseLock();
    } catch {
      // ignore
    }
    try {
      buffered.release();
    } catch {
      // ignore
    }
    try {
      socket.close();
    } catch {
      // ignore
    }
    throw err;
  }
}

async function resolveNat64Target(targetHost, prefix, dohUrls = DEFAULT_DOH_URLS) {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(targetHost)) {
    return ipv4ToNat64(targetHost, prefix);
  }
  if (targetHost.includes(':')) return '';

  for (const dohUrl of dohUrls) {
    try {
      const url = new URL(dohUrl);
      url.searchParams.set('name', targetHost);
      url.searchParams.set('type', 'A');
      const res = await fetch(url.toString(), {
        headers: { accept: 'application/dns-json' },
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined,
      });
      if (!res.ok) continue;
      const data = await res.json();
      const answer = Array.isArray(data.Answer) ? data.Answer.find((a) => a.type === 1 && a.data) : null;
      if (answer) {
        const mapped = ipv4ToNat64(answer.data, prefix);
        if (mapped) return mapped;
      }
    } catch {
      // try next DoH
    }
  }
  return '';
}

export function buildDialPlan({
  targetHost,
  targetPort,
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  regionProxyIP = '',
  regionUpstreamProxy = '',
  regionNat64 = '',
  landingFirst = false,
  strictRegion = false,
}) {
  const candidates = [];
  const parsedRegionUpstream = parseUpstreamProxy(regionUpstreamProxy);
  const regionProxyList = parseProxyList(regionProxyIP);
  const regionNat64Prefix = normalizeNat64Prefix(regionNat64);

  const parsedUpstream = parseUpstreamProxy(upstreamProxy);
  const proxyList = parseProxyList(proxyIP);
  const nat64Prefix = normalizeNat64Prefix(nat64);

  const hasRegionExit = Boolean(parsedRegionUpstream || regionProxyList.length || regionNat64Prefix);

  // When a regional exit is configured (e.g. US/JP/SG/HK/GB/EG), prioritize its landing IP
  // before Cloudflare direct egress so destination sites see the target country's clean IP.
  if (hasRegionExit) {
    if (parsedRegionUpstream) {
      candidates.push({ kind: 'upstream', proxy: parsedRegionUpstream, scope: 'region' });
    }
    for (const entry of regionProxyList) {
      candidates.push({
        kind: 'proxyip',
        host: entry.host,
        port: entry.port || targetPort,
        scope: 'region',
      });
    }
    if (regionNat64Prefix) {
      candidates.push({ kind: 'nat64', prefix: regionNat64Prefix, host: targetHost, port: targetPort, scope: 'region' });
    }
    if (strictRegion) {
      return candidates;
    }
  }

  if ((socks5Relay || landingFirst) && parsedUpstream) {
    candidates.push({ kind: 'upstream', proxy: parsedUpstream });
  }

  if (landingFirst && !socks5Relay) {
    for (const entry of proxyList) {
      candidates.push({
        kind: 'proxyip',
        host: entry.host,
        port: entry.port || targetPort,
      });
    }
  }

  candidates.push({ kind: 'direct', host: targetHost, port: targetPort });

  if (!landingFirst) {
    for (const entry of proxyList) {
      candidates.push({
        kind: 'proxyip',
        host: entry.host,
        port: entry.port || targetPort,
      });
    }
    if (!socks5Relay && parsedUpstream) {
      candidates.push({ kind: 'upstream', proxy: parsedUpstream });
    }
  }

  if (nat64Prefix) {
    candidates.push({ kind: 'nat64', prefix: nat64Prefix, host: targetHost, port: targetPort });
  }

  return candidates;
}

/**
 * Establish a resilient TCP proxy with automatic failover when either:
 *   - TCP connect fails/times out, OR
 *   - Remote socket closes/errors with zero incoming bytes (hasIncomingData === false),
 *     such as Cloudflare Workers blocking Cloudflare-to-Cloudflare IP ranges.
 */
export async function createResilientTcpBridge({
  connectFn,
  server,
  targetHost,
  targetPort,
  initialPayload,
  version,
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  regionProxyIP = '',
  regionUpstreamProxy = '',
  regionNat64 = '',
  landingFirst = false,
  strictRegion = false,
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS,
}) {
  const plan = buildDialPlan({
    targetHost,
    targetPort,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    regionProxyIP,
    regionUpstreamProxy,
    regionNat64,
    landingFirst,
    strictRegion,
  });

  let activeSocket = null;
  let hasIncomingData = false;
  let responseHeaderSent = false;
  let closed = false;
  let candidateIndex = 0;

  // Replay buffer holds the earliest outbound client bytes (e.g. HTTP request or TLS ClientHello)
  // until the remote socket actually returns at least 1 byte.
  let replayChunks = [];
  let replaySize = 0;

  function appendReplay(chunk) {
    if (hasIncomingData || !chunk || !chunk.byteLength) return;
    if (replaySize + chunk.byteLength > MAX_REPLAY_BYTES) return;
    replayChunks.push(chunk);
    replaySize += chunk.byteLength;
  }

  if (initialPayload && initialPayload.byteLength > 0) {
    appendReplay(toUint8Array(initialPayload));
  }

  function combinedReplay() {
    if (!replayChunks.length) return null;
    const out = new Uint8Array(replaySize);
    let offset = 0;
    for (const c of replayChunks) {
      out.set(c, offset);
      offset += c.length;
    }
    return out;
  }

  async function dialCandidate(candidate) {
    if (candidate.kind === 'direct' || candidate.kind === 'proxyip') {
      const socket = await openSocketWithTimeout(connectFn, candidate.host, candidate.port, dialTimeoutMs);
      return { socket, leftover: null };
    }
    if (candidate.kind === 'upstream') {
      if (candidate.proxy.type === 'http') {
        return dialHttpConnect(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs);
      }
      return dialSocks5(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs);
    }
    if (candidate.kind === 'nat64') {
      const v6Host = await resolveNat64Target(candidate.host, candidate.prefix, dohUrls);
      if (!v6Host) throw new Error('NAT64 DNS resolution failed');
      const socket = await openSocketWithTimeout(connectFn, v6Host, candidate.port, dialTimeoutMs);
      return { socket, leftover: null };
    }
    throw new Error('Unknown dial candidate');
  }

  function sendToWs(payload) {
    if (server.readyState !== WS_READY_STATE_OPEN) return;
    if (!responseHeaderSent) {
      responseHeaderSent = true;
      const vlessHeader = new Uint8Array([version[0] || 0, 0]);
      const combined = new Uint8Array(vlessHeader.length + payload.byteLength);
      combined.set(vlessHeader, 0);
      combined.set(payload, vlessHeader.length);
      server.send(combined.buffer);
    } else {
      server.send(payload);
    }
  }

  let writeChain = Promise.resolve();

  function enqueueSocketWrite(socket, data) {
    const task = writeChain.then(async () => {
      if (closed || !socket || !socket.writable) return;
      const writer = socket.writable.getWriter();
      try {
        await writer.write(data);
      } finally {
        try {
          writer.releaseLock();
        } catch {
          // ignore
        }
      }
    });
    writeChain = task.catch(() => {});
    return task;
  }

  async function connectNext() {
    while (!closed && candidateIndex < plan.length) {
      const candidate = plan[candidateIndex++];
      let dialed;
      try {
        dialed = await dialCandidate(candidate);
      } catch (err) {
        console.warn(`Dial candidate failed (${candidate.kind}):`, err?.message || err);
        continue;
      }

      const { socket, leftover } = dialed;
      activeSocket = socket;

      const replay = combinedReplay();
      if (replay && replay.byteLength > 0) {
        try {
          await enqueueSocketWrite(socket, replay);
        } catch (err) {
          console.warn(`Write replay failed (${candidate.kind}):`, err?.message || err);
          try {
            socket.close();
          } catch {
            // ignore
          }
          if (activeSocket === socket) activeSocket = null;
          continue;
        }
      }

      // Pump remote -> WebSocket in the background; if it ends with 0 incoming bytes,
      // automatically retry the next candidate in the plan.
      (async () => {
        try {
          if (leftover && leftover.byteLength > 0) {
            hasIncomingData = true;
            replayChunks = [];
            replaySize = 0;
            sendToWs(leftover);
          }

          const reader = socket.readable.getReader();
          while (!closed) {
            const { value, done } = await reader.read();
            if (done) break;
            if (!value) continue;
            const bytes = toUint8Array(value);
            if (!bytes.byteLength) continue;
            hasIncomingData = true;
            replayChunks = [];
            replaySize = 0;
            if (server.readyState !== WS_READY_STATE_OPEN) break;
            sendToWs(bytes);
          }
        } catch (err) {
          console.warn(`Remote stream error (${candidate.kind}):`, err?.message || err);
        } finally {
          try {
            socket.close();
          } catch {
            // ignore
          }
          if (activeSocket === socket) activeSocket = null;

          if (!closed && !hasIncomingData && candidateIndex < plan.length) {
            const retried = await connectNext();
            if (!retried) {
              safeCloseWebSocket(server);
            }
          } else {
            safeCloseWebSocket(server);
          }
        }
      })();

      return true;
    }

    return false;
  }

  const connected = await connectNext();
  if (!connected) return null;

  return {
    async write(chunk) {
      if (closed) return;
      const bytes = toUint8Array(chunk);
      if (!bytes.byteLength) return;
      appendReplay(bytes);
      const targetSocket = activeSocket;
      if (targetSocket && targetSocket.writable) {
        try {
          await enqueueSocketWrite(targetSocket, bytes);
        } catch (err) {
          console.warn('Socket write error:', err?.message || err);
        }
      }
    },
    close() {
      closed = true;
      if (activeSocket) {
        try {
          activeSocket.close();
        } catch {
          // ignore
        }
        activeSocket = null;
      }
    },
  };
}

export async function handleUdpDns(
  server,
  rawChunk,
  version,
  dohUrls = DEFAULT_DOH_URLS,
  headerAlreadySent = false,
) {
  const bytes = toUint8Array(rawChunk);
  let sentHeader = Boolean(headerAlreadySent);
  try {
    let index = 0;
    while (index < bytes.byteLength) {
      if (index + 2 > bytes.byteLength) break;
      const lengthView = new DataView(bytes.buffer, bytes.byteOffset + index, 2);
      const packetLen = lengthView.getUint16(0);
      index += 2;
      if (index + packetLen > bytes.byteLength) break;

      const dnsQuery = bytes.slice(index, index + packetLen);
      index += packetLen;

      let dnsAnswer = null;
      for (const dohUrl of dohUrls) {
        try {
          const dohRes = await fetch(dohUrl, {
            method: 'POST',
            headers: { 'content-type': 'application/dns-message' },
            body: dnsQuery,
            signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(4000) : undefined,
          });
          if (dohRes.ok) {
            dnsAnswer = await dohRes.arrayBuffer();
            break;
          }
        } catch {
          // try next DoH resolver
        }
      }

      if (!dnsAnswer) continue;
      const ansLen = dnsAnswer.byteLength;
      const ansLenBuf = new Uint8Array([(ansLen >> 8) & 0xff, ansLen & 0xff]);
      const ansBytes = new Uint8Array(dnsAnswer);
      let combined;
      if (!sentHeader) {
        sentHeader = true;
        const vlessResponseHeader = new Uint8Array([version[0] || 0, 0]);
        combined = new Uint8Array(vlessResponseHeader.length + ansLenBuf.length + ansLen);
        combined.set(vlessResponseHeader, 0);
        combined.set(ansLenBuf, vlessResponseHeader.length);
        combined.set(ansBytes, vlessResponseHeader.length + ansLenBuf.length);
      } else {
        combined = new Uint8Array(ansLenBuf.length + ansLen);
        combined.set(ansLenBuf, 0);
        combined.set(ansBytes, ansLenBuf.length);
      }

      if (server.readyState === WS_READY_STATE_OPEN) {
        server.send(combined.buffer);
      }
    }
  } catch (e) {
    console.error('handleUdpDns error:', e);
  }
  return sentHeader;
}

/**
 * Probe the real outbound egress IP, country, ASN, and datacenter/proxy risk
 * through the exact same dial plan used by VLESS connections.
 */
export async function probeEgressIp({
  connectFn,
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  regionProxyIP = '',
  regionUpstreamProxy = '',
  regionNat64 = '',
  landingFirst = false,
  strictRegion = false,
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS,
}) {
  const targetHost = 'ip-api.com';
  const targetPort = 80;
  const plan = buildDialPlan({
    targetHost,
    targetPort,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    regionProxyIP,
    regionUpstreamProxy,
    regionNat64,
    landingFirst,
    strictRegion,
  });

  const startedAt = Date.now();
  let lastError = 'No outbound route succeeded';

  for (const candidate of plan) {
    let socket = null;
    try {
      let leftover = null;
      if (candidate.kind === 'direct' || candidate.kind === 'proxyip') {
        socket = await openSocketWithTimeout(connectFn, candidate.host, candidate.port, dialTimeoutMs);
      } else if (candidate.kind === 'upstream') {
        const res =
          candidate.proxy.type === 'http'
            ? await dialHttpConnect(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs)
            : await dialSocks5(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs);
        socket = res.socket;
        leftover = res.leftover;
      } else if (candidate.kind === 'nat64') {
        const v6 = await resolveNat64Target(candidate.host, candidate.prefix, dohUrls);
        if (!v6) throw new Error('NAT64 DNS resolution failed');
        socket = await openSocketWithTimeout(connectFn, v6, candidate.port, dialTimeoutMs);
      }

      if (!socket) continue;

      const writer = socket.writable.getWriter();
      const httpReq =
        'GET /json/?fields=status,message,country,countryCode,regionName,city,isp,org,as,hosting,proxy,query HTTP/1.1\r\n' +
        'Host: ip-api.com\r\n' +
        'User-Agent: curl/8.5.0\r\n' +
        'Accept: application/json\r\n' +
        'Connection: close\r\n\r\n';
      await writer.write(new TextEncoder().encode(httpReq));
      writer.releaseLock();

      const chunks = [];
      if (leftover && leftover.byteLength) chunks.push(leftover);
      const reader = socket.readable.getReader();
      let total = leftover ? leftover.byteLength : 0;
      const deadline = Date.now() + dialTimeoutMs;
      while (Date.now() < deadline && total < 16384) {
        const { value, done } = await Promise.race([
          reader.read(),
          new Promise((resolve) => setTimeout(() => resolve({ value: null, done: true }), Math.max(200, deadline - Date.now()))),
        ]);
        if (done) break;
        if (value) {
          const b = toUint8Array(value);
          chunks.push(b);
          total += b.byteLength;
        }
      }
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }

      if (total === 0) {
        lastError = `${candidate.kind} returned empty response`;
        continue;
      }

      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }

      const rawText = new TextDecoder().decode(merged);
      const bodySplit = rawText.indexOf('\r\n\r\n');
      if (bodySplit === -1) {
        lastError = `${candidate.kind} returned malformed HTTP response`;
        continue;
      }

      let body = rawText.slice(bodySplit + 4).trim();
      const jsonStart = body.indexOf('{');
      const jsonEnd = body.lastIndexOf('}');
      if (jsonStart === -1 || jsonEnd === -1) {
        lastError = `${candidate.kind} returned non-JSON payload`;
        continue;
      }
      body = body.slice(jsonStart, jsonEnd + 1);
      const info = JSON.parse(body);
      if (info.status !== 'success') {
        lastError = info.message || 'IP lookup failed';
        continue;
      }

      return {
        ok: true,
        via: candidate.kind,
        scope: candidate.scope || 'global',
        latencyMs: Date.now() - startedAt,
        ip: info.query,
        country: info.country,
        countryCode: info.countryCode,
        regionName: info.regionName,
        city: info.city,
        isp: info.isp,
        org: info.org,
        asn: info.as,
        hosting: Boolean(info.hosting),
        proxy: Boolean(info.proxy),
      };
    } catch (err) {
      lastError = err?.message || String(err);
    } finally {
      if (socket) {
        try {
          socket.close();
        } catch {
          // ignore
        }
      }
    }
  }

  return { ok: false, error: lastError, latencyMs: Date.now() - startedAt };
}

/**
 * Probe an HTTP target through buildDialPlan to verify real end-to-end TCP + HTTP connectivity
 * (used by True Connection diagnostics and ProxyIP validation).
 */
export async function probeHttpTarget({
  connectFn,
  targetHost = 'www.gstatic.com',
  targetPort = 80,
  path = '/generate_204',
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  landingFirst = false,
  allowDirect = true,
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS,
}) {
  const fullPlan = buildDialPlan({
    targetHost,
    targetPort,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    landingFirst,
  });
  const plan = allowDirect ? fullPlan : fullPlan.filter((c) => c.kind !== 'direct');

  const startedAt = Date.now();
  let lastError = 'No outbound route succeeded';

  for (const candidate of plan) {
    let socket = null;
    try {
      let leftover = null;
      if (candidate.kind === 'direct' || candidate.kind === 'proxyip') {
        socket = await openSocketWithTimeout(connectFn, candidate.host, candidate.port, dialTimeoutMs);
      } else if (candidate.kind === 'upstream') {
        const res =
          candidate.proxy.type === 'http'
            ? await dialHttpConnect(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs)
            : await dialSocks5(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs);
        socket = res.socket;
        leftover = res.leftover;
      } else if (candidate.kind === 'nat64') {
        const v6 = await resolveNat64Target(candidate.host, candidate.prefix, dohUrls);
        if (!v6) throw new Error('NAT64 DNS resolution failed');
        socket = await openSocketWithTimeout(connectFn, v6, candidate.port, dialTimeoutMs);
      }

      if (!socket) continue;

      const writer = socket.writable.getWriter();
      const httpReq =
        `GET ${path} HTTP/1.1\r\n` +
        `Host: ${targetHost}\r\n` +
        'User-Agent: curl/8.5.0\r\n' +
        'Connection: close\r\n\r\n';
      await writer.write(new TextEncoder().encode(httpReq));
      writer.releaseLock();

      const chunks = [];
      if (leftover && leftover.byteLength) chunks.push(leftover);
      const reader = socket.readable.getReader();
      let total = leftover ? leftover.byteLength : 0;
      const deadline = Date.now() + dialTimeoutMs;
      while (Date.now() < deadline && total < 4096) {
        const { value, done } = await Promise.race([
          reader.read(),
          new Promise((resolve) => setTimeout(() => resolve({ value: null, done: true }), Math.max(200, deadline - Date.now()))),
        ]);
        if (done) break;
        if (value) {
          const b = toUint8Array(value);
          chunks.push(b);
          total += b.byteLength;
          if (total >= 16) break;
        }
      }
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }

      if (total === 0) {
        lastError = `${candidate.kind} closed with 0 bytes (Cloudflare IP blocked or unreachable)`;
        continue;
      }

      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      const statusLine = new TextDecoder().decode(merged).split('\r\n')[0] || '';
      const statusMatch = statusLine.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      if (!statusMatch) {
        lastError = `${candidate.kind} invalid HTTP response: ${statusLine.slice(0, 60)}`;
        continue;
      }

      return {
        ok: true,
        via: candidate.kind,
        viaTarget: candidate.host || candidate.proxy?.host || candidate.prefix || 'direct',
        statusCode: Number(statusMatch[1]),
        latencyMs: Date.now() - startedAt,
      };
    } catch (err) {
      lastError = err?.message || String(err);
    } finally {
      if (socket) {
        try {
          socket.close();
        } catch {
          // ignore
        }
      }
    }
  }

  return { ok: false, error: lastError, latencyMs: Date.now() - startedAt };
}

/**
 * Run a 2-stage True Connection diagnostic:
 *  1) Direct / global outbound to www.gstatic.com/generate_204
 *  2) Cloudflare CDN penetration to cp.cloudflare.com/generate_204 (requires working PROXYIP/Upstream/NAT64)
 */
export async function probeTrueConnection({
  connectFn,
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  landingFirst = false,
  dohUrls = DEFAULT_DOH_URLS,
  testProxyIP = '',
}) {
  if (testProxyIP) {
    const candidatePlan = parseProxyList(testProxyIP).filter((c) => c.host && !/\s/.test(c.host));
    if (!candidatePlan.length) {
      return { ok: false, error: '无效的 PROXYIP 格式，请使用 ip 或 ip:port' };
    }
    const probe = await probeHttpTarget({
      connectFn,
      targetHost: 'cp.cloudflare.com',
      targetPort: 80,
      path: '/generate_204',
      proxyIP: testProxyIP,
      landingFirst: true,
      allowDirect: false,
      dohUrls,
    });
    const proxyOk = Boolean(probe.ok && probe.via === 'proxyip');
    return {
      ...probe,
      ok: proxyOk,
      note: proxyOk
        ? `PROXYIP (${probe.viaTarget}) 成功穿透 Cloudflare CDN (${probe.latencyMs}ms)`
        : probe.error || 'PROXYIP 未能成功穿透 Cloudflare CDN',
    };
  }

  const [directGstatic, cfCdnCheck] = await Promise.all([
    probeHttpTarget({
      connectFn,
      targetHost: 'www.gstatic.com',
      targetPort: 80,
      path: '/generate_204',
      proxyIP,
      upstreamProxy,
      socks5Relay,
      nat64,
      landingFirst,
      dohUrls,
    }),
    probeHttpTarget({
      connectFn,
      targetHost: 'cp.cloudflare.com',
      targetPort: 80,
      path: '/generate_204',
      proxyIP,
      upstreamProxy,
      socks5Relay,
      nat64,
      landingFirst,
      dohUrls,
    }),
  ]);

  return {
    ok: directGstatic.ok,
    directGstatic,
    cfCdnCheck,
  };
}

