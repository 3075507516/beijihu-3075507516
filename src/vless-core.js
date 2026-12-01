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
const DEFAULT_FIRST_BYTE_TIMEOUT_MS = 4500;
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
 * Decode Sec-WebSocket-Protocol early data when it looks like a VLESS, Trojan, or Shadowsocks AEAD packet.
 * Prevents standard WebSocket subprotocols (e.g. "chat", "vless") from corrupting the header.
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
    if (bytes[0] === 0) return bytes;
    if (bytes.length >= 62 && bytes[56] === 0x0d && bytes[57] === 0x0a) {
      let isHex = true;
      for (let i = 0; i < 56; i++) {
        const c = bytes[i];
        const ok = (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
        if (!ok) {
          isHex = false;
          break;
        }
      }
      if (isHex) return bytes;
    }
    if (bytes.length >= 57) return bytes;
    return null;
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

const SHA224_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha224Hex(input) {
  const bytes = new TextEncoder().encode(String(input ?? ''));
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const H = new Uint32Array([
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
    0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
  ]);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }

    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA224_K[i] + W[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    H[0] = (H[0] + a) >>> 0;
    H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0;
    H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0;
    H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0;
    H[7] = (H[7] + h) >>> 0;
  }

  let hex = '';
  for (let i = 0; i < 7; i++) {
    hex += H[i].toString(16).padStart(8, '0');
  }
  return hex;
}

function constantTimeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Parse and validate VLESS protocol header from an ArrayBuffer or Uint8Array.
 */
export function processVlessHeader(input, expectedUUID) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 24) {
    return { hasError: true, needMore: true, message: 'VLESS buffer too short' };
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
    return { hasError: true, needMore: true, message: 'Incomplete VLESS header' };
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
    if (bytes.byteLength < cursor + 4) return { hasError: true, needMore: true, message: 'Malformed IPv4' };
    remoteAddress = Array.from(bytes.subarray(cursor, cursor + 4)).join('.');
    cursor += 4;
  } else if (addressType === 2) {
    if (bytes.byteLength < cursor + 1) return { hasError: true, needMore: true, message: 'Malformed domain' };
    const domainLen = view.getUint8(cursor);
    cursor += 1;
    if (bytes.byteLength < cursor + domainLen) return { hasError: true, needMore: true, message: 'Domain truncated' };
    remoteAddress = new TextDecoder().decode(bytes.subarray(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (addressType === 3) {
    if (bytes.byteLength < cursor + 16) return { hasError: true, needMore: true, message: 'Malformed IPv6' };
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
    protocol: 'vless',
    version,
    isUDP,
    remoteAddress,
    remotePort,
    payloadIndex: cursor,
  };
}

/**
 * Parse and validate Trojan protocol header from an ArrayBuffer or Uint8Array.
 * Format: [56-byte lowercase hex SHA-224][CRLF][CMD(1)][ATYP(1)][ADDR][PORT(2)][CRLF][Payload...]
 */
export function processTrojanHeader(input, expectedHashes = []) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 58) {
    return { hasError: true, needMore: true, message: 'Trojan buffer too short' };
  }

  const hashStr = new TextDecoder().decode(bytes.subarray(0, 56));
  if (!/^[0-9a-f]{56}$/i.test(hashStr)) {
    return { hasError: true, message: 'Invalid Trojan hash format' };
  }
  if (bytes[56] !== 0x0d || bytes[57] !== 0x0a) {
    return { hasError: true, message: 'Missing CRLF after Trojan hash' };
  }

  const normalizedHash = hashStr.toLowerCase();
  const candidates = Array.isArray(expectedHashes) ? expectedHashes : [expectedHashes];
  if (candidates.length && !candidates.some((h) => constantTimeStringEqual(normalizedHash, String(h || '').toLowerCase()))) {
    return { hasError: true, message: 'Invalid Trojan password hash' };
  }

  if (bytes.byteLength < 62) {
    return { hasError: true, needMore: true, message: 'Incomplete Trojan request' };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let cursor = 58;
  const command = view.getUint8(cursor++);
  if (command !== 1 && command !== 3) {
    return { hasError: true, message: `Unsupported Trojan command: ${command}` };
  }
  const isUDP = command === 3;

  const atyp = view.getUint8(cursor++);
  let remoteAddress = '';
  if (atyp === 1) {
    if (bytes.byteLength < cursor + 4) return { hasError: true, needMore: true, message: 'Trojan IPv4 truncated' };
    remoteAddress = Array.from(bytes.subarray(cursor, cursor + 4)).join('.');
    cursor += 4;
  } else if (atyp === 3) {
    if (bytes.byteLength < cursor + 1) return { hasError: true, needMore: true, message: 'Trojan domain len missing' };
    const domainLen = view.getUint8(cursor++);
    if (bytes.byteLength < cursor + domainLen) return { hasError: true, needMore: true, message: 'Trojan domain truncated' };
    remoteAddress = new TextDecoder().decode(bytes.subarray(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (atyp === 4) {
    if (bytes.byteLength < cursor + 16) return { hasError: true, needMore: true, message: 'Trojan IPv6 truncated' };
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(view.getUint16(cursor + i * 2).toString(16));
    }
    remoteAddress = parts.join(':');
    cursor += 16;
  } else {
    return { hasError: true, message: `Invalid Trojan address type: ${atyp}` };
  }

  if (bytes.byteLength < cursor + 4) {
    return { hasError: true, needMore: true, message: 'Trojan port/CRLF truncated' };
  }

  const remotePort = view.getUint16(cursor);
  cursor += 2;
  if (bytes[cursor] !== 0x0d || bytes[cursor + 1] !== 0x0a) {
    return { hasError: true, message: 'Missing trailing CRLF in Trojan header' };
  }
  cursor += 2;

  return {
    hasError: false,
    protocol: 'trojan',
    version: new Uint8Array([0]),
    isUDP,
    remoteAddress,
    remotePort,
    payloadIndex: cursor,
  };
}

/**
 * Auto-detect VLESS (first byte 0x00) vs Trojan (56 hex SHA-224 chars + CRLF) on WebSocket ingress.
 */
export function detectAndProcessProxyHeader(input, { expectedUUID = '', expectedTrojanHashes = [] } = {}) {
  const bytes = toUint8Array(input);
  if (!bytes.byteLength) {
    return { hasError: true, needMore: true, message: 'Empty proxy packet' };
  }
  if (bytes[0] === 0x00) {
    return processVlessHeader(bytes, expectedUUID);
  }
  if (expectedTrojanHashes && expectedTrojanHashes.length) {
    const first = bytes[0];
    const looksHex = (first >= 0x30 && first <= 0x39) || (first >= 0x61 && first <= 0x66) || (first >= 0x41 && first <= 0x46);
    if (looksHex) {
      return processTrojanHeader(bytes, expectedTrojanHashes);
    }
  }
  return { hasError: true, message: 'Unrecognized proxy protocol header' };
}

const MD5_S = new Uint8Array([
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]);
const MD5_K = new Uint32Array(64);
for (let i = 0; i < 64; i++) {
  MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
}

export function md5Bytes(input) {
  const bytes = toUint8Array(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLen >>> 0, true);
  view.setUint32(paddedLen - 4, Math.floor(bitLen / 0x100000000), true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const M = new Uint32Array(16);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      M[i] = view.getUint32(offset + i * 4, true);
    }
    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;
    for (let i = 0; i < 64; i++) {
      let F;
      let g;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }
      F = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      const rot = MD5_S[i];
      B = (B + ((F << rot) | (F >>> (32 - rot)))) >>> 0;
    }
    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return out;
}

export function evpBytesToKey(password, keyLen = 16) {
  const passBytes = new TextEncoder().encode(String(password ?? ''));
  const blocks = [];
  let total = 0;
  let prev = new Uint8Array(0);
  while (total < keyLen) {
    const merged = new Uint8Array(prev.length + passBytes.length);
    merged.set(prev, 0);
    merged.set(passBytes, prev.length);
    prev = md5Bytes(merged);
    blocks.push(prev);
    total += prev.length;
  }
  const out = new Uint8Array(keyLen);
  let off = 0;
  for (const b of blocks) {
    const take = Math.min(b.length, keyLen - off);
    out.set(b.subarray(0, take), off);
    off += take;
  }
  return out;
}

const SS_SUBKEY_INFO = new TextEncoder().encode('ss-subkey');

function incrementNonceLE(nonce) {
  for (let i = 0; i < nonce.length; i++) {
    nonce[i] = (nonce[i] + 1) & 0xff;
    if (nonce[i] !== 0) break;
  }
}

async function deriveShadowsocksSubkey(masterKey, salt, keyLen, usage) {
  const ikm = await crypto.subtle.importKey('raw', masterKey, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-1', salt, info: SS_SUBKEY_INFO },
    ikm,
    { name: 'AES-GCM', length: keyLen * 8 },
    false,
    [usage],
  );
}

export function parseSocks5AddressHeader(input) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 4) {
    return { hasError: true, needMore: true, message: 'SOCKS5 address header too short' };
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let cursor = 0;
  const atyp = view.getUint8(cursor++);
  let remoteAddress = '';
  if (atyp === 1) {
    if (bytes.byteLength < cursor + 4 + 2) return { hasError: true, needMore: true, message: 'SS IPv4 truncated' };
    remoteAddress = Array.from(bytes.subarray(cursor, cursor + 4)).join('.');
    cursor += 4;
  } else if (atyp === 3) {
    if (bytes.byteLength < cursor + 1) return { hasError: true, needMore: true, message: 'SS domain len missing' };
    const dlen = view.getUint8(cursor++);
    if (!dlen || bytes.byteLength < cursor + dlen + 2) {
      return { hasError: true, needMore: true, message: 'SS domain truncated' };
    }
    remoteAddress = new TextDecoder().decode(bytes.subarray(cursor, cursor + dlen));
    cursor += dlen;
  } else if (atyp === 4) {
    if (bytes.byteLength < cursor + 16 + 2) return { hasError: true, needMore: true, message: 'SS IPv6 truncated' };
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(view.getUint16(cursor + i * 2).toString(16));
    remoteAddress = parts.join(':');
    cursor += 16;
  } else {
    return { hasError: true, message: `Invalid Shadowsocks ATYP: ${atyp}` };
  }
  const remotePort = view.getUint16(cursor);
  cursor += 2;
  return { hasError: false, remoteAddress, remotePort, payloadIndex: cursor };
}

export class ShadowsocksAeadCodec {
  constructor({ keyLen = 16, masterKey, decryptKey, rxNonce, rxBuffer = new Uint8Array(0) }) {
    this.keyLen = keyLen;
    this.masterKey = masterKey;
    this.decryptKey = decryptKey;
    this.rxNonce = rxNonce;
    this.rxBuffer = rxBuffer;
    this.pendingPayloadLen = null;
    this.encryptKey = null;
    this.txNonce = new Uint8Array(12);
    this.serverSaltSent = false;
    this.txChain = Promise.resolve();
    this.rxChain = Promise.resolve();
  }

  async decryptChunk(cipherBytes) {
    const task = this.rxChain.then(async () => {
      const incoming = toUint8Array(cipherBytes);
      if (incoming.byteLength) {
        const merged = new Uint8Array(this.rxBuffer.length + incoming.length);
        merged.set(this.rxBuffer, 0);
        merged.set(incoming, this.rxBuffer.length);
        this.rxBuffer = merged;
      }

      const plains = [];
      while (true) {
        if (this.pendingPayloadLen === null) {
          if (this.rxBuffer.length < 18) break;
          const lenPlainBuf = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: this.rxNonce },
            this.decryptKey,
            this.rxBuffer.subarray(0, 18),
          );
          const lenBytes = new Uint8Array(lenPlainBuf);
          const payloadLen = ((lenBytes[0] << 8) | lenBytes[1]) & 0x3fff;
          if (payloadLen === 0 || (lenBytes[0] & 0xc0) !== 0) {
            throw new Error('Invalid Shadowsocks AEAD chunk length');
          }
          incrementNonceLE(this.rxNonce);
          this.pendingPayloadLen = payloadLen;
          this.rxBuffer = this.rxBuffer.subarray(18);
        }

        if (this.rxBuffer.length < this.pendingPayloadLen + 16) {
          break;
        }
        const payloadPlainBuf = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: this.rxNonce },
          this.decryptKey,
          this.rxBuffer.subarray(0, this.pendingPayloadLen + 16),
        );
        incrementNonceLE(this.rxNonce);
        plains.push(new Uint8Array(payloadPlainBuf));
        this.rxBuffer = this.rxBuffer.subarray(this.pendingPayloadLen + 16);
        this.pendingPayloadLen = null;
      }

      if (!plains.length) return new Uint8Array(0);
      const total = plains.reduce((s, b) => s + b.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const p of plains) {
        out.set(p, off);
        off += p.length;
      }
      return out;
    });
    this.rxChain = task.catch(() => {});
    return task;
  }

  async encryptChunk(plainBytes) {
    const task = this.txChain.then(async () => {
      const data = toUint8Array(plainBytes);
      if (!data.byteLength) return new Uint8Array(0);

      const parts = [];
      if (!this.serverSaltSent) {
        this.serverSaltSent = true;
        const salt = crypto.getRandomValues(new Uint8Array(this.keyLen));
        this.encryptKey = await deriveShadowsocksSubkey(this.masterKey, salt, this.keyLen, 'encrypt');
        parts.push(salt);
      }

      const maxSlice = 0x3fff;
      for (let off = 0; off < data.byteLength; off += maxSlice) {
        const slice = data.subarray(off, Math.min(off + maxSlice, data.byteLength));
        const lenBuf = new Uint8Array([(slice.length >> 8) & 0xff, slice.length & 0xff]);
        const encLen = new Uint8Array(
          await crypto.subtle.encrypt({ name: 'AES-GCM', iv: this.txNonce }, this.encryptKey, lenBuf),
        );
        incrementNonceLE(this.txNonce);
        const encPayload = new Uint8Array(
          await crypto.subtle.encrypt({ name: 'AES-GCM', iv: this.txNonce }, this.encryptKey, slice),
        );
        incrementNonceLE(this.txNonce);
        parts.push(encLen, encPayload);
      }

      const total = parts.reduce((s, p) => s + p.length, 0);
      const out = new Uint8Array(total);
      let cursor = 0;
      for (const p of parts) {
        out.set(p, cursor);
        cursor += p.length;
      }
      return out;
    });
    this.txChain = task.catch(() => {});
    return task;
  }
}

export function buildShadowsocksKeySpecs(passwords = []) {
  const specs = [];
  const seen = new Set();
  for (const pw of passwords) {
    const str = String(pw || '');
    if (!str || seen.has(str)) continue;
    seen.add(str);
    specs.push({ method: 'aes-128-gcm', keyLen: 16, masterKey: evpBytesToKey(str, 16) });
    specs.push({ method: 'aes-256-gcm', keyLen: 32, masterKey: evpBytesToKey(str, 32) });
  }
  return specs;
}

export async function probeShadowsocksHeader(input, ssSpecs = []) {
  const bytes = toUint8Array(input);
  if (!ssSpecs || !ssSpecs.length) {
    return { hasError: true, message: 'No Shadowsocks keys configured' };
  }
  const minKeyLen = Math.min(...ssSpecs.map((s) => s.keyLen));
  if (bytes.byteLength < minKeyLen + 18 + 7 + 16) {
    return { hasError: true, needMore: true, message: 'Shadowsocks buffer too short' };
  }

  let hasShortSpec = false;
  for (const spec of ssSpecs) {
    const { keyLen, masterKey, method } = spec;
    if (bytes.byteLength < keyLen + 18 + 7 + 16) {
      hasShortSpec = true;
    }
    if (bytes.byteLength < keyLen + 18) continue;
    const salt = bytes.subarray(0, keyLen);
    const rxNonce = new Uint8Array(12);
    let decryptKey;
    let lenBuf;
    try {
      decryptKey = await deriveShadowsocksSubkey(masterKey, salt, keyLen, 'decrypt');
      lenBuf = new Uint8Array(
        await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rxNonce }, decryptKey, bytes.subarray(keyLen, keyLen + 18)),
      );
    } catch {
      continue;
    }

    const payloadLen = ((lenBuf[0] << 8) | lenBuf[1]) & 0x3fff;
    if (payloadLen === 0 || (lenBuf[0] & 0xc0) !== 0) {
      continue;
    }
    if (bytes.byteLength < keyLen + 18 + payloadLen + 16) {
      return { hasError: true, needMore: true, message: 'Incomplete Shadowsocks first block' };
    }

    incrementNonceLE(rxNonce);
    let firstPlain;
    try {
      firstPlain = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: rxNonce },
          decryptKey,
          bytes.subarray(keyLen + 18, keyLen + 18 + payloadLen + 16),
        ),
      );
    } catch {
      continue;
    }
    incrementNonceLE(rxNonce);

    const addrParsed = parseSocks5AddressHeader(firstPlain);
    if (addrParsed.hasError) {
      return { hasError: true, message: addrParsed.message };
    }

    const ssCodec = new ShadowsocksAeadCodec({
      keyLen,
      masterKey,
      decryptKey,
      rxNonce,
      rxBuffer: bytes.subarray(keyLen + 18 + payloadLen + 16),
    });
    const extraPlain = await ssCodec.decryptChunk(new Uint8Array(0));
    const headPayload = firstPlain.subarray(addrParsed.payloadIndex);
    const initialPayload = new Uint8Array(headPayload.length + extraPlain.length);
    initialPayload.set(headPayload, 0);
    initialPayload.set(extraPlain, headPayload.length);

    return {
      hasError: false,
      protocol: 'shadowsocks',
      method,
      version: new Uint8Array([0]),
      isUDP: false,
      remoteAddress: addrParsed.remoteAddress,
      remotePort: addrParsed.remotePort,
      initialPayload,
      payloadIndex: bytes.byteLength,
      ssCodec,
    };
  }

  if (hasShortSpec) {
    return { hasError: true, needMore: true, message: 'Waiting for Shadowsocks full block' };
  }
  return { hasError: true, message: 'Unrecognized Shadowsocks header or password mismatch' };
}

export async function detectProxyProtocol(
  input,
  { expectedUUID = '', expectedTrojanHashes = [], ssSpecs = [] } = {},
) {
  const bytes = toUint8Array(input);
  if (!bytes.byteLength) {
    return { hasError: true, needMore: true, message: 'Empty proxy packet' };
  }

  if (bytes[0] === 0x00) {
    const vlessRes = processVlessHeader(bytes, expectedUUID);
    if (!vlessRes.hasError || vlessRes.needMore) return vlessRes;
    if (ssSpecs.length) {
      if (bytes.byteLength < 57) {
        return { hasError: true, needMore: true, message: 'Waiting for Shadowsocks/VLESS header' };
      }
      const ssRes = await probeShadowsocksHeader(bytes, ssSpecs);
      if (!ssRes.hasError || ssRes.needMore) return ssRes;
    }
    return vlessRes;
  }

  if (expectedTrojanHashes && expectedTrojanHashes.length) {
    const first = bytes[0];
    const looksHex = (first >= 0x30 && first <= 0x39) || (first >= 0x61 && first <= 0x66) || (first >= 0x41 && first <= 0x46);
    if (looksHex) {
      const trojanRes = processTrojanHeader(bytes, expectedTrojanHashes);
      if (!trojanRes.hasError || trojanRes.needMore) return trojanRes;
      if (ssSpecs.length) {
        if (bytes.byteLength < 57) {
          return { hasError: true, needMore: true, message: 'Waiting for Shadowsocks/Trojan header' };
        }
        const ssRes = await probeShadowsocksHeader(bytes, ssSpecs);
        if (!ssRes.hasError || ssRes.needMore) return ssRes;
      }
      return trojanRes;
    }
  }

  if (ssSpecs.length) {
    return probeShadowsocksHeader(bytes, ssSpecs);
  }

  return { hasError: true, message: 'Unrecognized proxy protocol header' };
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

function appendProxyCandidates(candidates, entry, targetPort, scope) {
  const effectivePort = entry.port || targetPort;
  const pushOne = (port) => {
    const exists = candidates.some(
      (c) => c.kind === 'proxyip' && c.host === entry.host && c.port === port && (c.scope || '') === (scope || ''),
    );
    if (!exists) {
      candidates.push({
        kind: 'proxyip',
        host: entry.host,
        port,
        ...(scope ? { scope } : {}),
      });
    }
  };
  pushOne(effectivePort);
  // If user forced :443 on ProxyIP but client probes HTTP port 80 (e.g. gstatic/cp.cloudflare generate_204),
  // also try port 80 on the same ProxyIP so plain HTTP doesn't hit a TLS listener.
  if (Number(targetPort) === 80 && Number(effectivePort) === 443) {
    pushOne(80);
  }
}

const CF_IPV4_CIDRS = [
  [0x01000000, 0xffffff00], // 1.0.0.0/24
  [0x01010100, 0xffffff00], // 1.1.1.0/24
  [0x6715f400, 0xfffffc00], // 103.21.244.0/22
  [0x6716c800, 0xfffffc00], // 103.22.200.0/22
  [0x671f0400, 0xfffffc00], // 103.31.4.0/22
  [0x68100000, 0xfff00000], // 104.16.0.0/12
  [0x6ca2c000, 0xffffc000], // 108.162.192.0/18
  [0x83004800, 0xfffffc00], // 131.0.72.0/22
  [0x8d654000, 0xffffc000], // 141.101.64.0/18
  [0xa29e0000, 0xfffe0000], // 162.158.0.0/15
  [0xac400000, 0xfff80000], // 172.64.0.0/13
  [0xadf53000, 0xfffff000], // 173.245.48.0/20
  [0xbc726000, 0xfffff000], // 188.114.96.0/20
  [0xbe5df000, 0xfffff000], // 190.93.240.0/20
  [0xc5eaf000, 0xfffffc00], // 197.234.240.0/22
  [0xc6298000, 0xffff8000], // 198.41.128.0/17
];

const CF_IPV6_PREFIXES = [
  '2400:cb00:',
  '2606:4700:',
  '2803:f800:',
  '2405:b500:',
  '2405:8100:',
  '2a06:98c0:',
  '2a06:98c1:',
  '2a06:98c2:',
  '2a06:98c3:',
  '2a06:98c4:',
  '2a06:98c5:',
  '2a06:98c6:',
  '2a06:98c7:',
  '2c0f:f248:',
];

export function isCloudflareIp(host) {
  if (!host || typeof host !== 'string') return false;
  const clean = host.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!clean) return false;
  if (clean.includes(':')) {
    return CF_IPV6_PREFIXES.some((prefix) => clean.startsWith(prefix));
  }
  const parts = clean.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map(Number);
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const ipNum = ((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0;
  return CF_IPV4_CIDRS.some(([base, mask]) => ((ipNum & mask) >>> 0) === (base >>> 0));
}

const KNOWN_CF_HOST_SUFFIXES = [
  'cloudflare.com',
  'cloudflare-dns.com',
  'cloudflareclient.com',
  'workers.dev',
  'pages.dev',
  'chatgpt.com',
  'openai.com',
  'claude.ai',
  'discord.com',
  'discord.gg',
];

export function isKnownCloudflareTargetHost(host) {
  if (!host || typeof host !== 'string') return false;
  const clean = host.trim().toLowerCase().replace(/\.$/, '');
  if (!clean || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean) || clean.includes(':')) return false;
  return KNOWN_CF_HOST_SUFFIXES.some((suffix) => clean === suffix || clean.endsWith(`.${suffix}`));
}

const dohHostCache = new Map();
const DOH_CACHE_TTL_MS = 60000;
const recentBlockedDirectHosts = new Map();
const BLOCKED_HOST_TTL_MS = 60000;
const proxyHealthCache = new Map();
const PROXY_HEALTH_TTL_MS = 60000;

function markProxyHostHealthy(host) {
  if (!host) return;
  const key = String(host).toLowerCase();
  if (proxyHealthCache.size >= 256) {
    const firstKey = proxyHealthCache.keys().next().value;
    if (firstKey) proxyHealthCache.delete(firstKey);
  }
  proxyHealthCache.set(key, { score: 2, expiresAt: Date.now() + PROXY_HEALTH_TTL_MS });
}

function markProxyHostFailed(host) {
  if (!host) return;
  const key = String(host).toLowerCase();
  if (proxyHealthCache.size >= 256) {
    const firstKey = proxyHealthCache.keys().next().value;
    if (firstKey) proxyHealthCache.delete(firstKey);
  }
  proxyHealthCache.set(key, { score: -1, expiresAt: Date.now() + PROXY_HEALTH_TTL_MS });
}

function getProxyHealthScore(host) {
  if (!host) return 0;
  const entry = proxyHealthCache.get(String(host).toLowerCase());
  if (!entry) return 0;
  if (entry.expiresAt <= Date.now()) {
    proxyHealthCache.delete(String(host).toLowerCase());
    return 0;
  }
  return entry.score;
}

function prioritizeProxyCandidates(plan) {
  const out = [...plan];
  let i = 0;
  while (i < out.length) {
    if (out[i].kind !== 'proxyip') {
      i += 1;
      continue;
    }
    const scope = out[i].scope || '';
    let j = i;
    while (j < out.length && out[j].kind === 'proxyip' && (out[j].scope || '') === scope) {
      j += 1;
    }
    if (j - i > 1) {
      const slice = out.slice(i, j).map((item, idx) => ({ item, idx, score: getProxyHealthScore(item.host) }));
      slice.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.idx - b.idx));
      for (let k = 0; k < slice.length; k++) {
        out[i + k] = slice[k].item;
      }
    }
    i = j;
  }
  return out;
}

function isRecentBlockedDirectHost(host) {
  if (!host) return false;
  const key = String(host).toLowerCase();
  const expiresAt = recentBlockedDirectHosts.get(key);
  if (!expiresAt) return false;
  if (expiresAt <= Date.now()) {
    recentBlockedDirectHosts.delete(key);
    return false;
  }
  return true;
}

function markRecentBlockedDirectHost(host) {
  if (!host) return;
  const key = String(host).toLowerCase();
  if (recentBlockedDirectHosts.size >= 256) {
    const firstKey = recentBlockedDirectHosts.keys().next().value;
    if (firstKey) recentBlockedDirectHosts.delete(firstKey);
  }
  recentBlockedDirectHosts.set(key, Date.now() + BLOCKED_HOST_TTL_MS);
}

async function resolveHostnameIps(host, dohUrls = DEFAULT_DOH_URLS, timeoutMs = 1200) {
  if (!host || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) return [];
  const key = host.toLowerCase();
  const cached = dohHostCache.get(key);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.ips;
  }
  for (const dohUrl of dohUrls) {
    try {
      const url = new URL(dohUrl);
      url.searchParams.set('name', host);
      url.searchParams.set('type', 'A');
      const res = await fetch(url.toString(), {
        headers: { accept: 'application/dns-json' },
        signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined,
      });
      if (!res.ok) continue;
      const data = await res.json();
      const ips = Array.isArray(data.Answer)
        ? data.Answer.filter((a) => a.type === 1 && typeof a.data === 'string' && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(a.data))
            .map((a) => a.data)
            .slice(0, 4)
        : [];
      if (ips.length) {
        dohHostCache.set(key, { ips, expiresAt: Date.now() + DOH_CACHE_TTL_MS });
        return ips;
      }
    } catch {
      // try next DoH
    }
  }
  return [];
}

function normalizeAvoidRegionSet(avoidRegions) {
  const list = Array.isArray(avoidRegions)
    ? avoidRegions
    : String(avoidRegions || '').split(/[\s,;]+/);
  const set = new Set();
  for (const item of list) {
    let cc = String(item || '').trim().toUpperCase();
    if (cc === 'UK') cc = 'GB';
    if (/^[A-Z]{2}$/.test(cc)) set.add(cc);
  }
  return set;
}

function inferProxyHostRegion(host) {
  const clean = String(host || '').trim().toLowerCase();
  if (!clean) return '';
  const match = clean.match(/(?:^|\.)proxyip\.([a-z]{2})\./i);
  if (!match) return '';
  const cc = match[1].toUpperCase();
  return cc === 'UK' ? 'GB' : cc;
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
  avoidRegions = [],
  landingFirst = false,
  strictRegion = false,
  preferProxyOverCfIp = false,
}) {
  const candidates = [];
  const avoidSet = normalizeAvoidRegionSet(avoidRegions);
  const filterAvoided = (list) =>
    avoidSet.size === 0
      ? list
      : list.filter((entry) => {
          const region = inferProxyHostRegion(entry.host);
          return !region || !avoidSet.has(region);
        });

  const parsedRegionUpstream = parseUpstreamProxy(regionUpstreamProxy);
  const regionProxyList = filterAvoided(parseProxyList(regionProxyIP));
  const regionNat64Prefix = normalizeNat64Prefix(regionNat64);

  const parsedUpstream = parseUpstreamProxy(upstreamProxy);
  const proxyList = filterAvoided(parseProxyList(proxyIP));
  const nat64Prefix = normalizeNat64Prefix(nat64);

  const hasRegionExit = Boolean(parsedRegionUpstream || regionProxyList.length || regionNat64Prefix);
  const preferProxyForTarget =
    preferProxyOverCfIp &&
    (isCloudflareIp(targetHost) || isKnownCloudflareTargetHost(targetHost) || isRecentBlockedDirectHost(targetHost));
  const skipDirectFirst =
    Boolean(landingFirst) ||
    Boolean(preferProxyForTarget && (proxyList.length || parsedUpstream || nat64Prefix));

  // When a regional exit is configured (e.g. US/JP/SG/HK/GB/EG), prioritize its landing IP
  // before Cloudflare direct egress so destination sites see the target country's clean IP.
  if (hasRegionExit) {
    if (parsedRegionUpstream) {
      candidates.push({ kind: 'upstream', proxy: parsedRegionUpstream, scope: 'region' });
    }
    for (const entry of regionProxyList) {
      appendProxyCandidates(candidates, entry, targetPort, 'region');
    }
    if (regionNat64Prefix) {
      candidates.push({ kind: 'nat64', prefix: regionNat64Prefix, host: targetHost, port: targetPort, scope: 'region' });
    }
    if (strictRegion) {
      return candidates;
    }
  }

  if ((socks5Relay || skipDirectFirst) && parsedUpstream) {
    candidates.push({ kind: 'upstream', proxy: parsedUpstream });
  }

  if (skipDirectFirst && !socks5Relay) {
    for (const entry of proxyList) {
      appendProxyCandidates(candidates, entry, targetPort, '');
    }
  }

  candidates.push({ kind: 'direct', host: targetHost, port: targetPort });

  if (!skipDirectFirst) {
    for (const entry of proxyList) {
      appendProxyCandidates(candidates, entry, targetPort, '');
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
 *     such as Cloudflare Workers/Pages blocking Cloudflare-to-Cloudflare IP ranges.
 */
export async function createResilientTcpBridge({
  connectFn,
  server,
  targetHost,
  targetPort,
  initialPayload,
  version,
  sendResponseHeader = true,
  encodeDownstream = null,
  proxyIP = '',
  upstreamProxy = '',
  socks5Relay = false,
  nat64 = '',
  regionProxyIP = '',
  regionUpstreamProxy = '',
  regionNat64 = '',
  landingFirst = false,
  strictRegion = false,
  avoidRegions = [],
  preferProxyOverCfIp = false,
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS,
  firstByteTimeoutMs = DEFAULT_FIRST_BYTE_TIMEOUT_MS,
  waitUntil = null,
}) {
  const dialArgs = {
    targetHost,
    targetPort,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    regionProxyIP,
    regionUpstreamProxy,
    regionNat64,
    avoidRegions,
    landingFirst,
    strictRegion,
    preferProxyOverCfIp,
  };
  let plan = buildDialPlan(dialArgs);

  // On Cloudflare Workers/Pages, proactively check whether a domain target resolves
  // to Cloudflare Anycast IPs (cached or fast 380ms DoH race) so ProxyIP runs immediately
  // without stalling 2–4 seconds on a blocked direct Cloudflare-to-Cloudflare connect.
  if (
    preferProxyOverCfIp &&
    !landingFirst &&
    plan.length > 1 &&
    plan[0]?.kind === 'direct' &&
    targetHost &&
    !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(targetHost) &&
    !targetHost.includes(':') &&
    Array.isArray(dohUrls) &&
    dohUrls.length > 0
  ) {
    const resolvedIps = await resolveHostnameIps(targetHost, dohUrls, 380);
    if (resolvedIps.some((ip) => isCloudflareIp(ip))) {
      markRecentBlockedDirectHost(targetHost);
      plan = buildDialPlan(dialArgs);
    }
  }

  plan = prioritizeProxyCandidates(plan);

  let activeSocket = null;
  let hasIncomingData = false;
  let hasOutboundWrite = false;
  let outboundWriteListener = null;
  let responseHeaderSent = !sendResponseHeader;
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

  const expandedProxyHosts = new Set();

  async function dialCandidate(candidate, stepDialTimeoutMs) {
    if (candidate.kind === 'direct' || candidate.kind === 'proxyip') {
      const socket = await openSocketWithTimeout(connectFn, candidate.host, candidate.port, stepDialTimeoutMs);
      return { socket, leftover: null };
    }
    if (candidate.kind === 'upstream') {
      if (candidate.proxy.type === 'http') {
        return dialHttpConnect(connectFn, candidate.proxy, targetHost, targetPort, stepDialTimeoutMs);
      }
      return dialSocks5(connectFn, candidate.proxy, targetHost, targetPort, stepDialTimeoutMs);
    }
    if (candidate.kind === 'nat64') {
      const v6Host = await resolveNat64Target(candidate.host, candidate.prefix, dohUrls);
      if (!v6Host) throw new Error('NAT64 DNS resolution failed');
      const socket = await openSocketWithTimeout(connectFn, v6Host, candidate.port, stepDialTimeoutMs);
      return { socket, leftover: null };
    }
    throw new Error('Unknown dial candidate');
  }

  async function sendToWs(payload) {
    if (server.readyState !== WS_READY_STATE_OPEN) return;
    if (encodeDownstream) {
      const encoded = await encodeDownstream(payload);
      if (encoded && encoded.byteLength && server.readyState === WS_READY_STATE_OPEN) {
        server.send(encoded);
      }
      return;
    }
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

  // Isolate write chains per socket so a stalled/dead socket never blocks failover writes on a fresh socket.
  const socketWriteChains = new WeakMap();

  function enqueueSocketWrite(socket, data) {
    if (!socket || !socket.writable) return Promise.resolve();
    const prevChain = socketWriteChains.get(socket) || Promise.resolve();
    const task = prevChain.then(async () => {
      if (closed || socket !== activeSocket || !socket.writable) return;
      const writer = socket.writable.getWriter();
      try {
        hasOutboundWrite = true;
        if (outboundWriteListener) {
          const notify = outboundWriteListener;
          outboundWriteListener = null;
          notify();
        }
        await withTimeout(writer.write(data), dialTimeoutMs, 'Socket write');
      } finally {
        try {
          writer.releaseLock();
        } catch {
          // ignore
        }
      }
    });
    socketWriteChains.set(socket, task.catch(() => {}));
    return task;
  }

  async function maybeExpandProxyHost(candidate) {
    if (
      candidate.kind !== 'proxyip' ||
      candidate.expanded ||
      /^\d{1,3}(?:\.\d{1,3}){3}$/.test(candidate.host) ||
      candidate.host.includes(':')
    ) {
      return;
    }
    const cacheKey = `${candidate.host.toLowerCase()}:${candidate.port}`;
    if (expandedProxyHosts.has(cacheKey)) return;
    expandedProxyHosts.add(cacheKey);
    const ips = await resolveHostnameIps(candidate.host, dohUrls, 600);
    if (!ips.length) return;
    const maxExpand = candidateIndex < plan.length ? 2 : 4;
    const extra = ips
      .filter((ip) => ip !== candidate.host && getProxyHealthScore(ip) >= 0)
      .slice(0, maxExpand)
      .map((ip) => ({
        kind: 'proxyip',
        host: ip,
        port: candidate.port,
        expanded: true,
        ...(candidate.scope ? { scope: candidate.scope } : {}),
      }));
    if (extra.length) {
      plan.splice(candidateIndex, 0, ...extra);
    }
  }

  async function connectNext() {
    while (!closed && candidateIndex < plan.length) {
      const candidate = plan[candidateIndex++];
      if (candidate.kind === 'proxyip') {
        await maybeExpandProxyHost(candidate);
      }
      const isNonCfDirect = !preferProxyOverCfIp && candidate.kind === 'direct';
      const hasMore = candidateIndex < plan.length;
      const stepDialTimeoutMs = hasMore
        ? (isNonCfDirect ? Math.min(dialTimeoutMs, 2800) : Math.min(dialTimeoutMs, 2400))
        : dialTimeoutMs;
      const stepFirstByteTimeoutMs =
        hasMore && firstByteTimeoutMs > 0
          ? (isNonCfDirect ? Math.min(firstByteTimeoutMs, 2600) : Math.min(firstByteTimeoutMs, 2200))
          : firstByteTimeoutMs;

      let dialed;
      try {
        dialed = await dialCandidate(candidate, stepDialTimeoutMs);
      } catch (err) {
        if (preferProxyOverCfIp && candidate.kind === 'direct' && hasMore) {
          markRecentBlockedDirectHost(targetHost);
        }
        if (candidate.kind === 'proxyip') {
          markProxyHostFailed(candidate.host);
        }
        console.warn(`Dial candidate failed (${candidate.kind}):`, err?.message || err);
        continue;
      }

      const { socket, leftover } = dialed;
      activeSocket = socket;
      hasOutboundWrite = false;
      outboundWriteListener = null;

      const replay = combinedReplay();
      if (replay && replay.byteLength > 0) {
        try {
          await enqueueSocketWrite(socket, replay);
        } catch (err) {
          if (preferProxyOverCfIp && candidate.kind === 'direct' && hasMore) {
            markRecentBlockedDirectHost(targetHost);
          }
          if (candidate.kind === 'proxyip') {
            markProxyHostFailed(candidate.host);
          }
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
      const pumpPromise = (async () => {
        let localGotIncoming = false;
        try {
          if (leftover && leftover.byteLength > 0) {
            hasIncomingData = true;
            localGotIncoming = true;
            replayChunks = [];
            replaySize = 0;
            if (candidate.kind === 'proxyip') {
              markProxyHostHealthy(candidate.host);
            }
            await sendToWs(leftover);
          }

          const reader = socket.readable.getReader();
          const hasNextCandidate = () => candidateIndex < plan.length;
          while (!closed) {
            let readResult;
            if (!hasIncomingData && hasNextCandidate() && stepFirstByteTimeoutMs > 0) {
              // Give slow clients sending header-only first frames time to send TLS ClientHello,
              // then immediately tighten the stall timer once outbound payload is sent.
              let fbTimer;
              let timedOut = false;
              const armTimeoutPromise = () =>
                new Promise((resolve) => {
                  const arm = (ms) => {
                    if (fbTimer) clearTimeout(fbTimer);
                    fbTimer = setTimeout(() => {
                      timedOut = true;
                      resolve({ value: null, done: true, timedOut: true });
                    }, ms);
                  };
                  if (hasOutboundWrite) {
                    arm(stepFirstByteTimeoutMs);
                  } else {
                    arm(Math.max(stepFirstByteTimeoutMs, 6000));
                    outboundWriteListener = () => arm(stepFirstByteTimeoutMs);
                  }
                });
              try {
                readResult = await Promise.race([reader.read(), armTimeoutPromise()]);
              } finally {
                outboundWriteListener = null;
                if (fbTimer) clearTimeout(fbTimer);
              }
              if (timedOut) {
                console.warn(`First-byte stall timeout (${candidate.kind} -> ${candidate.host || candidate.proxy?.host || ''}), failing over`);
                reader.cancel().catch(() => {});
                break;
              }
            } else {
              readResult = await reader.read();
            }
            const { value, done } = readResult;
            if (done) break;
            if (!value) continue;
            const bytes = toUint8Array(value);
            if (!bytes.byteLength) continue;
            hasIncomingData = true;
            localGotIncoming = true;
            replayChunks = [];
            replaySize = 0;
            if (candidate.kind === 'proxyip') {
              markProxyHostHealthy(candidate.host);
            }
            if (server.readyState !== WS_READY_STATE_OPEN) break;
            await sendToWs(bytes);
          }
        } catch (err) {
          console.warn(`Remote stream error (${candidate.kind}):`, err?.message || err);
        } finally {
          outboundWriteListener = null;
          try {
            socket.close();
          } catch {
            // ignore
          }
          if (activeSocket === socket) activeSocket = null;

          if (!localGotIncoming && candidate.kind === 'proxyip') {
            markProxyHostFailed(candidate.host);
          }

          if (!hasIncomingData && preferProxyOverCfIp && candidate.kind === 'direct' && candidateIndex < plan.length) {
            markRecentBlockedDirectHost(targetHost);
          }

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

      if (waitUntil) {
        waitUntil(pumpPromise.catch(() => {}));
      }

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
      outboundWriteListener = null;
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
 * Handle Trojan UDP packets (DNS port 53) over WebSocket via DoH.
 * Trojan UDP frame format: [ATYP][ADDR][PORT(2)][LEN(2)][CRLF(2)][Payload]
 */
export async function handleTrojanUdpDns(server, rawChunk, dohUrls = DEFAULT_DOH_URLS) {
  const bytes = toUint8Array(rawChunk);
  try {
    let index = 0;
    while (index < bytes.byteLength) {
      if (index + 2 > bytes.byteLength) break;
      const addrStart = index;
      const atyp = bytes[index++];
      if (atyp === 1) {
        index += 4;
      } else if (atyp === 3) {
        if (index >= bytes.byteLength) break;
        const dlen = bytes[index++];
        index += dlen;
      } else if (atyp === 4) {
        index += 16;
      } else {
        break;
      }
      const addrPortEnd = index + 2;
      if (addrPortEnd + 4 > bytes.byteLength) break;
      const headerSlice = bytes.subarray(addrStart, addrPortEnd);
      const view = new DataView(bytes.buffer, bytes.byteOffset + addrPortEnd, 4);
      const packetLen = view.getUint16(0);
      index = addrPortEnd + 4; // skip Length(2) + CRLF(2)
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
          // try next DoH
        }
      }
      if (!dnsAnswer) continue;
      const ansBytes = new Uint8Array(dnsAnswer);
      const out = new Uint8Array(headerSlice.length + 4 + ansBytes.length);
      out.set(headerSlice, 0);
      out[headerSlice.length] = (ansBytes.length >> 8) & 0xff;
      out[headerSlice.length + 1] = ansBytes.length & 0xff;
      out[headerSlice.length + 2] = 0x0d;
      out[headerSlice.length + 3] = 0x0a;
      out.set(ansBytes, headerSlice.length + 4);

      if (server.readyState === WS_READY_STATE_OPEN) {
        server.send(out.buffer);
      }
    }
  } catch (e) {
    console.error('handleTrojanUdpDns error:', e);
  }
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
  avoidRegions = [],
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
    avoidRegions,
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
        let timer;
        let value;
        let done;
        try {
          ({ value, done } = await Promise.race([
            reader.read(),
            new Promise((resolve) => {
              timer = setTimeout(() => resolve({ value: null, done: true }), Math.max(200, deadline - Date.now()));
            }),
          ]));
        } finally {
          if (timer) clearTimeout(timer);
        }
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
 * Generic bidirectional UDP relay over WebSocket for VLESS (command=2, port!=53),
 * used for WireGuard-over-WSS (2408/51820) and arbitrary UDP traffic on Docker/Node runtimes.
 */
export function createVlessUdpRelay({
  udpConnectFn,
  server,
  remoteAddress,
  remotePort,
  version = new Uint8Array([0]),
  headerAlreadySent = false,
}) {
  let sentHeader = Boolean(headerAlreadySent);
  let closed = false;
  let udpSocket = null;
  let writeChain = Promise.resolve();
  let rxPending = new Uint8Array(0);

  const startPromise = (async () => {
    udpSocket = udpConnectFn({ hostname: remoteAddress, port: remotePort });
    await udpSocket.opened;

    (async () => {
      try {
        const reader = udpSocket.readable.getReader();
        while (!closed) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value) continue;
          const payload = toUint8Array(value);
          if (!payload.byteLength) continue;
          const lenBuf = new Uint8Array([(payload.byteLength >> 8) & 0xff, payload.byteLength & 0xff]);
          let out;
          if (!sentHeader) {
            sentHeader = true;
            const vlessHeader = new Uint8Array([version[0] || 0, 0]);
            out = new Uint8Array(vlessHeader.length + lenBuf.length + payload.byteLength);
            out.set(vlessHeader, 0);
            out.set(lenBuf, vlessHeader.length);
            out.set(payload, vlessHeader.length + lenBuf.length);
          } else {
            out = new Uint8Array(lenBuf.length + payload.byteLength);
            out.set(lenBuf, 0);
            out.set(payload, lenBuf.length);
          }
          if (server.readyState === WS_READY_STATE_OPEN) {
            server.send(out.buffer);
          }
        }
      } catch (err) {
        if (!closed) console.warn('VLESS UDP read error:', err?.message || err);
      } finally {
        closed = true;
        if (udpSocket) {
          try {
            udpSocket.close();
          } catch {
            // ignore
          }
        }
        safeCloseWebSocket(server);
      }
    })();
  })();

  async function write(rawChunk) {
    const task = writeChain.then(async () => {
      if (closed) return;
      await startPromise;
      const incoming = toUint8Array(rawChunk);
      if (incoming.byteLength) {
        const merged = new Uint8Array(rxPending.length + incoming.length);
        merged.set(rxPending, 0);
        merged.set(incoming, rxPending.length);
        rxPending = merged;
      }

      const writer = udpSocket.writable.getWriter();
      try {
        while (rxPending.length >= 2) {
          const pktLen = (rxPending[0] << 8) | rxPending[1];
          if (rxPending.length < 2 + pktLen) break;
          const dgram = rxPending.slice(2, 2 + pktLen);
          rxPending = rxPending.subarray(2 + pktLen);
          if (dgram.byteLength > 0) {
            await writer.write(dgram);
          }
        }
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

  function close() {
    closed = true;
    if (udpSocket) {
      try {
        udpSocket.close();
      } catch {
        // ignore
      }
      udpSocket = null;
    }
  }

  return { write, close };
}

/**
 * Generic bidirectional UDP relay over WebSocket for Trojan (command=3, port!=53).
 * Frame format: [ATYP][ADDR][PORT(2)][LEN(2)][CRLF(2)][Payload]
 */
export function createTrojanUdpRelay({ udpConnectFn, server, remoteAddress, remotePort }) {
  let closed = false;
  let udpSocket = null;
  let writeChain = Promise.resolve();
  let rxPending = new Uint8Array(0);
  let lastHeaderSlice = null;

  const startPromise = (async () => {
    udpSocket = udpConnectFn({ hostname: remoteAddress, port: remotePort });
    await udpSocket.opened;

    (async () => {
      try {
        const reader = udpSocket.readable.getReader();
        while (!closed) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value || !lastHeaderSlice) continue;
          const ansBytes = toUint8Array(value);
          if (!ansBytes.byteLength) continue;
          const out = new Uint8Array(lastHeaderSlice.length + 4 + ansBytes.length);
          out.set(lastHeaderSlice, 0);
          out[lastHeaderSlice.length] = (ansBytes.length >> 8) & 0xff;
          out[lastHeaderSlice.length + 1] = ansBytes.length & 0xff;
          out[lastHeaderSlice.length + 2] = 0x0d;
          out[lastHeaderSlice.length + 3] = 0x0a;
          out.set(ansBytes, lastHeaderSlice.length + 4);
          if (server.readyState === WS_READY_STATE_OPEN) {
            server.send(out.buffer);
          }
        }
      } catch (err) {
        if (!closed) console.warn('Trojan UDP read error:', err?.message || err);
      } finally {
        closed = true;
        if (udpSocket) {
          try {
            udpSocket.close();
          } catch {
            // ignore
          }
        }
        safeCloseWebSocket(server);
      }
    })();
  })();

  async function write(rawChunk) {
    const task = writeChain.then(async () => {
      if (closed) return;
      await startPromise;
      const incoming = toUint8Array(rawChunk);
      if (incoming.byteLength) {
        const merged = new Uint8Array(rxPending.length + incoming.length);
        merged.set(rxPending, 0);
        merged.set(incoming, rxPending.length);
        rxPending = merged;
      }

      const writer = udpSocket.writable.getWriter();
      try {
        while (rxPending.length >= 8) {
          let cursor = 0;
          const atyp = rxPending[cursor++];
          if (atyp === 1) cursor += 4;
          else if (atyp === 3) {
            if (cursor >= rxPending.length) break;
            cursor += 1 + rxPending[cursor];
          } else if (atyp === 4) cursor += 16;
          else {
            rxPending = new Uint8Array(0);
            break;
          }
          const addrPortEnd = cursor + 2;
          if (addrPortEnd + 4 > rxPending.length) break;
          const pktLen = (rxPending[addrPortEnd] << 8) | rxPending[addrPortEnd + 1];
          const dataStart = addrPortEnd + 4;
          if (dataStart + pktLen > rxPending.length) break;
          lastHeaderSlice = rxPending.slice(0, addrPortEnd);
          const payload = rxPending.slice(dataStart, dataStart + pktLen);
          rxPending = rxPending.subarray(dataStart + pktLen);
          if (payload.byteLength > 0) {
            await writer.write(payload);
          }
        }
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

  function close() {
    closed = true;
    if (udpSocket) {
      try {
        udpSocket.close();
      } catch {
        // ignore
      }
      udpSocket = null;
    }
  }

  return { write, close };
}

function buildTlsClientHello(sniHost = 'cp.cloudflare.com') {
  const sniBytes = new TextEncoder().encode(sniHost);
  const sniExtPayloadLen = 2 + 1 + 2 + sniBytes.length;
  const sniExtLen = 4 + sniExtPayloadLen;

  const extraExts = Uint8Array.from([
    // ec_point_formats (0x000b)
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
    // supported_groups (0x000a): x25519, secp256r1
    0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17,
    // signature_algorithms (0x000d)
    0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x01,
  ]);
  const extsTotalLen = sniExtLen + extraExts.length;

  const cipherSuites = Uint8Array.from([
    0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xcc, 0xa8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0x00, 0x9c, // TLS_RSA_WITH_AES_128_GCM_SHA256
  ]);

  const handshakeBodyLen =
    2 + 32 + 1 + 2 + cipherSuites.length + 2 + 2 + extsTotalLen;
  const recordLen = 4 + handshakeBodyLen;
  const pkt = new Uint8Array(5 + recordLen);
  let i = 0;

  // TLS Record Header
  pkt[i++] = 0x16;
  pkt[i++] = 0x03;
  pkt[i++] = 0x01;
  pkt[i++] = (recordLen >> 8) & 0xff;
  pkt[i++] = recordLen & 0xff;

  // Handshake ClientHello
  pkt[i++] = 0x01;
  pkt[i++] = (handshakeBodyLen >> 16) & 0xff;
  pkt[i++] = (handshakeBodyLen >> 8) & 0xff;
  pkt[i++] = handshakeBodyLen & 0xff;

  // TLS 1.2 Version
  pkt[i++] = 0x03;
  pkt[i++] = 0x03;

  // 32 random bytes
  const rand = new Uint8Array(32);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(rand);
  }
  pkt.set(rand, i);
  i += 32;

  // Session ID len = 0
  pkt[i++] = 0x00;

  // Cipher Suites
  pkt[i++] = (cipherSuites.length >> 8) & 0xff;
  pkt[i++] = cipherSuites.length & 0xff;
  pkt.set(cipherSuites, i);
  i += cipherSuites.length;

  // Compression methods: 1 byte [null]
  pkt[i++] = 0x01;
  pkt[i++] = 0x00;

  // Extensions length
  pkt[i++] = (extsTotalLen >> 8) & 0xff;
  pkt[i++] = extsTotalLen & 0xff;

  // SNI extension (0x0000)
  pkt[i++] = 0x00;
  pkt[i++] = 0x00;
  pkt[i++] = (sniExtPayloadLen >> 8) & 0xff;
  pkt[i++] = sniExtPayloadLen & 0xff;
  const serverNameListLen = sniExtPayloadLen - 2;
  pkt[i++] = (serverNameListLen >> 8) & 0xff;
  pkt[i++] = serverNameListLen & 0xff;
  pkt[i++] = 0x00; // host_name
  pkt[i++] = (sniBytes.length >> 8) & 0xff;
  pkt[i++] = sniBytes.length & 0xff;
  pkt.set(sniBytes, i);
  i += sniBytes.length;

  pkt.set(extraExts, i);
  return pkt;
}

/**
 * Probe TLS 443 SNI passthrough for ProxyIPs that only serve TLS (no plaintext port 80).
 * Verifies TLS ServerHello + Cloudflare certificate CN/SAN without requiring node:tls.
 */
export async function probeTlsProxyTarget({
  connectFn,
  proxyIP,
  sniHost = 'cp.cloudflare.com',
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS,
}) {
  const list = parseProxyList(proxyIP);
  const startedAt = Date.now();
  let lastError = 'No TLS ProxyIP succeeded';

  for (const entry of list) {
    const port = entry.port || 443;
    let socket = null;
    try {
      socket = await openSocketWithTimeout(connectFn, entry.host, port, dialTimeoutMs);
      const writer = socket.writable.getWriter();
      await writer.write(buildTlsClientHello(sniHost));
      writer.releaseLock();

      const chunks = [];
      let total = 0;
      const reader = socket.readable.getReader();
      const deadline = Date.now() + dialTimeoutMs;
      while (Date.now() < deadline && total < 8192) {
        let timer;
        let value;
        let done;
        try {
          ({ value, done } = await Promise.race([
            reader.read(),
            new Promise((resolve) => {
              timer = setTimeout(() => resolve({ value: null, done: true }), Math.max(200, deadline - Date.now()));
            }),
          ]));
        } finally {
          if (timer) clearTimeout(timer);
        }
        if (done) break;
        if (value) {
          const b = toUint8Array(value);
          chunks.push(b);
          total += b.byteLength;
          if (total >= 1200) break;
        }
      }
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }

      if (total < 10) {
        lastError = `${entry.host}:${port} TLS returned ${total} bytes`;
        continue;
      }

      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }

      // Check TLS Handshake (0x16) + ServerHello (0x02)
      if (merged[0] !== 0x16 || merged[5] !== 0x02) {
        lastError = `${entry.host}:${port} did not return TLS ServerHello`;
        continue;
      }

      const ascii = new TextDecoder('latin1').decode(merged).toLowerCase();
      const isCloudflareCert = ascii.includes('cloudflare') || ascii.includes('cp.cloudflare.com');
      if (!isCloudflareCert) {
        lastError = `${entry.host}:${port} TLS certificate is not Cloudflare (${sniHost})`;
        continue;
      }

      return {
        ok: true,
        via: 'proxyip',
        viaTarget: `${entry.host}:${port}`,
        statusCode: 204,
        tlsVerified: true,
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
  preferProxyOverCfIp = false,
  allowDirect = true,
  expectedStatuses = null,
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS,
}) {
  const rawPlan = buildDialPlan({
    targetHost,
    targetPort,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    landingFirst,
    preferProxyOverCfIp,
  });
  const prioritized = prioritizeProxyCandidates(rawPlan);
  const plan = allowDirect ? prioritized : prioritized.filter((c) => c.kind !== 'direct');
  const validStatuses = Array.isArray(expectedStatuses) && expectedStatuses.length
    ? expectedStatuses
    : path.includes('generate_204')
      ? [200, 204]
      : [200, 204, 301, 302];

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
        let timer;
        let value;
        let done;
        try {
          ({ value, done } = await Promise.race([
            reader.read(),
            new Promise((resolve) => {
              timer = setTimeout(() => resolve({ value: null, done: true }), Math.max(200, deadline - Date.now()));
            }),
          ]));
        } finally {
          if (timer) clearTimeout(timer);
        }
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

      const statusCode = Number(statusMatch[1]);
      if (!validStatuses.includes(statusCode)) {
        lastError = `${candidate.kind} (${candidate.host || 'direct'}) returned HTTP ${statusCode}`;
        continue;
      }

      return {
        ok: true,
        via: candidate.kind,
        viaTarget: candidate.host || candidate.proxy?.host || candidate.prefix || 'direct',
        statusCode,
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
 *  2) Cloudflare CDN penetration to cp.cloudflare.com (HTTP :80 with TLS :443 ProxyIP fallback)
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
    const httpProbe = await probeHttpTarget({
      connectFn,
      targetHost: 'cp.cloudflare.com',
      targetPort: 80,
      path: '/generate_204',
      proxyIP: testProxyIP,
      landingFirst: true,
      allowDirect: false,
      expectedStatuses: [200, 204],
      dohUrls,
    });
    if (httpProbe.ok && httpProbe.via === 'proxyip') {
      return {
        ...httpProbe,
        ok: true,
        note: `PROXYIP (${httpProbe.viaTarget}) 成功穿透 Cloudflare CDN (${httpProbe.latencyMs}ms)`,
      };
    }

    const tlsProbe = await probeTlsProxyTarget({
      connectFn,
      proxyIP: testProxyIP,
      sniHost: 'cp.cloudflare.com',
    });
    if (tlsProbe.ok) {
      return {
        ...tlsProbe,
        ok: true,
        note: `PROXYIP (${tlsProbe.viaTarget}) 通过 TLS 443 穿透 Cloudflare CDN (${tlsProbe.latencyMs}ms)`,
      };
    }

    return {
      ...httpProbe,
      ok: false,
      error: httpProbe.error || tlsProbe.error,
      note: httpProbe.error || tlsProbe.error || 'PROXYIP 未能成功穿透 Cloudflare CDN',
    };
  }

  const [directGstatic, rawCfCdnCheck] = await Promise.all([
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
      expectedStatuses: [200, 204],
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
      preferProxyOverCfIp: Boolean(proxyIP || upstreamProxy || nat64),
      expectedStatuses: [200, 204],
      dohUrls,
      dialTimeoutMs: 2800,
    }),
  ]);

  let cfCdnCheck = rawCfCdnCheck;
  if (!cfCdnCheck.ok && proxyIP) {
    const tlsFallback = await probeTlsProxyTarget({
      connectFn,
      proxyIP,
      sniHost: 'cp.cloudflare.com',
      dialTimeoutMs: 2800,
    });
    if (tlsFallback.ok) {
      cfCdnCheck = tlsFallback;
    }
  }

  return {
    ok: directGstatic.ok,
    directGstatic,
    cfCdnCheck,
  };
}

