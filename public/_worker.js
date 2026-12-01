// src/index.js
import { connect } from "cloudflare:sockets";

// src/vless-core.js
var WS_READY_STATE_OPEN = 1;
var DEFAULT_DIAL_TIMEOUT_MS = 5e3;
var DEFAULT_FIRST_BYTE_TIMEOUT_MS = 4500;
var MAX_REPLAY_BYTES = 64 * 1024;
var DEFAULT_NAT64_PREFIX = "2602:fc59:b0:64::";
var DEFAULT_DOH_URLS = ["https://1.1.1.1/dns-query", "https://dns.google/dns-query"];
function isValidUUID(uuid) {
  const re = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return typeof uuid === "string" && re.test(uuid);
}
function safeCloseWebSocket(socket) {
  try {
    if (socket && socket.readyState === WS_READY_STATE_OPEN) {
      socket.close();
    }
  } catch {
  }
}
function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof data === "string") return new TextEncoder().encode(data);
  return new Uint8Array(0);
}
function stringifyUUID(arr, offset = 0) {
  const byteToHex = [];
  for (let i = 0; i < 256; ++i) {
    byteToHex.push((i + 256).toString(16).slice(1));
  }
  return (byteToHex[arr[offset + 0]] + byteToHex[arr[offset + 1]] + byteToHex[arr[offset + 2]] + byteToHex[arr[offset + 3]] + "-" + byteToHex[arr[offset + 4]] + byteToHex[arr[offset + 5]] + "-" + byteToHex[arr[offset + 6]] + byteToHex[arr[offset + 7]] + "-" + byteToHex[arr[offset + 8]] + byteToHex[arr[offset + 9]] + "-" + byteToHex[arr[offset + 10]] + byteToHex[arr[offset + 11]] + byteToHex[arr[offset + 12]] + byteToHex[arr[offset + 13]] + byteToHex[arr[offset + 14]] + byteToHex[arr[offset + 15]]).toLowerCase();
}
function decodeEarlyData(header) {
  if (!header || typeof header !== "string") return null;
  const candidate = header.split(",")[0].trim();
  if (candidate.length < 32) return null;
  try {
    const sanitized = candidate.replace(/-/g, "+").replace(/_/g, "/");
    const padded = sanitized.padEnd(Math.ceil(sanitized.length / 4) * 4, "=");
    const binary = atob(padded);
    if (binary.length < 24) return null;
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    if (bytes[0] === 0) return bytes;
    if (bytes.length >= 62 && bytes[56] === 13 && bytes[57] === 10) {
      let isHex = true;
      for (let i = 0; i < 56; i++) {
        const c = bytes[i];
        const ok = c >= 48 && c <= 57 || c >= 97 && c <= 102 || c >= 65 && c <= 70;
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
function parseProxyList(raw) {
  if (!raw) return [];
  const entries = Array.isArray(raw) ? raw : String(raw).split(/[\n,;]+/);
  const seen = /* @__PURE__ */ new Set();
  const out = [];
  for (const item of entries) {
    const trimmed = String(item || "").trim();
    if (!trimmed) continue;
    let host = trimmed;
    let port = null;
    if (trimmed.startsWith("[")) {
      const endBracket = trimmed.indexOf("]");
      if (endBracket === -1) continue;
      host = trimmed.slice(1, endBracket).trim();
      const rest = trimmed.slice(endBracket + 1).trim();
      if (rest.startsWith(":")) {
        const parsedPort = Number(rest.slice(1));
        if (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535) {
          port = parsedPort;
        }
      }
    } else {
      const firstColon = trimmed.indexOf(":");
      const lastColon = trimmed.lastIndexOf(":");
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
    const key = `${host.toLowerCase()}:${port ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ host, port });
  }
  return out;
}
function parseUpstreamProxy(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const hasScheme = /^[a-z0-9+.-]+:\/\//i.test(trimmed);
  const normalized = hasScheme ? trimmed : `socks5://${trimmed}`;
  try {
    const parsed = new URL(normalized);
    const scheme = parsed.protocol.replace(":", "").toLowerCase();
    const type = scheme === "http" || scheme === "https" ? "http" : "socks5";
    const host = parsed.hostname.replace(/^\[|\]$/g, "");
    const defaultPort = type === "http" ? 8080 : 1080;
    const port = parsed.port ? Number(parsed.port) : defaultPort;
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return {
      type,
      host,
      port,
      username: parsed.username ? decodeURIComponent(parsed.username) : "",
      password: parsed.password ? decodeURIComponent(parsed.password) : ""
    };
  } catch {
    return null;
  }
}
function maskUpstreamProxy(raw) {
  const parsed = parseUpstreamProxy(raw);
  if (!parsed) return "";
  const hostPart = parsed.host.includes(":") ? `[${parsed.host}]` : parsed.host;
  return `${parsed.type}://${parsed.username ? "***@" : ""}${hostPart}:${parsed.port}`;
}
function normalizeNat64Prefix(raw) {
  if (!raw) return "";
  const s = String(raw).trim();
  if (!s || s === "false" || s === "0" || s === "off") return "";
  if (s === "true" || s === "1" || s === "on") return DEFAULT_NAT64_PREFIX;
  if (s.includes(":")) return s.endsWith(":") ? s : `${s}:`;
  return "";
}
function ipv4ToNat64(ipv4, prefix = DEFAULT_NAT64_PREFIX) {
  const parts = String(ipv4).trim().split(".");
  if (parts.length !== 4) return "";
  const nums = parts.map((n) => Number(n));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return "";
  const high = (nums[0] << 8 | nums[1]).toString(16);
  const low = (nums[2] << 8 | nums[3]).toString(16);
  const base = prefix.endsWith("::") ? prefix : prefix.replace(/:+$/, "") + "::";
  return `${base}${high}:${low}`;
}
var SHA224_K = new Uint32Array([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
function sha224Hex(input) {
  const bytes = new TextEncoder().encode(String(input ?? ""));
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[bytes.length] = 128;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 4294967296), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  const H = new Uint32Array([
    3238371032,
    914150663,
    812702999,
    4144912697,
    4290775857,
    1750603025,
    1694076839,
    3204075428
  ]);
  const W = new Uint32Array(64);
  const rotr = (x, n) => x >>> n | x << 32 - n;
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ W[i - 15] >>> 3;
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ W[i - 2] >>> 10;
      W[i] = W[i - 16] + s0 + W[i - 7] + s1 >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = e & f ^ ~e & g;
      const temp1 = h + S1 + ch + SHA224_K[i] + W[i] >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = a & b ^ a & c ^ b & c;
      const temp2 = S0 + maj >>> 0;
      h = g;
      g = f;
      f = e;
      e = d + temp1 >>> 0;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2 >>> 0;
    }
    H[0] = H[0] + a >>> 0;
    H[1] = H[1] + b >>> 0;
    H[2] = H[2] + c >>> 0;
    H[3] = H[3] + d >>> 0;
    H[4] = H[4] + e >>> 0;
    H[5] = H[5] + f >>> 0;
    H[6] = H[6] + g >>> 0;
    H[7] = H[7] + h >>> 0;
  }
  let hex = "";
  for (let i = 0; i < 7; i++) {
    hex += H[i].toString(16).padStart(8, "0");
  }
  return hex;
}
function constantTimeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
function processVlessHeader(input, expectedUUID) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 24) {
    return { hasError: true, needMore: true, message: "VLESS buffer too short" };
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
    return { hasError: true, needMore: true, message: "Incomplete VLESS header" };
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
  let remoteAddress = "";
  if (addressType === 1) {
    if (bytes.byteLength < cursor + 4) return { hasError: true, needMore: true, message: "Malformed IPv4" };
    remoteAddress = Array.from(bytes.subarray(cursor, cursor + 4)).join(".");
    cursor += 4;
  } else if (addressType === 2) {
    if (bytes.byteLength < cursor + 1) return { hasError: true, needMore: true, message: "Malformed domain" };
    const domainLen = view.getUint8(cursor);
    cursor += 1;
    if (bytes.byteLength < cursor + domainLen) return { hasError: true, needMore: true, message: "Domain truncated" };
    remoteAddress = new TextDecoder().decode(bytes.subarray(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (addressType === 3) {
    if (bytes.byteLength < cursor + 16) return { hasError: true, needMore: true, message: "Malformed IPv6" };
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(view.getUint16(cursor + i * 2).toString(16));
    }
    remoteAddress = parts.join(":");
    cursor += 16;
  } else {
    return { hasError: true, message: `Invalid address type: ${addressType}` };
  }
  return {
    hasError: false,
    protocol: "vless",
    version,
    isUDP,
    remoteAddress,
    remotePort,
    payloadIndex: cursor
  };
}
function processTrojanHeader(input, expectedHashes = []) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 58) {
    return { hasError: true, needMore: true, message: "Trojan buffer too short" };
  }
  const hashStr = new TextDecoder().decode(bytes.subarray(0, 56));
  if (!/^[0-9a-f]{56}$/i.test(hashStr)) {
    return { hasError: true, message: "Invalid Trojan hash format" };
  }
  if (bytes[56] !== 13 || bytes[57] !== 10) {
    return { hasError: true, message: "Missing CRLF after Trojan hash" };
  }
  const normalizedHash = hashStr.toLowerCase();
  const candidates = Array.isArray(expectedHashes) ? expectedHashes : [expectedHashes];
  if (candidates.length && !candidates.some((h) => constantTimeStringEqual(normalizedHash, String(h || "").toLowerCase()))) {
    return { hasError: true, message: "Invalid Trojan password hash" };
  }
  if (bytes.byteLength < 62) {
    return { hasError: true, needMore: true, message: "Incomplete Trojan request" };
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let cursor = 58;
  const command = view.getUint8(cursor++);
  if (command !== 1 && command !== 3) {
    return { hasError: true, message: `Unsupported Trojan command: ${command}` };
  }
  const isUDP = command === 3;
  const atyp = view.getUint8(cursor++);
  let remoteAddress = "";
  if (atyp === 1) {
    if (bytes.byteLength < cursor + 4) return { hasError: true, needMore: true, message: "Trojan IPv4 truncated" };
    remoteAddress = Array.from(bytes.subarray(cursor, cursor + 4)).join(".");
    cursor += 4;
  } else if (atyp === 3) {
    if (bytes.byteLength < cursor + 1) return { hasError: true, needMore: true, message: "Trojan domain len missing" };
    const domainLen = view.getUint8(cursor++);
    if (bytes.byteLength < cursor + domainLen) return { hasError: true, needMore: true, message: "Trojan domain truncated" };
    remoteAddress = new TextDecoder().decode(bytes.subarray(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (atyp === 4) {
    if (bytes.byteLength < cursor + 16) return { hasError: true, needMore: true, message: "Trojan IPv6 truncated" };
    const parts = [];
    for (let i = 0; i < 8; i++) {
      parts.push(view.getUint16(cursor + i * 2).toString(16));
    }
    remoteAddress = parts.join(":");
    cursor += 16;
  } else {
    return { hasError: true, message: `Invalid Trojan address type: ${atyp}` };
  }
  if (bytes.byteLength < cursor + 4) {
    return { hasError: true, needMore: true, message: "Trojan port/CRLF truncated" };
  }
  const remotePort = view.getUint16(cursor);
  cursor += 2;
  if (bytes[cursor] !== 13 || bytes[cursor + 1] !== 10) {
    return { hasError: true, message: "Missing trailing CRLF in Trojan header" };
  }
  cursor += 2;
  return {
    hasError: false,
    protocol: "trojan",
    version: new Uint8Array([0]),
    isUDP,
    remoteAddress,
    remotePort,
    payloadIndex: cursor
  };
}
var MD5_S = new Uint8Array([
  7,
  12,
  17,
  22,
  7,
  12,
  17,
  22,
  7,
  12,
  17,
  22,
  7,
  12,
  17,
  22,
  5,
  9,
  14,
  20,
  5,
  9,
  14,
  20,
  5,
  9,
  14,
  20,
  5,
  9,
  14,
  20,
  4,
  11,
  16,
  23,
  4,
  11,
  16,
  23,
  4,
  11,
  16,
  23,
  4,
  11,
  16,
  23,
  6,
  10,
  15,
  21,
  6,
  10,
  15,
  21,
  6,
  10,
  15,
  21,
  6,
  10,
  15,
  21
]);
var MD5_K = new Uint32Array(64);
for (let i = 0; i < 64; i++) {
  MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
}
function md5Bytes(input) {
  const bytes = toUint8Array(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes, 0);
  padded[bytes.length] = 128;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, bitLen >>> 0, true);
  view.setUint32(paddedLen - 4, Math.floor(bitLen / 4294967296), true);
  let a0 = 1732584193;
  let b0 = 4023233417;
  let c0 = 2562383102;
  let d0 = 271733878;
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
        F = B & C | ~B & D;
        g = i;
      } else if (i < 32) {
        F = D & B | ~D & C;
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = 7 * i % 16;
      }
      F = F + A + MD5_K[i] + M[g] >>> 0;
      A = D;
      D = C;
      C = B;
      const rot = MD5_S[i];
      B = B + (F << rot | F >>> 32 - rot) >>> 0;
    }
    a0 = a0 + A >>> 0;
    b0 = b0 + B >>> 0;
    c0 = c0 + C >>> 0;
    d0 = d0 + D >>> 0;
  }
  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return out;
}
function evpBytesToKey(password, keyLen = 16) {
  const passBytes = new TextEncoder().encode(String(password ?? ""));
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
var SS_SUBKEY_INFO = new TextEncoder().encode("ss-subkey");
function incrementNonceLE(nonce) {
  for (let i = 0; i < nonce.length; i++) {
    nonce[i] = nonce[i] + 1 & 255;
    if (nonce[i] !== 0) break;
  }
}
async function deriveShadowsocksSubkey(masterKey, salt, keyLen, usage) {
  const ikm = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-1", salt, info: SS_SUBKEY_INFO },
    ikm,
    { name: "AES-GCM", length: keyLen * 8 },
    false,
    [usage]
  );
}
function parseSocks5AddressHeader(input) {
  const bytes = toUint8Array(input);
  if (bytes.byteLength < 4) {
    return { hasError: true, needMore: true, message: "SOCKS5 address header too short" };
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let cursor = 0;
  const atyp = view.getUint8(cursor++);
  let remoteAddress = "";
  if (atyp === 1) {
    if (bytes.byteLength < cursor + 4 + 2) return { hasError: true, needMore: true, message: "SS IPv4 truncated" };
    remoteAddress = Array.from(bytes.subarray(cursor, cursor + 4)).join(".");
    cursor += 4;
  } else if (atyp === 3) {
    if (bytes.byteLength < cursor + 1) return { hasError: true, needMore: true, message: "SS domain len missing" };
    const dlen = view.getUint8(cursor++);
    if (!dlen || bytes.byteLength < cursor + dlen + 2) {
      return { hasError: true, needMore: true, message: "SS domain truncated" };
    }
    remoteAddress = new TextDecoder().decode(bytes.subarray(cursor, cursor + dlen));
    cursor += dlen;
  } else if (atyp === 4) {
    if (bytes.byteLength < cursor + 16 + 2) return { hasError: true, needMore: true, message: "SS IPv6 truncated" };
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(view.getUint16(cursor + i * 2).toString(16));
    remoteAddress = parts.join(":");
    cursor += 16;
  } else {
    return { hasError: true, message: `Invalid Shadowsocks ATYP: ${atyp}` };
  }
  const remotePort = view.getUint16(cursor);
  cursor += 2;
  return { hasError: false, remoteAddress, remotePort, payloadIndex: cursor };
}
var ShadowsocksAeadCodec = class {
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
            { name: "AES-GCM", iv: this.rxNonce },
            this.decryptKey,
            this.rxBuffer.subarray(0, 18)
          );
          const lenBytes = new Uint8Array(lenPlainBuf);
          const payloadLen = (lenBytes[0] << 8 | lenBytes[1]) & 16383;
          if (payloadLen === 0 || (lenBytes[0] & 192) !== 0) {
            throw new Error("Invalid Shadowsocks AEAD chunk length");
          }
          incrementNonceLE(this.rxNonce);
          this.pendingPayloadLen = payloadLen;
          this.rxBuffer = this.rxBuffer.subarray(18);
        }
        if (this.rxBuffer.length < this.pendingPayloadLen + 16) {
          break;
        }
        const payloadPlainBuf = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: this.rxNonce },
          this.decryptKey,
          this.rxBuffer.subarray(0, this.pendingPayloadLen + 16)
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
    this.rxChain = task.catch(() => {
    });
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
        this.encryptKey = await deriveShadowsocksSubkey(this.masterKey, salt, this.keyLen, "encrypt");
        parts.push(salt);
      }
      const maxSlice = 16383;
      for (let off = 0; off < data.byteLength; off += maxSlice) {
        const slice = data.subarray(off, Math.min(off + maxSlice, data.byteLength));
        const lenBuf = new Uint8Array([slice.length >> 8 & 255, slice.length & 255]);
        const encLen = new Uint8Array(
          await crypto.subtle.encrypt({ name: "AES-GCM", iv: this.txNonce }, this.encryptKey, lenBuf)
        );
        incrementNonceLE(this.txNonce);
        const encPayload = new Uint8Array(
          await crypto.subtle.encrypt({ name: "AES-GCM", iv: this.txNonce }, this.encryptKey, slice)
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
    this.txChain = task.catch(() => {
    });
    return task;
  }
};
function buildShadowsocksKeySpecs(passwords = []) {
  const specs = [];
  const seen = /* @__PURE__ */ new Set();
  for (const pw of passwords) {
    const str = String(pw || "");
    if (!str || seen.has(str)) continue;
    seen.add(str);
    specs.push({ method: "aes-128-gcm", keyLen: 16, masterKey: evpBytesToKey(str, 16) });
    specs.push({ method: "aes-256-gcm", keyLen: 32, masterKey: evpBytesToKey(str, 32) });
  }
  return specs;
}
async function probeShadowsocksHeader(input, ssSpecs = []) {
  const bytes = toUint8Array(input);
  if (!ssSpecs || !ssSpecs.length) {
    return { hasError: true, message: "No Shadowsocks keys configured" };
  }
  const minKeyLen = Math.min(...ssSpecs.map((s) => s.keyLen));
  if (bytes.byteLength < minKeyLen + 18 + 7 + 16) {
    return { hasError: true, needMore: true, message: "Shadowsocks buffer too short" };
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
      decryptKey = await deriveShadowsocksSubkey(masterKey, salt, keyLen, "decrypt");
      lenBuf = new Uint8Array(
        await crypto.subtle.decrypt({ name: "AES-GCM", iv: rxNonce }, decryptKey, bytes.subarray(keyLen, keyLen + 18))
      );
    } catch {
      continue;
    }
    const payloadLen = (lenBuf[0] << 8 | lenBuf[1]) & 16383;
    if (payloadLen === 0 || (lenBuf[0] & 192) !== 0) {
      continue;
    }
    if (bytes.byteLength < keyLen + 18 + payloadLen + 16) {
      return { hasError: true, needMore: true, message: "Incomplete Shadowsocks first block" };
    }
    incrementNonceLE(rxNonce);
    let firstPlain;
    try {
      firstPlain = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: rxNonce },
          decryptKey,
          bytes.subarray(keyLen + 18, keyLen + 18 + payloadLen + 16)
        )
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
      rxBuffer: bytes.subarray(keyLen + 18 + payloadLen + 16)
    });
    const extraPlain = await ssCodec.decryptChunk(new Uint8Array(0));
    const headPayload = firstPlain.subarray(addrParsed.payloadIndex);
    const initialPayload = new Uint8Array(headPayload.length + extraPlain.length);
    initialPayload.set(headPayload, 0);
    initialPayload.set(extraPlain, headPayload.length);
    return {
      hasError: false,
      protocol: "shadowsocks",
      method,
      version: new Uint8Array([0]),
      isUDP: false,
      remoteAddress: addrParsed.remoteAddress,
      remotePort: addrParsed.remotePort,
      initialPayload,
      payloadIndex: bytes.byteLength,
      ssCodec
    };
  }
  if (hasShortSpec) {
    return { hasError: true, needMore: true, message: "Waiting for Shadowsocks full block" };
  }
  return { hasError: true, message: "Unrecognized Shadowsocks header or password mismatch" };
}
async function detectProxyProtocol(input, { expectedUUID = "", expectedTrojanHashes = [], ssSpecs = [] } = {}) {
  const bytes = toUint8Array(input);
  if (!bytes.byteLength) {
    return { hasError: true, needMore: true, message: "Empty proxy packet" };
  }
  if (bytes[0] === 0) {
    const vlessRes = processVlessHeader(bytes, expectedUUID);
    if (!vlessRes.hasError || vlessRes.needMore) return vlessRes;
    if (ssSpecs.length) {
      if (bytes.byteLength < 57) {
        return { hasError: true, needMore: true, message: "Waiting for Shadowsocks/VLESS header" };
      }
      const ssRes = await probeShadowsocksHeader(bytes, ssSpecs);
      if (!ssRes.hasError || ssRes.needMore) return ssRes;
    }
    return vlessRes;
  }
  if (expectedTrojanHashes && expectedTrojanHashes.length) {
    const first = bytes[0];
    const looksHex = first >= 48 && first <= 57 || first >= 97 && first <= 102 || first >= 65 && first <= 70;
    if (looksHex) {
      const trojanRes = processTrojanHeader(bytes, expectedTrojanHashes);
      if (!trojanRes.hasError || trojanRes.needMore) return trojanRes;
      if (ssSpecs.length) {
        if (bytes.byteLength < 57) {
          return { hasError: true, needMore: true, message: "Waiting for Shadowsocks/Trojan header" };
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
  return { hasError: true, message: "Unrecognized proxy protocol header" };
}
async function openSocketWithTimeout(connectFn, hostname, port, timeoutMs = DEFAULT_DIAL_TIMEOUT_MS) {
  const socket = connectFn({ hostname, port });
  let timer;
  try {
    await Promise.race([
      socket.opened,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`Dial timeout to ${hostname}:${port}`)), timeoutMs);
      })
    ]);
    return socket;
  } catch (err) {
    try {
      socket.close();
    } catch {
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
}
function encodeIPv6Bytes(addr) {
  const clean = addr.replace(/^\[|\]$/g, "");
  const [left, right] = clean.split("::");
  const leftParts = left ? left.split(":").filter(Boolean) : [];
  const rightParts = right !== void 0 ? right.split(":").filter(Boolean) : [];
  const missing = 8 - (leftParts.length + rightParts.length);
  if (missing < 0) return null;
  const full = [...leftParts, ...Array(Math.max(0, missing)).fill("0"), ...rightParts];
  if (full.length !== 8) return null;
  const out = new Uint8Array(16);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    view.setUint16(i * 2, parseInt(full[i], 16) || 0);
  }
  return out;
}
var BufferedSocketReader = class {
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
      if (!ok) throw new Error("Unexpected EOF during proxy handshake");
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
        throw new Error("HTTP proxy response header too large");
      }
      const ok = await this.fill();
      if (!ok) throw new Error("Unexpected EOF during HTTP proxy handshake");
    }
  }
  release() {
    const leftover = this.buf;
    this.buf = new Uint8Array(0);
    this.reader.releaseLock();
    return leftover;
  }
};
async function withTimeout(promise, ms, label) {
  let timer;
  try {
    return await Promise.race([
      promise,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
function encodeBase64Utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}
async function dialSocks5(connectFn, proxy, targetHost, targetPort, timeoutMs) {
  const socket = await openSocketWithTimeout(connectFn, proxy.host, proxy.port, timeoutMs);
  const writer = socket.writable.getWriter();
  const buffered = new BufferedSocketReader(socket.readable);
  try {
    const hasAuth = Boolean(proxy.username || proxy.password);
    const greeting = hasAuth ? new Uint8Array([5, 2, 0, 2]) : new Uint8Array([5, 1, 0]);
    await withTimeout(writer.write(greeting), timeoutMs, "SOCKS5 greeting write");
    const methodReply = await withTimeout(buffered.readExact(2), timeoutMs, "SOCKS5 method reply");
    if (methodReply[0] !== 5) throw new Error("Invalid SOCKS5 version");
    if (methodReply[1] === 255) throw new Error("SOCKS5 no acceptable auth method");
    if (methodReply[1] === 2) {
      const userBytes = new TextEncoder().encode(proxy.username || "");
      const passBytes = new TextEncoder().encode(proxy.password || "");
      if (userBytes.length > 255 || passBytes.length > 255) {
        throw new Error("SOCKS5 username/password exceeds 255 bytes");
      }
      const authReq = new Uint8Array(3 + userBytes.length + passBytes.length);
      authReq[0] = 1;
      authReq[1] = userBytes.length;
      authReq.set(userBytes, 2);
      authReq[2 + userBytes.length] = passBytes.length;
      authReq.set(passBytes, 3 + userBytes.length);
      await withTimeout(writer.write(authReq), timeoutMs, "SOCKS5 auth write");
      const authReply = await withTimeout(buffered.readExact(2), timeoutMs, "SOCKS5 auth reply");
      if (authReply[1] !== 0) throw new Error("SOCKS5 authentication failed");
    }
    let atyp;
    let addrBytes;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(targetHost)) {
      atyp = 1;
      addrBytes = Uint8Array.from(targetHost.split(".").map(Number));
    } else if (targetHost.includes(":")) {
      const v6 = encodeIPv6Bytes(targetHost);
      if (!v6) throw new Error("Invalid IPv6 target for SOCKS5");
      atyp = 4;
      addrBytes = v6;
    } else {
      atyp = 3;
      const domainBytes = new TextEncoder().encode(targetHost);
      if (domainBytes.length > 255) throw new Error("SOCKS5 domain target exceeds 255 bytes");
      addrBytes = new Uint8Array(1 + domainBytes.length);
      addrBytes[0] = domainBytes.length;
      addrBytes.set(domainBytes, 1);
    }
    const req = new Uint8Array(4 + addrBytes.length + 2);
    req[0] = 5;
    req[1] = 1;
    req[2] = 0;
    req[3] = atyp;
    req.set(addrBytes, 4);
    req[4 + addrBytes.length] = targetPort >> 8 & 255;
    req[5 + addrBytes.length] = targetPort & 255;
    await withTimeout(writer.write(req), timeoutMs, "SOCKS5 connect write");
    const head = await withTimeout(buffered.readExact(4), timeoutMs, "SOCKS5 connect reply");
    if (head[0] !== 5 || head[1] !== 0) {
      throw new Error(`SOCKS5 connect failed (code ${head[1]})`);
    }
    if (head[3] === 1) {
      await withTimeout(buffered.readExact(6), timeoutMs, "SOCKS5 bind IPv4");
    } else if (head[3] === 3) {
      const lenBuf = await withTimeout(buffered.readExact(1), timeoutMs, "SOCKS5 bind domain len");
      await withTimeout(buffered.readExact(lenBuf[0] + 2), timeoutMs, "SOCKS5 bind domain");
    } else if (head[3] === 4) {
      await withTimeout(buffered.readExact(18), timeoutMs, "SOCKS5 bind IPv6");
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
    }
    try {
      buffered.release();
    } catch {
    }
    try {
      socket.close();
    } catch {
    }
    throw err;
  }
}
async function dialHttpConnect(connectFn, proxy, targetHost, targetPort, timeoutMs) {
  const socket = await openSocketWithTimeout(connectFn, proxy.host, proxy.port, timeoutMs);
  const writer = socket.writable.getWriter();
  const buffered = new BufferedSocketReader(socket.readable);
  try {
    const hostHeader = targetHost.includes(":") ? `[${targetHost}]` : targetHost;
    const lines = [
      `CONNECT ${hostHeader}:${targetPort} HTTP/1.1`,
      `Host: ${hostHeader}:${targetPort}`,
      "Proxy-Connection: Keep-Alive"
    ];
    if (proxy.username || proxy.password) {
      const creds = encodeBase64Utf8(`${proxy.username}:${proxy.password}`);
      lines.push(`Proxy-Authorization: Basic ${creds}`);
    }
    lines.push("", "");
    await withTimeout(writer.write(new TextEncoder().encode(lines.join("\r\n"))), timeoutMs, "HTTP CONNECT write");
    const headerBytes = await withTimeout(
      buffered.readUntil(new Uint8Array([13, 10, 13, 10])),
      timeoutMs,
      "HTTP CONNECT reply"
    );
    const statusLine = new TextDecoder().decode(headerBytes).split("\r\n")[0] || "";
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
    }
    try {
      buffered.release();
    } catch {
    }
    try {
      socket.close();
    } catch {
    }
    throw err;
  }
}
async function resolveNat64Target(targetHost, prefix, dohUrls = DEFAULT_DOH_URLS) {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(targetHost)) {
    return ipv4ToNat64(targetHost, prefix);
  }
  if (targetHost.includes(":")) return "";
  for (const dohUrl of dohUrls) {
    try {
      const url = new URL(dohUrl);
      url.searchParams.set("name", targetHost);
      url.searchParams.set("type", "A");
      const res = await fetch(url.toString(), {
        headers: { accept: "application/dns-json" },
        signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(4e3) : void 0
      });
      if (!res.ok) continue;
      const data = await res.json();
      const answer = Array.isArray(data.Answer) ? data.Answer.find((a) => a.type === 1 && a.data) : null;
      if (answer) {
        const mapped = ipv4ToNat64(answer.data, prefix);
        if (mapped) return mapped;
      }
    } catch {
    }
  }
  return "";
}
function appendProxyCandidates(candidates, entry, targetPort, scope) {
  const effectivePort = entry.port || targetPort;
  const pushOne = (port) => {
    const exists = candidates.some(
      (c) => c.kind === "proxyip" && c.host === entry.host && c.port === port && (c.scope || "") === (scope || "")
    );
    if (!exists) {
      candidates.push({
        kind: "proxyip",
        host: entry.host,
        port,
        ...scope ? { scope } : {}
      });
    }
  };
  pushOne(effectivePort);
  if (Number(targetPort) === 80 && Number(effectivePort) === 443) {
    pushOne(80);
  }
}
var CF_IPV4_CIDRS = [
  [16777216, 4294967040],
  // 1.0.0.0/24
  [16843008, 4294967040],
  // 1.1.1.0/24
  [1729491968, 4294966272],
  // 103.21.244.0/22
  [1729546240, 4294966272],
  // 103.22.200.0/22
  [1730085888, 4294966272],
  // 103.31.4.0/22
  [1745879040, 4293918720],
  // 104.16.0.0/12
  [1822605312, 4294950912],
  // 108.162.192.0/18
  [2197833728, 4294966272],
  // 131.0.72.0/22
  [2372222976, 4294950912],
  // 141.101.64.0/18
  [2728263680, 4294836224],
  // 162.158.0.0/15
  [2889875456, 4294443008],
  // 172.64.0.0/13
  [2918526976, 4294963200],
  // 173.245.48.0/20
  [3161612288, 4294963200],
  // 188.114.96.0/20
  [3193827328, 4294963200],
  // 190.93.240.0/20
  [3320508416, 4294966272],
  // 197.234.240.0/22
  [3324608512, 4294934528]
  // 198.41.128.0/17
];
var CF_IPV6_PREFIXES = [
  "2400:cb00:",
  "2606:4700:",
  "2803:f800:",
  "2405:b500:",
  "2405:8100:",
  "2a06:98c0:",
  "2a06:98c1:",
  "2a06:98c2:",
  "2a06:98c3:",
  "2a06:98c4:",
  "2a06:98c5:",
  "2a06:98c6:",
  "2a06:98c7:",
  "2c0f:f248:"
];
function isCloudflareIp(host) {
  if (!host || typeof host !== "string") return false;
  const clean = host.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!clean) return false;
  if (clean.includes(":")) {
    return CF_IPV6_PREFIXES.some((prefix) => clean.startsWith(prefix));
  }
  const parts = clean.split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map(Number);
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const ipNum = (nums[0] << 24 | nums[1] << 16 | nums[2] << 8 | nums[3]) >>> 0;
  return CF_IPV4_CIDRS.some(([base, mask]) => (ipNum & mask) >>> 0 === base >>> 0);
}
var KNOWN_CF_HOST_SUFFIXES = [
  "cloudflare.com",
  "cloudflare-dns.com",
  "cloudflareclient.com",
  "workers.dev",
  "pages.dev",
  "chatgpt.com",
  "openai.com",
  "claude.ai",
  "discord.com",
  "discord.gg"
];
function isKnownCloudflareTargetHost(host) {
  if (!host || typeof host !== "string") return false;
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  if (!clean || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean) || clean.includes(":")) return false;
  return KNOWN_CF_HOST_SUFFIXES.some((suffix) => clean === suffix || clean.endsWith(`.${suffix}`));
}
var dohHostCache = /* @__PURE__ */ new Map();
var DOH_CACHE_TTL_MS = 6e4;
var recentBlockedDirectHosts = /* @__PURE__ */ new Map();
var BLOCKED_HOST_TTL_MS = 6e4;
var proxyHealthCache = /* @__PURE__ */ new Map();
var PROXY_HEALTH_TTL_MS = 6e4;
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
    if (out[i].kind !== "proxyip") {
      i += 1;
      continue;
    }
    const scope = out[i].scope || "";
    let j = i;
    while (j < out.length && out[j].kind === "proxyip" && (out[j].scope || "") === scope) {
      j += 1;
    }
    if (j - i > 1) {
      const slice = out.slice(i, j).map((item, idx) => ({ item, idx, score: getProxyHealthScore(item.host) }));
      slice.sort((a, b) => b.score !== a.score ? b.score - a.score : a.idx - b.idx);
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
  if (!host || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":")) return [];
  const key = host.toLowerCase();
  const cached = dohHostCache.get(key);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.ips;
  }
  for (const dohUrl of dohUrls) {
    try {
      const url = new URL(dohUrl);
      url.searchParams.set("name", host);
      url.searchParams.set("type", "A");
      const res = await fetch(url.toString(), {
        headers: { accept: "application/dns-json" },
        signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : void 0
      });
      if (!res.ok) continue;
      const data = await res.json();
      const ips = Array.isArray(data.Answer) ? data.Answer.filter((a) => a.type === 1 && typeof a.data === "string" && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(a.data)).map((a) => a.data).slice(0, 4) : [];
      if (ips.length) {
        dohHostCache.set(key, { ips, expiresAt: Date.now() + DOH_CACHE_TTL_MS });
        return ips;
      }
    } catch {
    }
  }
  return [];
}
function normalizeAvoidRegionSet(avoidRegions) {
  const list = Array.isArray(avoidRegions) ? avoidRegions : String(avoidRegions || "").split(/[\s,;]+/);
  const set = /* @__PURE__ */ new Set();
  for (const item of list) {
    let cc = String(item || "").trim().toUpperCase();
    if (cc === "UK") cc = "GB";
    if (/^[A-Z]{2}$/.test(cc)) set.add(cc);
  }
  return set;
}
function inferProxyHostRegion(host) {
  const clean = String(host || "").trim().toLowerCase();
  if (!clean) return "";
  const match = clean.match(/(?:^|\.)proxyip\.([a-z]{2})\./i);
  if (!match) return "";
  const cc = match[1].toUpperCase();
  return cc === "UK" ? "GB" : cc;
}
function buildDialPlan({
  targetHost,
  targetPort,
  proxyIP = "",
  upstreamProxy = "",
  socks5Relay = false,
  nat64 = "",
  regionProxyIP = "",
  regionUpstreamProxy = "",
  regionNat64 = "",
  avoidRegions = [],
  landingFirst = false,
  strictRegion = false,
  preferProxyOverCfIp = false
}) {
  const candidates = [];
  const avoidSet = normalizeAvoidRegionSet(avoidRegions);
  const filterAvoided = (list) => avoidSet.size === 0 ? list : list.filter((entry) => {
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
  const preferProxyForTarget = preferProxyOverCfIp && (isCloudflareIp(targetHost) || isKnownCloudflareTargetHost(targetHost) || isRecentBlockedDirectHost(targetHost));
  const skipDirectFirst = Boolean(landingFirst) || Boolean(preferProxyForTarget && (proxyList.length || parsedUpstream || nat64Prefix));
  if (hasRegionExit) {
    if (parsedRegionUpstream) {
      candidates.push({ kind: "upstream", proxy: parsedRegionUpstream, scope: "region" });
    }
    for (const entry of regionProxyList) {
      appendProxyCandidates(candidates, entry, targetPort, "region");
    }
    if (regionNat64Prefix) {
      candidates.push({ kind: "nat64", prefix: regionNat64Prefix, host: targetHost, port: targetPort, scope: "region" });
    }
    if (strictRegion) {
      return candidates;
    }
  }
  if ((socks5Relay || skipDirectFirst) && parsedUpstream) {
    candidates.push({ kind: "upstream", proxy: parsedUpstream });
  }
  if (skipDirectFirst && !socks5Relay) {
    for (const entry of proxyList) {
      appendProxyCandidates(candidates, entry, targetPort, "");
    }
  }
  candidates.push({ kind: "direct", host: targetHost, port: targetPort });
  if (!skipDirectFirst) {
    for (const entry of proxyList) {
      appendProxyCandidates(candidates, entry, targetPort, "");
    }
    if (!socks5Relay && parsedUpstream) {
      candidates.push({ kind: "upstream", proxy: parsedUpstream });
    }
  }
  if (nat64Prefix) {
    candidates.push({ kind: "nat64", prefix: nat64Prefix, host: targetHost, port: targetPort });
  }
  return candidates;
}
async function createResilientTcpBridge({
  connectFn,
  server,
  targetHost,
  targetPort,
  initialPayload,
  version,
  sendResponseHeader = true,
  encodeDownstream = null,
  proxyIP = "",
  upstreamProxy = "",
  socks5Relay = false,
  nat64 = "",
  regionProxyIP = "",
  regionUpstreamProxy = "",
  regionNat64 = "",
  landingFirst = false,
  strictRegion = false,
  avoidRegions = [],
  preferProxyOverCfIp = false,
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS,
  firstByteTimeoutMs = DEFAULT_FIRST_BYTE_TIMEOUT_MS,
  waitUntil = null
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
    preferProxyOverCfIp
  };
  let plan = buildDialPlan(dialArgs);
  if (preferProxyOverCfIp && !landingFirst && plan.length > 1 && plan[0]?.kind === "direct" && targetHost && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(targetHost) && !targetHost.includes(":") && Array.isArray(dohUrls) && dohUrls.length > 0) {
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
  const expandedProxyHosts = /* @__PURE__ */ new Set();
  async function dialCandidate(candidate, stepDialTimeoutMs) {
    if (candidate.kind === "direct" || candidate.kind === "proxyip") {
      const socket = await openSocketWithTimeout(connectFn, candidate.host, candidate.port, stepDialTimeoutMs);
      return { socket, leftover: null };
    }
    if (candidate.kind === "upstream") {
      if (candidate.proxy.type === "http") {
        return dialHttpConnect(connectFn, candidate.proxy, targetHost, targetPort, stepDialTimeoutMs);
      }
      return dialSocks5(connectFn, candidate.proxy, targetHost, targetPort, stepDialTimeoutMs);
    }
    if (candidate.kind === "nat64") {
      const v6Host = await resolveNat64Target(candidate.host, candidate.prefix, dohUrls);
      if (!v6Host) throw new Error("NAT64 DNS resolution failed");
      const socket = await openSocketWithTimeout(connectFn, v6Host, candidate.port, stepDialTimeoutMs);
      return { socket, leftover: null };
    }
    throw new Error("Unknown dial candidate");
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
  const socketWriteChains = /* @__PURE__ */ new WeakMap();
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
        await withTimeout(writer.write(data), dialTimeoutMs, "Socket write");
      } finally {
        try {
          writer.releaseLock();
        } catch {
        }
      }
    });
    socketWriteChains.set(socket, task.catch(() => {
    }));
    return task;
  }
  async function maybeExpandProxyHost(candidate) {
    if (candidate.kind !== "proxyip" || candidate.expanded || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(candidate.host) || candidate.host.includes(":")) {
      return;
    }
    const cacheKey = `${candidate.host.toLowerCase()}:${candidate.port}`;
    if (expandedProxyHosts.has(cacheKey)) return;
    expandedProxyHosts.add(cacheKey);
    const ips = await resolveHostnameIps(candidate.host, dohUrls, 600);
    if (!ips.length) return;
    const maxExpand = candidateIndex < plan.length ? 2 : 4;
    const extra = ips.filter((ip) => ip !== candidate.host && getProxyHealthScore(ip) >= 0).slice(0, maxExpand).map((ip) => ({
      kind: "proxyip",
      host: ip,
      port: candidate.port,
      expanded: true,
      ...candidate.scope ? { scope: candidate.scope } : {}
    }));
    if (extra.length) {
      plan.splice(candidateIndex, 0, ...extra);
    }
  }
  async function connectNext() {
    while (!closed && candidateIndex < plan.length) {
      const candidate = plan[candidateIndex++];
      if (candidate.kind === "proxyip") {
        await maybeExpandProxyHost(candidate);
      }
      const isNonCfDirect = !preferProxyOverCfIp && candidate.kind === "direct";
      const hasMore = candidateIndex < plan.length;
      const stepDialTimeoutMs = hasMore ? isNonCfDirect ? Math.min(dialTimeoutMs, 2800) : Math.min(dialTimeoutMs, 2400) : dialTimeoutMs;
      const stepFirstByteTimeoutMs = hasMore && firstByteTimeoutMs > 0 ? isNonCfDirect ? Math.min(firstByteTimeoutMs, 2600) : Math.min(firstByteTimeoutMs, 2200) : firstByteTimeoutMs;
      let dialed;
      try {
        dialed = await dialCandidate(candidate, stepDialTimeoutMs);
      } catch (err) {
        if (preferProxyOverCfIp && candidate.kind === "direct" && hasMore) {
          markRecentBlockedDirectHost(targetHost);
        }
        if (candidate.kind === "proxyip") {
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
          if (preferProxyOverCfIp && candidate.kind === "direct" && hasMore) {
            markRecentBlockedDirectHost(targetHost);
          }
          if (candidate.kind === "proxyip") {
            markProxyHostFailed(candidate.host);
          }
          console.warn(`Write replay failed (${candidate.kind}):`, err?.message || err);
          try {
            socket.close();
          } catch {
          }
          if (activeSocket === socket) activeSocket = null;
          continue;
        }
      }
      const pumpPromise = (async () => {
        let localGotIncoming = false;
        try {
          if (leftover && leftover.byteLength > 0) {
            hasIncomingData = true;
            localGotIncoming = true;
            replayChunks = [];
            replaySize = 0;
            if (candidate.kind === "proxyip") {
              markProxyHostHealthy(candidate.host);
            }
            await sendToWs(leftover);
          }
          const reader = socket.readable.getReader();
          const hasNextCandidate = () => candidateIndex < plan.length;
          while (!closed) {
            let readResult;
            if (!hasIncomingData && hasNextCandidate() && stepFirstByteTimeoutMs > 0) {
              let fbTimer;
              let timedOut = false;
              const armTimeoutPromise = () => new Promise((resolve) => {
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
                  arm(Math.max(stepFirstByteTimeoutMs, 6e3));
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
                console.warn(`First-byte stall timeout (${candidate.kind} -> ${candidate.host || candidate.proxy?.host || ""}), failing over`);
                reader.cancel().catch(() => {
                });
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
            if (candidate.kind === "proxyip") {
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
          }
          if (activeSocket === socket) activeSocket = null;
          if (!localGotIncoming && candidate.kind === "proxyip") {
            markProxyHostFailed(candidate.host);
          }
          if (!hasIncomingData && preferProxyOverCfIp && candidate.kind === "direct" && candidateIndex < plan.length) {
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
        waitUntil(pumpPromise.catch(() => {
        }));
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
          console.warn("Socket write error:", err?.message || err);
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
        }
        activeSocket = null;
      }
    }
  };
}
async function handleUdpDns(server, rawChunk, version, dohUrls = DEFAULT_DOH_URLS, headerAlreadySent = false) {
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
            method: "POST",
            headers: { "content-type": "application/dns-message" },
            body: dnsQuery,
            signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(4e3) : void 0
          });
          if (dohRes.ok) {
            dnsAnswer = await dohRes.arrayBuffer();
            break;
          }
        } catch {
        }
      }
      if (!dnsAnswer) continue;
      const ansLen = dnsAnswer.byteLength;
      const ansLenBuf = new Uint8Array([ansLen >> 8 & 255, ansLen & 255]);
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
    console.error("handleUdpDns error:", e);
  }
  return sentHeader;
}
async function handleTrojanUdpDns(server, rawChunk, dohUrls = DEFAULT_DOH_URLS) {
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
      index = addrPortEnd + 4;
      if (index + packetLen > bytes.byteLength) break;
      const dnsQuery = bytes.slice(index, index + packetLen);
      index += packetLen;
      let dnsAnswer = null;
      for (const dohUrl of dohUrls) {
        try {
          const dohRes = await fetch(dohUrl, {
            method: "POST",
            headers: { "content-type": "application/dns-message" },
            body: dnsQuery,
            signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(4e3) : void 0
          });
          if (dohRes.ok) {
            dnsAnswer = await dohRes.arrayBuffer();
            break;
          }
        } catch {
        }
      }
      if (!dnsAnswer) continue;
      const ansBytes = new Uint8Array(dnsAnswer);
      const out = new Uint8Array(headerSlice.length + 4 + ansBytes.length);
      out.set(headerSlice, 0);
      out[headerSlice.length] = ansBytes.length >> 8 & 255;
      out[headerSlice.length + 1] = ansBytes.length & 255;
      out[headerSlice.length + 2] = 13;
      out[headerSlice.length + 3] = 10;
      out.set(ansBytes, headerSlice.length + 4);
      if (server.readyState === WS_READY_STATE_OPEN) {
        server.send(out.buffer);
      }
    }
  } catch (e) {
    console.error("handleTrojanUdpDns error:", e);
  }
}
async function probeEgressIp({
  connectFn,
  proxyIP = "",
  upstreamProxy = "",
  socks5Relay = false,
  nat64 = "",
  regionProxyIP = "",
  regionUpstreamProxy = "",
  regionNat64 = "",
  landingFirst = false,
  strictRegion = false,
  avoidRegions = [],
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS
}) {
  const targetHost = "ip-api.com";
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
    strictRegion
  });
  const startedAt = Date.now();
  let lastError = "No outbound route succeeded";
  for (const candidate of plan) {
    let socket = null;
    try {
      let leftover = null;
      if (candidate.kind === "direct" || candidate.kind === "proxyip") {
        socket = await openSocketWithTimeout(connectFn, candidate.host, candidate.port, dialTimeoutMs);
      } else if (candidate.kind === "upstream") {
        const res = candidate.proxy.type === "http" ? await dialHttpConnect(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs) : await dialSocks5(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs);
        socket = res.socket;
        leftover = res.leftover;
      } else if (candidate.kind === "nat64") {
        const v6 = await resolveNat64Target(candidate.host, candidate.prefix, dohUrls);
        if (!v6) throw new Error("NAT64 DNS resolution failed");
        socket = await openSocketWithTimeout(connectFn, v6, candidate.port, dialTimeoutMs);
      }
      if (!socket) continue;
      const writer = socket.writable.getWriter();
      const httpReq = "GET /json/?fields=status,message,country,countryCode,regionName,city,isp,org,as,hosting,proxy,query HTTP/1.1\r\nHost: ip-api.com\r\nUser-Agent: curl/8.5.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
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
            })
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
      const bodySplit = rawText.indexOf("\r\n\r\n");
      if (bodySplit === -1) {
        lastError = `${candidate.kind} returned malformed HTTP response`;
        continue;
      }
      let body = rawText.slice(bodySplit + 4).trim();
      const jsonStart = body.indexOf("{");
      const jsonEnd = body.lastIndexOf("}");
      if (jsonStart === -1 || jsonEnd === -1) {
        lastError = `${candidate.kind} returned non-JSON payload`;
        continue;
      }
      body = body.slice(jsonStart, jsonEnd + 1);
      const info = JSON.parse(body);
      if (info.status !== "success") {
        lastError = info.message || "IP lookup failed";
        continue;
      }
      return {
        ok: true,
        via: candidate.kind,
        scope: candidate.scope || "global",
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
        proxy: Boolean(info.proxy)
      };
    } catch (err) {
      lastError = err?.message || String(err);
    } finally {
      if (socket) {
        try {
          socket.close();
        } catch {
        }
      }
    }
  }
  return { ok: false, error: lastError, latencyMs: Date.now() - startedAt };
}
function createVlessUdpRelay({
  udpConnectFn,
  server,
  remoteAddress,
  remotePort,
  version = new Uint8Array([0]),
  headerAlreadySent = false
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
          const lenBuf = new Uint8Array([payload.byteLength >> 8 & 255, payload.byteLength & 255]);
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
        if (!closed) console.warn("VLESS UDP read error:", err?.message || err);
      } finally {
        closed = true;
        if (udpSocket) {
          try {
            udpSocket.close();
          } catch {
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
          const pktLen = rxPending[0] << 8 | rxPending[1];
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
        }
      }
    });
    writeChain = task.catch(() => {
    });
    return task;
  }
  function close() {
    closed = true;
    if (udpSocket) {
      try {
        udpSocket.close();
      } catch {
      }
      udpSocket = null;
    }
  }
  return { write, close };
}
function createTrojanUdpRelay({ udpConnectFn, server, remoteAddress, remotePort }) {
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
          out[lastHeaderSlice.length] = ansBytes.length >> 8 & 255;
          out[lastHeaderSlice.length + 1] = ansBytes.length & 255;
          out[lastHeaderSlice.length + 2] = 13;
          out[lastHeaderSlice.length + 3] = 10;
          out.set(ansBytes, lastHeaderSlice.length + 4);
          if (server.readyState === WS_READY_STATE_OPEN) {
            server.send(out.buffer);
          }
        }
      } catch (err) {
        if (!closed) console.warn("Trojan UDP read error:", err?.message || err);
      } finally {
        closed = true;
        if (udpSocket) {
          try {
            udpSocket.close();
          } catch {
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
          const pktLen = rxPending[addrPortEnd] << 8 | rxPending[addrPortEnd + 1];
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
        }
      }
    });
    writeChain = task.catch(() => {
    });
    return task;
  }
  function close() {
    closed = true;
    if (udpSocket) {
      try {
        udpSocket.close();
      } catch {
      }
      udpSocket = null;
    }
  }
  return { write, close };
}
function buildTlsClientHello(sniHost = "cp.cloudflare.com") {
  const sniBytes = new TextEncoder().encode(sniHost);
  const sniExtPayloadLen = 2 + 1 + 2 + sniBytes.length;
  const sniExtLen = 4 + sniExtPayloadLen;
  const extraExts = Uint8Array.from([
    // ec_point_formats (0x000b)
    0,
    11,
    0,
    2,
    1,
    0,
    // supported_groups (0x000a): x25519, secp256r1
    0,
    10,
    0,
    6,
    0,
    4,
    0,
    29,
    0,
    23,
    // signature_algorithms (0x000d)
    0,
    13,
    0,
    10,
    0,
    8,
    4,
    3,
    8,
    4,
    4,
    1,
    5,
    1
  ]);
  const extsTotalLen = sniExtLen + extraExts.length;
  const cipherSuites = Uint8Array.from([
    192,
    47,
    // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    192,
    43,
    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    204,
    168,
    // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    204,
    169,
    // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    0,
    156
    // TLS_RSA_WITH_AES_128_GCM_SHA256
  ]);
  const handshakeBodyLen = 2 + 32 + 1 + 2 + cipherSuites.length + 2 + 2 + extsTotalLen;
  const recordLen = 4 + handshakeBodyLen;
  const pkt = new Uint8Array(5 + recordLen);
  let i = 0;
  pkt[i++] = 22;
  pkt[i++] = 3;
  pkt[i++] = 1;
  pkt[i++] = recordLen >> 8 & 255;
  pkt[i++] = recordLen & 255;
  pkt[i++] = 1;
  pkt[i++] = handshakeBodyLen >> 16 & 255;
  pkt[i++] = handshakeBodyLen >> 8 & 255;
  pkt[i++] = handshakeBodyLen & 255;
  pkt[i++] = 3;
  pkt[i++] = 3;
  const rand = new Uint8Array(32);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(rand);
  }
  pkt.set(rand, i);
  i += 32;
  pkt[i++] = 0;
  pkt[i++] = cipherSuites.length >> 8 & 255;
  pkt[i++] = cipherSuites.length & 255;
  pkt.set(cipherSuites, i);
  i += cipherSuites.length;
  pkt[i++] = 1;
  pkt[i++] = 0;
  pkt[i++] = extsTotalLen >> 8 & 255;
  pkt[i++] = extsTotalLen & 255;
  pkt[i++] = 0;
  pkt[i++] = 0;
  pkt[i++] = sniExtPayloadLen >> 8 & 255;
  pkt[i++] = sniExtPayloadLen & 255;
  const serverNameListLen = sniExtPayloadLen - 2;
  pkt[i++] = serverNameListLen >> 8 & 255;
  pkt[i++] = serverNameListLen & 255;
  pkt[i++] = 0;
  pkt[i++] = sniBytes.length >> 8 & 255;
  pkt[i++] = sniBytes.length & 255;
  pkt.set(sniBytes, i);
  i += sniBytes.length;
  pkt.set(extraExts, i);
  return pkt;
}
async function probeTlsProxyTarget({
  connectFn,
  proxyIP,
  sniHost = "cp.cloudflare.com",
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS
}) {
  const list = parseProxyList(proxyIP);
  const startedAt = Date.now();
  let lastError = "No TLS ProxyIP succeeded";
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
            })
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
      if (merged[0] !== 22 || merged[5] !== 2) {
        lastError = `${entry.host}:${port} did not return TLS ServerHello`;
        continue;
      }
      const ascii = new TextDecoder("latin1").decode(merged).toLowerCase();
      const isCloudflareCert = ascii.includes("cloudflare") || ascii.includes("cp.cloudflare.com");
      if (!isCloudflareCert) {
        lastError = `${entry.host}:${port} TLS certificate is not Cloudflare (${sniHost})`;
        continue;
      }
      return {
        ok: true,
        via: "proxyip",
        viaTarget: `${entry.host}:${port}`,
        statusCode: 204,
        tlsVerified: true,
        latencyMs: Date.now() - startedAt
      };
    } catch (err) {
      lastError = err?.message || String(err);
    } finally {
      if (socket) {
        try {
          socket.close();
        } catch {
        }
      }
    }
  }
  return { ok: false, error: lastError, latencyMs: Date.now() - startedAt };
}
async function probeHttpTarget({
  connectFn,
  targetHost = "www.gstatic.com",
  targetPort = 80,
  path = "/generate_204",
  proxyIP = "",
  upstreamProxy = "",
  socks5Relay = false,
  nat64 = "",
  landingFirst = false,
  preferProxyOverCfIp = false,
  allowDirect = true,
  expectedStatuses = null,
  dohUrls = DEFAULT_DOH_URLS,
  dialTimeoutMs = DEFAULT_DIAL_TIMEOUT_MS
}) {
  const rawPlan = buildDialPlan({
    targetHost,
    targetPort,
    proxyIP,
    upstreamProxy,
    socks5Relay,
    nat64,
    landingFirst,
    preferProxyOverCfIp
  });
  const prioritized = prioritizeProxyCandidates(rawPlan);
  const plan = allowDirect ? prioritized : prioritized.filter((c) => c.kind !== "direct");
  const validStatuses = Array.isArray(expectedStatuses) && expectedStatuses.length ? expectedStatuses : path.includes("generate_204") ? [200, 204] : [200, 204, 301, 302];
  const startedAt = Date.now();
  let lastError = "No outbound route succeeded";
  for (const candidate of plan) {
    let socket = null;
    try {
      let leftover = null;
      if (candidate.kind === "direct" || candidate.kind === "proxyip") {
        socket = await openSocketWithTimeout(connectFn, candidate.host, candidate.port, dialTimeoutMs);
      } else if (candidate.kind === "upstream") {
        const res = candidate.proxy.type === "http" ? await dialHttpConnect(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs) : await dialSocks5(connectFn, candidate.proxy, targetHost, targetPort, dialTimeoutMs);
        socket = res.socket;
        leftover = res.leftover;
      } else if (candidate.kind === "nat64") {
        const v6 = await resolveNat64Target(candidate.host, candidate.prefix, dohUrls);
        if (!v6) throw new Error("NAT64 DNS resolution failed");
        socket = await openSocketWithTimeout(connectFn, v6, candidate.port, dialTimeoutMs);
      }
      if (!socket) continue;
      const writer = socket.writable.getWriter();
      const httpReq = `GET ${path} HTTP/1.1\r
Host: ${targetHost}\r
User-Agent: curl/8.5.0\r
Connection: close\r
\r
`;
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
            })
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
      const statusLine = new TextDecoder().decode(merged).split("\r\n")[0] || "";
      const statusMatch = statusLine.match(/^HTTP\/1\.[01]\s+(\d{3})/);
      if (!statusMatch) {
        lastError = `${candidate.kind} invalid HTTP response: ${statusLine.slice(0, 60)}`;
        continue;
      }
      const statusCode = Number(statusMatch[1]);
      if (!validStatuses.includes(statusCode)) {
        lastError = `${candidate.kind} (${candidate.host || "direct"}) returned HTTP ${statusCode}`;
        continue;
      }
      return {
        ok: true,
        via: candidate.kind,
        viaTarget: candidate.host || candidate.proxy?.host || candidate.prefix || "direct",
        statusCode,
        latencyMs: Date.now() - startedAt
      };
    } catch (err) {
      lastError = err?.message || String(err);
    } finally {
      if (socket) {
        try {
          socket.close();
        } catch {
        }
      }
    }
  }
  return { ok: false, error: lastError, latencyMs: Date.now() - startedAt };
}
async function probeTrueConnection({
  connectFn,
  proxyIP = "",
  upstreamProxy = "",
  socks5Relay = false,
  nat64 = "",
  landingFirst = false,
  dohUrls = DEFAULT_DOH_URLS,
  testProxyIP = ""
}) {
  if (testProxyIP) {
    const candidatePlan = parseProxyList(testProxyIP).filter((c) => c.host && !/\s/.test(c.host));
    if (!candidatePlan.length) {
      return { ok: false, error: "\u65E0\u6548\u7684 PROXYIP \u683C\u5F0F\uFF0C\u8BF7\u4F7F\u7528 ip \u6216 ip:port" };
    }
    const httpProbe = await probeHttpTarget({
      connectFn,
      targetHost: "cp.cloudflare.com",
      targetPort: 80,
      path: "/generate_204",
      proxyIP: testProxyIP,
      landingFirst: true,
      allowDirect: false,
      expectedStatuses: [200, 204],
      dohUrls
    });
    if (httpProbe.ok && httpProbe.via === "proxyip") {
      return {
        ...httpProbe,
        ok: true,
        note: `PROXYIP (${httpProbe.viaTarget}) \u6210\u529F\u7A7F\u900F Cloudflare CDN (${httpProbe.latencyMs}ms)`
      };
    }
    const tlsProbe = await probeTlsProxyTarget({
      connectFn,
      proxyIP: testProxyIP,
      sniHost: "cp.cloudflare.com"
    });
    if (tlsProbe.ok) {
      return {
        ...tlsProbe,
        ok: true,
        note: `PROXYIP (${tlsProbe.viaTarget}) \u901A\u8FC7 TLS 443 \u7A7F\u900F Cloudflare CDN (${tlsProbe.latencyMs}ms)`
      };
    }
    return {
      ...httpProbe,
      ok: false,
      error: httpProbe.error || tlsProbe.error,
      note: httpProbe.error || tlsProbe.error || "PROXYIP \u672A\u80FD\u6210\u529F\u7A7F\u900F Cloudflare CDN"
    };
  }
  const [directGstatic, rawCfCdnCheck] = await Promise.all([
    probeHttpTarget({
      connectFn,
      targetHost: "www.gstatic.com",
      targetPort: 80,
      path: "/generate_204",
      proxyIP,
      upstreamProxy,
      socks5Relay,
      nat64,
      landingFirst,
      expectedStatuses: [200, 204],
      dohUrls
    }),
    probeHttpTarget({
      connectFn,
      targetHost: "cp.cloudflare.com",
      targetPort: 80,
      path: "/generate_204",
      proxyIP,
      upstreamProxy,
      socks5Relay,
      nat64,
      landingFirst,
      preferProxyOverCfIp: Boolean(proxyIP || upstreamProxy || nat64),
      expectedStatuses: [200, 204],
      dohUrls,
      dialTimeoutMs: 2800
    })
  ]);
  let cfCdnCheck = rawCfCdnCheck;
  if (!cfCdnCheck.ok && proxyIP) {
    const tlsFallback = await probeTlsProxyTarget({
      connectFn,
      proxyIP,
      sniHost: "cp.cloudflare.com",
      dialTimeoutMs: 2800
    });
    if (tlsFallback.ok) {
      cfCdnCheck = tlsFallback;
    }
  }
  return {
    ok: directGstatic.ok,
    directGstatic,
    cfCdnCheck
  };
}

// src/regions.js
var POPULAR_REGIONS = [
  { code: "US", flag: "\u{1F1FA}\u{1F1F8}", name: "\u7F8E\u56FD", en: "United States", tier: "core" },
  { code: "JP", flag: "\u{1F1EF}\u{1F1F5}", name: "\u65E5\u672C", en: "Japan", tier: "core" },
  { code: "SG", flag: "\u{1F1F8}\u{1F1EC}", name: "\u65B0\u52A0\u5761", en: "Singapore", tier: "core" },
  { code: "HK", flag: "\u{1F1ED}\u{1F1F0}", name: "\u9999\u6E2F", en: "Hong Kong", tier: "core" },
  { code: "GB", flag: "\u{1F1EC}\u{1F1E7}", name: "\u82F1\u56FD", en: "United Kingdom", tier: "core" },
  { code: "EG", flag: "\u{1F1EA}\u{1F1EC}", name: "\u57C3\u53CA", en: "Egypt", tier: "core" },
  { code: "DE", flag: "\u{1F1E9}\u{1F1EA}", name: "\u5FB7\u56FD", en: "Germany", tier: "popular" },
  { code: "KR", flag: "\u{1F1F0}\u{1F1F7}", name: "\u97E9\u56FD", en: "South Korea", tier: "popular" },
  { code: "TW", flag: "\u{1F1F9}\u{1F1FC}", name: "\u53F0\u6E7E", en: "Taiwan", tier: "popular" },
  { code: "NL", flag: "\u{1F1F3}\u{1F1F1}", name: "\u8377\u5170", en: "Netherlands", tier: "popular" },
  { code: "CA", flag: "\u{1F1E8}\u{1F1E6}", name: "\u52A0\u62FF\u5927", en: "Canada", tier: "popular" },
  { code: "AU", flag: "\u{1F1E6}\u{1F1FA}", name: "\u6FB3\u5927\u5229\u4E9A", en: "Australia", tier: "popular" }
];
var REGION_ALIASES = {
  UK: "GB"
};
var REGION_TIMEZONES = {
  US: "America/New_York",
  JP: "Asia/Tokyo",
  SG: "Asia/Singapore",
  HK: "Asia/Hong_Kong",
  GB: "Europe/London",
  EG: "Africa/Cairo",
  DE: "Europe/Berlin",
  KR: "Asia/Seoul",
  TW: "Asia/Taipei",
  NL: "Europe/Amsterdam",
  CA: "America/Toronto",
  AU: "Australia/Sydney",
  GLOBAL: "UTC"
};
var TIMEZONE_OPTIONS = [
  { value: "", label: "\u{1F310} \u81EA\u52A8\u5339\u914D\uFF08\u6309\u8282\u70B9\u843D\u5730\u5730\u533A / UTC\uFF09" },
  { value: "Asia/Shanghai", label: "\u{1F1E8}\u{1F1F3} UTC+8 \xB7 Asia/Shanghai (\u5317\u4EAC/\u4E0A\u6D77)" },
  { value: "Asia/Hong_Kong", label: "\u{1F1ED}\u{1F1F0} UTC+8 \xB7 Asia/Hong_Kong (\u9999\u6E2F)" },
  { value: "Asia/Taipei", label: "\u{1F1F9}\u{1F1FC} UTC+8 \xB7 Asia/Taipei (\u53F0\u5317)" },
  { value: "Asia/Singapore", label: "\u{1F1F8}\u{1F1EC} UTC+8 \xB7 Asia/Singapore (\u65B0\u52A0\u5761)" },
  { value: "Asia/Tokyo", label: "\u{1F1EF}\u{1F1F5} UTC+9 \xB7 Asia/Tokyo (\u4E1C\u4EAC)" },
  { value: "Asia/Seoul", label: "\u{1F1F0}\u{1F1F7} UTC+9 \xB7 Asia/Seoul (\u9996\u5C14)" },
  { value: "America/New_York", label: "\u{1F1FA}\u{1F1F8} UTC-5/-4 \xB7 America/New_York (\u7F8E\u4E1C)" },
  { value: "America/Los_Angeles", label: "\u{1F1FA}\u{1F1F8} UTC-8/-7 \xB7 America/Los_Angeles (\u7F8E\u897F)" },
  { value: "America/Toronto", label: "\u{1F1E8}\u{1F1E6} UTC-5/-4 \xB7 America/Toronto (\u591A\u4F26\u591A)" },
  { value: "Europe/London", label: "\u{1F1EC}\u{1F1E7} UTC+0/+1 \xB7 Europe/London (\u4F26\u6566)" },
  { value: "Europe/Berlin", label: "\u{1F1E9}\u{1F1EA} UTC+1/+2 \xB7 Europe/Berlin (\u6CD5\u5170\u514B\u798F)" },
  { value: "Europe/Amsterdam", label: "\u{1F1F3}\u{1F1F1} UTC+1/+2 \xB7 Europe/Amsterdam (\u963F\u59C6\u65AF\u7279\u4E39)" },
  { value: "Africa/Cairo", label: "\u{1F1EA}\u{1F1EC} UTC+2/+3 \xB7 Africa/Cairo (\u5F00\u7F57)" },
  { value: "Australia/Sydney", label: "\u{1F1E6}\u{1F1FA} UTC+10/+11 \xB7 Australia/Sydney (\u6089\u5C3C)" },
  { value: "UTC", label: "\u{1F570}\uFE0F UTC+0 \xB7 \u534F\u8C03\u4E16\u754C\u65F6 (UTC)" }
];
function sanitizeTimezoneInput(raw) {
  const s = String(raw || "").trim();
  if (!s || /^auto$/i.test(s)) return "";
  try {
    const fmt = new Intl.DateTimeFormat("en-US", { timeZone: s });
    return fmt.resolvedOptions().timeZone || s;
  } catch {
    return "";
  }
}
function resolveEffectiveTimezone(timezoneSetting = "", regionCode = "") {
  const clean = sanitizeTimezoneInput(timezoneSetting);
  if (clean) return clean;
  const cc = normalizeRegionCode(regionCode);
  if (cc && REGION_TIMEZONES[cc]) return REGION_TIMEZONES[cc];
  return "UTC";
}
function normalizeTlsMode(mode) {
  const m = String(mode || "").trim().toLowerCase();
  if (m === "tls" || m === "full" || m === "strict") return "tls";
  if (m === "flexible") return "flexible";
  if (m === "none" || m === "off" || m === "http") return "none";
  return "auto";
}
var OFFICIAL_CF_PREFERRED_POOLS = {
  CT: {
    label: "\u4E2D\u56FD\u7535\u4FE1\u4F18\u9009",
    ips: [
      "104.16.132.229",
      "104.16.123.96",
      "104.17.148.22",
      "104.17.24.14",
      "104.19.148.36",
      "104.22.36.71",
      "172.64.155.12",
      "172.64.228.5",
      "162.159.135.42",
      "162.159.36.11",
      "104.24.22.15",
      "198.41.209.140"
    ]
  },
  CU: {
    label: "\u4E2D\u56FD\u8054\u901A\u4F18\u9009",
    ips: [
      "104.18.21.81",
      "104.18.42.19",
      "104.21.64.11",
      "104.21.48.92",
      "104.24.22.15",
      "104.26.10.228",
      "172.67.180.33",
      "172.67.70.44",
      "188.114.96.3",
      "188.114.97.8",
      "162.159.138.105",
      "104.16.132.229"
    ]
  },
  CMCC: {
    label: "\u4E2D\u56FD\u79FB\u52A8\u4F18\u9009",
    ips: [
      "172.64.155.12",
      "172.64.32.17",
      "172.67.180.33",
      "172.67.131.68",
      "162.159.135.42",
      "162.159.44.8",
      "104.16.132.229",
      "104.17.148.22",
      "104.25.152.9",
      "198.41.209.140",
      "198.41.192.47",
      "188.114.96.3"
    ]
  },
  GLOBAL: {
    label: "\u5168\u7403\u968F\u673A\u4F18\u9009",
    ips: [
      "104.16.132.229",
      "104.17.148.22",
      "104.18.21.81",
      "104.21.64.11",
      "104.24.22.15",
      "172.64.155.12",
      "172.67.180.33",
      "162.159.135.42",
      "188.114.96.3",
      "198.41.209.140",
      "104.19.148.36",
      "104.26.10.228",
      "104.22.36.71",
      "172.64.228.5",
      "188.114.97.8",
      "198.41.192.47"
    ]
  }
};
var CT_ASNS = /* @__PURE__ */ new Set([4134, 4809, 4812, 4813, 4816, 4835, 17638, 23764, 58563, 134764, 140061]);
var CU_ASNS = /* @__PURE__ */ new Set([4808, 4837, 9929, 10099, 17621, 17622, 17623, 17816, 135061, 138421]);
var CMCC_ASNS = /* @__PURE__ */ new Set([9808, 24400, 24444, 24445, 56040, 56041, 56042, 56044, 56046, 56047, 56048, 58453, 139080]);
function detectClientNetwork(requestOrHint = null) {
  if (!requestOrHint) return { key: "GLOBAL", label: OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.label };
  if (typeof requestOrHint === "string") {
    const clean = requestOrHint.trim().toUpperCase();
    if (OFFICIAL_CF_PREFERRED_POOLS[clean]) {
      return { key: clean, label: OFFICIAL_CF_PREFERRED_POOLS[clean].label };
    }
    return { key: "GLOBAL", label: OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.label };
  }
  let ispParam = "";
  let cf = requestOrHint.cf || null;
  try {
    if (requestOrHint.url) {
      const url = new URL(requestOrHint.url);
      ispParam = (url.searchParams.get("isp") || url.searchParams.get("net") || "").trim().toLowerCase();
    }
  } catch {
  }
  if (ispParam === "ct" || ispParam === "telecom" || ispParam === "dx") {
    return { key: "CT", label: OFFICIAL_CF_PREFERRED_POOLS.CT.label };
  }
  if (ispParam === "cu" || ispParam === "unicom" || ispParam === "lt") {
    return { key: "CU", label: OFFICIAL_CF_PREFERRED_POOLS.CU.label };
  }
  if (ispParam === "cmcc" || ispParam === "cm" || ispParam === "mobile" || ispParam === "yd") {
    return { key: "CMCC", label: OFFICIAL_CF_PREFERRED_POOLS.CMCC.label };
  }
  if (cf && typeof cf === "object") {
    const asn = Number(cf.asn || 0);
    const asOrg = String(cf.asOrganization || "");
    if (CT_ASNS.has(asn) || /chinanet|china\s*telecom|ctcc/i.test(asOrg)) {
      return { key: "CT", label: OFFICIAL_CF_PREFERRED_POOLS.CT.label, asn };
    }
    if (CU_ASNS.has(asn) || /unicom|cncgroup|china169/i.test(asOrg)) {
      return { key: "CU", label: OFFICIAL_CF_PREFERRED_POOLS.CU.label, asn };
    }
    if (CMCC_ASNS.has(asn) || /china\s*mobile|cmcc|cmnet|tietong/i.test(asOrg)) {
      return { key: "CMCC", label: OFFICIAL_CF_PREFERRED_POOLS.CMCC.label, asn };
    }
  }
  return { key: "GLOBAL", label: OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.label };
}
function shuffleWithRng(list, seed = null) {
  const arr = [...list];
  let rngState = typeof seed === "number" && Number.isFinite(seed) ? seed >>> 0 || 1 : null;
  const nextRand = () => {
    if (rngState !== null) {
      rngState = rngState * 1664525 + 1013904223 >>> 0;
      return rngState / 4294967296;
    }
    if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
      const buf = new Uint32Array(1);
      crypto.getRandomValues(buf);
      return buf[0] / 4294967296;
    }
    return Math.random();
  };
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(nextRand() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}
function selectNetworkPreferredIPs({ networkKey = "GLOBAL", count = 10, seed = null } = {}) {
  const key = OFFICIAL_CF_PREFERRED_POOLS[networkKey] ? networkKey : "GLOBAL";
  const pool = OFFICIAL_CF_PREFERRED_POOLS[key];
  const combined = [.../* @__PURE__ */ new Set([...pool.ips, ...OFFICIAL_CF_PREFERRED_POOLS.GLOBAL.ips])];
  const shuffled = shuffleWithRng(pool.ips, seed);
  const extraShuffled = shuffleWithRng(
    combined.filter((ip) => !shuffled.includes(ip)),
    seed === null ? null : seed + 17
  );
  const full = [...shuffled, ...extraShuffled];
  const targetCount = Math.max(1, Math.min(Number(count) || 10, full.length));
  return full.slice(0, targetCount).map((addr, idx) => ({
    addr,
    port: 443,
    note: `\u968F\u673A\u4F18\u9009${String(idx + 1).padStart(2, "0")}\xB7${pool.label}`,
    tag: "best"
  }));
}
var memoryRegionExits = /* @__PURE__ */ new Map();
function normalizeRegionCode(code) {
  if (!code) return "";
  const upper = String(code).trim().toUpperCase();
  return REGION_ALIASES[upper] || upper;
}
function getRegionMeta(code) {
  const normalized = normalizeRegionCode(code);
  return POPULAR_REGIONS.find((r) => r.code === normalized) || null;
}
function parseExitProxiesEnv(raw) {
  const result = {};
  if (!raw) return result;
  const trimmed = String(raw).trim();
  if (!trimmed) return result;
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      for (const [k, v] of Object.entries(parsed)) {
        const cc = normalizeRegionCode(k);
        if (cc && v) result[cc] = String(v).trim();
      }
      return result;
    } catch {
    }
  }
  for (const line of trimmed.split(/[\n;]+/)) {
    const clean = line.trim();
    if (!clean || clean.startsWith("#")) continue;
    const eq = clean.indexOf("=");
    if (eq === -1) continue;
    const cc = normalizeRegionCode(clean.slice(0, eq));
    const val = clean.slice(eq + 1).trim();
    if (cc && val) result[cc] = val;
  }
  return result;
}
async function loadRegionExits(env = {}) {
  const merged = {
    ...parseExitProxiesEnv(env.EXIT_PROXIES)
  };
  for (const r of POPULAR_REGIONS) {
    const envKey = `EXIT_${r.code}`;
    if (env[envKey]) merged[r.code] = String(env[envKey]).trim();
  }
  if (env.EXIT_UK && !merged.GB) {
    merged.GB = String(env.EXIT_UK).trim();
  }
  let persisted = null;
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ?").bind("region_exits").first();
      if (row && row.value) persisted = JSON.parse(String(row.value));
    } catch {
    }
  }
  if (!persisted && env.KV && typeof env.KV.get === "function") {
    try {
      const raw = await env.KV.get("region_exits");
      if (raw) persisted = JSON.parse(raw);
    } catch {
    }
  }
  if (!persisted && memoryRegionExits.size > 0) {
    persisted = Object.fromEntries(memoryRegionExits.entries());
  }
  if (persisted && typeof persisted === "object") {
    for (const [k, v] of Object.entries(persisted)) {
      const cc = normalizeRegionCode(k);
      if (cc && typeof v === "string") {
        if (v.trim()) merged[cc] = v.trim();
        else delete merged[cc];
      }
    }
  }
  return merged;
}
async function saveRegionExits(env = {}, updates = {}) {
  const current = await loadRegionExits(env);
  const next = { ...current };
  for (const [k, v] of Object.entries(updates || {})) {
    const cc = normalizeRegionCode(k);
    if (!getRegionMeta(cc)) continue;
    const val = typeof v === "string" ? v.trim() : "";
    if (val) {
      next[cc] = val;
      memoryRegionExits.set(cc, val);
    } else {
      delete next[cc];
      memoryRegionExits.delete(cc);
    }
  }
  const serialized = JSON.stringify(next);
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)"
      ).run();
      await env.DB.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).bind("region_exits", serialized).run();
      return { backend: "D1", exits: next };
    } catch {
    }
  }
  if (env.KV && typeof env.KV.put === "function") {
    try {
      await env.KV.put("region_exits", serialized);
      return { backend: "KV", exits: next };
    } catch {
    }
  }
  return { backend: "\u5185\u5B58\u4F1A\u8BDD (\u7ED1\u5B9A D1/KV \u53EF\u6C38\u4E45\u4FDD\u5B58)", exits: next };
}
function parseRegionExitSpec(rawSpec) {
  if (!rawSpec || typeof rawSpec !== "string") {
    return { upstreamProxy: "", proxyIP: "", nat64: "", kind: "direct" };
  }
  const tokens = rawSpec.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
  const upstreams = [];
  const proxyIPs = [];
  let nat64 = "";
  for (const token of tokens) {
    if (/^nat64:/i.test(token)) {
      const prefix = normalizeNat64Prefix(token.slice("nat64:".length) || "true");
      if (prefix) nat64 = prefix;
    } else if (/^(socks5?|https?):\/\//i.test(token) || token.includes("@")) {
      if (parseUpstreamProxy(token)) upstreams.push(token);
    } else if (parseProxyList(token).length > 0) {
      proxyIPs.push(token);
    }
  }
  const upstreamProxy = upstreams[0] || "";
  const proxyIP = proxyIPs.join(",");
  const parsedUp = parseUpstreamProxy(upstreamProxy);
  const kind = parsedUp ? parsedUp.type : proxyIP ? "proxyip" : nat64 ? "nat64" : "direct";
  return { upstreamProxy, proxyIP, nat64, kind };
}
function summarizeRegions(exitsMap = {}) {
  return POPULAR_REGIONS.map((region) => {
    const raw = exitsMap[region.code] || "";
    const spec = parseRegionExitSpec(raw);
    const hasExit = Boolean(raw);
    let masked = "";
    if (spec.upstreamProxy) {
      masked = maskUpstreamProxy(spec.upstreamProxy);
    } else if (spec.proxyIP) {
      masked = spec.proxyIP;
    } else if (spec.nat64) {
      masked = `nat64:${spec.nat64}`;
    }
    return {
      ...region,
      configured: hasExit,
      exitType: spec.kind,
      maskedExit: masked
    };
  });
}
var BUILTIN_PROXYIPS = [
  { id: "cmliu", value: "proxyip.cmliussss.net", label: "\u7EFC\u5408\u4E3B\u7EBF \xB7 cmliu", region: "GLOBAL", note: "\u793E\u533A\u9ED8\u8BA4\u4E3B\u7EBF\u8DEF\uFF08\u81EA\u52A8\u5747\u8861\uFF09" },
  { id: "us", value: "proxyip.us.cmliussss.net", label: "\u{1F1FA}\u{1F1F8} \u7F8E\u56FD\u4E13\u7EBF \xB7 cmliu", region: "US", note: "\u5317\u7F8E\u4F4E\u5EF6\u8FDF\u7A7F\u900F\u8282\u70B9" },
  { id: "sg", value: "proxyip.sg.cmliussss.net", label: "\u{1F1F8}\u{1F1EC} \u65B0\u52A0\u5761\u4E13\u7EBF \xB7 cmliu", region: "SG", note: "\u4E1C\u5357\u4E9A\u4E3B\u529B\u7A7F\u900F\u8282\u70B9" },
  { id: "jp", value: "proxyip.jp.cmliussss.net", label: "\u{1F1EF}\u{1F1F5} \u65E5\u672C\u4E13\u7EBF \xB7 cmliu", region: "JP", note: "\u65E5\u672C\u4E1C\u4EAC\u4F18\u5316\u7A7F\u900F\u8282\u70B9" },
  { id: "hk", value: "proxyip.hk.cmliussss.net", label: "\u{1F1ED}\u{1F1F0} \u9999\u6E2F\u4E13\u7EBF \xB7 cmliu", region: "HK", note: "\u6E2F\u53F0\u4E9A\u592A\u9AD8\u901F\u7A7F\u900F\u8282\u70B9" },
  { id: "kr", value: "proxyip.kr.cmliussss.net", label: "\u{1F1F0}\u{1F1F7} \u97E9\u56FD\u4E13\u7EBF \xB7 cmliu", region: "KR", note: "\u9996\u5C14\u7EBF\u8DEF\u7A7F\u900F\u8282\u70B9" },
  { id: "de", value: "proxyip.de.cmliussss.net", label: "\u{1F1E9}\u{1F1EA} \u5FB7\u56FD\u4E13\u7EBF \xB7 cmliu", region: "DE", note: "\u6B27\u6D32\u6CD5\u5170\u514B\u798F\u7A7F\u900F\u8282\u70B9" },
  { id: "gb", value: "proxyip.gb.cmliussss.net", label: "\u{1F1EC}\u{1F1E7} \u82F1\u56FD\u4E13\u7EBF \xB7 cmliu", region: "GB", note: "\u82F1\u56FD\u4F26\u6566\u7A7F\u900F\u8282\u70B9" },
  { id: "fxxk", value: "proxyip.fxxk.dedyn.io", label: "\u7ECF\u5178\u5907\u7EBF \xB7 fxxk", region: "GLOBAL", note: "edgetunnel \u7ECF\u5178\u901A\u7528\u7EBF" },
  { id: "aliyun", value: "proxyip.aliyun.fxxk.dedyn.io", label: "\u2601\uFE0F \u963F\u91CC\u4E91\u4E13\u7EBF \xB7 fxxk", region: "CLOUD", note: "\u963F\u91CC\u4E91 BGP \u4F18\u5316\u7A7F\u900F" }
];
var DEFAULT_PROXYIP = "proxyip.cmliussss.net,proxyip.fxxk.dedyn.io,proxyip.sg.cmliussss.net,proxyip.jp.cmliussss.net,proxyip.us.cmliussss.net,proxyip.aliyun.fxxk.dedyn.io";
function parseAvoidRegions(raw) {
  const arr = Array.isArray(raw) ? raw : String(raw || "").split(/[\s,;]+/);
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const item of arr) {
    const cc = normalizeRegionCode(item);
    if (!cc || !/^[A-Z]{2}$/.test(cc) || seen.has(cc)) continue;
    seen.add(cc);
    out.push(cc);
  }
  return out;
}
function normalizeCdnMode(mode) {
  const m = String(mode || "").trim().toLowerCase();
  if (m === "tencent" || m === "aliyun" || m === "all") return m;
  return "cloudflare";
}
function sanitizeWsPathInput(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  const clean = s.startsWith("/") ? s : `/${s}`;
  return clean.slice(0, 128);
}
var memoryRuntimeSettings = {};
var BOOLEAN_SETTING_KEYS = /* @__PURE__ */ new Set([
  "enableFragment",
  "enableEch",
  "randomPreferred",
  "disableEarlyData",
  "includeNoTls",
  "wgWssTunnel"
]);
var RUNTIME_SETTING_KEYS = [
  "domain",
  "wsPath",
  "preferredIPs",
  "proxyIP",
  "nat64",
  "enableFragment",
  "enableEch",
  "randomPreferred",
  "disableEarlyData",
  "includeNoTls",
  "wgWssTunnel",
  "warpRegion",
  "warpAvoidRegions",
  "cdnMode",
  "tencentDomain",
  "tencentPreferredIPs",
  "aliyunDomain",
  "aliyunPreferredIPs",
  "timezone",
  "tlsMode"
];
function sanitizeDomainInput(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  try {
    const candidate = /^[a-z]+:\/\//i.test(s) ? s : `https://${s}`;
    const parsed = new URL(candidate);
    return (parsed.hostname || "").replace(/^\[|\]$/g, "").trim();
  } catch {
    return s.replace(/^[a-z]+:\/\//i, "").split("/")[0].split(":")[0].trim();
  }
}
async function loadRuntimeSettings(env = {}) {
  const rawEnvProxy = env.PROXYIP !== void 0 ? String(env.PROXYIP).trim() : "";
  const baseProxyIP = /^(?:none|off|disable)$/i.test(rawEnvProxy) ? "" : rawEnvProxy || DEFAULT_PROXYIP;
  const base = {
    domain: sanitizeDomainInput(env.DOMAIN || ""),
    wsPath: sanitizeWsPathInput(env.WS_PATH || ""),
    preferredIPs: String(env.PREFERRED_IPS || "").trim(),
    proxyIP: baseProxyIP,
    nat64: String(env.NAT64 || "").trim(),
    enableFragment: env.ENABLE_FRAGMENT === "true" || env.ENABLE_FRAGMENT === "1",
    enableEch: env.ENABLE_ECH === "true" || env.ENABLE_ECH === "1",
    randomPreferred: env.RANDOM_PREFERRED === "true" || env.RANDOM_PREFERRED === "1",
    disableEarlyData: env.DISABLE_EARLY_DATA === "true" || env.DISABLE_EARLY_DATA === "1",
    includeNoTls: env.INCLUDE_NOTLS === "true" || env.INCLUDE_NOTLS === "1",
    wgWssTunnel: env.WG_WSS_TUNNEL === void 0 ? true : env.WG_WSS_TUNNEL === "true" || env.WG_WSS_TUNNEL === "1",
    warpRegion: normalizeRegionCode(env.WARP_REGION || ""),
    warpAvoidRegions: parseAvoidRegions(env.WARP_AVOID_REGIONS || ""),
    cdnMode: normalizeCdnMode(env.CDN_MODE || "cloudflare"),
    tencentDomain: sanitizeDomainInput(env.TENCENT_CDN_DOMAIN || ""),
    tencentPreferredIPs: String(env.TENCENT_CDN_IPS || "").trim(),
    aliyunDomain: sanitizeDomainInput(env.ALIYUN_CDN_DOMAIN || ""),
    aliyunPreferredIPs: String(env.ALIYUN_CDN_IPS || "").trim(),
    timezone: sanitizeTimezoneInput(env.TIMEZONE || env.TZ || ""),
    tlsMode: normalizeTlsMode(env.TLS_MODE || env.SSL_MODE || "auto")
  };
  let persisted = null;
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ?").bind("runtime_settings").first();
      if (row && row.value) persisted = JSON.parse(String(row.value));
    } catch {
    }
  }
  if (!persisted && env.KV && typeof env.KV.get === "function") {
    try {
      const raw = await env.KV.get("runtime_settings");
      if (raw) persisted = JSON.parse(raw);
    } catch {
    }
  }
  if (!persisted && Object.keys(memoryRuntimeSettings).length > 0) {
    persisted = { ...memoryRuntimeSettings };
  }
  if (persisted && typeof persisted === "object") {
    for (const k of RUNTIME_SETTING_KEYS) {
      if (persisted[k] !== void 0 && persisted[k] !== null) {
        if (BOOLEAN_SETTING_KEYS.has(k)) {
          base[k] = Boolean(persisted[k]);
        } else if (k === "domain" || k === "tencentDomain" || k === "aliyunDomain") {
          base[k] = sanitizeDomainInput(persisted[k]);
        } else if (k === "wsPath") {
          base[k] = sanitizeWsPathInput(persisted[k]);
        } else if (k === "warpRegion") {
          base[k] = normalizeRegionCode(persisted[k]);
        } else if (k === "warpAvoidRegions") {
          base[k] = parseAvoidRegions(persisted[k]);
        } else if (k === "cdnMode") {
          base[k] = normalizeCdnMode(persisted[k]);
        } else if (k === "timezone") {
          base[k] = sanitizeTimezoneInput(persisted[k]);
        } else if (k === "tlsMode") {
          base[k] = normalizeTlsMode(persisted[k]);
        } else {
          base[k] = String(persisted[k]).trim();
        }
      }
    }
  }
  return base;
}
async function saveRuntimeSettings(env = {}, updates = {}) {
  const current = await loadRuntimeSettings(env);
  const next = { ...current };
  for (const k of RUNTIME_SETTING_KEYS) {
    if (updates[k] === void 0) continue;
    if (BOOLEAN_SETTING_KEYS.has(k)) {
      next[k] = Boolean(updates[k]);
    } else if (k === "domain" || k === "tencentDomain" || k === "aliyunDomain") {
      next[k] = sanitizeDomainInput(updates[k]);
    } else if (k === "wsPath") {
      next[k] = sanitizeWsPathInput(updates[k]);
    } else if (k === "warpRegion") {
      next[k] = normalizeRegionCode(updates[k]);
    } else if (k === "warpAvoidRegions") {
      next[k] = parseAvoidRegions(updates[k]);
    } else if (k === "cdnMode") {
      next[k] = normalizeCdnMode(updates[k]);
    } else if (k === "timezone") {
      next[k] = sanitizeTimezoneInput(updates[k]);
    } else if (k === "tlsMode") {
      next[k] = normalizeTlsMode(updates[k]);
    } else {
      next[k] = String(updates[k] ?? "").trim();
    }
    memoryRuntimeSettings[k] = Array.isArray(next[k]) ? [...next[k]] : next[k];
  }
  const serialized = JSON.stringify(next);
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)"
      ).run();
      await env.DB.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).bind("runtime_settings", serialized).run();
      return { backend: "D1", settings: next };
    } catch {
    }
  }
  if (env.KV && typeof env.KV.put === "function") {
    try {
      await env.KV.put("runtime_settings", serialized);
      return { backend: "KV", settings: next };
    } catch {
    }
  }
  return { backend: "\u5185\u5B58\u4F1A\u8BDD (\u7ED1\u5B9A KV/D1 \u53EF\u6C38\u4E45\u4FDD\u5B58)", settings: next };
}
var MAX_WARP_HISTORY = 30;
var memoryWarpHistory = [];
function sanitizeWarpHistoryEntry(raw) {
  if (!raw || typeof raw !== "object") return null;
  const profile = raw.profile && typeof raw.profile === "object" ? raw.profile : raw;
  const privateKey = String(profile.privateKey || "").trim();
  const v4 = String(profile.v4 || "").trim();
  const v6 = String(profile.v6 || "").trim();
  const peerPublicKey = String(profile.peerPublicKey || "").trim();
  if (!privateKey || !v4 || !v6 || !peerPublicKey || privateKey.length > 128 || peerPublicKey.length > 128) {
    return null;
  }
  const reservedRaw = Array.isArray(profile.reserved) ? profile.reserved : [0, 0, 0];
  const reserved = reservedRaw.slice(0, 3).map((n) => {
    const val = Number(n);
    return Number.isInteger(val) && val >= 0 && val <= 255 ? val : 0;
  });
  while (reserved.length < 3) reserved.push(0);
  const opts = raw.options && typeof raw.options === "object" ? raw.options : {};
  const region = normalizeRegionCode(opts.region || raw.region || "");
  const avoidRegions = parseAvoidRegions(opts.avoidRegions || raw.avoidRegions || []);
  const strictRegion = Boolean(opts.strictRegion ?? raw.strictRegion);
  const wssTunnel = opts.wssTunnel === void 0 ? raw.wssTunnel === void 0 ? true : Boolean(raw.wssTunnel) : Boolean(opts.wssTunnel);
  const endpoint = String(profile.endpoint || raw.endpoint || "engage.cloudflareclient.com:2408").trim().slice(0, 128);
  const createdAt = raw.createdAt && !Number.isNaN(Date.parse(raw.createdAt)) ? new Date(raw.createdAt).toISOString() : (/* @__PURE__ */ new Date()).toISOString();
  const updatedAt = raw.updatedAt && !Number.isNaN(Date.parse(raw.updatedAt)) ? new Date(raw.updatedAt).toISOString() : createdAt;
  const kind = raw.kind === "vps-wg" ? "vps-wg" : "warp";
  const presharedKey = String(profile.presharedKey || raw.presharedKey || "").trim().slice(0, 128);
  const rawId = String(raw.id || "").trim();
  const id = /^[A-Za-z0-9_-]{4,64}$/.test(rawId) ? rawId : `${kind === "vps-wg" ? "vpswg" : "warp"}-${Date.parse(createdAt).toString(36)}-${v4.split("/")[0].replace(/[^0-9a-z]/gi, "").slice(-6) || "node"}`;
  const label = String(raw.label || raw.name || (kind === "vps-wg" ? "\u5317\u6781\u72D0-VPS-WG" : region ? `\u5317\u6781\u72D0-WARP-${region}` : "\u5317\u6781\u72D0-WARP-Cloudflare")).trim().slice(0, 80);
  return {
    id,
    kind,
    label,
    createdAt,
    updatedAt,
    profile: {
      privateKey,
      v4,
      v6,
      peerPublicKey,
      ...presharedKey ? { presharedKey } : {},
      reserved,
      endpoint
    },
    options: {
      region,
      strictRegion,
      wssTunnel,
      avoidRegions,
      endpoint
    },
    wireguardConf: typeof raw.wireguardConf === "string" ? raw.wireguardConf.slice(0, 8192) : "",
    singbox: typeof raw.singbox === "string" ? raw.singbox.slice(0, 32768) : "",
    karing: typeof raw.karing === "string" ? raw.karing.slice(0, 32768) : "",
    nekobox: typeof raw.nekobox === "string" ? raw.nekobox.slice(0, 32768) : "",
    v2rayng: typeof raw.v2rayng === "string" ? raw.v2rayng.slice(0, 32768) : "",
    wireguardLink: typeof raw.wireguardLink === "string" ? raw.wireguardLink.slice(0, 4096) : "",
    confFileName: String(raw.confFileName || "bjh-warp.conf").trim().slice(0, 64),
    zipFileName: String(raw.zipFileName || "bjh-warp.zip").trim().slice(0, 64),
    singboxFileName: String(raw.singboxFileName || "beijihu-warp-singbox.json").trim().slice(0, 64)
  };
}
function mergeWarpHistoryLists(baseList = [], incomingList = []) {
  const byId = /* @__PURE__ */ new Map();
  for (const list of [baseList, incomingList]) {
    if (!Array.isArray(list)) continue;
    for (const raw of list) {
      const clean = sanitizeWarpHistoryEntry(raw);
      if (!clean) continue;
      const prev = byId.get(clean.id);
      if (!prev || Date.parse(clean.updatedAt) >= Date.parse(prev.updatedAt)) {
        byId.set(clean.id, clean);
      }
    }
  }
  return Array.from(byId.values()).sort((a, b) => Date.parse(b.updatedAt || b.createdAt) - Date.parse(a.updatedAt || a.createdAt)).slice(0, MAX_WARP_HISTORY);
}
async function persistWarpHistory(env = {}, items = []) {
  const clean = mergeWarpHistoryLists(items, []);
  memoryWarpHistory = clean;
  const serialized = JSON.stringify(clean);
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)"
      ).run();
      await env.DB.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).bind("warp_history", serialized).run();
      return { backend: "D1", persistent: true, items: clean };
    } catch {
    }
  }
  if (env.KV && typeof env.KV.put === "function") {
    try {
      await env.KV.put("warp_history", serialized);
      return { backend: "KV", persistent: true, items: clean };
    } catch {
    }
  }
  return { backend: "\u5185\u5B58\u4F1A\u8BDD (\u672A\u7ED1\u5B9A KV/D1\uFF0C\u4EC5\u5F53\u524D\u4F1A\u8BDD\u4E0E\u672C\u5730\u7F13\u5B58)", persistent: false, items: clean };
}
async function loadWarpHistory(env = {}) {
  let rawList = null;
  let backend = "\u5185\u5B58\u4F1A\u8BDD (\u672A\u7ED1\u5B9A KV/D1)";
  let persistent = false;
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ?").bind("warp_history").first();
      backend = "D1";
      persistent = true;
      if (row && row.value) rawList = JSON.parse(String(row.value));
    } catch {
    }
  }
  if (!rawList && env.KV && typeof env.KV.get === "function") {
    try {
      const raw = await env.KV.get("warp_history");
      if (!persistent) {
        backend = "KV";
        persistent = true;
      }
      if (raw) rawList = JSON.parse(raw);
    } catch {
    }
  }
  if (!persistent && !rawList && memoryWarpHistory.length > 0) {
    rawList = memoryWarpHistory;
  }
  const items = mergeWarpHistoryLists(Array.isArray(rawList) ? rawList : [], []);
  return { backend, persistent, items };
}
async function saveWarpHistoryItem(env = {}, item, fallbackClientItems = []) {
  const clean = sanitizeWarpHistoryEntry(item);
  if (!clean) {
    throw new Error("WireGuard \u5386\u53F2\u8BB0\u5F55\u683C\u5F0F\u65E0\u6548\uFF08\u7F3A\u5C11\u5BC6\u94A5\u6216\u63A5\u53E3\u5730\u5740\uFF09");
  }
  const current = await loadWarpHistory(env);
  const base = current.persistent ? current.items : mergeWarpHistoryLists(Array.isArray(fallbackClientItems) ? fallbackClientItems : [], current.items);
  const merged = mergeWarpHistoryLists(base, [clean]);
  return persistWarpHistory(env, merged);
}
async function deleteWarpHistoryItem(env = {}, id) {
  const targetId = String(id || "").trim();
  const current = await loadWarpHistory(env);
  const filtered = current.items.filter((item) => item.id !== targetId);
  return persistWarpHistory(env, filtered);
}
async function clearWarpHistory(env = {}) {
  return persistWarpHistory(env, []);
}
async function syncWarpHistory(env = {}, clientItems = []) {
  const current = await loadWarpHistory(env);
  const merged = mergeWarpHistoryLists(current.items, Array.isArray(clientItems) ? clientItems : []);
  return persistWarpHistory(env, merged);
}
async function checkStorageHealth(env = {}, platform = "cloudflare") {
  const isDiskKv = Boolean(env.KV_FILE || env.DATA_DIR || platform === "docker");
  const checkKv = async () => {
    if (!env.KV || typeof env.KV.get !== "function") {
      return {
        bound: false,
        ok: false,
        state: "unbound",
        kind: isDiskKv ? "\u78C1\u76D8 KV" : "KV \u5B58\u50A8",
        latencyMs: null,
        label: "\u672A\u7ED1\u5B9A\uFF08\u4F7F\u7528\u73AF\u5883\u53D8\u91CF/\u5185\u5B58\uFF09"
      };
    }
    const startedAt = Date.now();
    try {
      await env.KV.get("__health_check__");
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return {
        bound: true,
        ok: true,
        state: "connected",
        kind: isDiskKv ? "\u78C1\u76D8 KV" : "KV \u5B58\u50A8",
        latencyMs,
        label: `${isDiskKv ? "\u78C1\u76D8 KV" : "KV"} \u5DF2\u8FDE\u63A5 (${latencyMs}ms)`
      };
    } catch (err) {
      return {
        bound: true,
        ok: false,
        state: "error",
        kind: isDiskKv ? "\u78C1\u76D8 KV" : "KV \u5B58\u50A8",
        latencyMs: Math.max(0, Date.now() - startedAt),
        error: String(err?.message || err),
        label: `KV \u8FDE\u63A5\u5F02\u5E38: ${String(err?.message || err).slice(0, 60)}`
      };
    }
  };
  const checkDb = async () => {
    if (!env.DB || typeof env.DB.prepare !== "function") {
      return {
        bound: false,
        ok: false,
        state: "unbound",
        kind: "D1 \u6570\u636E\u5E93",
        latencyMs: null,
        label: "\u672A\u7ED1\u5B9A\uFF08\u53EF\u9009\uFF09"
      };
    }
    const startedAt = Date.now();
    try {
      await env.DB.prepare("SELECT 1 AS ok").first();
      const latencyMs = Math.max(0, Date.now() - startedAt);
      return {
        bound: true,
        ok: true,
        state: "connected",
        kind: "D1 \u6570\u636E\u5E93",
        latencyMs,
        label: `D1 \u6570\u636E\u5E93\u5DF2\u8FDE\u63A5 (${latencyMs}ms)`
      };
    } catch (err) {
      return {
        bound: true,
        ok: false,
        state: "error",
        kind: "D1 \u6570\u636E\u5E93",
        latencyMs: Math.max(0, Date.now() - startedAt),
        error: String(err?.message || err),
        label: `\u6570\u636E\u5E93\u8FDE\u63A5\u5F02\u5E38: ${String(err?.message || err).slice(0, 60)}`
      };
    }
  };
  const [kv, db] = await Promise.all([checkKv(), checkDb()]);
  return {
    kv,
    db,
    checkedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// src/proxy-handler.js
function extractWsOverrides(requestUrl) {
  const out = {};
  try {
    const url = new URL(requestUrl);
    const qProxy = url.searchParams.get("proxyip") || url.searchParams.get("PROXYIP");
    if (qProxy) out.proxyIP = qProxy;
    const qSocks5 = url.searchParams.get("socks5") || url.searchParams.get("SOCKS5");
    const qHttp = url.searchParams.get("http") || url.searchParams.get("HTTP");
    if (qSocks5) out.upstreamProxy = qSocks5.includes("://") ? qSocks5 : `socks5://${qSocks5}`;
    else if (qHttp) out.upstreamProxy = qHttp.includes("://") ? qHttp : `http://${qHttp}`;
    const qRelay = url.searchParams.get("socks5relay");
    if (qRelay === "1" || qRelay === "true") out.socks5Relay = true;
    const qNat64 = url.searchParams.get("nat64");
    if (qNat64) out.nat64 = qNat64;
    const qRegion = url.searchParams.get("region") || url.searchParams.get("country");
    if (qRegion) out.region = normalizeRegionCode(qRegion);
    const qAvoid = url.searchParams.get("avoid") || url.searchParams.get("exclude");
    if (qAvoid) out.avoidRegions = parseAvoidRegions(qAvoid);
    const qStrict = url.searchParams.get("strict");
    if (qStrict === "1" || qStrict === "true") out.strictRegion = true;
    const qLandingFirst = url.searchParams.get("landingFirst");
    if (qLandingFirst === "1" || qLandingFirst === "true") out.landingFirst = true;
    const path = decodeURIComponent(url.pathname);
    const proxyMatch = path.match(/\/proxyip=([^/]+)/i);
    if (proxyMatch && !out.proxyIP) out.proxyIP = proxyMatch[1];
    const regionMatch = path.match(/\/region=([a-z]{2})/i);
    if (regionMatch && !out.region) out.region = normalizeRegionCode(regionMatch[1]);
    const avoidMatch = path.match(/\/avoid=([^/]+)/i);
    if (avoidMatch && !out.avoidRegions) out.avoidRegions = parseAvoidRegions(avoidMatch[1]);
    const strictMatch = path.match(/\/strict=(1|true)/i);
    if (strictMatch && out.strictRegion === void 0) out.strictRegion = true;
    const socksMatch = path.match(/\/socks5=([^/]+)/i);
    if (socksMatch && !out.upstreamProxy) {
      out.upstreamProxy = socksMatch[1].includes("://") ? socksMatch[1] : `socks5://${socksMatch[1]}`;
    }
    const httpMatch = path.match(/\/http=([^/]+)/i);
    if (httpMatch && !out.upstreamProxy) {
      out.upstreamProxy = httpMatch[1].includes("://") ? httpMatch[1] : `http://${httpMatch[1]}`;
    }
  } catch {
  }
  return out;
}
function selectSmartNonAvoidedExit(regionExits = {}, avoidRegions = []) {
  if (!regionExits || typeof regionExits !== "object" || !avoidRegions.length) return "";
  const avoidSet = new Set(parseAvoidRegions(avoidRegions));
  for (const [code, spec] of Object.entries(regionExits)) {
    const cc = normalizeRegionCode(code);
    if (!cc || avoidSet.has(cc) || !spec) continue;
    return spec;
  }
  return "";
}
function createProxyRuntime(connectFn, udpConnectFn = null) {
  async function probeRegionEgress({
    region = "",
    regionExits = {},
    proxyIP = "",
    upstreamProxy = "",
    socks5Relay = false,
    nat64 = "",
    avoidRegions = [],
    landingFirst = false,
    strictRegion = false,
    dohUrl = ""
  } = {}) {
    const cleanAvoid = parseAvoidRegions(avoidRegions);
    const cc = normalizeRegionCode(region);
    let rawSpec = cc && regionExits && !cleanAvoid.includes(cc) ? regionExits[cc] || "" : "";
    if (!rawSpec && !cc && cleanAvoid.length) {
      rawSpec = selectSmartNonAvoidedExit(regionExits, cleanAvoid);
    }
    const regionSpec = parseRegionExitSpec(rawSpec);
    const dohUrls = dohUrl ? [dohUrl, "https://1.1.1.1/dns-query", "https://dns.google/dns-query"] : void 0;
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
      dohUrls
    });
  }
  async function runConnectionDiagnostics({
    proxyIP = "",
    upstreamProxy = "",
    socks5Relay = false,
    nat64 = "",
    landingFirst = false,
    dohUrl = "",
    testProxyIP = ""
  } = {}) {
    const dohUrls = dohUrl ? [dohUrl, "https://1.1.1.1/dns-query", "https://dns.google/dns-query"] : void 0;
    return probeTrueConnection({
      connectFn,
      proxyIP,
      upstreamProxy,
      socks5Relay,
      nat64,
      landingFirst,
      dohUrls,
      testProxyIP
    });
  }
  async function vlessOverWSHandler(request, expectedUUID, proxyOrOptions = "") {
    const baseOpts = typeof proxyOrOptions === "string" ? { proxyIP: proxyOrOptions } : { ...proxyOrOptions || {} };
    const overrides = extractWsOverrides(request.url);
    const avoidRegions = parseAvoidRegions(
      overrides.avoidRegions?.length ? overrides.avoidRegions : baseOpts.avoidRegions || []
    );
    const regionCode = overrides.region || normalizeRegionCode(baseOpts.region || "");
    let rawRegionSpec = regionCode && baseOpts.regionExits && !avoidRegions.includes(regionCode) ? baseOpts.regionExits[regionCode] || "" : "";
    if (!rawRegionSpec && !regionCode && overrides.avoidRegions?.length) {
      rawRegionSpec = selectSmartNonAvoidedExit(baseOpts.regionExits, avoidRegions);
    }
    const regionSpec = parseRegionExitSpec(rawRegionSpec);
    const trojanPasswords = Array.isArray(baseOpts.trojanPasswords) && baseOpts.trojanPasswords.length ? baseOpts.trojanPasswords : [expectedUUID].filter(Boolean);
    const expectedTrojanHashes = [...new Set(trojanPasswords.filter(Boolean).map((pw) => sha224Hex(pw)))];
    const ssPasswords = Array.isArray(baseOpts.ssPasswords) && baseOpts.ssPasswords.length ? baseOpts.ssPasswords : trojanPasswords;
    const ssSpecs = buildShadowsocksKeySpecs(ssPasswords);
    const opts = {
      proxyIP: overrides.proxyIP || baseOpts.proxyIP || "",
      upstreamProxy: overrides.upstreamProxy || baseOpts.upstreamProxy || "",
      socks5Relay: overrides.socks5Relay ?? Boolean(baseOpts.socks5Relay),
      nat64: overrides.nat64 || baseOpts.nat64 || "",
      regionProxyIP: regionSpec.proxyIP,
      regionUpstreamProxy: regionSpec.upstreamProxy,
      regionNat64: regionSpec.nat64,
      avoidRegions,
      landingFirst: overrides.landingFirst ?? Boolean(baseOpts.landingFirst),
      strictRegion: overrides.strictRegion ?? Boolean(baseOpts.strictRegion),
      preferProxyOverCfIp: Boolean(baseOpts.preferProxyOverCfIp),
      dohUrls: baseOpts.dohUrl ? [baseOpts.dohUrl, "https://1.1.1.1/dns-query", "https://dns.google/dns-query"] : void 0
    };
    const wsPair = typeof baseOpts.createWebSocketPair === "function" ? baseOpts.createWebSocketPair() : new WebSocketPair();
    const [client, server] = Object.values(wsPair);
    server.accept();
    const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
    const earlyData = decodeEarlyData(earlyDataHeader);
    let tcpBridge = null;
    let udpRelay = null;
    let ssCodec = null;
    let protocolMode = "vless";
    let isDnsQuery = false;
    let udpHeaderSent = false;
    let headerParsed = false;
    let initialHeaderBuffer = new Uint8Array(0);
    let vlessVersion = new Uint8Array([0, 0]);
    const waitUntil = typeof baseOpts.waitUntil === "function" ? baseOpts.waitUntil : null;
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
        server.addEventListener("message", (event) => {
          safeEnqueue(event.data);
        });
        server.addEventListener("close", () => {
          streamClosed = true;
          safeCloseWebSocket(server);
          try {
            controller.close();
          } catch {
          }
        });
        server.addEventListener("error", (err) => {
          streamClosed = true;
          console.error("Server WS Error:", err);
          try {
            controller.error(err);
          } catch {
          }
        });
      },
      cancel() {
        safeCloseWebSocket(server);
        if (tcpBridge) tcpBridge.close();
        if (udpRelay) udpRelay.close();
      }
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
              ssSpecs
            });
            if (parsed.hasError) {
              if (parsed.needMore && initialHeaderBuffer.byteLength < 4096) {
                continue;
              }
              console.error("Proxy Header Error:", parsed.message);
              safeCloseWebSocket(server);
              return;
            }
            headerParsed = true;
            protocolMode = parsed.protocol || "vless";
            vlessVersion = parsed.version || new Uint8Array([0]);
            ssCodec = parsed.ssCodec || null;
            const initialPayload = protocolMode === "shadowsocks" ? parsed.initialPayload || new Uint8Array(0) : initialHeaderBuffer.subarray(parsed.payloadIndex);
            initialHeaderBuffer = new Uint8Array(0);
            if (parsed.isUDP) {
              if (protocolMode === "trojan") {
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
                    remotePort: parsed.remotePort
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
                  headerAlreadySent: udpHeaderSent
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
              sendResponseHeader: protocolMode === "vless",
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
              waitUntil
            });
            if (!tcpBridge) {
              safeCloseWebSocket(server);
              return;
            }
          } else if (isDnsQuery) {
            if (protocolMode === "trojan") {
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
        console.error("Proxy loop exception:", err);
      } finally {
        safeCloseWebSocket(server);
        if (tcpBridge) tcpBridge.close();
        if (udpRelay) udpRelay.close();
      }
    })();
    if (waitUntil) {
      waitUntil(proxyLoopPromise.catch(() => {
      }));
    }
    const responseHeaders = new Headers();
    if (earlyDataHeader && !earlyData) {
      const firstProto = earlyDataHeader.split(",")[0].trim();
      if (firstProto && firstProto.length <= 32 && /^[a-zA-Z0-9._-]+$/.test(firstProto)) {
        responseHeaders.set("Sec-WebSocket-Protocol", firstProto);
      }
    }
    if (typeof baseOpts.onServerReady === "function") {
      baseOpts.onServerReady({ client, server, responseHeaders });
      return { status: 101, client, server, headers: responseHeaders };
    }
    return new Response(null, {
      status: 101,
      webSocket: client,
      headers: responseHeaders
    });
  }
  return {
    vlessOverWSHandler,
    probeRegionEgress,
    runConnectionDiagnostics
  };
}

// src/nodes.js
var DEFAULT_PREFERRED = [
  { addr: "104.16.132.229", port: 443, note: "\u4F18\u900901\xB7CF\u7535\u4FE1\u79FB\u52A8", tag: "best" },
  { addr: "104.17.148.22", port: 443, note: "\u4F18\u900902\xB7CF\u901A\u7528", tag: "best" },
  { addr: "104.18.21.81", port: 443, note: "\u4F18\u900903\xB7CF\u8054\u901A", tag: "best" },
  { addr: "104.21.64.11", port: 443, note: "\u4F18\u900904\xB7CF\u8FB9\u7F18", tag: "stable" },
  { addr: "104.24.22.15", port: 443, note: "\u4F18\u900905\xB7CF\u5747\u8861", tag: "stable" },
  { addr: "172.64.155.12", port: 443, note: "\u4F18\u900906\xB7CF\u5317\u7F8E", tag: "stable" },
  { addr: "172.67.180.33", port: 443, note: "\u4F18\u900907\xB7CF\u4E9A\u592A", tag: "best" },
  { addr: "162.159.135.42", port: 443, note: "\u4F18\u900908\xB7CF\u9AD8\u901F", tag: "stable" },
  { addr: "188.114.96.3", port: 443, note: "\u4F18\u900909\xB7CF\u6B27\u6D32", tag: "stable" },
  { addr: "198.41.209.140", port: 443, note: "\u4F18\u900910\xB7CF\u5907\u7528", tag: "stable" }
];
var HTTP_PORTS = [80, 8080, 8880, 2052, 2082, 2086, 2095];
var SS_METHOD = "aes-128-gcm";
var DEFAULT_ECH_CONFIG = "cloudflare-ech.com+https://dns.alidns.com/dns-query";
var DEFAULT_WS_PATH = "/?ed=2560";
function stripEarlyDataQuery(rawQuery) {
  const parts = String(rawQuery || "").split("&").filter((kv) => kv && !/^ed=/i.test(kv));
  return parts.join("&");
}
function buildRegionWsPath(baseWsPath, regionCode, strictRegion = false, extraOpts = {}) {
  const omitEarlyData = Boolean(extraOpts && extraOpts.omitEarlyData);
  const avoidList = parseAvoidRegions(extraOpts && extraOpts.avoidRegions || []);
  const cleanBase = sanitizeWsPathInput(baseWsPath);
  const normalized = omitEarlyData ? cleanBase || "/" : normalizeWsPath(cleanBase);
  const qIdx = normalized.indexOf("?");
  const rawPath = qIdx === -1 ? normalized : normalized.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? omitEarlyData ? "" : "ed=2560" : normalized.slice(qIdx + 1);
  let path = rawPath.replace(/\/+$/, "");
  const cc = normalizeRegionCode(regionCode);
  if (cc) {
    path += `/region=${encodeURIComponent(cc)}`;
  } else if (avoidList.length > 0) {
    path += `/avoid=${encodeURIComponent(avoidList.join(","))}`;
  }
  if (strictRegion) {
    path += "/strict=1";
  }
  if (!path) path = "/";
  if (!path.startsWith("/")) path = `/${path}`;
  const finalQuery = omitEarlyData ? stripEarlyDataQuery(rawQuery) : rawQuery;
  return finalQuery ? `${path}?${finalQuery}` : path;
}
function toBase64(str) {
  if (typeof btoa === "function") {
    return btoa(unescape(encodeURIComponent(str)));
  }
  if (typeof globalThis.Buffer !== "undefined") {
    return globalThis.Buffer.from(str).toString("base64");
  }
  return "";
}
function toBase64Url(str) {
  return toBase64(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function normalizeWsPath(p) {
  if (!p) return DEFAULT_WS_PATH;
  let path = p.startsWith("/") ? p : `/${p}`;
  if (!path.includes("?")) {
    path += "?ed=2560";
  } else if (!path.includes("ed=")) {
    path += "&ed=2560";
  }
  return path;
}
function splitAddrAndPort(rawAddr) {
  const s = String(rawAddr || "").trim();
  if (!s) return { addr: "", port: void 0 };
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end !== -1) {
      const host = s.slice(1, end).trim();
      const rest = s.slice(end + 1).trim();
      if (rest.startsWith(":")) {
        const p = Number(rest.slice(1));
        if (Number.isInteger(p) && p >= 1 && p <= 65535) return { addr: host, port: p };
      }
      return { addr: host, port: void 0 };
    }
  }
  const firstColon = s.indexOf(":");
  const lastColon = s.lastIndexOf(":");
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = s.slice(0, firstColon).trim();
    const p = Number(s.slice(firstColon + 1).trim());
    if (host && Number.isInteger(p) && p >= 1 && p <= 65535) {
      return { addr: host, port: p };
    }
  }
  return { addr: s, port: void 0 };
}
function formatUriHost(addr) {
  if (!addr) return "";
  if (addr.includes(":") && !addr.startsWith("[")) return `[${addr}]`;
  return addr;
}
function parsePreferred(envValue) {
  if (!envValue) return [];
  const raw = String(envValue).trim();
  if (!raw || /^(?:direct|host)$/i.test(raw)) return [];
  const items = raw.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean).map((s) => {
    const hashIndex = s.indexOf("#");
    const rawAddr = hashIndex === -1 ? s : s.slice(0, hashIndex);
    const rawNote = hashIndex === -1 ? "" : s.slice(hashIndex + 1);
    const { addr, port } = splitAddrAndPort(rawAddr);
    return { addr, port, note: (rawNote || "\u81EA\u5B9A\u4E49").trim() };
  }).filter((item) => Boolean(item.addr));
  return items;
}
function vlessLink({
  uuid,
  address,
  port,
  host,
  name,
  wsPath,
  enableFragment = false,
  enableEch = false,
  tls = void 0
}) {
  const useTls = tls !== void 0 ? Boolean(tls) : !HTTP_PORTS.includes(Number(port));
  const params = new URLSearchParams({
    path: wsPath || DEFAULT_WS_PATH,
    security: useTls ? "tls" : "none",
    encryption: "none",
    ...useTls ? { insecure: "0" } : {},
    host,
    type: "ws",
    ...useTls ? {
      allowInsecure: "0",
      sni: host,
      fp: "chrome",
      alpn: "http/1.1",
      ...enableFragment ? { fragment: "10-20,10-20,tlshello" } : {},
      ...enableEch ? { ech: DEFAULT_ECH_CONFIG } : {}
    } : {}
  });
  return `vless://${uuid}@${formatUriHost(address)}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}
function shadowsocksLink({ method = SS_METHOD, password, address, port, host, name, wsPath, tls = void 0 }) {
  const useTls = tls !== void 0 ? Boolean(tls) : !HTTP_PORTS.includes(Number(port));
  const userInfo = `${method}:${password}`;
  const base64User = toBase64Url(userInfo);
  const resolvedPath = wsPath || DEFAULT_WS_PATH;
  const pluginOpts = useTls ? `v2ray-plugin;mode=websocket;tls;mux=0;host=${host};path=${resolvedPath}` : `v2ray-plugin;mode=websocket;mux=0;host=${host};path=${resolvedPath}`;
  const pluginParam = encodeURIComponent(pluginOpts);
  return `ss://${base64User}@${formatUriHost(address)}:${port}/?plugin=${pluginParam}#${encodeURIComponent(name)}`;
}
function escapeYaml(str) {
  return String(str ?? "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}
function resolveEndpoints(cfg) {
  const rawPref = String(cfg.preferred || "").trim();
  if (/^(?:direct|host)$/i.test(rawPref)) {
    const directPort = Number(cfg.directPort) || (cfg.directTls === false ? 80 : 443);
    return [{ addr: cfg.host, port: directPort, note: "\u76F4\u8FDE\u5165\u53E3", tag: "stable" }];
  }
  if (cfg.randomPreferred) {
    return selectNetworkPreferredIPs({
      networkKey: cfg.networkKey || "GLOBAL",
      count: Math.max(10, Math.min(Number(cfg.count) || 12, 16)),
      seed: cfg.randomSeed ?? null
    });
  }
  const preferred = parsePreferred(cfg.preferred);
  if (preferred.length) return preferred;
  if (cfg.autoDirect) {
    const directPort = Number(cfg.directPort) || (cfg.directTls === false ? 80 : 443);
    return [{ addr: cfg.host, port: directPort, note: "\u76F4\u8FDE\u5F53\u524D\u5B9E\u4F8B", tag: "best" }];
  }
  return DEFAULT_PREFERRED;
}
function resolveCdnProviderConfigs(cfg) {
  const mode = normalizeCdnMode(cfg.cdn || cfg.cdnMode || "cloudflare");
  const cfHost = sanitizeDomainInput(cfg.host) || cfg.host;
  const cfEndpoints = resolveEndpoints(cfg);
  const txDomain = sanitizeDomainInput(cfg.tencentDomain) || cfHost;
  const txParsed = parsePreferred(cfg.tencentPreferredIPs || cfg.tencentPreferred || "");
  const txEndpoints = txParsed.length ? txParsed : [{ addr: txDomain, port: 443, note: "\u817E\u8BAF\u4E91CDN/EdgeOne", tag: "best" }];
  const aliDomain = sanitizeDomainInput(cfg.aliyunDomain) || cfHost;
  const aliParsed = parsePreferred(cfg.aliyunPreferredIPs || cfg.aliyunPreferred || "");
  const aliEndpoints = aliParsed.length ? aliParsed : [{ addr: aliDomain, port: 443, note: "\u963F\u91CC\u4E91CDN/ESA", tag: "best" }];
  const allDefs = {
    cloudflare: {
      provider: "cloudflare",
      label: "Cloudflare",
      prefixTag: "",
      host: cfHost,
      endpoints: cfEndpoints,
      omitEarlyData: Boolean(cfg.disableEarlyData)
    },
    tencent: {
      provider: "tencent",
      label: "\u817E\u8BAF\u4E91 CDN",
      prefixTag: "\u817E\u8BAF\u4E91-",
      host: txDomain,
      endpoints: txEndpoints,
      omitEarlyData: true
    },
    aliyun: {
      provider: "aliyun",
      label: "\u963F\u91CC\u4E91 CDN",
      prefixTag: "\u963F\u91CC\u4E91-",
      host: aliDomain,
      endpoints: aliEndpoints,
      omitEarlyData: true
    }
  };
  if (mode === "all") {
    const list = [allDefs.cloudflare];
    if (sanitizeDomainInput(cfg.tencentDomain) || txParsed.length || cfg.includeAllCdnFallback) {
      list.push(allDefs.tencent);
    }
    if (sanitizeDomainInput(cfg.aliyunDomain) || aliParsed.length || cfg.includeAllCdnFallback) {
      list.push(allDefs.aliyun);
    }
    if (list.length === 1) {
      list.push(allDefs.tencent, allDefs.aliyun);
    }
    return list;
  }
  return [allDefs[mode] || allDefs.cloudflare];
}
function buildNodes(cfg) {
  const uuid = cfg.uuid;
  const regionExits = cfg.regionExits || {};
  const strictRegion = Boolean(cfg.strictRegion);
  const enableFragment = Boolean(cfg.enableFragment);
  const enableEch = Boolean(cfg.enableEch);
  const regionFilter = cfg.region ? String(cfg.region).split(/[\s,]+/).map((s) => s.trim().toUpperCase()).filter(Boolean) : null;
  const activeRegions = regionFilter?.length ? POPULAR_REGIONS.filter((r) => regionFilter.includes(r.code)) : POPULAR_REGIONS;
  const regionPool = activeRegions.length ? activeRegions : POPULAR_REGIONS;
  const providers = resolveCdnProviderConfigs(cfg);
  const ssPassword = String(cfg.ssPassword || cfg.password || cfg.uuid || "");
  const ssMethod = String(cfg.ssMethod || SS_METHOD);
  const vless = [];
  const shadowsocks = [];
  for (const prov of providers) {
    const baseEndpoints = prov.endpoints;
    const provHost = prov.host;
    const noTlsRequested = Boolean(cfg.includeNoTls) && prov.provider === "cloudflare" && !baseEndpoints.some((e) => HTTP_PORTS.includes(Number(e.port)));
    const defaultCount = Math.max(regionPool.length, baseEndpoints.length, 10);
    const rawCount = Math.max(1, Math.min(Number(cfg.count) || defaultCount, 50));
    const count = providers.length > 1 && prov.provider !== "cloudflare" ? Math.min(rawCount, Math.max(baseEndpoints.length, Math.min(6, regionPool.length))) : rawCount;
    const makeWsPath = (regionCode, exitRaw) => buildRegionWsPath(cfg.wsPath, regionCode, strictRegion && Boolean(exitRaw), {
      omitEarlyData: prov.omitEarlyData
    });
    for (let i = 0; i < count; i++) {
      const p = baseEndpoints[i % baseEndpoints.length];
      const region = regionPool[i % regionPool.length];
      const exitRaw = regionExits[region.code] || "";
      const exitSpec = parseRegionExitSpec(exitRaw);
      const port = Number(p.port) || 443;
      const isDirectPortMatch = prov.provider === "cloudflare" && Number(cfg.directPort) > 0 && port === Number(cfg.directPort);
      const tls = prov.provider === "cloudflare" && cfg.forceNoTls === true ? false : isDirectPortMatch && typeof cfg.directTls === "boolean" ? cfg.directTls : !HTTP_PORTS.includes(port);
      const indexStr = String(i + 1).padStart(2, "0");
      const landingTag = exitRaw ? `\u72EC\u7ACB\u843D\u5730:${exitSpec.kind.toUpperCase()}` : p.note;
      const nodeWsPath = makeWsPath(region.code, exitRaw);
      const vlessName = `\u5317\u6781\u72D0-${prov.prefixTag}${indexStr}-${region.flag}${region.name}-${landingTag}`;
      vless.push({
        type: "vless",
        cdn: prov.provider,
        cdnLabel: prov.label,
        sniHost: provHost,
        omitEarlyData: prov.omitEarlyData,
        enableEch: tls && enableEch,
        name: vlessName,
        region: region.code,
        regionFlag: region.flag,
        regionName: region.name,
        landingConfigured: Boolean(exitRaw),
        landingType: exitSpec.kind,
        address: p.addr,
        port,
        tls,
        wsPath: nodeWsPath,
        isBest: Boolean(exitRaw) || p.tag === "best" || p.note.includes("\u4F18\u9009"),
        link: vlessLink({
          uuid,
          address: p.addr,
          port,
          host: provHost,
          name: vlessName,
          wsPath: nodeWsPath,
          enableFragment,
          enableEch,
          tls
        })
      });
      const ssName = `\u5317\u6781\u72D0-${prov.prefixTag}SS-${indexStr}-${region.flag}${region.name}-${landingTag}`;
      shadowsocks.push({
        type: "ss",
        cdn: prov.provider,
        cdnLabel: prov.label,
        sniHost: provHost,
        omitEarlyData: prov.omitEarlyData,
        method: ssMethod,
        password: ssPassword,
        name: ssName,
        region: region.code,
        regionFlag: region.flag,
        regionName: region.name,
        landingConfigured: Boolean(exitRaw),
        landingType: exitSpec.kind,
        address: p.addr,
        port,
        tls,
        wsPath: nodeWsPath,
        isBest: Boolean(exitRaw) || p.tag === "best" || p.note.includes("\u4F18\u9009"),
        link: shadowsocksLink({
          method: ssMethod,
          password: ssPassword,
          address: p.addr,
          port,
          host: provHost,
          name: ssName,
          wsPath: nodeWsPath,
          tls
        })
      });
    }
    if (noTlsRequested) {
      for (let i = 0; i < count; i++) {
        const p = baseEndpoints[i % baseEndpoints.length];
        const region = regionPool[i % regionPool.length];
        const exitRaw = regionExits[region.code] || "";
        const exitSpec = parseRegionExitSpec(exitRaw);
        const indexStr = String(count + i + 1).padStart(2, "0");
        const landingTag = exitRaw ? `\u72EC\u7ACB\u843D\u5730:${exitSpec.kind.toUpperCase()}-80` : `${p.note}-\u514DTLS(80)`;
        const nodeWsPath = makeWsPath(region.code, exitRaw);
        const vlessNoTlsName = `\u5317\u6781\u72D0-${prov.prefixTag}${indexStr}-${region.flag}${region.name}-${landingTag}`;
        vless.push({
          type: "vless",
          cdn: prov.provider,
          cdnLabel: prov.label,
          sniHost: provHost,
          omitEarlyData: prov.omitEarlyData,
          enableEch: false,
          name: vlessNoTlsName,
          region: region.code,
          regionFlag: region.flag,
          regionName: region.name,
          landingConfigured: Boolean(exitRaw),
          landingType: exitSpec.kind,
          address: p.addr,
          port: 80,
          tls: false,
          wsPath: nodeWsPath,
          isBest: false,
          link: vlessLink({
            uuid,
            address: p.addr,
            port: 80,
            host: provHost,
            name: vlessNoTlsName,
            wsPath: nodeWsPath,
            enableFragment: false,
            enableEch: false,
            tls: false
          })
        });
        const ssNoTlsName = `\u5317\u6781\u72D0-${prov.prefixTag}SS-${indexStr}-${region.flag}${region.name}-${landingTag}`;
        shadowsocks.push({
          type: "ss",
          cdn: prov.provider,
          cdnLabel: prov.label,
          sniHost: provHost,
          omitEarlyData: prov.omitEarlyData,
          method: ssMethod,
          password: ssPassword,
          name: ssNoTlsName,
          region: region.code,
          regionFlag: region.flag,
          regionName: region.name,
          landingConfigured: Boolean(exitRaw),
          landingType: exitSpec.kind,
          address: p.addr,
          port: 80,
          tls: false,
          wsPath: nodeWsPath,
          isBest: false,
          link: shadowsocksLink({
            method: ssMethod,
            password: ssPassword,
            address: p.addr,
            port: 80,
            host: provHost,
            name: ssNoTlsName,
            wsPath: nodeWsPath,
            tls: false
          })
        });
      }
    }
  }
  const empty = [];
  return {
    vless,
    vmess: empty,
    trojan: empty,
    shadowsocks,
    socks: empty,
    http: empty,
    wireguard: empty,
    hysteria2: empty,
    tuic: empty,
    items: vless
  };
}
function buildShadowsocksNodes(cfg) {
  return buildNodes(cfg).shadowsocks;
}
function buildSingboxOutboundsArray(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const outbounds = [];
  for (const n of nodes.vless) {
    const nodeHost = n.sniHost || cfg.host;
    const outbound = {
      type: "vless",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      flow: "",
      transport: {
        type: "ws",
        path: n.wsPath || normalizeWsPath(cfg.wsPath),
        headers: { Host: nodeHost },
        ...!n.omitEarlyData ? { max_early_data: 2560, early_data_header_name: "Sec-WebSocket-Protocol" } : {}
      }
    };
    if (n.tls !== false) {
      outbound.tls = {
        enabled: true,
        server_name: nodeHost,
        alpn: ["http/1.1"],
        utls: { enabled: true, fingerprint: "chrome" },
        ...enableEch ? { ech: { enabled: true } } : {}
      };
    }
    outbounds.push(outbound);
  }
  for (const n of nodes.shadowsocks) {
    const nodeHost = n.sniHost || cfg.host;
    const path = n.wsPath || normalizeWsPath(cfg.wsPath);
    outbounds.push({
      type: "shadowsocks",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      method: n.method || SS_METHOD,
      password: n.password,
      plugin: "v2ray-plugin",
      plugin_opts: n.tls !== false ? `tls;mux=0;host=${nodeHost};path=${path}` : `mux=0;host=${nodeHost};path=${path}`
    });
  }
  return outbounds;
}
function buildSingboxOutbounds(cfg) {
  return JSON.stringify(buildSingboxOutboundsArray(cfg), null, 2);
}
function buildSingboxShadowsocksOutbounds(cfg) {
  const ssNodes = buildShadowsocksNodes(cfg);
  const outbounds = ssNodes.map((n) => {
    const nodeHost = n.sniHost || cfg.host;
    const path = n.wsPath || normalizeWsPath(cfg.wsPath);
    return {
      type: "shadowsocks",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      method: n.method || SS_METHOD,
      password: n.password,
      plugin: "v2ray-plugin",
      plugin_opts: n.tls !== false ? `tls;mux=0;host=${nodeHost};path=${path}` : `mux=0;host=${nodeHost};path=${path}`
    };
  });
  return JSON.stringify(outbounds, null, 2);
}
function buildClashShadowsocksProxies(cfg) {
  const ssNodes = buildShadowsocksNodes(cfg);
  if (!ssNodes.length) return "proxies: []";
  const lines = ["proxies:"];
  for (const n of ssNodes) {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    lines.push(`  - name: "${escapeYaml(n.name)}"`);
    lines.push(`    type: ss`);
    lines.push(`    server: ${n.address}`);
    lines.push(`    port: ${n.port}`);
    lines.push(`    cipher: ${n.method || SS_METHOD}`);
    lines.push(`    password: "${escapeYaml(n.password)}"`);
    lines.push(`    plugin: v2ray-plugin`);
    lines.push(`    plugin-opts:`);
    lines.push(`      mode: websocket`);
    lines.push(`      tls: ${useTls ? "true" : "false"}`);
    lines.push(`      mux: false`);
    lines.push(`      host: ${nodeHost}`);
    if (useTls) lines.push(`      servername: ${nodeHost}`);
    lines.push(`      path: "${escapeYaml(n.wsPath || normalizeWsPath(cfg.wsPath))}"`);
    lines.push(`    udp: false`);
  }
  lines.push("");
  lines.push("proxy-groups:");
  lines.push('  - name: "\u{1F510} \u5317\u6781\u72D0-Shadowsocks"');
  lines.push("    type: select");
  lines.push("    proxies:");
  lines.push('      - "\u26A1 SS\u81EA\u52A8\u6D4B\u901F"');
  for (const n of ssNodes) {
    lines.push(`      - "${escapeYaml(n.name)}"`);
  }
  lines.push('  - name: "\u26A1 SS\u81EA\u52A8\u6D4B\u901F"');
  lines.push("    type: url-test");
  lines.push("    url: https://www.gstatic.com/generate_204");
  lines.push("    interval: 300");
  lines.push("    proxies:");
  for (const n of ssNodes) {
    lines.push(`      - "${escapeYaml(n.name)}"`);
  }
  return lines.join("\n");
}
function buildSingboxClientConfig(cfg) {
  const outbounds = buildSingboxOutboundsArray(cfg);
  if (!outbounds.length) throw new Error("\u6CA1\u6709\u53EF\u7528\u7684\u51FA\u7AD9\u914D\u7F6E");
  const tags = outbounds.map((o) => o.tag);
  return JSON.stringify(
    {
      log: { level: "warn" },
      dns: {
        servers: [
          {
            tag: "remote-doh",
            type: "https",
            server: "8.8.8.8",
            server_port: 443,
            path: "/dns-query",
            detour: "\u{1F680} \u5317\u6781\u72D0-\u5168\u7403\u5207\u6362"
          },
          {
            tag: "direct-dns",
            type: "local"
          }
        ],
        final: "remote-doh",
        strategy: "prefer_ipv4"
      },
      inbounds: [
        { type: "http", tag: "local-http", listen: "127.0.0.1", listen_port: 2080 },
        { type: "socks", tag: "local-socks", listen: "127.0.0.1", listen_port: 1080 }
      ],
      outbounds: [
        {
          type: "selector",
          tag: "\u{1F680} \u5317\u6781\u72D0-\u5168\u7403\u5207\u6362",
          outbounds: ["\u26A1 \u81EA\u52A8\u4F18\u9009", ...tags],
          default: "\u26A1 \u81EA\u52A8\u4F18\u9009"
        },
        {
          type: "urltest",
          tag: "\u26A1 \u81EA\u52A8\u4F18\u9009",
          outbounds: tags,
          url: "https://www.gstatic.com/generate_204",
          interval: "5m",
          tolerance: 50
        },
        ...outbounds,
        { type: "direct", tag: "direct" }
      ],
      route: {
        rules: [
          { action: "sniff" },
          { protocol: "dns", action: "hijack-dns" },
          { ip_is_private: true, outbound: "direct" }
        ],
        default_domain_resolver: "direct-dns",
        final: "\u{1F680} \u5317\u6781\u72D0-\u5168\u7403\u5207\u6362",
        auto_detect_interface: true
      }
    },
    null,
    2
  );
}
function buildKaringClientConfig(cfg) {
  const outbounds = buildSingboxOutboundsArray(cfg);
  if (!outbounds.length) throw new Error("\u6CA1\u6709\u53EF\u7528\u7684\u51FA\u7AD9\u914D\u7F6E");
  const tags = outbounds.map((o) => o.tag);
  return JSON.stringify(
    {
      log: { level: "warn" },
      dns: {
        servers: [
          {
            tag: "remote-doh",
            type: "https",
            server: "8.8.8.8",
            server_port: 443,
            path: "/dns-query",
            detour: "\u{1F680} Karing-\u5317\u6781\u72D0\u5207\u6362"
          },
          {
            tag: "direct-dns",
            type: "local"
          }
        ],
        final: "remote-doh",
        strategy: "prefer_ipv4"
      },
      inbounds: [
        {
          type: "tun",
          tag: "tun-in",
          address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
          mtu: 1400,
          auto_route: true,
          strict_route: false,
          stack: "mixed"
        },
        { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 }
      ],
      outbounds: [
        {
          type: "selector",
          tag: "\u{1F680} Karing-\u5317\u6781\u72D0\u5207\u6362",
          outbounds: ["\u26A1 \u81EA\u52A8\u6D4B\u901F", ...tags],
          default: "\u26A1 \u81EA\u52A8\u6D4B\u901F"
        },
        {
          type: "urltest",
          tag: "\u26A1 \u81EA\u52A8\u6D4B\u901F",
          outbounds: tags,
          url: "https://www.gstatic.com/generate_204",
          interval: "5m",
          tolerance: 50
        },
        ...outbounds,
        { type: "direct", tag: "direct" }
      ],
      route: {
        rules: [
          { action: "sniff" },
          { protocol: "dns", action: "hijack-dns" },
          { ip_is_private: true, outbound: "direct" }
        ],
        default_domain_resolver: "direct-dns",
        final: "\u{1F680} Karing-\u5317\u6781\u72D0\u5207\u6362",
        auto_detect_interface: true
      }
    },
    null,
    2
  );
}
function buildNekoboxClientConfig(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const outbounds = [];
  for (const n of nodes.vless) {
    const nodeHost = n.sniHost || cfg.host;
    const outbound = {
      type: "vless",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      flow: "",
      transport: {
        type: "ws",
        path: n.wsPath || normalizeWsPath(cfg.wsPath),
        headers: { Host: nodeHost },
        ...!n.omitEarlyData ? { max_early_data: 2560, early_data_header_name: "Sec-WebSocket-Protocol" } : {}
      }
    };
    if (n.tls !== false) {
      outbound.tls = {
        enabled: true,
        server_name: nodeHost,
        alpn: ["http/1.1"],
        utls: { enabled: true, fingerprint: "chrome" },
        ...enableEch ? { ech: { enabled: true } } : {}
      };
    }
    outbounds.push(outbound);
  }
  for (const n of nodes.shadowsocks) {
    const nodeHost = n.sniHost || cfg.host;
    const path = n.wsPath || normalizeWsPath(cfg.wsPath);
    outbounds.push({
      type: "shadowsocks",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      method: n.method || SS_METHOD,
      password: n.password,
      plugin: "v2ray-plugin",
      plugin_opts: n.tls !== false ? `tls;mux=0;host=${nodeHost};path=${path}` : `mux=0;host=${nodeHost};path=${path}`
    });
  }
  if (!outbounds.length) throw new Error("\u6CA1\u6709\u53EF\u7528\u7684 NekoBox \u51FA\u7AD9\u914D\u7F6E");
  const tags = outbounds.map((o) => o.tag);
  return JSON.stringify(
    {
      log: { level: "warn" },
      dns: {
        servers: [
          {
            tag: "remote-dns",
            address: "https://8.8.8.8/dns-query",
            detour: "\u{1F680} NekoBox-\u5317\u6781\u72D0"
          },
          {
            tag: "local-dns",
            address: "local",
            detour: "direct"
          }
        ],
        rules: [{ outbound: "any", server: "local-dns" }],
        final: "remote-dns",
        strategy: "prefer_ipv4"
      },
      inbounds: [
        {
          type: "tun",
          tag: "tun-in",
          inet4_address: "172.19.0.1/30",
          mtu: 1400,
          auto_route: true,
          strict_route: false,
          stack: "system",
          sniff: true
        },
        { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080, sniff: true }
      ],
      outbounds: [
        {
          type: "selector",
          tag: "\u{1F680} NekoBox-\u5317\u6781\u72D0",
          outbounds: ["\u26A1 \u81EA\u52A8\u4F18\u9009", ...tags],
          default: "\u26A1 \u81EA\u52A8\u4F18\u9009"
        },
        {
          type: "urltest",
          tag: "\u26A1 \u81EA\u52A8\u4F18\u9009",
          outbounds: tags,
          url: "https://www.gstatic.com/generate_204",
          interval: "5m",
          tolerance: 50
        },
        ...outbounds,
        { type: "direct", tag: "direct" },
        { type: "dns", tag: "dns-out" },
        { type: "block", tag: "block" }
      ],
      route: {
        rules: [
          { protocol: "dns", outbound: "dns-out" },
          { ip_is_private: true, outbound: "direct" }
        ],
        final: "\u{1F680} NekoBox-\u5317\u6781\u72D0",
        auto_detect_interface: true
      }
    },
    null,
    2
  );
}
function buildV2rayngClientConfig(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const vlessOutbounds = nodes.vless.map((n) => {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    return {
      tag: n.name,
      protocol: "vless",
      settings: {
        vnext: [
          {
            address: n.address,
            port: n.port,
            users: [{ id: cfg.uuid, encryption: "none" }]
          }
        ]
      },
      streamSettings: {
        network: "ws",
        security: useTls ? "tls" : "none",
        ...useTls ? {
          tlsSettings: {
            serverName: nodeHost,
            allowInsecure: false,
            fingerprint: "chrome",
            alpn: ["http/1.1"],
            ...enableEch ? { echConfigList: DEFAULT_ECH_CONFIG } : {}
          }
        } : {},
        wsSettings: {
          path: n.wsPath || normalizeWsPath(cfg.wsPath),
          host: nodeHost,
          headers: { Host: nodeHost }
        }
      }
    };
  });
  if (!vlessOutbounds.length) throw new Error("\u6CA1\u6709\u53EF\u7528\u7684 v2rayNG \u51FA\u7AD9\u914D\u7F6E");
  return JSON.stringify(
    {
      log: { loglevel: "warning" },
      dns: {
        servers: ["https+local://8.8.8.8/dns-query", "localhost"]
      },
      inbounds: [
        {
          tag: "socks-in",
          port: 10808,
          listen: "127.0.0.1",
          protocol: "socks",
          sniffing: { enabled: true, destOverride: ["http", "tls"] },
          settings: { auth: "noauth", udp: true }
        },
        {
          tag: "http-in",
          port: 10809,
          listen: "127.0.0.1",
          protocol: "http",
          sniffing: { enabled: true, destOverride: ["http", "tls"] },
          settings: { allowTransparent: false }
        }
      ],
      outbounds: [
        ...vlessOutbounds,
        { tag: "direct", protocol: "freedom", settings: {} },
        { tag: "block", protocol: "blackhole", settings: {} }
      ],
      routing: {
        domainStrategy: "IPIfNonMatch",
        rules: [
          { type: "field", ip: ["geoip:private"], outboundTag: "direct" },
          { type: "field", port: "0-65535", outboundTag: vlessOutbounds[0].tag }
        ]
      }
    },
    null,
    2
  );
}
function buildClashMetaProxies(cfg) {
  const nodes = buildNodes(cfg);
  const enableEch = Boolean(cfg.enableEch);
  const proxies = [];
  for (const n of nodes.vless) {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    proxies.push({
      name: n.name,
      type: "vless",
      server: n.address,
      port: n.port,
      uuid: cfg.uuid,
      cipher: "auto",
      tls: useTls,
      ...useTls ? {
        "client-fingerprint": "chrome",
        servername: nodeHost,
        alpn: ["http/1.1"],
        ...enableEch ? { "ech-opts": { enable: true } } : {}
      } : {},
      network: "ws",
      "ws-opts": {
        path: n.wsPath || normalizeWsPath(cfg.wsPath),
        headers: { Host: nodeHost },
        ...!n.omitEarlyData ? {
          "max-early-data": 2560,
          "early-data-header-name": "Sec-WebSocket-Protocol"
        } : {}
      },
      udp: true
    });
  }
  for (const n of nodes.shadowsocks) {
    const nodeHost = n.sniHost || cfg.host;
    const useTls = n.tls !== false;
    proxies.push({
      name: n.name,
      type: "ss",
      server: n.address,
      port: n.port,
      cipher: n.method || SS_METHOD,
      password: n.password,
      plugin: "v2ray-plugin",
      "plugin-opts": {
        mode: "websocket",
        tls: useTls,
        host: nodeHost,
        ...useTls ? { servername: nodeHost } : {},
        path: n.wsPath || normalizeWsPath(cfg.wsPath)
      },
      udp: false
    });
  }
  const yamlLines = ["proxies:"];
  for (const p of proxies) {
    yamlLines.push(`  - name: "${escapeYaml(p.name)}"`);
    yamlLines.push(`    type: ${p.type}`);
    yamlLines.push(`    server: ${p.server}`);
    yamlLines.push(`    port: ${p.port}`);
    if (p.uuid) yamlLines.push(`    uuid: ${p.uuid}`);
    if (p.password) yamlLines.push(`    password: "${escapeYaml(p.password)}"`);
    if (p.cipher) yamlLines.push(`    cipher: ${p.cipher}`);
    if (p.tls) yamlLines.push(`    tls: true`);
    if (p.servername) yamlLines.push(`    servername: ${p.servername}`);
    if (Array.isArray(p.alpn) && p.alpn.length) {
      yamlLines.push(`    alpn:`);
      for (const a of p.alpn) yamlLines.push(`      - ${a}`);
    }
    if (p["client-fingerprint"]) yamlLines.push(`    client-fingerprint: ${p["client-fingerprint"]}`);
    if (p["ech-opts"] && p["ech-opts"].enable) {
      yamlLines.push(`    ech-opts:`);
      yamlLines.push(`      enable: true`);
    }
    if (p.network) yamlLines.push(`    network: ${p.network}`);
    if (p["ws-opts"]) {
      yamlLines.push(`    ws-opts:`);
      yamlLines.push(`      path: "${escapeYaml(p["ws-opts"].path)}"`);
      yamlLines.push(`      headers:`);
      yamlLines.push(`        Host: ${p["ws-opts"].headers.Host}`);
      if (p["ws-opts"]["max-early-data"]) {
        yamlLines.push(`      max-early-data: ${p["ws-opts"]["max-early-data"]}`);
      }
      if (p["ws-opts"]["early-data-header-name"]) {
        yamlLines.push(`      early-data-header-name: ${p["ws-opts"]["early-data-header-name"]}`);
      }
    }
    if (p.plugin) {
      yamlLines.push(`    plugin: ${p.plugin}`);
      if (p["plugin-opts"]) {
        yamlLines.push(`    plugin-opts:`);
        yamlLines.push(`      mode: ${p["plugin-opts"].mode}`);
        yamlLines.push(`      tls: ${p["plugin-opts"].tls ? "true" : "false"}`);
        yamlLines.push(`      mux: false`);
        yamlLines.push(`      host: ${p["plugin-opts"].host}`);
        if (p["plugin-opts"].servername) yamlLines.push(`      servername: ${p["plugin-opts"].servername}`);
        yamlLines.push(`      path: "${escapeYaml(p["plugin-opts"].path)}"`);
      }
    }
    if (p.udp) yamlLines.push(`    udp: true`);
  }
  if (proxies.length) {
    yamlLines.push("");
    yamlLines.push("proxy-groups:");
    yamlLines.push('  - name: "\u{1F680} \u5317\u6781\u72D0\u5168\u7403\u8282\u70B9"');
    yamlLines.push("    type: select");
    yamlLines.push("    proxies:");
    yamlLines.push('      - "\u26A1 \u81EA\u52A8\u6D4B\u901F"');
    for (const p of proxies) {
      yamlLines.push(`      - "${escapeYaml(p.name)}"`);
    }
    yamlLines.push('  - name: "\u26A1 \u81EA\u52A8\u6D4B\u901F"');
    yamlLines.push("    type: url-test");
    yamlLines.push("    url: https://www.gstatic.com/generate_204");
    yamlLines.push("    interval: 300");
    yamlLines.push("    proxies:");
    for (const p of proxies) {
      yamlLines.push(`      - "${escapeYaml(p.name)}"`);
    }
  }
  return yamlLines.join("\n");
}
function buildSubscription(cfg, type = "all") {
  const nodes = buildNodes(cfg);
  let targetNodes = [];
  const t = (type || "all").toLowerCase();
  switch (t) {
    case "vless":
      targetNodes = nodes.vless;
      break;
    case "ss":
    case "shadowsocks":
      targetNodes = nodes.shadowsocks;
      break;
    case "vmess":
    case "trojan":
    case "socks":
    case "socks5":
    case "http":
    case "https":
    case "wireguard":
    case "warp":
    case "hysteria2":
    case "hy2":
    case "tuic":
      targetNodes = [];
      break;
    case "all":
    default:
      targetNodes = [...nodes.vless, ...nodes.shadowsocks];
      break;
  }
  const plain = targetNodes.map((n) => n.link).join("\n");
  return toBase64(plain);
}
function buildXrayVisionTemplate({ uuid, domain = "your-vps-domain.example.com" }) {
  return JSON.stringify(
    {
      inbounds: [{ listen: "127.0.0.1", port: 10808, protocol: "socks", settings: { udp: true } }],
      outbounds: [
        {
          protocol: "vless",
          settings: {
            vnext: [
              {
                address: domain,
                port: 443,
                users: [{ id: uuid, encryption: "none", flow: "xtls-rprx-vision" }]
              }
            ]
          },
          streamSettings: {
            network: "tcp",
            security: "tls",
            tlsSettings: { serverName: domain, fingerprint: "chrome", alpn: ["h2", "http/1.1"] }
          }
        }
      ]
    },
    null,
    2
  );
}

// src/auth.js
var COOKIE_NAME = "bjh_session";
async function resolvePassword(env) {
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ?").bind("password").first();
      if (row && row.value) return String(row.value);
    } catch {
    }
  }
  if (env.KV && typeof env.KV.get === "function") {
    try {
      const v = await env.KV.get("password");
      if (v) return v;
    } catch {
    }
  }
  return env.PASSWORD || "";
}
async function savePassword(env, password) {
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      await env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)"
      ).run();
      await env.DB.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).bind("password", password).run();
      return "D1";
    } catch {
    }
  }
  if (env.KV && typeof env.KV.put === "function") {
    try {
      await env.KV.put("password", password);
      return "KV";
    } catch {
    }
  }
  return null;
}
async function hmac(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function tokenSecret(env, password) {
  return `${env.UUID || ""}:${password}:bjh`;
}
async function createToken(env, password, ttl = 7 * 24 * 3600 * 1e3) {
  const exp = Date.now() + ttl;
  const payload = `${exp}`;
  const sig = await hmac(tokenSecret(env, password), payload);
  return `${payload}.${sig}`;
}
async function verifyToken(env, token) {
  if (!token || !token.includes(".")) return false;
  const password = await resolvePassword(env);
  const [payload, sig] = token.split(".");
  const exp = Number(payload);
  if (!exp || exp < Date.now()) return false;
  const expected = await hmac(tokenSecret(env, password), payload);
  return timingSafeEqual(sig, expected);
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}
var loginAttempts = /* @__PURE__ */ new Map();
var MAX_LOGIN_FAILURES = 8;
var LOGIN_WINDOW_MS = 10 * 60 * 1e3;
function getClientIp(request) {
  return request.headers.get("cf-connecting-ip") || (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "unknown";
}
function isLoginRateLimited(clientIp) {
  const rec = loginAttempts.get(clientIp);
  if (!rec) return false;
  if (Date.now() - rec.firstAt > LOGIN_WINDOW_MS) {
    loginAttempts.delete(clientIp);
    return false;
  }
  return rec.count >= MAX_LOGIN_FAILURES;
}
function recordLoginFailure(clientIp) {
  const now = Date.now();
  const rec = loginAttempts.get(clientIp);
  if (!rec || now - rec.firstAt > LOGIN_WINDOW_MS) {
    loginAttempts.set(clientIp, { count: 1, firstAt: now });
    return;
  }
  rec.count += 1;
}
function clearLoginFailures(clientIp) {
  loginAttempts.delete(clientIp);
}
function getCookie(request, name = COOKIE_NAME) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp(`(?:^|; )${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}
function isHttpsRequest(request) {
  if (!request) return true;
  const proto = request.headers?.get("x-forwarded-proto");
  if (proto) return proto.split(",")[0].trim().toLowerCase() === "https";
  const cfVisitor = request.headers?.get("cf-visitor");
  if (cfVisitor) {
    try {
      const parsed = JSON.parse(cfVisitor);
      if (parsed && parsed.scheme) return String(parsed.scheme).toLowerCase() === "https";
    } catch {
      if (/https/i.test(cfVisitor)) return true;
    }
  }
  const forwarded = request.headers?.get("forwarded");
  if (forwarded) {
    const match = forwarded.match(/(?:^|[;,\s])proto=([a-z]+)/i);
    if (match) return match[1].toLowerCase() === "https";
  }
  try {
    return new URL(request.url).protocol === "https:";
  } catch {
    return true;
  }
}
function sessionCookie(token, maxAgeSec = 7 * 24 * 3600, request = null) {
  const attrs = isHttpsRequest(request) ? "HttpOnly; Secure; SameSite=None" : "HttpOnly; SameSite=Lax";
  return `${COOKIE_NAME}=${encodeURIComponent(token)}; ${attrs}; Path=/; Max-Age=${maxAgeSec}`;
}
function clearCookie(request = null) {
  const attrs = isHttpsRequest(request) ? "HttpOnly; Secure; SameSite=None" : "HttpOnly; SameSite=Lax";
  return `${COOKIE_NAME}=; ${attrs}; Path=/; Max-Age=0`;
}
async function isAuthed(request, env) {
  const token = getCookie(request);
  return verifyToken(env, token);
}

// src/avatar.js
var FOX_AVATAR = "data:image/jpeg;base64,/9j/4QOoRXhpZgAASUkqAAgAAAAIAA8BAgAFAAAAfgAAABIBAwABAAAAAQAAABoBBQABAAAAbgAAABsBBQABAAAAdgAAACgBAwABAAAAAgAAABMCAwABAAAAAQAAAGmHBAABAAAAUgMAAIaSBwDNAgAAhAAAAAAAAABIAAAAAQAAAEgAAAABAAAAc2FuYQAAQVNDSUkAAAB7InByb21wdCI6ImZveCwgYW5pbWUgc3R5bGUsIGNsZWFuIGxpbmVhcnQsIHNoYXJwIGZvY3VzLCBoaWdoIGRldGFpbCwgY2VsIHNoYWRpbmcsIG9mZmljaWFsIGFydCwgbWFzdGVycGllY2UsIGJlc3QgcXVhbGl0eSwgdmlicmFudCBjb2xvciBiYWxhbmNlLCBnb2xkZW4gcmF0aW8gY29tcG9zaXRpb24sIHBlcmZlY3QgZXhwb3N1cmUiLCJvcmlnaW5hbFByb21wdCI6ImZveCwgYW5pbWUgc3R5bGUsIGNsZWFuIGxpbmVhcnQsIHNoYXJwIGZvY3VzLCBoaWdoIGRldGFpbCwgY2VsIHNoYWRpbmcsIG9mZmljaWFsIGFydCwgbWFzdGVycGllY2UsIGJlc3QgcXVhbGl0eSwgdmlicmFudCBjb2xvciBiYWxhbmNlLCBnb2xkZW4gcmF0aW8gY29tcG9zaXRpb24sIHBlcmZlY3QgZXhwb3N1cmUiLCJ3aWR0aCI6NzY4LCJoZWlnaHQiOjc2OCwic2VlZCI6NTEzNDAzOCwibW9kZWwiOiJzYW5hIiwiZW5oYW5jZSI6ZmFsc2UsIm5vbG9nbyI6dHJ1ZSwibmVnYXRpdmVfcHJvbXB0IjoidW5kZWZpbmVkIiwibm9mZWVkIjpmYWxzZSwic2FmZSI6ZmFsc2UsInF1YWxpdHkiOiJtZWRpdW0iLCJpbWFnZSI6W10sInRyYW5zcGFyZW50IjpmYWxzZSwiaXNNYXR1cmUiOmZhbHNlLCJpc0NoaWxkIjpmYWxzZSwidHJhY2tpbmdEYXRhIjp7ImFjdHVhbE1vZGVsIjoic2FuYSIsInVzYWdlIjp7ImNvbXBsZXRpb25JbWFnZVRva2VucyI6MSwidG90YWxUb2tlbkNvdW50IjoxfX19AAYAAJAHAAQAAAAwMjEwAZEHAAQAAAABAgMAAKAHAAQAAAAwMTAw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";

// node_modules/qrcode-generator/dist/qrcode.mjs
var qrcode = function(typeNumber, errorCorrectionLevel) {
  const PAD0 = 236;
  const PAD1 = 17;
  let _typeNumber = typeNumber;
  const _errorCorrectionLevel = QRErrorCorrectionLevel[errorCorrectionLevel];
  let _modules = null;
  let _moduleCount = 0;
  let _dataCache = null;
  const _dataList = [];
  const _this = {};
  const makeImpl = function(test, maskPattern) {
    _moduleCount = _typeNumber * 4 + 17;
    _modules = (function(moduleCount) {
      const modules = new Array(moduleCount);
      for (let row = 0; row < moduleCount; row += 1) {
        modules[row] = new Array(moduleCount);
        for (let col = 0; col < moduleCount; col += 1) {
          modules[row][col] = null;
        }
      }
      return modules;
    })(_moduleCount);
    setupPositionProbePattern(0, 0);
    setupPositionProbePattern(_moduleCount - 7, 0);
    setupPositionProbePattern(0, _moduleCount - 7);
    setupPositionAdjustPattern();
    setupTimingPattern();
    setupTypeInfo(test, maskPattern);
    if (_typeNumber >= 7) {
      setupTypeNumber(test);
    }
    if (_dataCache == null) {
      _dataCache = createData(_typeNumber, _errorCorrectionLevel, _dataList);
    }
    mapData(_dataCache, maskPattern);
  };
  const setupPositionProbePattern = function(row, col) {
    for (let r = -1; r <= 7; r += 1) {
      if (row + r <= -1 || _moduleCount <= row + r) continue;
      for (let c = -1; c <= 7; c += 1) {
        if (col + c <= -1 || _moduleCount <= col + c) continue;
        if (0 <= r && r <= 6 && (c == 0 || c == 6) || 0 <= c && c <= 6 && (r == 0 || r == 6) || 2 <= r && r <= 4 && 2 <= c && c <= 4) {
          _modules[row + r][col + c] = true;
        } else {
          _modules[row + r][col + c] = false;
        }
      }
    }
  };
  const getBestMaskPattern = function() {
    let minLostPoint = 0;
    let pattern = 0;
    for (let i = 0; i < 8; i += 1) {
      makeImpl(true, i);
      const lostPoint = QRUtil.getLostPoint(_this);
      if (i == 0 || minLostPoint > lostPoint) {
        minLostPoint = lostPoint;
        pattern = i;
      }
    }
    return pattern;
  };
  const setupTimingPattern = function() {
    for (let r = 8; r < _moduleCount - 8; r += 1) {
      if (_modules[r][6] != null) {
        continue;
      }
      _modules[r][6] = r % 2 == 0;
    }
    for (let c = 8; c < _moduleCount - 8; c += 1) {
      if (_modules[6][c] != null) {
        continue;
      }
      _modules[6][c] = c % 2 == 0;
    }
  };
  const setupPositionAdjustPattern = function() {
    const pos = QRUtil.getPatternPosition(_typeNumber);
    for (let i = 0; i < pos.length; i += 1) {
      for (let j = 0; j < pos.length; j += 1) {
        const row = pos[i];
        const col = pos[j];
        if (_modules[row][col] != null) {
          continue;
        }
        for (let r = -2; r <= 2; r += 1) {
          for (let c = -2; c <= 2; c += 1) {
            if (r == -2 || r == 2 || c == -2 || c == 2 || r == 0 && c == 0) {
              _modules[row + r][col + c] = true;
            } else {
              _modules[row + r][col + c] = false;
            }
          }
        }
      }
    }
  };
  const setupTypeNumber = function(test) {
    const bits = QRUtil.getBCHTypeNumber(_typeNumber);
    for (let i = 0; i < 18; i += 1) {
      const mod = !test && (bits >> i & 1) == 1;
      _modules[Math.floor(i / 3)][i % 3 + _moduleCount - 8 - 3] = mod;
    }
    for (let i = 0; i < 18; i += 1) {
      const mod = !test && (bits >> i & 1) == 1;
      _modules[i % 3 + _moduleCount - 8 - 3][Math.floor(i / 3)] = mod;
    }
  };
  const setupTypeInfo = function(test, maskPattern) {
    const data = _errorCorrectionLevel << 3 | maskPattern;
    const bits = QRUtil.getBCHTypeInfo(data);
    for (let i = 0; i < 15; i += 1) {
      const mod = !test && (bits >> i & 1) == 1;
      if (i < 6) {
        _modules[i][8] = mod;
      } else if (i < 8) {
        _modules[i + 1][8] = mod;
      } else {
        _modules[_moduleCount - 15 + i][8] = mod;
      }
    }
    for (let i = 0; i < 15; i += 1) {
      const mod = !test && (bits >> i & 1) == 1;
      if (i < 8) {
        _modules[8][_moduleCount - i - 1] = mod;
      } else if (i < 9) {
        _modules[8][15 - i - 1 + 1] = mod;
      } else {
        _modules[8][15 - i - 1] = mod;
      }
    }
    _modules[_moduleCount - 8][8] = !test;
  };
  const mapData = function(data, maskPattern) {
    let inc = -1;
    let row = _moduleCount - 1;
    let bitIndex = 7;
    let byteIndex = 0;
    const maskFunc = QRUtil.getMaskFunction(maskPattern);
    for (let col = _moduleCount - 1; col > 0; col -= 2) {
      if (col == 6) col -= 1;
      while (true) {
        for (let c = 0; c < 2; c += 1) {
          if (_modules[row][col - c] == null) {
            let dark = false;
            if (byteIndex < data.length) {
              dark = (data[byteIndex] >>> bitIndex & 1) == 1;
            }
            const mask = maskFunc(row, col - c);
            if (mask) {
              dark = !dark;
            }
            _modules[row][col - c] = dark;
            bitIndex -= 1;
            if (bitIndex == -1) {
              byteIndex += 1;
              bitIndex = 7;
            }
          }
        }
        row += inc;
        if (row < 0 || _moduleCount <= row) {
          row -= inc;
          inc = -inc;
          break;
        }
      }
    }
  };
  const createBytes = function(buffer, rsBlocks) {
    let offset = 0;
    let maxDcCount = 0;
    let maxEcCount = 0;
    const dcdata = new Array(rsBlocks.length);
    const ecdata = new Array(rsBlocks.length);
    for (let r = 0; r < rsBlocks.length; r += 1) {
      const dcCount = rsBlocks[r].dataCount;
      const ecCount = rsBlocks[r].totalCount - dcCount;
      maxDcCount = Math.max(maxDcCount, dcCount);
      maxEcCount = Math.max(maxEcCount, ecCount);
      dcdata[r] = new Array(dcCount);
      for (let i = 0; i < dcdata[r].length; i += 1) {
        dcdata[r][i] = 255 & buffer.getBuffer()[i + offset];
      }
      offset += dcCount;
      const rsPoly = QRUtil.getErrorCorrectPolynomial(ecCount);
      const rawPoly = qrPolynomial(dcdata[r], rsPoly.getLength() - 1);
      const modPoly = rawPoly.mod(rsPoly);
      ecdata[r] = new Array(rsPoly.getLength() - 1);
      for (let i = 0; i < ecdata[r].length; i += 1) {
        const modIndex = i + modPoly.getLength() - ecdata[r].length;
        ecdata[r][i] = modIndex >= 0 ? modPoly.getAt(modIndex) : 0;
      }
    }
    let totalCodeCount = 0;
    for (let i = 0; i < rsBlocks.length; i += 1) {
      totalCodeCount += rsBlocks[i].totalCount;
    }
    const data = new Array(totalCodeCount);
    let index = 0;
    for (let i = 0; i < maxDcCount; i += 1) {
      for (let r = 0; r < rsBlocks.length; r += 1) {
        if (i < dcdata[r].length) {
          data[index] = dcdata[r][i];
          index += 1;
        }
      }
    }
    for (let i = 0; i < maxEcCount; i += 1) {
      for (let r = 0; r < rsBlocks.length; r += 1) {
        if (i < ecdata[r].length) {
          data[index] = ecdata[r][i];
          index += 1;
        }
      }
    }
    return data;
  };
  const createData = function(typeNumber2, errorCorrectionLevel2, dataList) {
    const rsBlocks = QRRSBlock.getRSBlocks(typeNumber2, errorCorrectionLevel2);
    const buffer = qrBitBuffer();
    for (let i = 0; i < dataList.length; i += 1) {
      const data = dataList[i];
      buffer.put(data.getMode(), 4);
      buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber2));
      data.write(buffer);
    }
    let totalDataCount = 0;
    for (let i = 0; i < rsBlocks.length; i += 1) {
      totalDataCount += rsBlocks[i].dataCount;
    }
    if (buffer.getLengthInBits() > totalDataCount * 8) {
      throw "code length overflow. (" + buffer.getLengthInBits() + ">" + totalDataCount * 8 + ")";
    }
    if (buffer.getLengthInBits() + 4 <= totalDataCount * 8) {
      buffer.put(0, 4);
    }
    while (buffer.getLengthInBits() % 8 != 0) {
      buffer.putBit(false);
    }
    while (true) {
      if (buffer.getLengthInBits() >= totalDataCount * 8) {
        break;
      }
      buffer.put(PAD0, 8);
      if (buffer.getLengthInBits() >= totalDataCount * 8) {
        break;
      }
      buffer.put(PAD1, 8);
    }
    return createBytes(buffer, rsBlocks);
  };
  _this.addData = function(data, mode) {
    mode = mode || "Byte";
    let newData = null;
    switch (mode) {
      case "Numeric":
        newData = qrNumber(data);
        break;
      case "Alphanumeric":
        newData = qrAlphaNum(data);
        break;
      case "Byte":
        newData = qr8BitByte(data);
        break;
      case "Kanji":
        newData = qrKanji(data);
        break;
      default:
        throw "mode:" + mode;
    }
    _dataList.push(newData);
    _dataCache = null;
  };
  _this.isDark = function(row, col) {
    if (row < 0 || _moduleCount <= row || col < 0 || _moduleCount <= col) {
      throw row + "," + col;
    }
    return _modules[row][col];
  };
  _this.getModuleCount = function() {
    return _moduleCount;
  };
  _this.make = function() {
    if (_typeNumber < 1) {
      let typeNumber2 = 1;
      for (; typeNumber2 < 40; typeNumber2++) {
        const rsBlocks = QRRSBlock.getRSBlocks(typeNumber2, _errorCorrectionLevel);
        const buffer = qrBitBuffer();
        for (let i = 0; i < _dataList.length; i++) {
          const data = _dataList[i];
          buffer.put(data.getMode(), 4);
          buffer.put(data.getLength(), QRUtil.getLengthInBits(data.getMode(), typeNumber2));
          data.write(buffer);
        }
        let totalDataCount = 0;
        for (let i = 0; i < rsBlocks.length; i++) {
          totalDataCount += rsBlocks[i].dataCount;
        }
        if (buffer.getLengthInBits() <= totalDataCount * 8) {
          break;
        }
      }
      _typeNumber = typeNumber2;
    }
    makeImpl(false, getBestMaskPattern());
  };
  _this.createTableTag = function(cellSize, margin) {
    cellSize = cellSize || 2;
    margin = typeof margin == "undefined" ? cellSize * 4 : margin;
    let qrHtml = "";
    qrHtml += '<table style="';
    qrHtml += " border-width: 0px; border-style: none;";
    qrHtml += " border-collapse: collapse;";
    qrHtml += " padding: 0px; margin: " + margin + "px;";
    qrHtml += '">';
    qrHtml += "<tbody>";
    for (let r = 0; r < _this.getModuleCount(); r += 1) {
      qrHtml += "<tr>";
      for (let c = 0; c < _this.getModuleCount(); c += 1) {
        qrHtml += '<td style="';
        qrHtml += " border-width: 0px; border-style: none;";
        qrHtml += " border-collapse: collapse;";
        qrHtml += " padding: 0px; margin: 0px;";
        qrHtml += " width: " + cellSize + "px;";
        qrHtml += " height: " + cellSize + "px;";
        qrHtml += " background-color: ";
        qrHtml += _this.isDark(r, c) ? "#000000" : "#ffffff";
        qrHtml += ";";
        qrHtml += '"/>';
      }
      qrHtml += "</tr>";
    }
    qrHtml += "</tbody>";
    qrHtml += "</table>";
    return qrHtml;
  };
  _this.createSvgTag = function(cellSize, margin, alt, title) {
    let opts = {};
    if (typeof arguments[0] == "object") {
      opts = arguments[0];
      cellSize = opts.cellSize;
      margin = opts.margin;
      alt = opts.alt;
      title = opts.title;
    }
    cellSize = cellSize || 2;
    margin = typeof margin == "undefined" ? cellSize * 4 : margin;
    alt = typeof alt === "string" ? { text: alt } : alt || {};
    alt.text = alt.text || null;
    alt.id = alt.text ? alt.id || "qrcode-description" : null;
    title = typeof title === "string" ? { text: title } : title || {};
    title.text = title.text || null;
    title.id = title.text ? title.id || "qrcode-title" : null;
    const size = _this.getModuleCount() * cellSize + margin * 2;
    let c, mc, r, mr, qrSvg = "", rect;
    rect = "l" + cellSize + ",0 0," + cellSize + " -" + cellSize + ",0 0,-" + cellSize + "z ";
    qrSvg += '<svg version="1.1" xmlns="http://www.w3.org/2000/svg"';
    qrSvg += !opts.scalable ? ' width="' + size + 'px" height="' + size + 'px"' : "";
    qrSvg += ' viewBox="0 0 ' + size + " " + size + '" ';
    qrSvg += ' preserveAspectRatio="xMinYMin meet"';
    qrSvg += title.text || alt.text ? ' role="img" aria-labelledby="' + escapeXml([title.id, alt.id].join(" ").trim()) + '"' : "";
    qrSvg += ">";
    qrSvg += title.text ? '<title id="' + escapeXml(title.id) + '">' + escapeXml(title.text) + "</title>" : "";
    qrSvg += alt.text ? '<description id="' + escapeXml(alt.id) + '">' + escapeXml(alt.text) + "</description>" : "";
    qrSvg += '<rect width="100%" height="100%" fill="white" cx="0" cy="0"/>';
    qrSvg += '<path d="';
    for (r = 0; r < _this.getModuleCount(); r += 1) {
      mr = r * cellSize + margin;
      for (c = 0; c < _this.getModuleCount(); c += 1) {
        if (_this.isDark(r, c)) {
          mc = c * cellSize + margin;
          qrSvg += "M" + mc + "," + mr + rect;
        }
      }
    }
    qrSvg += '" stroke="transparent" fill="black"/>';
    qrSvg += "</svg>";
    return qrSvg;
  };
  _this.createDataURL = function(cellSize, margin) {
    cellSize = cellSize || 2;
    margin = typeof margin == "undefined" ? cellSize * 4 : margin;
    const size = _this.getModuleCount() * cellSize + margin * 2;
    const min = margin;
    const max = size - margin;
    return createDataURL(size, size, function(x, y) {
      if (min <= x && x < max && min <= y && y < max) {
        const c = Math.floor((x - min) / cellSize);
        const r = Math.floor((y - min) / cellSize);
        return _this.isDark(r, c) ? 0 : 1;
      } else {
        return 1;
      }
    });
  };
  _this.createImgTag = function(cellSize, margin, alt) {
    cellSize = cellSize || 2;
    margin = typeof margin == "undefined" ? cellSize * 4 : margin;
    const size = _this.getModuleCount() * cellSize + margin * 2;
    let img = "";
    img += "<img";
    img += ' src="';
    img += _this.createDataURL(cellSize, margin);
    img += '"';
    img += ' width="';
    img += size;
    img += '"';
    img += ' height="';
    img += size;
    img += '"';
    if (alt) {
      img += ' alt="';
      img += escapeXml(alt);
      img += '"';
    }
    img += "/>";
    return img;
  };
  const escapeXml = function(s) {
    let escaped = "";
    for (let i = 0; i < s.length; i += 1) {
      const c = s.charAt(i);
      switch (c) {
        case "<":
          escaped += "&lt;";
          break;
        case ">":
          escaped += "&gt;";
          break;
        case "&":
          escaped += "&amp;";
          break;
        case '"':
          escaped += "&quot;";
          break;
        default:
          escaped += c;
          break;
      }
    }
    return escaped;
  };
  const _createHalfASCII = function(margin) {
    const cellSize = 1;
    margin = typeof margin == "undefined" ? cellSize * 2 : margin;
    const size = _this.getModuleCount() * cellSize + margin * 2;
    const min = margin;
    const max = size - margin;
    let y, x, r1, r2, p;
    const blocks = {
      "\u2588\u2588": "\u2588",
      "\u2588 ": "\u2580",
      " \u2588": "\u2584",
      "  ": " "
    };
    const blocksLastLineNoMargin = {
      "\u2588\u2588": "\u2580",
      "\u2588 ": "\u2580",
      " \u2588": " ",
      "  ": " "
    };
    let ascii = "";
    for (y = 0; y < size; y += 2) {
      r1 = Math.floor((y - min) / cellSize);
      r2 = Math.floor((y + 1 - min) / cellSize);
      for (x = 0; x < size; x += 1) {
        p = "\u2588";
        if (min <= x && x < max && min <= y && y < max && _this.isDark(r1, Math.floor((x - min) / cellSize))) {
          p = " ";
        }
        if (min <= x && x < max && min <= y + 1 && y + 1 < max && _this.isDark(r2, Math.floor((x - min) / cellSize))) {
          p += " ";
        } else {
          p += "\u2588";
        }
        ascii += margin < 1 && y + 1 >= max ? blocksLastLineNoMargin[p] : blocks[p];
      }
      ascii += "\n";
    }
    if (size % 2 && margin > 0) {
      return ascii.substring(0, ascii.length - size - 1) + Array(size + 1).join("\u2580");
    }
    return ascii.substring(0, ascii.length - 1);
  };
  _this.createASCII = function(cellSize, margin) {
    cellSize = cellSize || 1;
    if (cellSize < 2) {
      return _createHalfASCII(margin);
    }
    cellSize -= 1;
    margin = typeof margin == "undefined" ? cellSize * 2 : margin;
    const size = _this.getModuleCount() * cellSize + margin * 2;
    const min = margin;
    const max = size - margin;
    let y, x, r, p;
    const white = Array(cellSize + 1).join("\u2588\u2588");
    const black = Array(cellSize + 1).join("  ");
    let ascii = "";
    let line = "";
    for (y = 0; y < size; y += 1) {
      r = Math.floor((y - min) / cellSize);
      line = "";
      for (x = 0; x < size; x += 1) {
        p = 1;
        if (min <= x && x < max && min <= y && y < max && _this.isDark(r, Math.floor((x - min) / cellSize))) {
          p = 0;
        }
        line += p ? white : black;
      }
      for (r = 0; r < cellSize; r += 1) {
        ascii += line + "\n";
      }
    }
    return ascii.substring(0, ascii.length - 1);
  };
  _this.renderTo2dContext = function(context, cellSize) {
    cellSize = cellSize || 2;
    const length = _this.getModuleCount();
    for (let row = 0; row < length; row++) {
      for (let col = 0; col < length; col++) {
        context.fillStyle = _this.isDark(row, col) ? "black" : "white";
        context.fillRect(col * cellSize, row * cellSize, cellSize, cellSize);
      }
    }
  };
  return _this;
};
qrcode.stringToBytes = function(s) {
  const bytes = [];
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    bytes.push(c & 255);
  }
  return bytes;
};
qrcode.createStringToBytes = function(unicodeData, numChars) {
  const unicodeMap = (function() {
    const bin = base64DecodeInputStream(unicodeData);
    const read = function() {
      const b = bin.read();
      if (b == -1) throw "eof";
      return b;
    };
    let count = 0;
    const unicodeMap2 = {};
    while (true) {
      const b0 = bin.read();
      if (b0 == -1) break;
      const b1 = read();
      const b2 = read();
      const b3 = read();
      const k = String.fromCharCode(b0 << 8 | b1);
      const v = b2 << 8 | b3;
      unicodeMap2[k] = v;
      count += 1;
    }
    if (count != numChars) {
      throw count + " != " + numChars;
    }
    return unicodeMap2;
  })();
  const unknownChar = "?".charCodeAt(0);
  return function(s) {
    const bytes = [];
    for (let i = 0; i < s.length; i += 1) {
      const c = s.charCodeAt(i);
      if (c < 128) {
        bytes.push(c);
      } else {
        const b = unicodeMap[s.charAt(i)];
        if (typeof b == "number") {
          if ((b & 255) == b) {
            bytes.push(b);
          } else {
            bytes.push(b >>> 8);
            bytes.push(b & 255);
          }
        } else {
          bytes.push(unknownChar);
        }
      }
    }
    return bytes;
  };
};
var QRMode = {
  MODE_NUMBER: 1 << 0,
  MODE_ALPHA_NUM: 1 << 1,
  MODE_8BIT_BYTE: 1 << 2,
  MODE_KANJI: 1 << 3
};
var QRErrorCorrectionLevel = {
  L: 1,
  M: 0,
  Q: 3,
  H: 2
};
var QRMaskPattern = {
  PATTERN000: 0,
  PATTERN001: 1,
  PATTERN010: 2,
  PATTERN011: 3,
  PATTERN100: 4,
  PATTERN101: 5,
  PATTERN110: 6,
  PATTERN111: 7
};
var QRUtil = (function() {
  const PATTERN_POSITION_TABLE = [
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70],
    [6, 26, 50, 74],
    [6, 30, 54, 78],
    [6, 30, 56, 82],
    [6, 30, 58, 86],
    [6, 34, 62, 90],
    [6, 28, 50, 72, 94],
    [6, 26, 50, 74, 98],
    [6, 30, 54, 78, 102],
    [6, 28, 54, 80, 106],
    [6, 32, 58, 84, 110],
    [6, 30, 58, 86, 114],
    [6, 34, 62, 90, 118],
    [6, 26, 50, 74, 98, 122],
    [6, 30, 54, 78, 102, 126],
    [6, 26, 52, 78, 104, 130],
    [6, 30, 56, 82, 108, 134],
    [6, 34, 60, 86, 112, 138],
    [6, 30, 58, 86, 114, 142],
    [6, 34, 62, 90, 118, 146],
    [6, 30, 54, 78, 102, 126, 150],
    [6, 24, 50, 76, 102, 128, 154],
    [6, 28, 54, 80, 106, 132, 158],
    [6, 32, 58, 84, 110, 136, 162],
    [6, 26, 54, 82, 110, 138, 166],
    [6, 30, 58, 86, 114, 142, 170]
  ];
  const G15 = 1 << 10 | 1 << 8 | 1 << 5 | 1 << 4 | 1 << 2 | 1 << 1 | 1 << 0;
  const G18 = 1 << 12 | 1 << 11 | 1 << 10 | 1 << 9 | 1 << 8 | 1 << 5 | 1 << 2 | 1 << 0;
  const G15_MASK = 1 << 14 | 1 << 12 | 1 << 10 | 1 << 4 | 1 << 1;
  const _this = {};
  const getBCHDigit = function(data) {
    let digit = 0;
    while (data != 0) {
      digit += 1;
      data >>>= 1;
    }
    return digit;
  };
  _this.getBCHTypeInfo = function(data) {
    let d = data << 10;
    while (getBCHDigit(d) - getBCHDigit(G15) >= 0) {
      d ^= G15 << getBCHDigit(d) - getBCHDigit(G15);
    }
    return (data << 10 | d) ^ G15_MASK;
  };
  _this.getBCHTypeNumber = function(data) {
    let d = data << 12;
    while (getBCHDigit(d) - getBCHDigit(G18) >= 0) {
      d ^= G18 << getBCHDigit(d) - getBCHDigit(G18);
    }
    return data << 12 | d;
  };
  _this.getPatternPosition = function(typeNumber) {
    return PATTERN_POSITION_TABLE[typeNumber - 1];
  };
  _this.getMaskFunction = function(maskPattern) {
    switch (maskPattern) {
      case QRMaskPattern.PATTERN000:
        return function(i, j) {
          return (i + j) % 2 == 0;
        };
      case QRMaskPattern.PATTERN001:
        return function(i, j) {
          return i % 2 == 0;
        };
      case QRMaskPattern.PATTERN010:
        return function(i, j) {
          return j % 3 == 0;
        };
      case QRMaskPattern.PATTERN011:
        return function(i, j) {
          return (i + j) % 3 == 0;
        };
      case QRMaskPattern.PATTERN100:
        return function(i, j) {
          return (Math.floor(i / 2) + Math.floor(j / 3)) % 2 == 0;
        };
      case QRMaskPattern.PATTERN101:
        return function(i, j) {
          return i * j % 2 + i * j % 3 == 0;
        };
      case QRMaskPattern.PATTERN110:
        return function(i, j) {
          return (i * j % 2 + i * j % 3) % 2 == 0;
        };
      case QRMaskPattern.PATTERN111:
        return function(i, j) {
          return (i * j % 3 + (i + j) % 2) % 2 == 0;
        };
      default:
        throw "bad maskPattern:" + maskPattern;
    }
  };
  _this.getErrorCorrectPolynomial = function(errorCorrectLength) {
    let a = qrPolynomial([1], 0);
    for (let i = 0; i < errorCorrectLength; i += 1) {
      a = a.multiply(qrPolynomial([1, QRMath.gexp(i)], 0));
    }
    return a;
  };
  _this.getLengthInBits = function(mode, type) {
    if (1 <= type && type < 10) {
      switch (mode) {
        case QRMode.MODE_NUMBER:
          return 10;
        case QRMode.MODE_ALPHA_NUM:
          return 9;
        case QRMode.MODE_8BIT_BYTE:
          return 8;
        case QRMode.MODE_KANJI:
          return 8;
        default:
          throw "mode:" + mode;
      }
    } else if (type < 27) {
      switch (mode) {
        case QRMode.MODE_NUMBER:
          return 12;
        case QRMode.MODE_ALPHA_NUM:
          return 11;
        case QRMode.MODE_8BIT_BYTE:
          return 16;
        case QRMode.MODE_KANJI:
          return 10;
        default:
          throw "mode:" + mode;
      }
    } else if (type < 41) {
      switch (mode) {
        case QRMode.MODE_NUMBER:
          return 14;
        case QRMode.MODE_ALPHA_NUM:
          return 13;
        case QRMode.MODE_8BIT_BYTE:
          return 16;
        case QRMode.MODE_KANJI:
          return 12;
        default:
          throw "mode:" + mode;
      }
    } else {
      throw "type:" + type;
    }
  };
  _this.getLostPoint = function(qrcode2) {
    const moduleCount = qrcode2.getModuleCount();
    let lostPoint = 0;
    for (let row = 0; row < moduleCount; row += 1) {
      for (let col = 0; col < moduleCount; col += 1) {
        let sameCount = 0;
        const dark = qrcode2.isDark(row, col);
        for (let r = -1; r <= 1; r += 1) {
          if (row + r < 0 || moduleCount <= row + r) {
            continue;
          }
          for (let c = -1; c <= 1; c += 1) {
            if (col + c < 0 || moduleCount <= col + c) {
              continue;
            }
            if (r == 0 && c == 0) {
              continue;
            }
            if (dark == qrcode2.isDark(row + r, col + c)) {
              sameCount += 1;
            }
          }
        }
        if (sameCount > 5) {
          lostPoint += 3 + sameCount - 5;
        }
      }
    }
    ;
    for (let row = 0; row < moduleCount - 1; row += 1) {
      for (let col = 0; col < moduleCount - 1; col += 1) {
        let count = 0;
        if (qrcode2.isDark(row, col)) count += 1;
        if (qrcode2.isDark(row + 1, col)) count += 1;
        if (qrcode2.isDark(row, col + 1)) count += 1;
        if (qrcode2.isDark(row + 1, col + 1)) count += 1;
        if (count == 0 || count == 4) {
          lostPoint += 3;
        }
      }
    }
    for (let row = 0; row < moduleCount; row += 1) {
      for (let col = 0; col < moduleCount - 6; col += 1) {
        if (qrcode2.isDark(row, col) && !qrcode2.isDark(row, col + 1) && qrcode2.isDark(row, col + 2) && qrcode2.isDark(row, col + 3) && qrcode2.isDark(row, col + 4) && !qrcode2.isDark(row, col + 5) && qrcode2.isDark(row, col + 6)) {
          lostPoint += 40;
        }
      }
    }
    for (let col = 0; col < moduleCount; col += 1) {
      for (let row = 0; row < moduleCount - 6; row += 1) {
        if (qrcode2.isDark(row, col) && !qrcode2.isDark(row + 1, col) && qrcode2.isDark(row + 2, col) && qrcode2.isDark(row + 3, col) && qrcode2.isDark(row + 4, col) && !qrcode2.isDark(row + 5, col) && qrcode2.isDark(row + 6, col)) {
          lostPoint += 40;
        }
      }
    }
    let darkCount = 0;
    for (let col = 0; col < moduleCount; col += 1) {
      for (let row = 0; row < moduleCount; row += 1) {
        if (qrcode2.isDark(row, col)) {
          darkCount += 1;
        }
      }
    }
    const ratio = Math.abs(100 * darkCount / moduleCount / moduleCount - 50) / 5;
    lostPoint += ratio * 10;
    return lostPoint;
  };
  return _this;
})();
var QRMath = (function() {
  const EXP_TABLE = new Array(256);
  const LOG_TABLE = new Array(256);
  for (let i = 0; i < 8; i += 1) {
    EXP_TABLE[i] = 1 << i;
  }
  for (let i = 8; i < 256; i += 1) {
    EXP_TABLE[i] = EXP_TABLE[i - 4] ^ EXP_TABLE[i - 5] ^ EXP_TABLE[i - 6] ^ EXP_TABLE[i - 8];
  }
  for (let i = 0; i < 255; i += 1) {
    LOG_TABLE[EXP_TABLE[i]] = i;
  }
  const _this = {};
  _this.glog = function(n) {
    if (n < 1) {
      throw "glog(" + n + ")";
    }
    return LOG_TABLE[n];
  };
  _this.gexp = function(n) {
    while (n < 0) {
      n += 255;
    }
    while (n >= 256) {
      n -= 255;
    }
    return EXP_TABLE[n];
  };
  return _this;
})();
var qrPolynomial = function(num, shift) {
  if (typeof num.length == "undefined") {
    throw num.length + "/" + shift;
  }
  const _num = (function() {
    let offset = 0;
    while (offset < num.length && num[offset] == 0) {
      offset += 1;
    }
    const _num2 = new Array(num.length - offset + shift);
    for (let i = 0; i < num.length - offset; i += 1) {
      _num2[i] = num[i + offset];
    }
    return _num2;
  })();
  const _this = {};
  _this.getAt = function(index) {
    return _num[index];
  };
  _this.getLength = function() {
    return _num.length;
  };
  _this.multiply = function(e) {
    const num2 = new Array(_this.getLength() + e.getLength() - 1);
    for (let i = 0; i < _this.getLength(); i += 1) {
      for (let j = 0; j < e.getLength(); j += 1) {
        num2[i + j] ^= QRMath.gexp(QRMath.glog(_this.getAt(i)) + QRMath.glog(e.getAt(j)));
      }
    }
    return qrPolynomial(num2, 0);
  };
  _this.mod = function(e) {
    if (_this.getLength() - e.getLength() < 0) {
      return _this;
    }
    const ratio = QRMath.glog(_this.getAt(0)) - QRMath.glog(e.getAt(0));
    const num2 = new Array(_this.getLength());
    for (let i = 0; i < _this.getLength(); i += 1) {
      num2[i] = _this.getAt(i);
    }
    for (let i = 0; i < e.getLength(); i += 1) {
      num2[i] ^= QRMath.gexp(QRMath.glog(e.getAt(i)) + ratio);
    }
    return qrPolynomial(num2, 0).mod(e);
  };
  return _this;
};
var QRRSBlock = (function() {
  const RS_BLOCK_TABLE = [
    // L
    // M
    // Q
    // H
    // 1
    [1, 26, 19],
    [1, 26, 16],
    [1, 26, 13],
    [1, 26, 9],
    // 2
    [1, 44, 34],
    [1, 44, 28],
    [1, 44, 22],
    [1, 44, 16],
    // 3
    [1, 70, 55],
    [1, 70, 44],
    [2, 35, 17],
    [2, 35, 13],
    // 4
    [1, 100, 80],
    [2, 50, 32],
    [2, 50, 24],
    [4, 25, 9],
    // 5
    [1, 134, 108],
    [2, 67, 43],
    [2, 33, 15, 2, 34, 16],
    [2, 33, 11, 2, 34, 12],
    // 6
    [2, 86, 68],
    [4, 43, 27],
    [4, 43, 19],
    [4, 43, 15],
    // 7
    [2, 98, 78],
    [4, 49, 31],
    [2, 32, 14, 4, 33, 15],
    [4, 39, 13, 1, 40, 14],
    // 8
    [2, 121, 97],
    [2, 60, 38, 2, 61, 39],
    [4, 40, 18, 2, 41, 19],
    [4, 40, 14, 2, 41, 15],
    // 9
    [2, 146, 116],
    [3, 58, 36, 2, 59, 37],
    [4, 36, 16, 4, 37, 17],
    [4, 36, 12, 4, 37, 13],
    // 10
    [2, 86, 68, 2, 87, 69],
    [4, 69, 43, 1, 70, 44],
    [6, 43, 19, 2, 44, 20],
    [6, 43, 15, 2, 44, 16],
    // 11
    [4, 101, 81],
    [1, 80, 50, 4, 81, 51],
    [4, 50, 22, 4, 51, 23],
    [3, 36, 12, 8, 37, 13],
    // 12
    [2, 116, 92, 2, 117, 93],
    [6, 58, 36, 2, 59, 37],
    [4, 46, 20, 6, 47, 21],
    [7, 42, 14, 4, 43, 15],
    // 13
    [4, 133, 107],
    [8, 59, 37, 1, 60, 38],
    [8, 44, 20, 4, 45, 21],
    [12, 33, 11, 4, 34, 12],
    // 14
    [3, 145, 115, 1, 146, 116],
    [4, 64, 40, 5, 65, 41],
    [11, 36, 16, 5, 37, 17],
    [11, 36, 12, 5, 37, 13],
    // 15
    [5, 109, 87, 1, 110, 88],
    [5, 65, 41, 5, 66, 42],
    [5, 54, 24, 7, 55, 25],
    [11, 36, 12, 7, 37, 13],
    // 16
    [5, 122, 98, 1, 123, 99],
    [7, 73, 45, 3, 74, 46],
    [15, 43, 19, 2, 44, 20],
    [3, 45, 15, 13, 46, 16],
    // 17
    [1, 135, 107, 5, 136, 108],
    [10, 74, 46, 1, 75, 47],
    [1, 50, 22, 15, 51, 23],
    [2, 42, 14, 17, 43, 15],
    // 18
    [5, 150, 120, 1, 151, 121],
    [9, 69, 43, 4, 70, 44],
    [17, 50, 22, 1, 51, 23],
    [2, 42, 14, 19, 43, 15],
    // 19
    [3, 141, 113, 4, 142, 114],
    [3, 70, 44, 11, 71, 45],
    [17, 47, 21, 4, 48, 22],
    [9, 39, 13, 16, 40, 14],
    // 20
    [3, 135, 107, 5, 136, 108],
    [3, 67, 41, 13, 68, 42],
    [15, 54, 24, 5, 55, 25],
    [15, 43, 15, 10, 44, 16],
    // 21
    [4, 144, 116, 4, 145, 117],
    [17, 68, 42],
    [17, 50, 22, 6, 51, 23],
    [19, 46, 16, 6, 47, 17],
    // 22
    [2, 139, 111, 7, 140, 112],
    [17, 74, 46],
    [7, 54, 24, 16, 55, 25],
    [34, 37, 13],
    // 23
    [4, 151, 121, 5, 152, 122],
    [4, 75, 47, 14, 76, 48],
    [11, 54, 24, 14, 55, 25],
    [16, 45, 15, 14, 46, 16],
    // 24
    [6, 147, 117, 4, 148, 118],
    [6, 73, 45, 14, 74, 46],
    [11, 54, 24, 16, 55, 25],
    [30, 46, 16, 2, 47, 17],
    // 25
    [8, 132, 106, 4, 133, 107],
    [8, 75, 47, 13, 76, 48],
    [7, 54, 24, 22, 55, 25],
    [22, 45, 15, 13, 46, 16],
    // 26
    [10, 142, 114, 2, 143, 115],
    [19, 74, 46, 4, 75, 47],
    [28, 50, 22, 6, 51, 23],
    [33, 46, 16, 4, 47, 17],
    // 27
    [8, 152, 122, 4, 153, 123],
    [22, 73, 45, 3, 74, 46],
    [8, 53, 23, 26, 54, 24],
    [12, 45, 15, 28, 46, 16],
    // 28
    [3, 147, 117, 10, 148, 118],
    [3, 73, 45, 23, 74, 46],
    [4, 54, 24, 31, 55, 25],
    [11, 45, 15, 31, 46, 16],
    // 29
    [7, 146, 116, 7, 147, 117],
    [21, 73, 45, 7, 74, 46],
    [1, 53, 23, 37, 54, 24],
    [19, 45, 15, 26, 46, 16],
    // 30
    [5, 145, 115, 10, 146, 116],
    [19, 75, 47, 10, 76, 48],
    [15, 54, 24, 25, 55, 25],
    [23, 45, 15, 25, 46, 16],
    // 31
    [13, 145, 115, 3, 146, 116],
    [2, 74, 46, 29, 75, 47],
    [42, 54, 24, 1, 55, 25],
    [23, 45, 15, 28, 46, 16],
    // 32
    [17, 145, 115],
    [10, 74, 46, 23, 75, 47],
    [10, 54, 24, 35, 55, 25],
    [19, 45, 15, 35, 46, 16],
    // 33
    [17, 145, 115, 1, 146, 116],
    [14, 74, 46, 21, 75, 47],
    [29, 54, 24, 19, 55, 25],
    [11, 45, 15, 46, 46, 16],
    // 34
    [13, 145, 115, 6, 146, 116],
    [14, 74, 46, 23, 75, 47],
    [44, 54, 24, 7, 55, 25],
    [59, 46, 16, 1, 47, 17],
    // 35
    [12, 151, 121, 7, 152, 122],
    [12, 75, 47, 26, 76, 48],
    [39, 54, 24, 14, 55, 25],
    [22, 45, 15, 41, 46, 16],
    // 36
    [6, 151, 121, 14, 152, 122],
    [6, 75, 47, 34, 76, 48],
    [46, 54, 24, 10, 55, 25],
    [2, 45, 15, 64, 46, 16],
    // 37
    [17, 152, 122, 4, 153, 123],
    [29, 74, 46, 14, 75, 47],
    [49, 54, 24, 10, 55, 25],
    [24, 45, 15, 46, 46, 16],
    // 38
    [4, 152, 122, 18, 153, 123],
    [13, 74, 46, 32, 75, 47],
    [48, 54, 24, 14, 55, 25],
    [42, 45, 15, 32, 46, 16],
    // 39
    [20, 147, 117, 4, 148, 118],
    [40, 75, 47, 7, 76, 48],
    [43, 54, 24, 22, 55, 25],
    [10, 45, 15, 67, 46, 16],
    // 40
    [19, 148, 118, 6, 149, 119],
    [18, 75, 47, 31, 76, 48],
    [34, 54, 24, 34, 55, 25],
    [20, 45, 15, 61, 46, 16]
  ];
  const qrRSBlock = function(totalCount, dataCount) {
    const _this2 = {};
    _this2.totalCount = totalCount;
    _this2.dataCount = dataCount;
    return _this2;
  };
  const _this = {};
  const getRsBlockTable = function(typeNumber, errorCorrectionLevel) {
    switch (errorCorrectionLevel) {
      case QRErrorCorrectionLevel.L:
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 0];
      case QRErrorCorrectionLevel.M:
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 1];
      case QRErrorCorrectionLevel.Q:
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 2];
      case QRErrorCorrectionLevel.H:
        return RS_BLOCK_TABLE[(typeNumber - 1) * 4 + 3];
      default:
        return void 0;
    }
  };
  _this.getRSBlocks = function(typeNumber, errorCorrectionLevel) {
    const rsBlock = getRsBlockTable(typeNumber, errorCorrectionLevel);
    if (typeof rsBlock == "undefined") {
      throw "bad rs block @ typeNumber:" + typeNumber + "/errorCorrectionLevel:" + errorCorrectionLevel;
    }
    const length = rsBlock.length / 3;
    const list = [];
    for (let i = 0; i < length; i += 1) {
      const count = rsBlock[i * 3 + 0];
      const totalCount = rsBlock[i * 3 + 1];
      const dataCount = rsBlock[i * 3 + 2];
      for (let j = 0; j < count; j += 1) {
        list.push(qrRSBlock(totalCount, dataCount));
      }
    }
    return list;
  };
  return _this;
})();
var qrBitBuffer = function() {
  const _buffer = [];
  let _length = 0;
  const _this = {};
  _this.getBuffer = function() {
    return _buffer;
  };
  _this.getAt = function(index) {
    const bufIndex = Math.floor(index / 8);
    return (_buffer[bufIndex] >>> 7 - index % 8 & 1) == 1;
  };
  _this.put = function(num, length) {
    for (let i = 0; i < length; i += 1) {
      _this.putBit((num >>> length - i - 1 & 1) == 1);
    }
  };
  _this.getLengthInBits = function() {
    return _length;
  };
  _this.putBit = function(bit) {
    const bufIndex = Math.floor(_length / 8);
    if (_buffer.length <= bufIndex) {
      _buffer.push(0);
    }
    if (bit) {
      _buffer[bufIndex] |= 128 >>> _length % 8;
    }
    _length += 1;
  };
  return _this;
};
var qrNumber = function(data) {
  const _mode = QRMode.MODE_NUMBER;
  const _data = data;
  const _this = {};
  _this.getMode = function() {
    return _mode;
  };
  _this.getLength = function(buffer) {
    return _data.length;
  };
  _this.write = function(buffer) {
    const data2 = _data;
    let i = 0;
    while (i + 2 < data2.length) {
      buffer.put(strToNum(data2.substring(i, i + 3)), 10);
      i += 3;
    }
    if (i < data2.length) {
      if (data2.length - i == 1) {
        buffer.put(strToNum(data2.substring(i, i + 1)), 4);
      } else if (data2.length - i == 2) {
        buffer.put(strToNum(data2.substring(i, i + 2)), 7);
      }
    }
  };
  const strToNum = function(s) {
    let num = 0;
    for (let i = 0; i < s.length; i += 1) {
      num = num * 10 + chatToNum(s.charAt(i));
    }
    return num;
  };
  const chatToNum = function(c) {
    if ("0" <= c && c <= "9") {
      return c.charCodeAt(0) - "0".charCodeAt(0);
    }
    throw "illegal char :" + c;
  };
  return _this;
};
var qrAlphaNum = function(data) {
  const _mode = QRMode.MODE_ALPHA_NUM;
  const _data = data;
  const _this = {};
  _this.getMode = function() {
    return _mode;
  };
  _this.getLength = function(buffer) {
    return _data.length;
  };
  _this.write = function(buffer) {
    const s = _data;
    let i = 0;
    while (i + 1 < s.length) {
      buffer.put(
        getCode(s.charAt(i)) * 45 + getCode(s.charAt(i + 1)),
        11
      );
      i += 2;
    }
    if (i < s.length) {
      buffer.put(getCode(s.charAt(i)), 6);
    }
  };
  const getCode = function(c) {
    if ("0" <= c && c <= "9") {
      return c.charCodeAt(0) - "0".charCodeAt(0);
    } else if ("A" <= c && c <= "Z") {
      return c.charCodeAt(0) - "A".charCodeAt(0) + 10;
    } else {
      switch (c) {
        case " ":
          return 36;
        case "$":
          return 37;
        case "%":
          return 38;
        case "*":
          return 39;
        case "+":
          return 40;
        case "-":
          return 41;
        case ".":
          return 42;
        case "/":
          return 43;
        case ":":
          return 44;
        default:
          throw "illegal char :" + c;
      }
    }
  };
  return _this;
};
var qr8BitByte = function(data) {
  const _mode = QRMode.MODE_8BIT_BYTE;
  const _data = data;
  const _bytes = qrcode.stringToBytes(data);
  const _this = {};
  _this.getMode = function() {
    return _mode;
  };
  _this.getLength = function(buffer) {
    return _bytes.length;
  };
  _this.write = function(buffer) {
    for (let i = 0; i < _bytes.length; i += 1) {
      buffer.put(_bytes[i], 8);
    }
  };
  return _this;
};
var qrKanji = function(data) {
  const _mode = QRMode.MODE_KANJI;
  const _data = data;
  const stringToBytes2 = qrcode.stringToBytes;
  !(function(c, code) {
    const test = stringToBytes2(c);
    if (test.length != 2 || (test[0] << 8 | test[1]) != code) {
      throw "sjis not supported.";
    }
  })("\u53CB", 38726);
  const _bytes = stringToBytes2(data);
  const _this = {};
  _this.getMode = function() {
    return _mode;
  };
  _this.getLength = function(buffer) {
    return ~~(_bytes.length / 2);
  };
  _this.write = function(buffer) {
    const data2 = _bytes;
    let i = 0;
    while (i + 1 < data2.length) {
      let c = (255 & data2[i]) << 8 | 255 & data2[i + 1];
      if (33088 <= c && c <= 40956) {
        c -= 33088;
      } else if (57408 <= c && c <= 60351) {
        c -= 49472;
      } else {
        throw "illegal char at " + (i + 1) + "/" + c;
      }
      c = (c >>> 8 & 255) * 192 + (c & 255);
      buffer.put(c, 13);
      i += 2;
    }
    if (i < data2.length) {
      throw "illegal char at " + (i + 1);
    }
  };
  return _this;
};
var byteArrayOutputStream = function() {
  const _bytes = [];
  const _this = {};
  _this.writeByte = function(b) {
    _bytes.push(b & 255);
  };
  _this.writeShort = function(i) {
    _this.writeByte(i);
    _this.writeByte(i >>> 8);
  };
  _this.writeBytes = function(b, off, len) {
    off = off || 0;
    len = len || b.length;
    for (let i = 0; i < len; i += 1) {
      _this.writeByte(b[i + off]);
    }
  };
  _this.writeString = function(s) {
    for (let i = 0; i < s.length; i += 1) {
      _this.writeByte(s.charCodeAt(i));
    }
  };
  _this.toByteArray = function() {
    return _bytes;
  };
  _this.toString = function() {
    let s = "";
    s += "[";
    for (let i = 0; i < _bytes.length; i += 1) {
      if (i > 0) {
        s += ",";
      }
      s += _bytes[i];
    }
    s += "]";
    return s;
  };
  return _this;
};
var base64EncodeOutputStream = function() {
  let _buffer = 0;
  let _buflen = 0;
  let _length = 0;
  let _base64 = "";
  const _this = {};
  const writeEncoded = function(b) {
    _base64 += String.fromCharCode(encode(b & 63));
  };
  const encode = function(n) {
    if (n < 0) {
      throw "n:" + n;
    } else if (n < 26) {
      return 65 + n;
    } else if (n < 52) {
      return 97 + (n - 26);
    } else if (n < 62) {
      return 48 + (n - 52);
    } else if (n == 62) {
      return 43;
    } else if (n == 63) {
      return 47;
    } else {
      throw "n:" + n;
    }
  };
  _this.writeByte = function(n) {
    _buffer = _buffer << 8 | n & 255;
    _buflen += 8;
    _length += 1;
    while (_buflen >= 6) {
      writeEncoded(_buffer >>> _buflen - 6);
      _buflen -= 6;
    }
  };
  _this.flush = function() {
    if (_buflen > 0) {
      writeEncoded(_buffer << 6 - _buflen);
      _buffer = 0;
      _buflen = 0;
    }
    if (_length % 3 != 0) {
      const padlen = 3 - _length % 3;
      for (let i = 0; i < padlen; i += 1) {
        _base64 += "=";
      }
    }
  };
  _this.toString = function() {
    return _base64;
  };
  return _this;
};
var base64DecodeInputStream = function(str) {
  const _str = str;
  let _pos = 0;
  let _buffer = 0;
  let _buflen = 0;
  const _this = {};
  _this.read = function() {
    while (_buflen < 8) {
      if (_pos >= _str.length) {
        if (_buflen == 0) {
          return -1;
        }
        throw "unexpected end of file./" + _buflen;
      }
      const c = _str.charAt(_pos);
      _pos += 1;
      if (c == "=") {
        _buflen = 0;
        return -1;
      } else if (c.match(/^\s$/)) {
        continue;
      }
      _buffer = _buffer << 6 | decode(c.charCodeAt(0));
      _buflen += 6;
    }
    const n = _buffer >>> _buflen - 8 & 255;
    _buflen -= 8;
    return n;
  };
  const decode = function(c) {
    if (65 <= c && c <= 90) {
      return c - 65;
    } else if (97 <= c && c <= 122) {
      return c - 97 + 26;
    } else if (48 <= c && c <= 57) {
      return c - 48 + 52;
    } else if (c == 43) {
      return 62;
    } else if (c == 47) {
      return 63;
    } else {
      throw "c:" + c;
    }
  };
  return _this;
};
var gifImage = function(width, height) {
  const _width = width;
  const _height = height;
  const _data = new Array(width * height);
  const _this = {};
  _this.setPixel = function(x, y, pixel) {
    _data[y * _width + x] = pixel;
  };
  _this.write = function(out) {
    out.writeString("GIF87a");
    out.writeShort(_width);
    out.writeShort(_height);
    out.writeByte(128);
    out.writeByte(0);
    out.writeByte(0);
    out.writeByte(0);
    out.writeByte(0);
    out.writeByte(0);
    out.writeByte(255);
    out.writeByte(255);
    out.writeByte(255);
    out.writeString(",");
    out.writeShort(0);
    out.writeShort(0);
    out.writeShort(_width);
    out.writeShort(_height);
    out.writeByte(0);
    const lzwMinCodeSize = 2;
    const raster = getLZWRaster(lzwMinCodeSize);
    out.writeByte(lzwMinCodeSize);
    let offset = 0;
    while (raster.length - offset > 255) {
      out.writeByte(255);
      out.writeBytes(raster, offset, 255);
      offset += 255;
    }
    out.writeByte(raster.length - offset);
    out.writeBytes(raster, offset, raster.length - offset);
    out.writeByte(0);
    out.writeString(";");
  };
  const bitOutputStream = function(out) {
    const _out = out;
    let _bitLength = 0;
    let _bitBuffer = 0;
    const _this2 = {};
    _this2.write = function(data, length) {
      if (data >>> length != 0) {
        throw "length over";
      }
      while (_bitLength + length >= 8) {
        _out.writeByte(255 & (data << _bitLength | _bitBuffer));
        length -= 8 - _bitLength;
        data >>>= 8 - _bitLength;
        _bitBuffer = 0;
        _bitLength = 0;
      }
      _bitBuffer = data << _bitLength | _bitBuffer;
      _bitLength = _bitLength + length;
    };
    _this2.flush = function() {
      if (_bitLength > 0) {
        _out.writeByte(_bitBuffer);
      }
    };
    return _this2;
  };
  const getLZWRaster = function(lzwMinCodeSize) {
    const clearCode = 1 << lzwMinCodeSize;
    const endCode = (1 << lzwMinCodeSize) + 1;
    let bitLength = lzwMinCodeSize + 1;
    const table = lzwTable();
    for (let i = 0; i < clearCode; i += 1) {
      table.add(String.fromCharCode(i));
    }
    table.add(String.fromCharCode(clearCode));
    table.add(String.fromCharCode(endCode));
    const byteOut = byteArrayOutputStream();
    const bitOut = bitOutputStream(byteOut);
    bitOut.write(clearCode, bitLength);
    let dataIndex = 0;
    let s = String.fromCharCode(_data[dataIndex]);
    dataIndex += 1;
    while (dataIndex < _data.length) {
      const c = String.fromCharCode(_data[dataIndex]);
      dataIndex += 1;
      if (table.contains(s + c)) {
        s = s + c;
      } else {
        bitOut.write(table.indexOf(s), bitLength);
        if (table.size() < 4095) {
          if (table.size() == 1 << bitLength) {
            bitLength += 1;
          }
          table.add(s + c);
        }
        s = c;
      }
    }
    bitOut.write(table.indexOf(s), bitLength);
    bitOut.write(endCode, bitLength);
    bitOut.flush();
    return byteOut.toByteArray();
  };
  const lzwTable = function() {
    const _map = {};
    let _size = 0;
    const _this2 = {};
    _this2.add = function(key) {
      if (_this2.contains(key)) {
        throw "dup key:" + key;
      }
      _map[key] = _size;
      _size += 1;
    };
    _this2.size = function() {
      return _size;
    };
    _this2.indexOf = function(key) {
      return _map[key];
    };
    _this2.contains = function(key) {
      return typeof _map[key] != "undefined";
    };
    return _this2;
  };
  return _this;
};
var createDataURL = function(width, height, getPixel) {
  const gif = gifImage(width, height);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      gif.setPixel(x, y, getPixel(x, y));
    }
  }
  const b = byteArrayOutputStream();
  gif.write(b);
  const base64 = base64EncodeOutputStream();
  const bytes = b.toByteArray();
  for (let i = 0; i < bytes.length; i += 1) {
    base64.writeByte(bytes[i]);
  }
  base64.flush();
  return "data:image/gif;base64," + base64;
};
var qrcode_default = qrcode;
var stringToBytes = qrcode.stringToBytes;

// src/warp.js
var WARP_ENDPOINTS = [
  "engage.cloudflareclient.com:2408",
  "162.159.192.1:2408",
  "162.159.193.10:2408",
  "188.114.96.1:2408",
  "188.114.97.1:2408"
];
var WSS_TUNNEL_TAG = "\u5317\u6781\u72D0-WSS-TLS13-443";
function toB64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function fromB64(value) {
  const normalized = String(value).replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}
async function generateX25519KeyPair() {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const privateKey = toB64(pkcs8.slice(-32));
  const publicKey = toB64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
  return { privateKey, publicKey };
}
async function registerWarp(publicKey) {
  const response = await fetch("https://api.cloudflareclient.com/v0a2158/reg", {
    method: "POST",
    headers: {
      "CF-Client-Version": "a-6.11-2223",
      "User-Agent": "okhttp/3.12.1",
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      key: publicKey,
      install_id: "",
      fcm_token: "",
      tos: (/* @__PURE__ */ new Date()).toISOString(),
      model: "PC",
      serial_number: "",
      locale: "en_US"
    })
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 240);
    throw new Error(`WARP \u6CE8\u518C\u5931\u8D25\uFF1AHTTP ${response.status}${detail ? ` (${detail})` : ""}`);
  }
  return response.json();
}
function assignedAddress(value, prefix) {
  if (typeof value !== "string" || !value.trim()) return "";
  return `${value.trim().split("/")[0]}/${prefix}`;
}
function reservedFromClientId(clientId) {
  if (typeof clientId !== "string" || !clientId) {
    throw new Error("WARP \u6CE8\u518C\u54CD\u5E94\u7F3A\u5C11 client_id\uFF0C\u65E0\u6CD5\u751F\u6210\u6709\u6548\u7684 WARP \u6807\u8BC6\u5B57\u8282");
  }
  const bytes = fromB64(clientId);
  if (bytes.length < 3) throw new Error("WARP \u6CE8\u518C\u54CD\u5E94\u4E2D\u7684 client_id \u683C\u5F0F\u65E0\u6548");
  return Array.from(bytes.slice(0, 3));
}
function splitEndpointHostPort(endpoint, defaultPort = 2408) {
  const s = String(endpoint || "").trim();
  if (!s) return { server: "", port: defaultPort };
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end !== -1) {
      const host = s.slice(1, end).trim();
      const rest = s.slice(end + 1).trim();
      const port = rest.startsWith(":") ? Number(rest.slice(1)) || defaultPort : defaultPort;
      return { server: host, port };
    }
  }
  const lastColon = s.lastIndexOf(":");
  const firstColon = s.indexOf(":");
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = s.slice(0, lastColon).trim();
    const port = Number(s.slice(lastColon + 1).trim()) || defaultPort;
    return { server: host, port };
  }
  return { server: s, port: defaultPort };
}
function isIpAddress(host) {
  const clean = String(host || "").replace(/^\[|\]$/g, "").trim();
  if (!clean) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  return clean.includes(":");
}
function buildConf({ privateKey, v4, v6, peerPublicKey, endpoint, presharedKey = "", mtu = 1280, dns = "8.8.8.8, 1.1.1.1" }) {
  const addresses = [v4, v6].filter(Boolean).join(", ");
  const lines = [
    "[Interface]",
    `PrivateKey = ${privateKey}`,
    `Address = ${addresses}`,
    ...dns ? [`DNS = ${dns}`] : [],
    `MTU = ${mtu}`,
    "",
    "[Peer]",
    `PublicKey = ${peerPublicKey}`,
    ...presharedKey ? [`PresharedKey = ${presharedKey}`] : [],
    "AllowedIPs = 0.0.0.0/0, ::/0",
    `Endpoint = ${endpoint}`,
    "PersistentKeepalive = 25",
    ""
  ];
  return lines.join("\n");
}
function buildVlessWssTls13Outbound({
  uuid,
  host,
  server = "",
  port = 443,
  tls = true,
  wsPath = "/?ed=2560",
  tag = WSS_TUNNEL_TAG,
  enableEch = false,
  omitEarlyData = false,
  includeDomainResolver = true
}) {
  const cleanHost = String(host || "").trim() || "your-domain.example.com";
  const targetServer = String(server || "").trim() || cleanHost;
  const path = wsPath.startsWith("/") ? wsPath : `/${wsPath}`;
  const out = {
    type: "vless",
    tag,
    server: targetServer,
    server_port: Number(port) || (tls ? 443 : 80),
    uuid: uuid || "00000000-0000-4000-8000-000000000000",
    ...includeDomainResolver && !isIpAddress(targetServer) ? { domain_resolver: "direct-dns" } : {},
    transport: {
      type: "ws",
      path,
      headers: { Host: cleanHost },
      ...!omitEarlyData ? {
        max_early_data: 2560,
        early_data_header_name: "Sec-WebSocket-Protocol"
      } : {}
    }
  };
  if (tls !== false) {
    out.tls = {
      enabled: true,
      server_name: cleanHost,
      alpn: ["http/1.1"],
      min_version: "1.3",
      utls: { enabled: true, fingerprint: "chrome" },
      ...enableEch ? { ech: { enabled: true } } : {}
    };
  }
  return out;
}
function buildChainedCountryExitOutbound(regionCode, regionExits = {}, baseDetourTag = "") {
  const raw = regionExits && regionExits[regionCode] || "";
  if (!raw) return null;
  const spec = parseRegionExitSpec(raw);
  if (!spec.upstreamProxy) return null;
  const parsed = parseUpstreamProxy(spec.upstreamProxy);
  if (!parsed) return null;
  const tag = `\u843D\u5730-${regionCode}-\u51FA\u53E3`;
  const outbound = {
    type: parsed.type === "http" ? "http" : "socks",
    tag,
    server: parsed.host,
    server_port: Number(parsed.port) || 1080,
    ...parsed.username ? { username: parsed.username } : {},
    ...parsed.password ? { password: parsed.password } : {},
    ...baseDetourTag ? { detour: baseDetourTag } : {}
  };
  return outbound;
}
function prepareWarpRoutingPlan({
  privateKey,
  v4,
  v6,
  peerPublicKey,
  presharedKey = "",
  endpoint,
  reserved,
  name,
  wssTunnel = false,
  udpRelaySupported = true,
  tunnel = null,
  region = "",
  strictRegion = false,
  avoidRegions = [],
  regionExits = {}
}) {
  const { server, port: serverPort } = splitEndpointHostPort(endpoint, 2408);
  const useDetour = Boolean(wssTunnel && tunnel && tunnel.host && tunnel.uuid);
  const avoidList = parseAvoidRegions(avoidRegions);
  const regionCode = normalizeRegionCode(region);
  const regionMeta = regionCode ? getRegionMeta(regionCode) : null;
  const omitEarlyData = Boolean(tunnel?.disableEarlyData);
  const enableEch = Boolean(tunnel?.enableEch);
  const tunnelTag = regionMeta ? `${WSS_TUNNEL_TAG}-${regionMeta.code}` : WSS_TUNNEL_TAG;
  const tunnelWsPath = buildRegionWsPath(
    tunnel?.wsPath || (omitEarlyData ? "/" : "/?ed=2560"),
    regionCode,
    strictRegion && Boolean(regionCode),
    {
      avoidRegions: regionMeta ? [] : avoidList,
      omitEarlyData
    }
  );
  const nonAvoidedExits = !regionMeta && avoidList.length > 0 && regionExits ? POPULAR_REGIONS.filter((r) => Boolean(regionExits[r.code]) && !avoidList.includes(r.code)) : [];
  const primaryNonAvoidedTag = nonAvoidedExits.length > 0 ? `${WSS_TUNNEL_TAG}-${nonAvoidedExits[0].code}` : "";
  const attachEndpointDetour = Boolean(useDetour && !regionMeta && udpRelaySupported !== false);
  const wgDetourTag = attachEndpointDetour ? primaryNonAvoidedTag || tunnelTag : void 0;
  const directChainedExit = !useDetour && regionMeta ? buildChainedCountryExitOutbound(regionMeta.code, regionExits, name) : null;
  return {
    server,
    serverPort,
    privateKey,
    v4,
    v6,
    peerPublicKey,
    presharedKey: String(presharedKey || "").trim(),
    reserved: Array.isArray(reserved) && reserved.length === 3 ? reserved : null,
    name,
    useDetour,
    attachEndpointDetour,
    wgDetourTag,
    avoidList,
    regionCode,
    regionMeta,
    omitEarlyData,
    enableEch,
    tunnelTag,
    tunnelWsPath,
    nonAvoidedExits,
    primaryNonAvoidedTag,
    directChainedExit,
    tunnel
  };
}
function buildModernProfile({
  plan,
  includeMixedInbound = false,
  selectorPrefix = ""
}) {
  const wgEndpoint = {
    type: "wireguard",
    tag: plan.name,
    system: false,
    mtu: 1280,
    address: [plan.v4, plan.v6].filter(Boolean),
    private_key: plan.privateKey,
    peers: [
      {
        address: plan.server,
        port: plan.serverPort,
        public_key: plan.peerPublicKey,
        ...plan.presharedKey ? { pre_shared_key: plan.presharedKey } : {},
        allowed_ips: ["0.0.0.0/0", "::/0"],
        persistent_keepalive_interval: 25,
        ...plan.reserved ? { reserved: plan.reserved } : {}
      }
    ],
    ...!isIpAddress(plan.server) ? { domain_resolver: "direct-dns" } : {},
    ...plan.wgDetourTag ? { detour: plan.wgDetourTag } : {}
  };
  const outbounds = [];
  const tunnelTags = [];
  if (plan.useDetour) {
    for (const r of plan.nonAvoidedExits) {
      const rTag = `${WSS_TUNNEL_TAG}-${r.code}`;
      tunnelTags.push(rTag);
      outbounds.push(
        buildVlessWssTls13Outbound({
          uuid: plan.tunnel.uuid,
          host: plan.tunnel.host,
          server: plan.tunnel.server || plan.tunnel.host,
          port: plan.tunnel.port || 443,
          tls: plan.tunnel.tls !== false,
          wsPath: buildRegionWsPath(
            plan.tunnel?.wsPath || (plan.omitEarlyData ? "/" : "/?ed=2560"),
            r.code,
            false,
            { omitEarlyData: plan.omitEarlyData }
          ),
          tag: rTag,
          enableEch: plan.enableEch,
          omitEarlyData: plan.omitEarlyData
        })
      );
    }
    tunnelTags.push(plan.tunnelTag);
    outbounds.push(
      buildVlessWssTls13Outbound({
        uuid: plan.tunnel.uuid,
        host: plan.tunnel.host,
        server: plan.tunnel.server || plan.tunnel.host,
        port: plan.tunnel.port || 443,
        tls: plan.tunnel.tls !== false,
        wsPath: plan.tunnelWsPath,
        tag: plan.tunnelTag,
        enableEch: plan.enableEch,
        omitEarlyData: plan.omitEarlyData
      })
    );
  }
  if (plan.directChainedExit) {
    outbounds.push(plan.directChainedExit);
  }
  outbounds.push({ type: "direct", tag: "direct" });
  const needsSelector = Boolean(
    plan.useDetour && (plan.regionMeta || plan.avoidList.length > 0 || !plan.attachEndpointDetour) || plan.directChainedExit
  );
  const selectorTag = `${selectorPrefix}${plan.name} \xB7 \u5207\u6362\u63A7\u5236`;
  const finalOutbound = needsSelector ? selectorTag : plan.name;
  if (needsSelector) {
    let selectorList;
    let defaultTag;
    if (plan.directChainedExit) {
      selectorList = [plan.directChainedExit.tag, plan.name];
      defaultTag = plan.directChainedExit.tag;
    } else if (plan.regionMeta) {
      selectorList = [...tunnelTags, plan.name];
      defaultTag = plan.tunnelTag;
    } else if (!plan.attachEndpointDetour && plan.avoidList.length > 0) {
      selectorList = [...tunnelTags, plan.name];
      defaultTag = tunnelTags[0];
    } else {
      selectorList = [plan.name, ...tunnelTags];
      defaultTag = plan.name;
    }
    outbounds.unshift({
      type: "selector",
      tag: selectorTag,
      outbounds: selectorList,
      default: defaultTag
    });
  }
  const bootstrapDomains = [
    ...new Set(
      [
        plan.server,
        plan.useDetour ? plan.tunnel.host : "",
        plan.useDetour && plan.tunnel.server ? plan.tunnel.server : ""
      ].filter((h) => h && !isIpAddress(h))
    )
  ];
  const dnsRules = [];
  if (bootstrapDomains.length) {
    dnsRules.push({ domain: bootstrapDomains, action: "route", server: "direct-dns" });
  }
  const inbounds = [
    {
      type: "tun",
      tag: "tun-in",
      address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
      mtu: 1400,
      auto_route: true,
      strict_route: false,
      stack: "mixed"
    }
  ];
  if (includeMixedInbound) {
    inbounds.push({ type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 });
  }
  return JSON.stringify(
    {
      log: { level: "warn" },
      dns: {
        servers: [
          {
            tag: "wg-doh",
            type: "https",
            server: "8.8.8.8",
            server_port: 443,
            path: "/dns-query",
            detour: finalOutbound
          },
          {
            tag: "direct-dns",
            type: "local"
          }
        ],
        rules: dnsRules,
        final: "wg-doh",
        strategy: "prefer_ipv4"
      },
      inbounds,
      endpoints: [wgEndpoint],
      outbounds,
      route: {
        rules: [
          { action: "sniff" },
          { protocol: "dns", action: "hijack-dns" },
          { ip_is_private: true, outbound: "direct" }
        ],
        default_domain_resolver: "direct-dns",
        final: finalOutbound,
        auto_detect_interface: true
      }
    },
    null,
    2
  );
}
function buildSingbox(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);
  return buildModernProfile({ plan, includeMixedInbound: false, selectorPrefix: "" });
}
function buildWarpKaringConfig(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);
  return buildModernProfile({ plan, includeMixedInbound: true, selectorPrefix: "Karing-" });
}
function buildWarpNekoboxConfig(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);
  const wgOutbound = {
    type: "wireguard",
    tag: plan.name,
    server: plan.server,
    server_port: plan.serverPort,
    local_address: [plan.v4, plan.v6].filter(Boolean),
    private_key: plan.privateKey,
    peer_public_key: plan.peerPublicKey,
    ...plan.presharedKey ? { pre_shared_key: plan.presharedKey } : {},
    ...plan.reserved ? { reserved: plan.reserved } : {},
    mtu: 1280,
    ...plan.wgDetourTag ? { detour: plan.wgDetourTag } : {}
  };
  const outbounds = [wgOutbound];
  const tunnelTags = [];
  if (plan.useDetour) {
    for (const r of plan.nonAvoidedExits) {
      const rTag = `${WSS_TUNNEL_TAG}-${r.code}`;
      tunnelTags.push(rTag);
      outbounds.push(
        buildVlessWssTls13Outbound({
          uuid: plan.tunnel.uuid,
          host: plan.tunnel.host,
          server: plan.tunnel.server || plan.tunnel.host,
          port: plan.tunnel.port || 443,
          tls: plan.tunnel.tls !== false,
          wsPath: buildRegionWsPath(
            plan.tunnel?.wsPath || (plan.omitEarlyData ? "/" : "/?ed=2560"),
            r.code,
            false,
            { omitEarlyData: plan.omitEarlyData }
          ),
          tag: rTag,
          enableEch: plan.enableEch,
          omitEarlyData: plan.omitEarlyData,
          includeDomainResolver: false
        })
      );
    }
    tunnelTags.push(plan.tunnelTag);
    outbounds.push(
      buildVlessWssTls13Outbound({
        uuid: plan.tunnel.uuid,
        host: plan.tunnel.host,
        server: plan.tunnel.server || plan.tunnel.host,
        port: plan.tunnel.port || 443,
        tls: plan.tunnel.tls !== false,
        wsPath: plan.tunnelWsPath,
        tag: plan.tunnelTag,
        enableEch: plan.enableEch,
        omitEarlyData: plan.omitEarlyData,
        includeDomainResolver: false
      })
    );
  }
  if (plan.directChainedExit) {
    outbounds.push(plan.directChainedExit);
  }
  const needsSelector = Boolean(
    plan.useDetour && (plan.regionMeta || plan.avoidList.length > 0 || !plan.attachEndpointDetour) || plan.directChainedExit
  );
  const selectorTag = `NekoBox-${plan.name}`;
  const finalOutbound = needsSelector ? selectorTag : plan.name;
  if (needsSelector) {
    let selectorList;
    let defaultTag;
    if (plan.directChainedExit) {
      selectorList = [plan.directChainedExit.tag, plan.name];
      defaultTag = plan.directChainedExit.tag;
    } else if (plan.regionMeta) {
      selectorList = [...tunnelTags, plan.name];
      defaultTag = plan.tunnelTag;
    } else if (!plan.attachEndpointDetour && plan.avoidList.length > 0) {
      selectorList = [...tunnelTags, plan.name];
      defaultTag = tunnelTags[0];
    } else {
      selectorList = [plan.name, ...tunnelTags];
      defaultTag = plan.name;
    }
    outbounds.unshift({
      type: "selector",
      tag: selectorTag,
      outbounds: selectorList,
      default: defaultTag
    });
  }
  outbounds.push({ type: "direct", tag: "direct" });
  outbounds.push({ type: "dns", tag: "dns-out" });
  outbounds.push({ type: "block", tag: "block" });
  return JSON.stringify(
    {
      log: { level: "warn" },
      dns: {
        servers: [
          {
            tag: "remote-dns",
            address: "https://8.8.8.8/dns-query",
            detour: finalOutbound
          },
          {
            tag: "local-dns",
            address: "local",
            detour: "direct"
          }
        ],
        rules: [{ outbound: "any", server: "local-dns" }],
        final: "remote-dns",
        strategy: "prefer_ipv4"
      },
      inbounds: [
        {
          type: "tun",
          tag: "tun-in",
          inet4_address: "172.19.0.1/30",
          mtu: 1400,
          auto_route: true,
          strict_route: false,
          stack: "system",
          sniff: true
        },
        { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080, sniff: true }
      ],
      outbounds,
      route: {
        rules: [
          { protocol: "dns", outbound: "dns-out" },
          { ip_is_private: true, outbound: "direct" }
        ],
        final: finalOutbound,
        auto_detect_interface: true
      }
    },
    null,
    2
  );
}
function buildWarpV2rayngConfig(renderProfile) {
  const plan = prepareWarpRoutingPlan(renderProfile);
  const wgOutbound = {
    tag: plan.name,
    protocol: "wireguard",
    settings: {
      secretKey: plan.privateKey,
      address: [plan.v4, plan.v6].filter(Boolean),
      peers: [
        {
          publicKey: plan.peerPublicKey,
          ...plan.presharedKey ? { preSharedKey: plan.presharedKey } : {},
          allowedIPs: ["0.0.0.0/0", "::/0"],
          endpoint: `${plan.server}:${plan.serverPort}`,
          keepAlive: 25
        }
      ],
      ...plan.reserved ? { reserved: plan.reserved } : {},
      mtu: 1280
    }
  };
  const outbounds = [];
  let activeTag = plan.name;
  if (plan.useDetour) {
    const vlessTag = plan.tunnelTag;
    const cleanHost = String(plan.tunnel.host || "").trim() || "your-domain.example.com";
    const targetServer = String(plan.tunnel.server || "").trim() || cleanHost;
    const useTls = plan.tunnel.tls !== false;
    const vlessOutbound = {
      tag: vlessTag,
      protocol: "vless",
      settings: {
        vnext: [
          {
            address: targetServer,
            port: Number(plan.tunnel.port) || (useTls ? 443 : 80),
            users: [{ id: plan.tunnel.uuid, encryption: "none" }]
          }
        ]
      },
      streamSettings: {
        network: "ws",
        security: useTls ? "tls" : "none",
        ...useTls ? {
          tlsSettings: {
            serverName: cleanHost,
            allowInsecure: false,
            fingerprint: "chrome",
            alpn: ["http/1.1"],
            ...plan.enableEch ? { echConfigList: DEFAULT_ECH_CONFIG } : {}
          }
        } : {},
        wsSettings: {
          path: plan.tunnelWsPath,
          host: cleanHost,
          headers: { Host: cleanHost }
        }
      }
    };
    if (plan.regionMeta || !plan.attachEndpointDetour) {
      outbounds.push(vlessOutbound, wgOutbound);
      activeTag = vlessTag;
    } else {
      outbounds.push(wgOutbound, vlessOutbound);
      activeTag = plan.name;
    }
  } else {
    outbounds.push(wgOutbound);
  }
  outbounds.push(
    { tag: "direct", protocol: "freedom", settings: {} },
    { tag: "block", protocol: "blackhole", settings: {} }
  );
  return JSON.stringify(
    {
      log: { loglevel: "warning" },
      dns: {
        servers: ["https+local://8.8.8.8/dns-query", "localhost"]
      },
      inbounds: [
        {
          tag: "socks-in",
          port: 10808,
          listen: "127.0.0.1",
          protocol: "socks",
          sniffing: { enabled: true, destOverride: ["http", "tls"] },
          settings: { auth: "noauth", udp: true }
        },
        {
          tag: "http-in",
          port: 10809,
          listen: "127.0.0.1",
          protocol: "http",
          sniffing: { enabled: true, destOverride: ["http", "tls"] },
          settings: { allowTransparent: false }
        }
      ],
      outbounds,
      routing: {
        domainStrategy: "IPIfNonMatch",
        rules: [
          { type: "field", ip: ["geoip:private"], outboundTag: "direct" },
          { type: "field", port: "0-65535", outboundTag: activeTag }
        ]
      }
    },
    null,
    2
  );
}
function buildShareLink({ privateKey, v4, v6, peerPublicKey, presharedKey = "", endpoint, reserved, name }) {
  const { server, port } = splitEndpointHostPort(endpoint, 2408);
  const uriHost = server.includes(":") && !server.startsWith("[") ? `[${server}]` : server;
  const params = new URLSearchParams({
    address: [v4, v6].filter(Boolean).join(","),
    publickey: peerPublicKey,
    ...presharedKey ? { presharedkey: presharedKey } : {},
    ...Array.isArray(reserved) && reserved.length === 3 ? { reserved: reserved.join(",") } : {},
    mtu: "1280"
  });
  return `wireguard://${encodeURIComponent(privateKey)}@${uriHost}:${port}/?${params.toString()}#${encodeURIComponent(name)}`;
}
function buildQrSvg(conf) {
  const qr = qrcode_default(0, "M");
  qr.addData(conf, "Byte");
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}
function buildRegionSummary(region, regionExits = {}, strictRegion = false, avoidRegions = []) {
  const code = normalizeRegionCode(region);
  const meta = code ? getRegionMeta(code) : null;
  const avoidList = parseAvoidRegions(avoidRegions);
  const nonAvoidedExits = POPULAR_REGIONS.filter(
    (r) => Boolean(regionExits && regionExits[r.code]) && !avoidList.includes(r.code)
  ).map((r) => r.code);
  if (!meta) {
    return {
      code: "",
      flag: "\u{1F310}",
      name: avoidList.length ? `WARP \u667A\u80FD\u8C03\u5EA6 (\u907F\u5F00 ${avoidList.join(",")})` : "WARP \u667A\u80FD\u8C03\u5EA6 (Cloudflare)",
      landingConfigured: nonAvoidedExits.length > 0 && avoidList.length > 0,
      exitType: nonAvoidedExits.length > 0 && avoidList.length > 0 ? "avoid-filtered" : "warp",
      strictRegion: false,
      avoidRegions: avoidList,
      nonAvoidedExits
    };
  }
  const raw = regionExits && regionExits[meta.code] || "";
  const spec = parseRegionExitSpec(raw);
  return {
    code: meta.code,
    flag: meta.flag,
    name: meta.name,
    landingConfigured: Boolean(raw),
    exitType: spec.kind,
    strictRegion: Boolean(strictRegion),
    avoidRegions: avoidList,
    nonAvoidedExits
  };
}
function buildWarpProfileBundle(profile, options = {}) {
  const endpoint = WARP_ENDPOINTS.includes(options.endpoint || profile?.endpoint) ? options.endpoint || profile.endpoint : WARP_ENDPOINTS[0];
  const regionCode = normalizeRegionCode(options.region || "");
  const regionMeta = regionCode ? getRegionMeta(regionCode) : null;
  const avoidRegions = parseAvoidRegions(options.avoidRegions || []);
  const strictRegion = Boolean(options.strictRegion);
  const wssTunnel = Boolean(options.wssTunnel);
  const udpRelaySupported = options.udpRelaySupported !== false;
  const tunnel = options.tunnel || null;
  const baseName = options.name || "\u5317\u6781\u72D0-WARP";
  const name = regionMeta ? `${baseName}-${regionMeta.flag}${regionMeta.name}` : `${baseName}-Cloudflare`;
  const privateKey = String(profile?.privateKey || "");
  const v4 = String(profile?.v4 || "");
  const v6 = String(profile?.v6 || "");
  const peerPublicKey = String(profile?.peerPublicKey || "");
  const reserved = Array.isArray(profile?.reserved) ? profile.reserved : [0, 0, 0];
  if (!privateKey || !v4 || !v6 || !peerPublicKey) {
    throw new Error("WARP \u51ED\u8BC1\u4E0D\u5B8C\u6574\uFF0C\u8BF7\u91CD\u65B0\u6CE8\u518C");
  }
  const renderProfile = {
    privateKey,
    v4,
    v6,
    peerPublicKey,
    endpoint,
    reserved,
    name,
    wssTunnel,
    udpRelaySupported,
    tunnel,
    region: regionMeta ? regionMeta.code : "",
    strictRegion,
    avoidRegions,
    regionExits: options.regionExits || {}
  };
  const conf = buildConf(renderProfile);
  const link = buildShareLink(renderProfile);
  const regionInfo = buildRegionSummary(regionMeta ? regionMeta.code : "", options.regionExits, strictRegion, avoidRegions);
  const safeSuffix = regionMeta ? `-${regionMeta.code.toLowerCase()}` : "";
  const confFileName = `bjh-warp${safeSuffix}.conf`;
  const zipFileName = `bjh-warp${safeSuffix}.zip`;
  const singboxFileName = `beijihu-warp-singbox${safeSuffix}.json`;
  const karingFileName = `beijihu-warp-karing${safeSuffix}.json`;
  const nekoboxFileName = `beijihu-warp-nekobox${safeSuffix}.json`;
  const v2rayngFileName = `beijihu-warp-v2rayng${safeSuffix}.json`;
  return {
    name,
    endpoint,
    v4,
    v6,
    peerPublicKey,
    privateKey,
    reserved,
    wssTunnel,
    udpRelaySupported,
    region: regionInfo.code,
    avoidRegions,
    regionInfo,
    confFileName,
    zipFileName,
    singboxFileName,
    karingFileName,
    nekoboxFileName,
    v2rayngFileName,
    conf,
    wireguardConf: conf,
    singbox: buildSingbox(renderProfile),
    karing: buildWarpKaringConfig(renderProfile),
    nekobox: buildWarpNekoboxConfig(renderProfile),
    v2rayng: buildWarpV2rayngConfig(renderProfile),
    link,
    wireguardLink: link,
    qrSvg: buildQrSvg(conf),
    endpoints: WARP_ENDPOINTS
  };
}
async function generateWarpNode(options = {}) {
  const { privateKey, publicKey } = await generateX25519KeyPair();
  const registration = await registerWarp(publicKey);
  const config = registration?.config;
  const iface = config?.interface;
  const addresses = iface?.addresses;
  const v4 = assignedAddress(addresses?.v4, 32);
  const v6 = assignedAddress(addresses?.v6, 128);
  const peerPublicKey = config?.peers?.[0]?.public_key;
  if (!v4 || !v6 || typeof peerPublicKey !== "string") {
    throw new Error("WARP \u6CE8\u518C\u54CD\u5E94\u7F3A\u5C11\u6709\u6548\u5730\u5740\u6216 peer \u516C\u94A5\uFF1B\u672A\u751F\u6210\u4E0D\u5B8C\u6574\u914D\u7F6E");
  }
  if (fromB64(peerPublicKey).length !== 32) {
    throw new Error("WARP \u6CE8\u518C\u54CD\u5E94\u4E2D\u7684 peer \u516C\u94A5\u957F\u5EA6\u65E0\u6548");
  }
  const reserved = reservedFromClientId(config.client_id);
  return buildWarpProfileBundle(
    { privateKey, v4, v6, peerPublicKey, reserved },
    options
  );
}

// src/html.js
var escapeHtml = (value) => String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
var bytesToHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
function loginPage(errorMessage = "", base = "") {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>\u5317\u6781\u72D0 \xB7 \u767B\u5F55</title>
<meta name="theme-color" content="#111827">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:20px}
.card{position:relative;width:100%;max-width:420px;background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,0.08);border-radius:20px;padding:36px;box-shadow:0 25px 50px -12px rgba(0,0,0,0.5)}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:28px}
.brand img{width:48px;height:48px;border-radius:12px;background:rgba(255,255,255,0.05);padding:4px}
.brand h1{font-size:22px;font-weight:700;letter-spacing:-0.5px}
.brand p{font-size:12px;color:var(--muted);letter-spacing:4px;text-transform:uppercase}
.err{background:rgba(239,68,68,0.15);border:1px solid rgba(239,68,68,0.3);color:#fca5a5;padding:10px 14px;border-radius:10px;font-size:13px;margin-bottom:20px}
label{display:block;font-size:13px;color:var(--muted);margin-bottom:8px;font-weight:500}
input[type=password],input[type=text]{width:100%;padding:12px 14px;border-radius:10px;border:1px solid var(--border);background:#0f172a;color:var(--text);font-size:14px;outline:none;transition:border-color .2s}
input:focus{border-color:var(--accent)}
.btn{width:100%;padding:12px;background:linear-gradient(135deg,var(--accent),var(--accent-2));border:none;border-radius:10px;color:#fff;font-weight:600;font-size:15px;cursor:pointer;margin-top:20px;transition:opacity .2s}
.btn:hover{opacity:.9}
.card>.theme-toggle{position:absolute;top:14px;right:14px;border:1px solid var(--border);background:#1e293b;color:var(--text);border-radius:999px;padding:8px 12px;cursor:pointer;font-size:12px}
.btn-sm{padding:7px 10px;border-radius:8px;border:1px solid var(--border);background:#1e293b;color:var(--text);font-size:12px;cursor:pointer}
.uuid-hint{margin-top:18px;padding-top:16px;border-top:1px dashed var(--border);font-size:12px;color:var(--muted);line-height:1.6}
.uuid-hint code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#cbd5e1}
.brand-avatar{width:54px!important;height:54px!important;padding:0!important;object-fit:cover;border-radius:50%!important;border:2px solid rgba(255,255,255,.72);box-shadow:0 8px 24px #fb923c44;flex:none}
.theme-toggle{font-weight:700;white-space:nowrap}
.uuid-tools{display:flex;align-items:center;gap:7px;margin-top:9px;flex-wrap:wrap}
.uuid-tools input{min-width:180px;flex:1;padding:9px 10px;border:1px solid var(--border);border-radius:8px;background:#0f172a;color:var(--text);font:12px ui-monospace,monospace}
.help-note{font-size:11px;color:var(--muted);margin-top:8px}
.card{box-shadow:0 22px 60px -25px rgba(0,0,0,.55);border-color:rgba(148,163,184,.18)}
body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.9);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light input{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm,body.theme-light .card>.theme-toggle{background:#fff;color:#172033;border-color:#b8c5d8}
body.theme-light .err{background:#fff1f2;color:#9f1239;border-color:#fecdd3}
@media(max-width:640px){body{padding:14px}.card{padding:20px}.brand h1{font-size:18px}}
</style>
</head>
<body>
<div class="card">
  <button class="theme-toggle" type="button" onclick="toggleTheme()" aria-label="\u5207\u6362\u65E5\u95F4\u6216\u591C\u95F4\u6A21\u5F0F">\u263C / \u263E</button>
  <div class="brand">
    <img class="brand-avatar" src="${FOX_AVATAR}" alt="\u5317\u6781\u72D0\u5934\u50CF">
    <div>
      <h1>\u5317\u6781\u72D0</h1>
      <p>\u5317 \u6781 \u6B22 \u8FCE \u4F60</p>
    </div>
  </div>
  ${errorMessage ? `<div class="err">${escapeHtml(errorMessage)}</div>` : ""}
  <form method="POST" action="${base}/login">
    <label for="password">\u9762\u677F\u8BBF\u95EE\u5BC6\u7801</label>
    <input id="password" name="password" type="password" required autofocus placeholder="\u8F93\u5165\u5BC6\u7801\u540E\u56DE\u8F66">
    <button class="btn" type="submit">\u767B \u5F55</button>
  </form>
  <div class="uuid-hint">
    <div>\u9996\u6B21\u90E8\u7F72\u8BF7\u751F\u6210 UUID\uFF0C\u5E76\u5C06\u5176\u8BBE\u7F6E\u4E3A\u5E73\u53F0\u7684 <code>UUID</code> \u52A0\u5BC6\u53D8\u91CF\uFF1B\u767B\u5F55\u5BC6\u7801\u8BBE\u7F6E\u4E3A <code>PASSWORD</code>\u3002</div>
    <div class="uuid-tools"><input id="sampleUuid" type="text" readonly aria-label="\u65B0\u751F\u6210\u7684 UUID"><button type="button" class="btn-sm" onclick="generateUuid()">\u91CD\u65B0\u751F\u6210</button><button type="button" class="btn-sm" onclick="copyUuid()">\u590D\u5236</button></div>
    <div class="help-note">\u751F\u6210 UUID \u53EA\u4F1A\u663E\u793A\u4E00\u6B21\uFF0C\u4E0D\u4F1A\u81EA\u52A8\u4FEE\u6539\u670D\u52A1\u7AEF\u914D\u7F6E\u3002\u66F4\u6362\u540E\uFF0C\u65E7\u8BA2\u9605\u5C06\u4E0D\u518D\u901A\u8FC7\u9274\u6743\u3002</div>
  </div>
</div>
<script>
function showToast(msg){let el=document.getElementById('bjh-toast');if(!el){el=document.createElement('div');el.id='bjh-toast';el.style.cssText='position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#1e293b;color:#f8fafc;border:1px solid rgba(148,163,184,0.3);padding:10px 16px;border-radius:10px;font-size:13px;z-index:9999;box-shadow:0 10px 25px rgba(0,0,0,0.4);transition:opacity .2s';document.body.appendChild(el);}el.textContent=msg;el.style.opacity='1';clearTimeout(el._t);el._t=setTimeout(()=>{el.style.opacity='0';},2200);}
function generateUuid(){document.getElementById('sampleUuid').value=crypto.randomUUID();}
async function copyUuid(){const input=document.getElementById('sampleUuid');try{await navigator.clipboard.writeText(input.value);showToast('UUID \u5DF2\u590D\u5236');}catch{input.select();document.execCommand('copy');showToast('UUID \u5DF2\u590D\u5236');}}
function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
generateUuid();
</script>
</body>
</html>`;
}
function panelPage({
  uuid,
  ssPassword = "",
  host,
  reqHost = "",
  wsPath = "",
  passwordBackend,
  base = "",
  subPrefix = "",
  runtimeSettings = {},
  storageHealth = {},
  tlsDiagnostics = {},
  routeDiagnostics = { ok: true, warnings: [] },
  serverEpochMs = Date.now(),
  antiDetection = {},
  platform = "cloudflare",
  tcpSupported = platform !== "vercel",
  udpRelaySupported = false
}) {
  const effectiveHost = String(host || reqHost || "");
  const isDefaultWorkersDomain = /\.(?:workers\.dev|pages\.dev)$/i.test(effectiveHost);
  const isLocalHost = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)$/i.test(effectiveHost);
  const domainAdvice = isDefaultWorkersDomain ? "\u26A0\uFE0F \u5F53\u524D\u4F7F\u7528\u9ED8\u8BA4 *.workers.dev / *.pages.dev \u57DF\u540D\uFF0C\u5728\u4E2D\u56FD\u5927\u9646\u51E0\u4E4E\u5168\u7F51\u88AB DNS \u6C61\u67D3\u4E0E SNI \u963B\u65AD\uFF08\u6613\u5BFC\u81F4\u5BA2\u6237\u7AEF\u771F\u8FDE\u63A5 -1ms / \u8D85\u65F6\uFF09\uFF01\u5982\u9700\u5927\u9646\u53EF\u7528\uFF0C\u8BF7\u52A1\u5FC5\u7ED1\u5B9A\u81EA\u5B9A\u4E49\u57DF\u540D\u5E76\u914D\u5408\u4F18\u9009 IP\uFF08Pages \u8BBE\u7F6E \u2192 Custom domains \u7ED1\u5B9A\u57DF\u540D\u540E\uFF0C\u5728\u4E0B\u65B9\u586B\u5165 DOMAIN \u5E76\u4FDD\u5B58\uFF09\u3002" : isLocalHost ? "\u2139\uFE0F \u5F53\u524D\u4E3A\u672C\u5730\u8C03\u8BD5\u57DF\u540D\u3002\u6B63\u5F0F\u4E0A\u7EBF\u5230\u5927\u9646\u7F51\u7EDC\u4F7F\u7528\u524D\uFF0C\u8BF7\u7ED1\u5B9A\u81EA\u5B9A\u4E49\u57DF\u540D\u5E76\u914D\u7F6E\u4F18\u9009\u5165\u53E3\u3002" : "\u2705 \u5DF2\u7ED1\u5B9A\u81EA\u5B9A\u4E49\u57DF\u540D (" + effectiveHost + ")\uFF0C\u907F\u514D\u4E86 *.workers.dev \u9ED1\u540D\u5355 SNI\uFF1B\u642D\u914D\u4E0B\u65B9\u4F18\u9009\u5165\u53E3\u53EF\u8FDB\u4E00\u6B65\u63D0\u5347\u5927\u9646\u8FDE\u901A\u6027\u4E0E\u901F\u5EA6\u3002";
  const defaultPreferredText = DEFAULT_PREFERRED.map((p) => `${p.addr}:${p.port}#${p.note}`).join("\n");
  const kvHealth = storageHealth?.kv || { bound: false, ok: false, state: "unbound", kind: "KV \u5B58\u50A8", label: "\u672A\u7ED1\u5B9A\uFF08\u4F7F\u7528\u73AF\u5883\u53D8\u91CF/\u5185\u5B58\uFF09" };
  const dbHealth = storageHealth?.db || { bound: false, ok: false, state: "unbound", kind: "D1 \u6570\u636E\u5E93", label: "\u672A\u7ED1\u5B9A\uFF08\u53EF\u9009\uFF09" };
  const healthDotClass = (h) => h?.state === "connected" ? "dot-ok" : h?.state === "error" ? "dot-err" : "dot-idle";
  const activeTimezone = runtimeSettings.timezone || "";
  const resolvedTz = resolveEffectiveTimezone(activeTimezone, runtimeSettings.warpRegion || "");
  const tlsModeVal = runtimeSettings.tlsMode || "auto";
  const tlsStatusText = tlsDiagnostics?.mismatchWarning ? `\u26A0\uFE0F ${tlsDiagnostics.mismatchWarning}` : `\u2705 ${tlsDiagnostics?.directTls === false ? `\u660E\u6587 HTTP/WS (\u7AEF\u53E3 ${tlsDiagnostics?.directPort || 80})` : `TLS 1.3 (\u7AEF\u53E3 ${tlsDiagnostics?.directPort || 443})`} \xB7 \u63A2\u6D4B\u6E90\u534F\u8BAE: ${String(tlsDiagnostics?.detectedProto || "https").toUpperCase()}`;
  const routeStatusText = routeDiagnostics?.ok !== false ? `\u2705 \u8DEF\u7531\u65E0\u51B2\u7A81 (\u7BA1\u7406\u524D\u7F00: ${routeDiagnostics?.adminBase || base || "/"} \xB7 WS\u524D\u7F00: ${routeDiagnostics?.wsPrefix || "/"})` : `\u26A0\uFE0F ${(routeDiagnostics.warnings || []).join("\uFF1B")}`;
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>\u5317\u6781\u72D0 \xB7 VLESS / Shadowsocks / WireGuard \u8282\u70B9\u4E2D\u5FC3</title>
<meta name="theme-color" content="#111827">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937;--green:#10b981;--yellow:#f59e0b;--red:#ef4444}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:20px;overflow-x:hidden}
.container{max-width:1160px;margin:0 auto;width:100%}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid rgba(255,255,255,0.06);flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:12px;min-width:0}
.brand h1{font-size:19px;font-weight:700;line-height:1.3}
.brand p{font-size:11px;color:var(--muted);letter-spacing:1.5px;margin-top:2px}
.header-actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.btn-sm{padding:8px 13px;min-height:38px;border-radius:9px;border:1px solid var(--border);background:#1e293b;color:var(--text);font-size:13px;cursor:pointer;text-decoration:none;transition:all .15s;display:inline-flex;align-items:center;justify-content:center;gap:5px;white-space:nowrap}
.btn-sm:hover{background:#334155}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent-2));border:none;color:#fff}

.card{background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(148,163,184,.18);border-radius:16px;padding:18px;margin-bottom:18px;box-shadow:0 22px 60px -25px rgba(0,0,0,.55)}
.card-title{font-size:15px;font-weight:600;margin-bottom:14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}

details.collapsible-card>summary.collapsible-summary,
details.collapsible-sub>summary.sub-summary{list-style:none;cursor:pointer;user-select:none;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
details.collapsible-card>summary::-webkit-details-marker,
details.collapsible-sub>summary::-webkit-details-marker{display:none}
details.collapsible-card>summary.collapsible-summary{margin-bottom:0;font-size:15px;font-weight:600}
details.collapsible-card[open]>summary.collapsible-summary{margin-bottom:14px}
details.collapsible-sub>summary.sub-summary{font-size:13.5px;font-weight:600;margin-bottom:0}
details.collapsible-sub[open]>summary.sub-summary{margin-bottom:10px;padding-bottom:8px;border-bottom:1px dashed rgba(148,163,184,0.18)}
.chev-hint{font-size:12px;color:var(--muted);font-weight:500}
details[open]>summary .chev-open{display:none}
details:not([open])>summary .chev-close{display:none}

.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}
.meta-item{background:#0f172a;border:1px solid var(--border);border-radius:12px;padding:12px;min-width:0}
.meta-label{font-size:12px;color:var(--muted);margin-bottom:6px;font-weight:500}
.meta-value{font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}

.nav-tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.tab-btn{padding:9px 14px;min-height:40px;border-radius:10px;border:1px solid var(--border);background:#0f172a;color:var(--muted);font-size:13px;cursor:pointer;font-weight:500;transition:all .15s;white-space:nowrap}
.tab-btn.active{background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff;border-color:transparent}

.filter-bar{display:flex;align-items:center;gap:8px;margin-bottom:12px;flex-wrap:wrap}
.pill{padding:6px 12px;min-height:32px;border-radius:20px;font-size:12px;cursor:pointer;background:#1e293b;border:1px solid var(--border);color:var(--muted);display:inline-flex;align-items:center;gap:4px}
.pill.active{background:var(--accent);color:#fff;border-color:var(--accent)}

.quick-switch-bar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:12px;border-radius:12px;background:rgba(15,23,42,.72);border:1px solid rgba(99,102,241,.28);margin-bottom:14px}
.switch-chip{display:inline-flex;align-items:center;gap:8px;padding:7px 12px;border-radius:10px;border:1px solid var(--border);background:#0f172a;cursor:pointer;font-size:13px;color:var(--text)}
.refresh-alert{display:none;margin-bottom:14px;padding:12px 14px;border-radius:12px;background:rgba(245,158,11,0.16);border:1px solid rgba(245,158,11,0.55);color:#fcd34d;font-size:13px;line-height:1.6;font-weight:600}
.refresh-alert.show{display:block}

.node-list{display:grid;grid-template-columns:1fr;gap:10px}
.node-card{background:#0f172a;border:1px solid var(--border);border-radius:12px;padding:14px;display:flex;align-items:center;justify-content:space-between;gap:12px}
.node-info{flex:1;min-width:0}
.node-name{font-size:14px;font-weight:600;margin-bottom:4px;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.tag-badge{padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}
.tag-best{background:rgba(245,158,11,0.2);color:#fbbf24;border:1px solid rgba(245,158,11,0.4)}
.tag-proto{background:#1e293b;color:#a5b4fc;border:1px solid #3730a3}
.node-detail{font-size:12px;color:var(--muted);font-family:ui-monospace,monospace;word-break:break-all;line-height:1.5}
.node-actions{display:flex;align-items:center;gap:8px;flex-shrink:0}

.status-dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:4px}
.dot-idle{background:var(--muted)}
.dot-ok{background:var(--green)}
.dot-err{background:var(--red)}

textarea,pre{width:100%;background:#0a0f1d;border:1px solid var(--border);border-radius:10px;padding:12px;color:#e2e8f0;font-family:ui-monospace,Menlo,monospace;font-size:12px;line-height:1.5;resize:vertical}
.sub-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}

footer{text-align:center;font-size:12px;color:var(--muted);margin-top:32px;padding-top:18px;border-top:1px solid rgba(255,255,255,0.06)}
.brand-avatar{width:48px!important;height:48px!important;padding:0!important;object-fit:cover;border-radius:50%!important;border:2px solid rgba(255,255,255,.72);box-shadow:0 8px 24px #fb923c44;flex:none}
.theme-toggle{font-weight:700;white-space:nowrap}
.uuid-tools{display:flex;align-items:center;gap:7px;margin-top:9px;flex-wrap:wrap}
.uuid-tools input{min-width:160px;flex:1;padding:9px 10px;border:1px solid var(--border);border-radius:8px;background:#0f172a;color:var(--text);font:12px ui-monospace,monospace}
.help-note{font-size:11.5px;color:var(--muted);margin-top:8px;line-height:1.6}
.node-card,.meta-item,.tab-btn,.pill{transition:background .2s,border-color .2s,transform .2s}
.node-card:hover{border-color:var(--accent)}

.warp-result-grid{display:grid;grid-template-columns:minmax(0,1fr) 250px;gap:16px;align-items:start}
.warp-qr-card{padding:14px;border:1px solid var(--border);border-radius:12px;background:rgba(15,23,42,.48);text-align:center}
.warp-qr{display:block;width:min(100%,210px);aspect-ratio:1;margin:8px auto;padding:8px;border-radius:12px;background:#fff;image-rendering:pixelated}
.local-proxy-grid{margin:14px 0}
.proxy-explainer{font-size:13px;line-height:1.65;margin-bottom:14px}
.region-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:12px}
.region-card{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:12px}
.region-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;font-size:13px;font-weight:600;gap:8px;flex-wrap:wrap}
.region-input{width:100%;padding:9px 10px;border-radius:8px;border:1px solid var(--border);background:#090d16;color:var(--text);font:12px ui-monospace,monospace;margin-bottom:8px}
.region-status{font-size:11px;color:var(--muted);line-height:1.5;min-height:18px}
.sub-controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
select.btn-sm{appearance:auto}
.client-selector-bar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}

body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;--green:#059669;--yellow:#b45309;--red:#dc2626;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.92);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light .meta-item,body.theme-light .tab-btn,body.theme-light .pill,body.theme-light .node-card,body.theme-light .region-card,body.theme-light .quick-switch-bar,body.theme-light .switch-chip{background:#f5f7fb;color:var(--text);border-color:#dbe3ef}
body.theme-light input,body.theme-light textarea,body.theme-light pre{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .tag-proto{background:#eef2ff;color:#4338ca;border-color:#c7d2fe}
body.theme-light .tag-best{background:#fff7db;color:#92400e;border-color:#fde68a}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm{background:#fff;color:#172033;border-color:#b8c5d8}
body.theme-light .btn-sm:hover{background:#e9eff8;color:#111827}
body.theme-light .btn-primary,body.theme-light .btn-primary:hover{background:linear-gradient(135deg,#4f46e5,#6d28d9);color:#fff;border-color:transparent}
body.theme-light .warp-qr-card{background:#f5f7fb;border-color:#dbe3ef}
body.theme-light .refresh-alert{background:#fffbeb;color:#92400e;border-color:#f59e0b}
.btn-sm:focus-visible,.tab-btn:focus-visible,.pill:focus-visible{outline:3px solid #a5b4fc;outline-offset:2px}

@media(max-width:760px){
  .warp-result-grid{grid-template-columns:1fr}
  .warp-qr-card{max-width:300px;margin:0 auto;width:100%}
  .nav-tabs{flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;padding-bottom:6px;scrollbar-width:thin}
}
@media(max-width:640px){
  body{padding:10px}
  .card{padding:14px;border-radius:14px;margin-bottom:14px}
  header{margin-bottom:12px;padding-bottom:10px}
  .brand h1{font-size:16px}
  .brand p{font-size:10px;letter-spacing:1px}
  .card-title{flex-direction:column;align-items:flex-start}
  .sub-controls,.sub-bar,.quick-switch-bar{width:100%}
  .sub-controls>*,.sub-bar>*{flex:1 1 auto}
  .node-card{align-items:flex-start;flex-direction:column}
  .node-actions{width:100%}
  .node-actions button{flex:1}
  select.btn-sm,.region-input{width:100%!important;max-width:none!important}
  .meta-grid,.region-grid{grid-template-columns:1fr}
}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <img class="brand-avatar" src="${FOX_AVATAR}" alt="\u5317\u6781\u72D0\u5934\u50CF">
      <div>
        <h1>\u5317\u6781\u72D0 \xB7 VLESS / Shadowsocks / WARP \u8282\u70B9\u4E2D\u5FC3</h1>
        <p>VLESS \xB7 Shadowsocks (WS + TLS 1.3 + ECH) \xB7 \u591A\u5E73\u53F0\u591A\u5BA2\u6237\u7AEF</p>
      </div>
    </div>
    <div class="header-actions">
      <button class="btn-sm theme-toggle" type="button" onclick="toggleTheme()" aria-label="\u5207\u6362\u65E5\u95F4\u6216\u591C\u95F4\u6A21\u5F0F">\u263C / \u263E</button>
      <a class="btn-sm" href="${base}/logout">\u9000\u51FA\u767B\u5F55</a>
    </div>
  </header>

  <details class="card collapsible-card" id="envInfoDetails" open>
    <summary class="card-title collapsible-summary">
      <span>\u{1F511} \u5F53\u524D\u73AF\u5883\u4FE1\u606F (${escapeHtml(String(platform).toUpperCase())})</span>
      <span class="chev-hint">
        <span style="margin-right:8px;">\u5B58\u50A8: ${escapeHtml(passwordBackend)}</span>
        <span class="chev-open">\u70B9\u51FB\u6536\u8D77 \u25B4</span>
        <span class="chev-close">\u70B9\u51FB\u5C55\u5F00 \u25BE</span>
      </span>
    </summary>
    <div class="collapsible-body">
      <div class="sub-bar" style="margin-top:0;margin-bottom:12px;">
        <button class="btn-sm" type="button" onclick="refreshStorageHealth()">\u{1F504} \u5237\u65B0 KV / \u6570\u636E\u5E93\u72B6\u6001</button>
      </div>
      <div class="meta-grid">
        <div class="meta-item">
          <div class="meta-label">\u7528\u6237 UUID</div>
          <div class="meta-value">${uuid}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">\u7ED1\u5B9A\u57DF\u540D (SNI / Host)</div>
          <div class="meta-value">${escapeHtml(host)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">KV / \u6570\u636E\u5E93\u771F\u5B9E\u8FDE\u63A5\u72B6\u6001</div>
          <div class="meta-value" style="font-family:inherit;display:flex;flex-direction:column;gap:6px;">
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <span class="status-dot ${healthDotClass(kvHealth)}" id="kvStatusDot" style="margin-right:2px;"></span>
              <span style="font-weight:600;font-size:12px;">KV\uFF1A</span>
              <span id="kvStatusText" style="font-size:12px;color:${kvHealth.state === "connected" ? "var(--green)" : kvHealth.state === "error" ? "var(--red)" : "var(--muted)"};">${escapeHtml(kvHealth.label)}</span>
            </div>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <span class="status-dot ${healthDotClass(dbHealth)}" id="dbStatusDot" style="margin-right:2px;"></span>
              <span style="font-weight:600;font-size:12px;">\u6570\u636E\u5E93\uFF1A</span>
              <span id="dbStatusText" style="font-size:12px;color:${dbHealth.state === "connected" ? "var(--green)" : dbHealth.state === "error" ? "var(--red)" : "var(--muted)"};">${escapeHtml(dbHealth.label)}</span>
            </div>
          </div>
        </div>
        <div class="meta-item">
          <div class="meta-label">\u591A\u534F\u8BAE / \u591A CDN \u8BA2\u9605\u5730\u5740 (VLESS / Shadowsocks)</div>
          <div class="meta-value" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <select id="subTypeSelect" class="btn-sm" onchange="updateSubUrl()" aria-label="\u8BA2\u9605\u534F\u8BAE\u7C7B\u578B">
              <option value="all" selected>\u7EFC\u5408 (VLESS + Shadowsocks)</option>
              <option value="vless">\u4EC5 VLESS</option>
              <option value="ss">\u4EC5 Shadowsocks</option>
            </select>
            <select id="subCdnSelect" class="btn-sm" onchange="onSubCdnChange()" aria-label="\u8BA2\u9605 CDN \u5E73\u53F0">
              <option value="" ${!runtimeSettings.cdnMode || runtimeSettings.cdnMode === "cloudflare" ? "selected" : ""}>\u9ED8\u8BA4 CDN \u7B56\u7565</option>
              <option value="cloudflare">Cloudflare</option>
              <option value="tencent" ${runtimeSettings.cdnMode === "tencent" ? "selected" : ""}>\u817E\u8BAF\u4E91 CDN/EdgeOne</option>
              <option value="aliyun" ${runtimeSettings.cdnMode === "aliyun" ? "selected" : ""}>\u963F\u91CC\u4E91 CDN/ESA</option>
              <option value="all" ${runtimeSettings.cdnMode === "all" ? "selected" : ""}>\u5168 CDN \u878D\u5408</option>
            </select>
            <input type="text" id="subUrl" readonly value="${subPrefix}/sub/${uuid}?type=all&count=12" style="flex:1;min-width:160px;background:transparent;border:none;color:var(--text);font-size:12px;">
            <button class="btn-sm btn-primary" type="button" onclick="copyFullSub()">\u590D\u5236\u8BA2\u9605</button>
          </div>
        </div>
      </div>
    </div>
  </details>

  <div id="subRefreshNotice" class="refresh-alert" role="status">
    \u26A0\uFE0F <strong>\u5386\u53F2\u8282\u70B9\u5DF2\u8FC7\u6709\u6548\u671F\uFF0C\u8BF7\u5728\u5BF9\u5E94\u8F6F\u4EF6\uFF08v2rayNG / Karing / NekoBox / sing-box / Clash\uFF09\u5237\u65B0\u8BA2\u9605\u3002</strong>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes',this)">\u{1F310} \u5168\u90E8\u8282\u70B9 (<span id="nodeCountBadge">24</span>)</button>
    <button class="tab-btn" onclick="switchTab('ss',this)">\u{1F510} Shadowsocks (<span id="ssCountBadge">12</span>)</button>
    <button class="tab-btn" onclick="switchTab('china',this)">\u{1F1E8}\u{1F1F3} \u5927\u9646\u4F18\u9009\u4E0E PROXYIP</button>
    <button class="tab-btn" onclick="switchTab('landing',this)">\u{1F30D} \u56FD\u5BB6\u843D\u5730 IP \u5207\u6362</button>
    <button class="tab-btn" onclick="switchTab('wireguard',this)">\u{1F6E1}\uFE0F WireGuard / WARP \u96A7\u9053</button>
    <button class="tab-btn" onclick="switchTab('clients',this)">\u{1F4D1} \u5BA2\u6237\u7AEF JSON / Clash</button>
    <button class="tab-btn" onclick="switchTab('guide',this)">\u{1F4D6} \u90E8\u7F72\u4E0E\u4F7F\u7528\u6307\u5357</button>
    <button class="tab-btn" onclick="switchTab('settings',this)">\u2699\uFE0F \u8BBE\u7F6E</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>VLESS / Shadowsocks over WebSocket + TLS \u591A\u533A\u57DF\u8282\u70B9</span>
        <div class="sub-controls">
          <select id="nodeCountSelect" class="btn-sm" onchange="onSubConfigChange()" aria-label="\u8BA2\u9605\u8282\u70B9\u6570\u91CF">
            <option value="10">\u6BCF\u534F\u8BAE 10 \u8282\u70B9\uFF0810 \u4E2A\u4F18\u9009 IP\uFF09</option>
            <option value="12" selected>\u6BCF\u534F\u8BAE 12 \u8282\u70B9\uFF0810 \u4F18\u9009 IP + 12 \u56FD\uFF09</option>
            <option value="24">\u6BCF\u534F\u8BAE 24 \u8282\u70B9</option>
            <option value="36">\u6BCF\u534F\u8BAE 36 \u8282\u70B9</option>
            <option value="50">\u6BCF\u534F\u8BAE 50 \u8282\u70B9</option>
          </select>
          <button class="btn-sm btn-primary" type="button" onclick="loadNodes()">\u{1F504} \u91CD\u65B0\u751F\u6210</button>
          <button class="btn-sm" type="button" onclick="testAllLatency()">\u26A1 \u4ECE\u672C\u673A\u6D4B\u8BD5\u96A7\u9053</button>
          <button class="btn-sm" type="button" onclick="copyAllCurrent()">\u{1F4CB} \u590D\u5236\u5F53\u524D\u8282\u70B9</button>
        </div>
      </div>

      <div class="quick-switch-bar">
        <label class="switch-chip">
          <input type="checkbox" id="quickEchToggle" ${runtimeSettings.enableEch ? "checked" : ""} onchange="toggleEchQuick(this.checked)" style="width:auto;">
          <span>\u{1F510} ECH \u5F00\u5173 (Encrypted Client Hello)</span>
        </label>
        <label class="switch-chip">
          <input type="checkbox" id="quickRandomToggle" ${runtimeSettings.randomPreferred ? "checked" : ""} onchange="toggleRandomPreferredQuick(this.checked)" style="width:auto;">
          <span>\u{1F3B2} \u4E00\u952E\u5F00\u542F\u968F\u673A\u4F18\u9009\uFF08\u6309\u8BA2\u9605\u7F51\u7EDC\u81EA\u52A8\u4E0B\u53D1\u5B98\u65B9\u4F18\u9009\uFF09</span>
        </label>
        <button class="btn-sm btn-primary" type="button" onclick="toggleRandomPreferredQuick(!document.getElementById('quickRandomToggle').checked, true)">\u26A1 \u4E00\u952E\u5207\u6362\u968F\u673A\u4F18\u9009\u5E76\u4FDD\u5B58</button>
        <span id="detectedNetBadge" style="font-size:12px;color:var(--muted);">\u5F53\u524D\u63A2\u6D4B\u7F51\u7EDC: \u81EA\u52A8</span>
      </div>

      <div id="protoFilterBar" class="filter-bar" style="margin-bottom:8px;">
        <span style="font-size:12px;color:var(--muted);">\u6309\u534F\u8BAE\u7B5B\u9009\uFF1A</span>
        <span class="pill active" onclick="filterProto('ALL',this)">\u5168\u90E8\u534F\u8BAE</span>
        <span class="pill" onclick="filterProto('vless',this)">VLESS (WS+TLS)</span>
        <span class="pill" onclick="filterProto('ss',this)">Shadowsocks (WS+TLS)</span>
      </div>
      <div id="cdnFilterBar" class="filter-bar" style="margin-bottom:8px;">
        <span style="font-size:12px;color:var(--muted);">\u6309 CDN \u5E73\u53F0\u7B5B\u9009\uFF1A</span>
        <span class="pill active" onclick="filterCdn('ALL',this)">\u5168\u90E8 CDN</span>
        <span class="pill" onclick="filterCdn('cloudflare',this)">\u2601\uFE0F Cloudflare</span>
        <span class="pill" onclick="filterCdn('tencent',this)">\u{1F7E6} \u817E\u8BAF\u4E91 CDN</span>
        <span class="pill" onclick="filterCdn('aliyun',this)">\u{1F7E7} \u963F\u91CC\u4E91 CDN</span>
      </div>
      <div id="regionFilterBar" class="filter-bar">
        <span style="font-size:12px;color:var(--muted);">\u6309\u56FD\u5BB6/\u5730\u533A\u7B5B\u9009\uFF1A</span>
        <span class="pill active" onclick="filterRegion('ALL',this)">\u5168\u90E8</span>
      </div>
      <div id="nodeList" class="node-list">\u52A0\u8F7D\u4E2D\u2026</div>
      <div class="meta-item" style="margin-top:12px;border-color:${tcpSupported ? "rgba(16,185,129,0.45)" : "rgba(245,158,11,0.5)"};">
        <div class="meta-label" style="color:${tcpSupported ? "var(--green)" : "var(--yellow)"};">
          ${tcpSupported ? `\u2705 \u5F53\u524D\u5E73\u53F0 (${escapeHtml(String(platform).toUpperCase())}) \u652F\u6301\u4EA7\u751F\u6709\u6548 TCP \u771F\u8FDE\u63A5\u8282\u70B9` : "\u26A0\uFE0F \u5F53\u524D\u4E3A Vercel Serverless\uFF1A\u4EC5\u6258\u7BA1\u9762\u677F\u4E0E\u8BA2\u9605\uFF0C\u4E0D\u652F\u6301\u5165\u7AD9 TCP/WS \u96A7\u9053"}
        </div>
        <div style="font-size:12px;color:var(--muted);line-height:1.65;">
          \u2022 <strong>\u652F\u6301\u4EA7\u751F\u6709\u6548 TCP \u8282\u70B9\u7684\u5E73\u53F0\uFF1A</strong><strong>Cloudflare Workers / Pages</strong>\u3001<strong>Docker / \u72EC\u7ACB VPS</strong>\u3001<strong>cloady.io / ClawCloud / Zeabur / Koyeb</strong>\u3001<strong>Render / Railway / Fly.io</strong>\u3001<strong>\u72EC\u89D2\u9CB8\u7B49 Node.js \u5BB9\u5668\u5E73\u53F0</strong>\uFF08\u975E CF \u5E73\u53F0\u672A\u8BBE\u7F6E <code>PREFERRED_IPS</code> \u65F6\u4F1A\u81EA\u52A8\u5207\u4E3A <code>direct</code> \u76F4\u8FDE\u672C\u673A\u57DF\u540D/IP\uFF0C\u907F\u514D\u8BEF\u8FDE CF Anycast \u5BFC\u81F4\u65E0\u771F\u8FDE\u63A5\uFF09\u3002<br>
          \u2022 \u9ED8\u8BA4\u5DF2\u4E3A VLESS / Shadowsocks \u5185\u7F6E <strong>10 \u4E2A Cloudflare \u4F18\u9009 IP</strong>\uFF08\u5F00\u542F\u4E0A\u65B9\u300C\u968F\u673A\u4F18\u9009\u300D\u540E\u6309\u8FD0\u8425\u5546\u52A8\u6001\u4E0B\u53D1\uFF09\u3002\u5982\u9700\u5207\u6362\u5355\u4E2A\u56FD\u5BB6\u7684\u771F\u5B9E\u51FA\u7AD9 IP\uFF0C\u8BF7\u524D\u5F80\u300C\u{1F30D} \u56FD\u5BB6\u843D\u5730 IP \u5207\u6362\u300D\u7ED1\u5B9A\u8BE5\u56FD\u51FA\u53E3\u3002
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 1.2: MAINLAND CHINA & TRUE CONNECTION DIAGNOSTICS -->
  <div id="tab-china" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>\u{1F1E8}\u{1F1F3} \u4E2D\u56FD\u5927\u9646\u53EF\u7528\u6027\u4E0E\u300C\u771F\u8FDE\u63A5\u300D\u5168\u94FE\u8DEF\u8BCA\u65AD</span>
        <div class="sub-controls">
          <button class="btn-sm btn-primary" type="button" onclick="runTrueConnDiag()">\u{1FA7A} \u4E00\u952E\u6267\u884C\u771F\u8FDE\u63A5\u8BCA\u65AD</button>
        </div>
      </div>
      <div class="meta-item" style="margin-bottom:14px;">
        <div class="meta-label">\u662F\u5426\u9700\u8981\u914D\u7F6E\u81EA\u5B9A\u4E49\u57DF\u540D\uFF1F\uFF08\u5F53\u524D SNI / Host \u72B6\u6001\uFF09</div>
        <div class="meta-value" style="font-family:inherit;line-height:1.6;">${escapeHtml(domainAdvice)}</div>
      </div>
      <div class="meta-grid" style="margin-bottom:14px;">
        <div class="meta-item">
          <div class="meta-label">\u9636\u6BB5 1\uFF1A\u5E38\u89C4\u7F51\u7EDC\u771F\u8FDE\u63A5 (gstatic 204)</div>
          <div class="meta-value" id="diagGstatic">\u70B9\u51FB\u53F3\u4E0A\u89D2\u6309\u94AE\u5F00\u59CB\u5B9E\u6D4B\u2026</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">\u9636\u6BB5 2\uFF1ACloudflare CDN \u7A7F\u900F (cp.cloudflare.com)</div>
          <div class="meta-value" id="diagCfCdn">\u70B9\u51FB\u53F3\u4E0A\u89D2\u6309\u94AE\u68C0\u6D4B PROXYIP/NAT64 \u662F\u5426\u751F\u6548\u2026</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">\u9636\u6BB5 3\uFF1A\u5168\u7403\u65F6\u533A\u4E0E\u534F\u8BAE\u65F6\u95F4\u6233\u6821\u9A8C</div>
          <div class="meta-value" id="diagClockStatus" style="font-family:inherit;line-height:1.55;">\u2705 VLESS / Shadowsocks AEAD \u65E0\u65F6\u95F4\u6233\u7A97\u53E3\u9650\u5236\uFF0C\u5168\u7403\u65F6\u533A\u901A\u7528\uFF1B\u5F53\u524D\u751F\u6548\u65F6\u533A: <strong>${escapeHtml(resolvedTz)}</strong></div>
        </div>
        <div class="meta-item">
          <div class="meta-label">\u9636\u6BB5 4\uFF1ASSL/TLS \u52A0\u5BC6\u6A21\u5F0F\u5339\u914D\u68C0\u6D4B</div>
          <div class="meta-value" id="diagTlsStatus" style="font-family:inherit;line-height:1.55;color:${tlsDiagnostics?.mismatchWarning ? "var(--yellow)" : "var(--green)"};">${escapeHtml(tlsStatusText)}</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">\u9636\u6BB5 5\uFF1AWorker \u8DEF\u7531\u9694\u79BB\u4E0E\u524D\u7F00\u51B2\u7A81\u68C0\u6D4B</div>
          <div class="meta-value" id="diagRouteStatus" style="font-family:inherit;line-height:1.55;color:${routeDiagnostics?.ok === false ? "var(--yellow)" : "var(--green)"};">${escapeHtml(routeStatusText)}</div>
        </div>
      </div>
      <p class="help-note">\u8BF4\u660E\uFF1A\u2460 <strong>VLESS / Shadowsocks AEAD \u4E0D\u5BF9\u65F6\u95F4\u6233\u52A0\u7A97\u53E3\u6821\u9A8C</strong>\uFF0C\u8DE8\u65F6\u533A\u4E0D\u4F1A\u65AD\u5F00\uFF0C\u4F46\u7CFB\u7EDF\u65F6\u5DEE\u8FC7\u5927\uFF08&gt;60s\uFF09\u4F1A\u5F71\u54CD TLS 1.3 \u8BC1\u4E66\u4E0E\u5730\u533A\u9632\u98CE\u63A7\uFF1B\u2461 \u82E5 SSL/TLS \u6A21\u5F0F\u4E0E\u53CD\u4EE3\u4E0D\u5339\u914D\uFF08\u5982 Cloudflare \u9009 <code>Flexible</code> \u800C\u6E90\u7AD9\u5F3A\u5236 HTTPS\uFF09\uFF0C\u4F1A\u9020\u6210\u91CD\u5B9A\u5411\u5FAA\u73AF\u6216\u771F\u8FDE\u63A5\u5931\u8D25\uFF1B\u2462 <strong>\u8BBF\u95EE\u5957 CF \u7AD9</strong>\uFF08\u5982 ChatGPT / <code>cp.cloudflare.com</code>\uFF09\u9700\u914D\u5408 <code>PROXYIP</code>\uFF08\u9ED8\u8BA4\u5DF2\u5185\u7F6E 6 \u7EC4\u591A\u533A\u5BB9\u707E\u6C60 + \u5065\u5EB7\u8BB0\u5FC6\uFF09\u6216 <code>NAT64</code>\uFF1B\u2463 <strong>Cloudflare Pages \u90E8\u7F72\u5FC5\u770B</strong>\uFF1A\u52A1\u5FC5\u901A\u8FC7 <code>npm run build</code> \u751F\u6210 <code>public/_worker.js</code> \u4E0E <code>public/_routes.json</code>\uFF08\u5168\u91CF\u8DEF\u7531 <code>/*</code>\uFF09\uFF0C\u5E76\u7ED1\u5B9A\u81EA\u5B9A\u4E49\u57DF\u540D\u907F\u514D <code>*.pages.dev</code> \u88AB SNI \u963B\u65AD\u3002</p>
    </div>

    <div class="card">
      <div class="card-title">
        <span>\u2699\uFE0F \u5927\u9646\u4F18\u5316\u3001\u5168\u5C40\u65F6\u533A\u3001SSL/TLS \u6A21\u5F0F\u4E0E WebSocket \u8DEF\u5F84\u8BBE\u7F6E</span>
        <button class="btn-sm btn-primary" type="button" onclick="saveChinaSettings()">\u{1F4BE} \u4FDD\u5B58\u5E76\u5237\u65B0\u8282\u70B9</button>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">\u81EA\u5B9A\u4E49\u57DF\u540D (DOMAIN\uFF0C\u4F5C\u4E3A\u5BA2\u6237\u7AEF Host / SNI)</div>
          <input class="region-input" style="margin:0;" id="cfgDomain" type="text" placeholder="\u4F8B\u5982 edge.yourdomain.com\uFF08\u7559\u7A7A\u7528\u5F53\u524D\u57DF\u540D\uFF09" value="${escapeHtml(runtimeSettings.domain || "")}">
        </div>
        <div class="meta-item">
          <div class="meta-label">\u5168\u5C40\u7A7F\u900F\u515C\u5E95 PROXYIP\uFF08\u89E3\u51B3 CF \u5957\u58F3\u7AD9\u65E0\u771F\u8FDE\u63A5\uFF09</div>
          <div style="display:flex;gap:6px;">
            <input class="region-input" style="margin:0;flex:1;" id="cfgProxyIP" type="text" placeholder="ip:port \u6216 \u57DF\u540D:443\uFF08\u591A\u4E2A\u7528\u9017\u53F7\u5206\u9694\uFF09" value="${escapeHtml(runtimeSettings.proxyIP || "")}">
            <button class="btn-sm" type="button" onclick="testCandidateProxyIP()">\u5B9E\u6D4B</button>
          </div>
          <div id="proxyIpDiagMsg" class="help-note"></div>
        </div>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">\u81EA\u5B9A\u4E49 WebSocket \u8DEF\u5F84 (WS_PATH\uFF0C\u4F8B\u5982 /vless \u6216\u7559\u7A7A\u9ED8\u8BA4)</div>
          <input class="region-input" style="margin:0;" id="cfgWsPath" type="text" placeholder="\u4F8B\u5982 /vless\uFF08\u7559\u7A7A\u5219\u9ED8\u8BA4 /?ed=2560\uFF09" value="${escapeHtml(runtimeSettings.wsPath || "")}">
          <div class="help-note">\u63A8\u8350\u4E0E\u300C\u5173\u95ED Early Data (?ed=2560)\u300D\u642D\u914D\u4F7F\u7528\uFF0C\u751F\u6210\u6807\u51C6\u5E72\u51C0\u8DEF\u5F84\uFF1A<code>path=%2Fvless&amp;security=tls&amp;encryption=none&amp;insecure=0&amp;allowInsecure=0</code>\u3002</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">NAT64 IPv6 \u81EA\u52A8\u7A7F\u900F\u515C\u5E95\uFF08\u65E0 PROXYIP \u65F6\u63A8\u8350\u5F00\u542F\uFF09</div>
          <input class="region-input" style="margin:0;" id="cfgNat64" type="text" placeholder="\u586B true \u542F\u7528\u9ED8\u8BA4\u524D\u7F00\uFF0C\u6216\u81EA\u5B9A\u4E49 IPv6 \u524D\u7F00" value="${escapeHtml(runtimeSettings.nat64 || "")}">
        </div>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">\u{1F570}\uFE0F \u5168\u5C40\u65F6\u533A\u5207\u6362 (TIMEZONE\uFF0C\u786E\u4FDD\u5730\u533A TCP \u771F\u8FDE\u63A5\u4E0E\u65F6\u95F4\u540C\u6B65)</div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
            <select id="cfgTimezone" class="btn-sm" style="flex:1;min-width:200px;" onchange="onTimezoneChanged(this.value)">
              ${TIMEZONE_OPTIONS.map((tz) => `<option value="${escapeHtml(tz.value)}" ${activeTimezone === tz.value ? "selected" : ""}>${escapeHtml(tz.label)}</option>`).join("")}
            </select>
            <button class="btn-sm" type="button" onclick="autoMatchRegionTimezone()">\u{1F504} \u6309\u5730\u533A\u81EA\u52A8\u5339\u914D\u65F6\u533A</button>
          </div>
          <div id="timezonePreview" class="help-note">\u5F53\u524D\u65F6\u533A (${escapeHtml(resolvedTz)})\uFF1A\u52A0\u8F7D\u4E2D\u2026</div>
        </div>
        <div class="meta-item">
          <div class="meta-label">\u{1F512} SSL/TLS \u52A0\u5BC6\u6A21\u5F0F (TLS_MODE\uFF0C\u9632\u6B62 525/526/\u91CD\u5B9A\u5411\u5FAA\u73AF)</div>
          <select id="cfgTlsMode" class="btn-sm" style="width:100%;">
            <option value="auto" ${tlsModeVal === "auto" ? "selected" : ""}>\u{1F916} \u81EA\u52A8\u5339\u914D\uFF08HTTPS \u8D70 443 TLS\uFF1B\u76F4\u8FDE HTTP \u7AEF\u53E3\u81EA\u52A8\u514D TLS\uFF09</option>
            <option value="tls" ${tlsModeVal === "tls" ? "selected" : ""}>\u{1F512} \u5F3A\u5236 Full / Full (Strict) TLS 443\uFF08\u6709\u8BC1\u4E66\u53CD\u4EE3 / CF \u63A8\u8350\uFF09</option>
            <option value="flexible" ${tlsModeVal === "flexible" ? "selected" : ""}>\u26A0\uFE0F Cloudflare Flexible \u7075\u6D3B\u6A21\u5F0F\uFF08\u8FB9\u7F18 HTTPS \xB7 \u56DE\u6E90 HTTP\uFF09</option>
            <option value="none" ${tlsModeVal === "none" ? "selected" : ""}>\u{1F310} \u660E\u6587 WebSocket \u65E0 TLS\uFF08\u7EAF HTTP \u7AEF\u53E3 / \u72EC\u89D2\u9CB8\u514D\u8BC1\u4E66\uFF09</option>
          </select>
          <div class="help-note">\u82E5\u5728 CF \u63A7\u5236\u53F0\u4F7F\u7528 Flexible \u800C\u6E90\u7AD9\u5F3A\u5236 HTTPS \u4F1A\u5BFC\u81F4\u91CD\u5B9A\u5411\u5FAA\u73AF\uFF1B\u5C0F\u9E21/\u72EC\u89D2\u9CB8\u5E73\u53F0\u76F4\u63A5\u7528\u5206\u914D\u7684 HTTP \u7AEF\u53E3\u65F6\u9009\u300C\u81EA\u52A8\u5339\u914D\u300D\u6216\u300C\u660E\u6587 WS\u300D\u3002</div>
        </div>
      </div>
      <div class="meta-item" style="margin-bottom:12px;">
        <div class="card-title" style="margin-bottom:8px;">
          <span style="font-size:13px;">\u4E2D\u56FD\u5927\u9646\u4F18\u9009\u63A5\u5165\u5165\u53E3 (PREFERRED_IPS\uFF0C\u7559\u7A7A\u81EA\u52A8\u4F7F\u7528 10 \u4E2A\u5185\u7F6E Cloudflare \u4F18\u9009 IP)</span>
          <div class="sub-controls">
            <button class="btn-sm" type="button" onclick="fillDefaultPreferred()">\u2728 \u586B\u5165 10 \u4E2A\u9ED8\u8BA4\u4F18\u9009 IP</button>
            <button class="btn-sm" type="button" onclick="setDirectPreferred()">\u{1F517} \u8BBE\u4E3A\u76F4\u8FDE\u539F\u57DF\u540D (direct)</button>
          </div>
        </div>
        <textarea id="cfgPreferredIPs" rows="5" placeholder="\u7559\u7A7A\u9ED8\u8BA4\u81EA\u52A8\u751F\u6210 10 \u4E2A CF \u4F18\u9009 IP\uFF1B\u82E5\u4E3A Docker/VPS \u4E0D\u5957 Cloudflare CDN \u8BF7\u70B9\u51FB\u53F3\u4E0A\u89D2\u300C\u8BBE\u4E3A\u76F4\u8FDE\u539F\u57DF\u540D\u300D">${escapeHtml(runtimeSettings.preferredIPs || "")}</textarea>
        <div class="help-note">\u8FDE\u63A5\u5730\u5740\u51B3\u5B9A\u5BA2\u6237\u7AEF\u7B2C\u4E00\u6B65\u8FDE\u5230\u54EA\u4E2A CDN \u5165\u53E3 IP\uFF1BTLS SNI \u4E0E HTTP Host \u81EA\u52A8\u4FDD\u6301\u4E3A\u4F60\u4E0A\u9762\u7ED1\u5B9A\u7684\u57DF\u540D\u3002</div>
      </div>
      <div class="meta-item" style="margin-bottom:12px;display:flex;flex-direction:column;gap:10px;">
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgEnableEch" ${runtimeSettings.enableEch ? "checked" : ""} style="width:auto;">
          <span>\u{1F510} \u542F\u7528 ECH (Encrypted Client Hello)\uFF1A\u9690\u85CF\u771F\u5B9E SNI\uFF0C\u5199\u5165 <code>ech=cloudflare-ech.com+https://dns.alidns.com/dns-query</code>\uFF08v2rayNG / sing-box / Karing / Clash\uFF09</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgRandomPreferred" ${runtimeSettings.randomPreferred ? "checked" : ""} style="width:auto;">
          <span>\u{1F3B2} \u542F\u7528\u8BA2\u9605\u300C\u968F\u673A\u4F18\u9009\u300D\uFF1A\u6BCF\u6B21\u62C9\u53D6\u8BA2\u9605\u6839\u636E\u8BF7\u6C42\u7AEF\u7F51\u7EDC\uFF08\u7535\u4FE1 / \u8054\u901A / \u79FB\u52A8 / \u5168\u7403\uFF09\u81EA\u52A8\u968F\u673A\u5206\u914D\u5BF9\u5E94\u5B98\u65B9 Cloudflare \u4F18\u9009 IP</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgDisableEarlyData" ${runtimeSettings.disableEarlyData ? "checked" : ""} style="width:auto;">
          <span>\u{1F9F9} \u5173\u95ED Early Data (?ed=2560)\uFF1A\u6D88\u9664 <code>Sec-WebSocket-Protocol</code> \u5927\u5934\uFF0C\u4F7F\u8DEF\u5F84\u5E72\u51C0\u517C\u5BB9\u56FD\u5185\u4E25\u683C\u7F51\u5173\u4E0E\u6240\u6709 Xray/sing-box \u5BA2\u6237\u7AEF</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgEnableFragment" ${runtimeSettings.enableFragment ? "checked" : ""} style="width:auto;">
          <span>\u{1F9E9} \u542F\u7528 TLS Fragment \u6297 SNI \u963B\u65AD\uFF08\u5199\u5165 vless:// \u53C2\u6570\uFF09</span>
        </label>
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;">
          <input type="checkbox" id="cfgIncludeNoTls" ${runtimeSettings.includeNoTls ? "checked" : ""} style="width:auto;">
          <span>\u{1F310} \u989D\u5916\u751F\u6210 80 \u7AEF\u53E3\u514D TLS WS \u5907\u7528\u8282\u70B9\uFF08\u5E94\u5BF9\u6781\u7AEF SNI \u5E72\u6270\uFF09</span>
        </label>
      </div>
      <div id="chinaSaveMsg" class="help-note"></div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>\u2601\uFE0F \u591A CDN \u771F\u8FDE\u63A5\u4EE3\u7406\u751F\u6210\uFF08Cloudflare / \u817E\u8BAF\u4E91 CDN\xB7EdgeOne / \u963F\u91CC\u4E91 CDN\xB7ESA\uFF09</span>
        <button class="btn-sm btn-primary" type="button" onclick="saveChinaSettings()">\u{1F4BE} \u4FDD\u5B58 CDN \u914D\u7F6E\u5E76\u751F\u6210\u8282\u70B9</button>
      </div>
      <p class="help-note" style="margin-top:0;margin-bottom:12px;">\u652F\u6301 VLESS / Shadowsocks \u76F4\u63A5\u751F\u6210\u7ECF\u7531 <strong>\u817E\u8BAF\u4E91 CDN / EdgeOne</strong> \u4E0E <strong>\u963F\u91CC\u4E91 CDN / DCDN / ESA</strong> \u52A0\u901F\u7684\u6709\u6548\u771F\u8FDE\u63A5\u8282\u70B9\u3002\u7A0B\u5E8F\u4F1A\u81EA\u52A8\u5C06\u817E\u8BAF\u4E91\u4E0E\u963F\u91CC\u4E91\u8282\u70B9\u7684 <code>Host/SNI</code> \u6307\u5411\u4E0B\u65B9\u57DF\u540D\uFF0C\u5E76\u81EA\u52A8\u79FB\u9664\u4F1A\u89E6\u53D1\u56FD\u5185 CDN WAF \u62E6\u622A\u7684 <code>?ed=2560</code>\u3002</p>
      <div class="meta-item" style="margin-bottom:12px;">
        <div class="meta-label">\u9ED8\u8BA4\u8282\u70B9\u751F\u6210 CDN \u6A21\u5F0F (CDN_MODE)</div>
        <select id="cfgCdnMode" class="btn-sm" style="width:100%;max-width:360px;">
          <option value="cloudflare" ${!runtimeSettings.cdnMode || runtimeSettings.cdnMode === "cloudflare" ? "selected" : ""}>\u4EC5 Cloudflare CDN\uFF08\u9ED8\u8BA4 10 \u4F18\u9009 IP\uFF09</option>
          <option value="tencent" ${runtimeSettings.cdnMode === "tencent" ? "selected" : ""}>\u817E\u8BAF\u4E91 CDN / EdgeOne \u4E13\u7528\u8282\u70B9</option>
          <option value="aliyun" ${runtimeSettings.cdnMode === "aliyun" ? "selected" : ""}>\u963F\u91CC\u4E91 CDN / DCDN / ESA \u4E13\u7528\u8282\u70B9</option>
          <option value="all" ${runtimeSettings.cdnMode === "all" ? "selected" : ""}>\u5168\u5E73\u53F0 CDN \u878D\u5408\u751F\u6210\uFF08CF + \u817E\u8BAF\u4E91 + \u963F\u91CC\u4E91\uFF09</option>
        </select>
      </div>
      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item" style="border-color:rgba(59,130,246,0.4);">
          <div class="meta-label">\u{1F7E6} \u817E\u8BAF\u4E91 CDN / EdgeOne \u52A0\u901F\u57DF\u540D (TENCENT_CDN_DOMAIN)</div>
          <input class="region-input" id="cfgTencentDomain" type="text" placeholder="\u4F8B\u5982 tx.yourdomain.com\uFF08\u56DE\u6E90\u5230\u672C\u670D\u52A1\u57DF\u540D\uFF09" value="${escapeHtml(runtimeSettings.tencentDomain || "")}">
          <div class="meta-label" style="margin-top:6px;">\u53EF\u9009\u817E\u8BAF\u4E91\u4F18\u9009\u63A5\u5165 IP / CNAME\uFF08\u7559\u7A7A\u5219\u76F4\u8FDE\u4E0A\u65B9\u817E\u8BAF\u4E91\u52A0\u901F\u57DF\u540D:443\uFF09</div>
          <textarea id="cfgTencentPreferredIPs" rows="3" placeholder="\u683C\u5F0F\uFF1AIP:443#\u817E\u8BAF\u4E91\u4F18\u900901\uFF08\u9017\u53F7\u6216\u6362\u884C\u5206\u9694\uFF0C\u7559\u7A7A\u81EA\u52A8\u76F4\u8FDE\u57DF\u540D\uFF09">${escapeHtml(runtimeSettings.tencentPreferredIPs || "")}</textarea>
        </div>
        <div class="meta-item" style="border-color:rgba(249,115,22,0.4);">
          <div class="meta-label">\u{1F7E7} \u963F\u91CC\u4E91 CDN / ESA / DCDN \u52A0\u901F\u57DF\u540D (ALIYUN_CDN_DOMAIN)</div>
          <input class="region-input" id="cfgAliyunDomain" type="text" placeholder="\u4F8B\u5982 ali.yourdomain.com\uFF08\u56DE\u6E90\u5230\u672C\u670D\u52A1\u57DF\u540D\uFF09" value="${escapeHtml(runtimeSettings.aliyunDomain || "")}">
          <div class="meta-label" style="margin-top:6px;">\u53EF\u9009\u963F\u91CC\u4E91\u4F18\u9009\u63A5\u5165 IP / CNAME\uFF08\u7559\u7A7A\u5219\u76F4\u8FDE\u4E0A\u65B9\u963F\u91CC\u4E91\u52A0\u901F\u57DF\u540D:443\uFF09</div>
          <textarea id="cfgAliyunPreferredIPs" rows="3" placeholder="\u683C\u5F0F\uFF1AIP:443#\u963F\u91CC\u4E91\u4F18\u900901\uFF08\u9017\u53F7\u6216\u6362\u884C\u5206\u9694\uFF0C\u7559\u7A7A\u81EA\u52A8\u76F4\u8FDE\u57DF\u540D\uFF09">${escapeHtml(runtimeSettings.aliyunPreferredIPs || "")}</textarea>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>\u{1F6E1}\uFE0F 10 \u4E2A\u5185\u7F6E\u53EF\u9009 PROXYIP \u6C60\uFF08\u4E00\u952E\u6D4B\u901F\u5E76\u89E3\u51B3 Cloudflare CDN \u7A7F\u900F\uFF09</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="selectAllBuiltinProxyIPs(true)">\u5168\u9009</button>
          <button class="btn-sm" type="button" onclick="batchTestBuiltinProxyIPs()">\u26A1 \u4E00\u952E\u6279\u91CF\u5B9E\u6D4B</button>
          <button class="btn-sm btn-primary" type="button" onclick="applySelectedProxyIPs()">\u2705 \u5E94\u7528\u9009\u4E2D\u5230 PROXYIP</button>
        </div>
      </div>
      <p class="help-note" style="margin-top:0;margin-bottom:10px;">\u52FE\u9009\u4E0B\u65B9\u4EFB\u610F\u5185\u7F6E PROXYIP \u540E\u70B9\u51FB\u300C\u5E94\u7528\u9009\u4E2D\u5230 PROXYIP\u300D\u518D\u4FDD\u5B58\u5373\u53EF\uFF1B\u5EFA\u8BAE\u5148\u70B9\u51FB\u300C\u4E00\u952E\u6279\u91CF\u5B9E\u6D4B\u300D\u6311\u7EFF\u8272\u5EF6\u8FDF\u6700\u4F4E\u7684 2\u20133 \u4E2A\u4F7F\u7528\u3002</p>
      <div id="builtinProxyIpGrid" class="region-grid"></div>
    </div>

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>\u{1F4D8} \u8BE6\u7EC6\u6613\u61C2\u6559\u7A0B\uFF1A\u5982\u4F55\u83B7\u53D6\u81EA\u5DF1\u7684 PROXYIP\uFF1F</span>
        <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00\u9605\u8BFB \u25BE</span></span>
      </summary>
      <div style="font-size:13px;line-height:1.8;color:var(--text);">
        <p><strong>1. \u4EC0\u4E48\u662F PROXYIP\uFF1F\u548C\u300C\u4F18\u9009 IP\u300D\u6709\u4EC0\u4E48\u533A\u522B\uFF1F</strong><br>
        \u2022 <strong>\u4F18\u9009 IP\uFF08PREFERRED_IPS\uFF09</strong>\uFF1A\u51B3\u5B9A\u300C\u4F60\u7684\u624B\u673A/\u7535\u8111 \u2192 Cloudflare \u8FB9\u7F18\u300D\u8FD9\u6BB5\u8DEF\u66F4\u5FEB\u3001\u4E0D\u88AB\u5899\uFF0C\u51B3\u5B9A\u5BA2\u6237\u7AEF\u8FDE\u63A5\u5730\u5740\u3002<br>
        \u2022 <strong>PROXYIP</strong>\uFF1A\u51B3\u5B9A\u300CCloudflare Workers \u2192 \u76EE\u6807\u7F51\u7AD9\uFF08\u5C24\u5176\u662F\u5957\u4E86 Cloudflare CDN \u7684\u7F51\u7AD9\u5982 ChatGPT\u30011.1.1.1\uFF09\u300D\u8FD9\u540E\u534A\u6BB5\u8DEF\u600E\u4E48\u7ED5\u5F00 CF \u5185\u7F51\u9650\u5236\u3002\u6CA1\u6709 PROXYIP\uFF0C\u8BBF\u95EE CF CDN \u7AD9\u70B9\u5C31\u4F1A\u76F4\u63A5\u8FD4\u56DE 0 \u5B57\u8282\uFF08\u8868\u73B0\u4E3A\u201C\u6709\u5EF6\u8FDF\u65E0\u771F\u8FDE\u63A5\u201D\uFF09\u3002</p>
        <p style="margin-top:8px;"><strong>2. \u56DB\u79CD\u6700\u7B80\u5355\u83B7\u53D6 PROXYIP \u7684\u9014\u5F84\uFF1A</strong><br>
        \u2460 <strong>\u76F4\u63A5\u4F7F\u7528\u4E0A\u65B9 10 \u4E2A\u5185\u7F6E PROXYIP\uFF08\u96F6\u95E8\u69DB\u63A8\u8350\uFF09</strong>\u3002<br>
        \u2461 <strong>\u7F51\u7EDC\u7A7A\u95F4\u6D4B\u7ED8\u641C\u7D22\uFF08FOFA / Hunter / Quake\uFF09</strong>\uFF1A\u641C\u7D22 <code>server=="cloudflare" &amp;&amp; port=="443" &amp;&amp; header="Forbidden" &amp;&amp; country!="CN"</code> \u5E76\u7C98\u8D34\u8FDB\u4E0A\u65B9\u5B9E\u6D4B\u3002<br>
        \u2462 <strong>\u7528\u5F00\u6E90\u6D4B\u901F\u5DE5\u5177\u6279\u91CF\u7B5B\u9009</strong>\uFF08CloudflareST / CheckProxyIP\uFF09\u3002<br>
        \u2463 <strong>1 \u5206\u949F\u5728\u6D77\u5916 VPS \u81EA\u5EFA\u72EC\u4EAB PROXYIP</strong>\uFF1ANginx stream 443 \u8F6C\u53D1\uFF08<code>proxy_pass $ssl_preread_server_name:443</code>\uFF09\u3002</p>
      </div>
    </details>
  </div>

  <!-- TAB 1.5: LANDING IP & ANTI-IP-CHECK -->
  <div id="tab-landing" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>\u{1F30D} \u5168\u7403\u843D\u5730 IP \u4E0E\u9632 IP \u68C0\u6D4B\u4E2D\u5FC3</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="checkCoreRegions()">\u{1F50D} \u4E00\u952E\u68C0\u6D4B\u6838\u5FC3 6 \u56FD\u51FA\u53E3 IP</button>
          <button class="btn-sm btn-primary" type="button" onclick="saveRegions()">\u{1F4BE} \u4FDD\u5B58\u843D\u5730\u914D\u7F6E</button>
        </div>
      </div>
      <div class="meta-item" style="margin-bottom:14px;">
        <div class="meta-label" style="color:var(--accent);">\u{1F504} VLESS / Shadowsocks / WARP \u8282\u70B9\u5982\u4F55\u66F4\u6362\u56FD\u5BB6\u843D\u5730 IP\uFF1F\uFF08\u8BE6\u7EC6\u64CD\u4F5C\u8BF4\u660E\uFF09</div>
        <div style="font-size:12.5px;line-height:1.7;">
          <strong>\u65B9\u6CD5 A \xB7 \u5728\u4E0B\u65B9\u56FD\u5BB6\u5361\u7247\u586B\u5199\u8BE5\u56FD\u4EE3\u7406\uFF08SOCKS5/HTTP/ProxyIP\uFF09\uFF1A</strong><br>
          \u2022 <code>socks5://\u7528\u6237\u540D:\u5BC6\u7801@IP:\u7AEF\u53E3</code>\uFF08\u63A8\u8350\u4F4F\u5B85/ISP SOCKS5\uFF0C\u89E3\u9501\u6D41\u5A92\u4F53\u4E0E\u9632\u98CE\u63A7\u6700\u4F73\uFF09<br>
          \u2022 <code>http://\u7528\u6237\u540D:\u5BC6\u7801@IP:\u7AEF\u53E3</code> \u6216 <code>IP:\u7AEF\u53E3</code>\uFF08\u8BE5\u56FD\u53EF\u7528 ProxyIP\uFF09\u6216 <code>nat64:IPv6\u524D\u7F00</code><br>
          \u586B\u5165\u540E\u70B9\u51FB\u53F3\u4E0A\u89D2 <strong>\u300C\u{1F4BE} \u4FDD\u5B58\u843D\u5730\u914D\u7F6E\u300D</strong>\uFF08\u5982\u8981\u5728\u9762\u677F\u91CD\u542F/\u8DE8\u8BBE\u5907\u6301\u4E45\u7559\u5B58\u9700\u7ED1\u5B9A <code>KV</code> \u6216 <code>D1 \u6570\u636E\u5E93</code>\uFF1B\u4E0D\u7ED1\u5B9A\u65F6\u53EF\u901A\u8FC7\u73AF\u5883\u53D8\u91CF <code>EXIT_US</code> / <code>EXIT_JP</code> \u7B49\u6C38\u4E45\u751F\u6548\uFF09\uFF0C\u518D\u70B9 <strong>\u300C\u68C0\u6D4B\u51FA\u53E3 IP\u300D</strong> \u6838\u9A8C\u771F\u5B9E\u5F52\u5C5E\u5730\u4E0E ASN\u3002<br>
          <strong>\u65B9\u6CD5 B \xB7 \u5207\u6362\u540E\u540C\u6B65\u751F\u6548\u4E8E WireGuard / sing-box / Karing / NekoBox / v2rayNG\uFF1A</strong>\u6240\u6709\u8282\u70B9\u8DEF\u5F84\u4F1A\u81EA\u52A8\u5E26\u4E0A <code>/region=\u56FD\u5BB6\u4EE3\u7801</code> \u6307\u5411\u5BF9\u5E94\u56FD\u5BB6\u51FA\u53E3\u3002
        </div>
      </div>
      <div id="regionGrid" class="region-grid">\u52A0\u8F7D\u5730\u533A\u914D\u7F6E\u4E2D\u2026</div>
      <div id="regionSaveMsg" class="help-note" style="margin-top:12px;"></div>
    </div>
  </div>

  <!-- TAB 2: WIREGUARD / WARP -->
  <div id="tab-wireguard" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>\u{1F6E1}\uFE0F Cloudflare WARP WireGuard \u6CE8\u518C\u4E0E\u591A\u56FD\u843D\u5730\u96A7\u9053</span>
        <span style="font-size:12px;color:var(--muted);">\u6240\u6709\u9009\u533A\u652F\u6301\u624B\u673A\u4E00\u952E\u5C55\u5F00/\u6536\u62E2</span>
      </div>

      <div class="meta-grid" style="margin-bottom:14px;">
        <details class="meta-item collapsible-sub" style="border-color:rgba(16,185,129,0.4);" open>
          <summary class="sub-summary">
            <span>\u{1F512} HTTPS / TLS 1.3 + WebSocket \u96A7\u9053\u4E0E\u63A5\u5165\u5730\u5740</span>
            <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
          </summary>
          <label style="display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600;color:var(--text);cursor:pointer;margin-bottom:8px;">
            <input type="checkbox" id="cfgWgWssTunnel" ${runtimeSettings.wgWssTunnel !== false ? "checked" : ""} onchange="onWarpOptionChange()" style="width:auto;">
            <span>\u5168\u90E8\u6D41\u91CF\u8D70 HTTPS/TLS 1.3 + WebSocket (TCP 443) \u96A7\u9053</span>
          </label>
          <div style="font-size:12px;color:var(--muted);line-height:1.6;">\u5F00\u542F\u540E\uFF0C\u5BFC\u51FA\u7684\u5B89\u5353 JSON\uFF08sing-box / Karing / NekoBox / v2rayNG\uFF09\u4F1A\u5C01\u88C5\u4E3A\u6807\u51C6 <code>VLESS + WS + TLS 1.3 (TCP 443 / alpn: http/1.1)</code>\uFF0C\u4F2A\u88C5\u4E3A\u666E\u901A\u7F51\u9875 HTTPS \u8BBF\u95EE\u5E76\u652F\u6301\u771F\u6B63\u5207\u6362 12 \u56FD\u843D\u5730 IP\uFF0C\u89E3\u51B3\u539F\u751F WireGuard UDP \u7AEF\u53E3\u88AB\u5C01\u9501\u4E0E\u56FD\u5BB6\u4E0D\u751F\u6548\u7684\u95EE\u9898\u3002</div>
          <div style="margin-top:10px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="font-size:12px;color:var(--muted);">\u5BF9\u7AEF\u63A5\u5165\u5730\u5740 (Endpoint)\uFF1A</span>
            <select id="warpEndpointSelect" class="btn-sm" onchange="onWarpOptionChange()" aria-label="\u9009\u62E9 WARP Endpoint">
              ${WARP_ENDPOINTS.map((ep, idx) => `<option value="${escapeHtml(ep)}">${escapeHtml(ep)}${idx === 0 ? " (\u9ED8\u8BA4\u57DF\u540D)" : " (\u4F18\u9009 Anycast IP \xB7 \u514D DNS)"}</option>`).join("")}
            </select>
          </div>
        </details>

        <details id="warpRegionSection" class="meta-item collapsible-sub" style="border-color:rgba(99,102,241,0.45);" open>
          <summary class="sub-summary">
            <span>\u{1F30D} WARP \u8282\u70B9\u843D\u5730\u56FD\u5BB6/\u5730\u533A\u9009\u62E9</span>
            <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
          </summary>
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;flex-wrap:wrap;">
            <select id="warpRegionSelect" class="btn-sm" onchange="selectWarpRegion(this.value)" aria-label="\u9009\u62E9 WARP \u843D\u5730\u56FD\u5BB6" style="width:100%;">
              <option value="">\u{1F310} WARP \u9ED8\u8BA4\u667A\u80FD\u8C03\u5EA6 (Cloudflare)</option>
              ${POPULAR_REGIONS.map((r) => `<option value="${r.code}" ${runtimeSettings.warpRegion === r.code ? "selected" : ""}>${r.flag} ${escapeHtml(r.name)} (${r.code})</option>`).join("")}
            </select>
          </div>
          <div id="warpRegionQuickPills" class="filter-bar" style="margin-bottom:8px;"></div>
          <label style="display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--text);cursor:pointer;margin-bottom:8px;">
            <input type="checkbox" id="warpStrictRegion" onchange="onWarpOptionChange()" style="width:auto;">
            <span>\u4E25\u683C\u9501\u533A\uFF1A\u4EC5\u8D70\u6240\u9009\u56FD\u5BB6\u843D\u5730\u51FA\u53E3\uFF0C\u4E0D\u901A\u65F6\u4E0D\u56DE\u9000\u5230\u5176\u5B83\u5730\u533A\uFF08\u9632\u6B62 IP \u6F02\u79FB\uFF09</span>
          </label>
          <div id="warpRegionStatus" class="help-note" style="margin-top:0;font-size:12px;"></div>
          <div class="help-note" style="margin-top:6px;">
            <strong>\u{1F4BE} \u662F\u5426\u9700\u8981 KV \u6216\u6570\u636E\u5E93\uFF1F</strong>\u73AF\u5883\u53D8\u91CF\uFF08<code>EXIT_US</code>\u3001<code>EXIT_JP</code>\u3001<code>WARP_REGION</code> \u7B49\uFF09<strong>\u65E0\u9700 KV/\u6570\u636E\u5E93\u5373\u53EF\u6C38\u4E45\u751F\u6548</strong>\uFF1B\u4F46\u5982\u679C\u5728\u7F51\u9875\u7AEF<strong>\u5728\u7EBF\u7F16\u8F91\u4FDD\u5B58\u5404\u56FD\u5BB6\u843D\u5730 IP\u3001\u4FDD\u5B58\u9ED8\u8BA4\u9009\u4E2D/\u907F\u5F00\u56FD\u5BB6\u5E76\u5728\u591A\u8BBE\u5907\u540C\u6B65</strong>\uFF0C\u5FC5\u987B\u7ED1\u5B9A <code>KV</code> \u6216 <code>D1 \u6570\u636E\u5E93</code>\uFF08Docker \u6302\u8F7D <code>/data</code> \u5377\u5373\u53EF\uFF09\u3002
          </div>
        </details>
      </div>

      <details id="warpAvoidSection" class="meta-item collapsible-sub" style="margin-bottom:14px;border-color:rgba(245,158,11,0.45);">
        <summary class="sub-summary">
          <span>\u{1F6AB} WARP \u9ED8\u8BA4\u667A\u80FD\u8C03\u5EA6 \xB7 \u907F\u5F00\u6307\u5B9A\u56FD\u5BB6\u843D\u5730 IP</span>
          <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
        </summary>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px;">
          <input class="region-input" style="margin:0;flex:1;min-width:180px;" id="warpAvoidRegionsInput" type="text" placeholder="\u8F93\u5165\u9700\u907F\u5F00\u7684\u4E24\u4F4D\u56FD\u5BB6\u4EE3\u7801\uFF0C\u9017\u53F7\u5206\u9694\uFF0C\u4F8B\u5982\uFF1ACN,HK,RU" value="${escapeHtml((runtimeSettings.warpAvoidRegions || []).join(","))}">
          <button class="btn-sm" type="button" onclick="clearAvoidRegions()">\u6E05\u7A7A</button>
          <button class="btn-sm btn-primary" type="button" onclick="saveAvoidRegions()">\u{1F4BE} \u4FDD\u5B58\u907F\u5F00\u56FD\u5BB6</button>
        </div>
        <div id="warpAvoidPills" class="filter-bar" style="margin-bottom:8px;"></div>
        <div id="warpAvoidSaveMsg" class="help-note" style="margin-top:0;margin-bottom:6px;"></div>
        <div class="help-note" style="margin-top:0;line-height:1.65;">
          <strong>\u751F\u6548\u539F\u7406\uFF1A</strong>\u5728\u300C\u{1F310} WARP \u9ED8\u8BA4\u667A\u80FD\u8C03\u5EA6\u300D\u6A21\u5F0F\u4E0B\uFF0C\u4FDD\u5B58\u907F\u5F00\u56FD\u5BB6\uFF08\u5982 <code>CN,HK</code>\uFF09\u540E\uFF0C\u96A7\u9053\u8DEF\u5F84\u81EA\u52A8\u9644\u5E26 <code>/avoid=CN,HK</code>\uFF0C\u8FC7\u6EE4\u88AB\u907F\u5F00\u56FD\u5BB6\u7684 PROXYIP \u5E76\u4F18\u9009\u5176\u4ED6\u53EF\u7528\u51FA\u7AD9\u3002<br>
          <strong>\u662F\u5426\u9700\u8981\u7ED1\u5B9A KV / \u6570\u636E\u5E93\uFF1F</strong><strong>\u4E0D\u5F3A\u5236</strong>\uFF08\u73AF\u5883\u53D8\u91CF <code>WARP_AVOID_REGIONS</code> \u6216\u5F53\u524D\u6D4F\u89C8\u5668\u7F13\u5B58\u4E5F\u53EF\u751F\u6548\uFF09\uFF1B\u5982\u9700\u7F51\u9875\u7AEF\u8DE8\u8BBE\u5907\u6C38\u4E45\u4FDD\u5B58\u4E0E\u540C\u6B65\uFF0C\u8BF7\u7ED1\u5B9A <code>KV</code> \u6216 <code>D1 \u6570\u636E\u5E93 (DB)</code>\u3002
        </div>
      </details>

      <div class="meta-item" style="margin-bottom:14px;border-color:${udpRelaySupported ? "rgba(16,185,129,0.5)" : "rgba(245,158,11,0.55)"};">
        <div class="meta-label" style="color:${udpRelaySupported ? "var(--green)" : "var(--yellow)"};">
          ${udpRelaySupported ? "\u2705 \u5F53\u524D\u5904\u4E8E\u652F\u6301\u539F\u751F UDP \u8F6C\u53D1\u7684 VPS / Docker \u8FD0\u884C\u65F6\uFF1AWireGuard \u8282\u70B9\u6307\u5B9A\u56FD\u5BB6\u843D\u5730 IP \u771F\u5B9E\u6709\u6548" : "\u26A0\uFE0F \u5B9E\u9A8C\u6027\u9009\u9879\u63D0\u793A\uFF1ACloudflare Workers/Pages \u53CA\u65E0 UDP \u5E73\u53F0 (\u5982 Vercel) \u9650\u5236"}
        </div>
        <div style="font-size:12.5px;line-height:1.75;color:var(--text);">
          \u2022 <strong>\u90E8\u7F72\u5728 Cloudflare (Workers / Pages) \u4E0E\u4E0D\u9002\u914D\u5E73\u53F0\uFF08\u5982 Vercel\uFF09\u65F6\uFF1A</strong>\u7531\u4E8E\u5E73\u53F0\u7981\u6B62\u975E DNS \u51FA\u7AD9 UDP \u5957\u63A5\u5B57\uFF08\u6216\u4E0D\u652F\u6301\u957F\u8FDE\u63A5 WS\uFF09\uFF0C<strong>WireGuard \u539F\u751F\u94FE\u8DEF\u6307\u5B9A\u843D\u5730 IP \u4EC5\u4E3A\u5B9E\u9A8C\u6027\u9009\u9879\uFF0C\u4E0D\u4E00\u5B9A\u6709\u6548</strong>\u2014\u2014\u5BFC\u51FA\u7684\u539F\u751F <code>.conf</code> \u4ECD\u7531 WARP \u5C31\u8FD1\u51FA\u7AD9\uFF0C\u5B89\u5353\u5BA2\u6237\u7AEF\u9009\u62E9\u6307\u5B9A\u56FD\u5BB6\u540E\u5B9E\u9645\u901A\u8FC7 <code>VLESS + WS + TLS 1.3</code> \u51FA\u7AD9\u3002<br>
          \u2022 <strong>\u90E8\u7F72\u5728\u72EC\u7ACB VPS / Docker (<code>server.mjs</code>\uFF0C\u542B\u539F\u751F UDP \u8F6C\u53D1) \u65F6\uFF1A</strong>WireGuard \u8282\u70B9\u7684\u6307\u5B9A\u56FD\u5BB6\u843D\u5730 IP <strong>\u771F\u5B9E\u6709\u6548</strong>\uFF01\u5177\u4F53\u64CD\u4F5C\uFF1A\u2460 \u5728\u300C\u{1F30D} \u56FD\u5BB6\u843D\u5730 IP \u5207\u6362\u300D\u4E3A\u76EE\u6807\u56FD\u586B\u5165 <strong>\u652F\u6301 UDP \u8F6C\u53D1\u7684 SOCKS5 \u8282\u70B9</strong>\uFF08<code>socks5://user:pass@ip:port</code>\uFF0C\u6216\u7531 VPS \u76F4\u8FDE\u51FA\u7AD9\uFF09\uFF1B\u2461 \u5728\u4E0A\u65B9\u9009\u4E2D\u76EE\u6807\u56FD\u5BB6\u5E76\u5F00\u542F <code>TLS + WebSocket</code> \u5C01\u88C5\uFF08\u786E\u4FDD\u9632\u706B\u5899/Nginx/Caddy \u5DF2\u6B63\u786E\u653E\u884C\u7AEF\u53E3\u4E0E WS Upgrade\uFF09\uFF1B\u2462 \u5BFC\u51FA <code>sing-box</code> / <code>Karing</code> / <code>NekoBox</code> JSON\uFF08VPS \u7AEF <code>nodeUdpConnect</code> \u81EA\u52A8\u627F\u63A5\u975E 53 \u7AEF\u53E3 WireGuard UDP \u6570\u636E\u62A5\u5E76\u4F18\u5148\u901A\u8FC7 IPv4 \u51FA\u53E3\u5B8C\u6210\u63E1\u624B\uFF09\u3002
        </div>
      </div>

      <details class="meta-item collapsible-sub" style="margin-bottom:14px;">
        <summary class="sub-summary" style="color:var(--accent);">
          <span>\u{1F4D8} \u4F7F\u7528\u8BF4\u660E\uFF1A\u5982\u4F55\u8BA9 WireGuard / \u65B0\u7248 sing-box \u771F\u6B63\u4F7F\u7528\u9009\u5B9A\u56FD\u5BB6\u843D\u5730 IP\uFF1F</span>
          <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00\u9605\u8BFB \u25BE</span></span>
        </summary>
        <div style="font-size:12.5px;line-height:1.75;color:var(--text);">
          <strong>1. \u539F\u751F WARP \u8C03\u5EA6\uFF08\u9ED8\u8BA4\uFF09\uFF1A</strong>\u5C55\u5F00\u4E0B\u65B9 WireGuard \u914D\u7F6E\u6587\u4EF6\u6846\u5E76\u70B9\u51FB <strong>\u300C\u26A1 \u6CE8\u518C / \u751F\u6210 WARP \u8282\u70B9\u300D</strong>\uFF0C\u7CFB\u7EDF\u4F1A\u81EA\u52A8\u751F\u6210\u5B8C\u6574\u51ED\u8BC1\u5E76<strong>\u8FFD\u52A0\u4FDD\u5B58\u5230\u4E0B\u65B9\u5386\u53F2\u8BB0\u5F55\uFF08\u4E0D\u4F1A\u8986\u76D6\u65E7\u8282\u70B9\uFF09</strong>\u3002<br>
          <strong>2. \u4E3A\u4EC0\u4E48\u4E4B\u524D\u5F00\u542F\u843D\u5730 IP \u540E\u4E0D\u80FD\u7528\uFF1F\u672C\u7248\u5DF2\u5F7B\u5E95\u4FEE\u590D\uFF1A</strong><br>
          \u2022 \u4FEE\u590D\u4E86\u65E7\u7248\u628A WARP UDP \u5957\u8FDB\u56FD\u5BB6 VLESS WSS\uFF08\u9020\u6210\u56DE\u73AF\u6216\u56DE\u9000 Cloudflare WARP \u672C\u673A IP\u3001\u4E14 Cloudflare Workers \u4E0D\u652F\u6301 UDP \u8F6C\u53D1\uFF09\u7684\u95EE\u9898\uFF1B\u9009\u62E9\u6307\u5B9A\u56FD\u5BB6\u65F6\uFF0C\u5BFC\u51FA\u7684\u914D\u7F6E\u4F1A\u9ED8\u8BA4\u76F4\u8FDE\u5BF9\u5E94\u7684 <strong><code>\u5317\u6781\u72D0-WSS-TLS13-443-&lt;\u56FD\u5BB6\u4EE3\u7801&gt;</code></strong>\uFF08\u6216\u76F4\u8FDE\u4E0B\u4E32\u8054 <code>\u843D\u5730-&lt;\u56FD\u5BB6&gt;-\u51FA\u53E3</code>\uFF09\uFF0C\u771F\u6B63\u5207\u6362\u5230\u4F60\u5728 <strong>\u300C\u{1F30D} \u56FD\u5BB6\u843D\u5730 IP \u5207\u6362\u300D</strong> \u7ED1\u5B9A\u597D\u7684\u8BE5\u56FD\u51FA\u53E3 IP\uFF01<br>
          \u2022 \u4FEE\u590D\u4E86 <code>wg-doh</code> \u6307\u5411 <code>1.1.1.1</code> \u5728\u65E0 PROXYIP \u65F6\u88AB CF \u62E6\u622A\u5BFC\u81F4\u65E0\u7F51\u7684\u95EE\u9898\uFF0C\u73B0\u7EDF\u4E00\u5347\u7EA7\u4E3A <strong><code>8.8.8.8/dns-query</code></strong>\u3002<br>
          <strong>3. \u5B89\u5353\u591A\u5BA2\u6237\u7AEF\u72EC\u7ACB JSON \u652F\u6301\uFF1A</strong>\u4E0B\u65B9\u63D0\u4F9B <strong>sing-box / Karing / NekoBox / v2rayNG</strong> \u72EC\u7ACB\u663E\u793A\u9009\u533A\u4E0E\u4E00\u952E\u4E0B\u8F7D\uFF0C\u56DB\u79CD\u5BA2\u6237\u7AEF\u7ED3\u6784\u4E92\u4E0D\u6DF7\u6DC6\u3002
        </div>
      </details>

      <div id="warpResult">
        <details class="meta-item collapsible-sub" style="margin-bottom:14px;" open>
          <summary class="sub-summary">
            <span>\u{1F4C4} WireGuard \u6807\u51C6\u914D\u7F6E\u6587\u4EF6 (.conf / .zip) \u4E0E\u6CE8\u518C\u751F\u6210</span>
            <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
          </summary>
          <div class="warp-result-grid">
            <div>
              <textarea id="warpConf" rows="10" readonly placeholder="\u70B9\u51FB\u4E0B\u65B9\u300C\u26A1 \u6CE8\u518C / \u751F\u6210 WARP \u8282\u70B9\u300D\u5373\u53EF\u514D\u8D39\u5411 Cloudflare \u7533\u8BF7\u5168\u65B0 WireGuard \u51ED\u8BC1\uFF0C\u6216\u4ECE\u4E0B\u65B9\u5386\u53F2\u8BB0\u5F55\u4E00\u952E\u8F7D\u5165\u65E7\u914D\u7F6E\u2026"></textarea>
              <div class="sub-bar">
                <button class="btn-sm btn-primary" type="button" onclick="genWarp()">\u26A1 \u6CE8\u518C / \u751F\u6210 WARP \u8282\u70B9</button>
                <button class="btn-sm" type="button" onclick="copyWarpConf()">\u4E00\u952E\u590D\u5236 .conf</button>
                <button class="btn-sm" type="button" onclick="downloadWarpConf()">\u2B07\uFE0F \u4E0B\u8F7D .conf</button>
                <button class="btn-sm" type="button" onclick="downloadWarpZip()">\u{1F4E6} \u4E0B\u8F7D .zip</button>
                <button class="btn-sm" type="button" onclick="copyWarpLink()">\u590D\u5236\u5206\u4EAB\u94FE\u63A5</button>
              </div>
              <p class="help-note" style="margin-top:8px;">\u5BFC\u51FA\u6587\u4EF6\u91C7\u7528 <code>bjh-warp.conf</code> \u77ED\u6587\u4EF6\u540D\uFF08\u2264 15 \u5B57\u7B26 ASCII\uFF0C\u7B26\u5408\u5B98\u65B9 WireGuard \u5B89\u5353\u7248\u5BFC\u5165\u89C4\u8303\uFF09\u3002</p>
            </div>
            <div class="warp-qr-card">
              <div class="meta-label">WireGuard \u5BA2\u6237\u7AEF\u626B\u7801\u5BFC\u5165</div>
              <img id="warpQr" class="warp-qr" alt="WireGuard \u914D\u7F6E\u4E8C\u7EF4\u7801" style="display:none;">
              <p id="warpQrNote" class="help-note">\u751F\u6210\u8282\u70B9\u6216\u8F7D\u5165\u5386\u53F2\u540E\u81EA\u52A8\u663E\u793A\u4E8C\u7EF4\u7801\uFF08\u6807\u51C6 .conf \u4EC5\u652F\u6301\u539F\u751F UDP 2408\uFF1B\u5982\u9700\u8FC7\u5899\u4E0E\u6307\u5B9A\u56FD\u5BB6 IP\uFF0C\u8BF7\u7528\u4E0B\u65B9\u5B89\u5353 JSON \u9009\u533A\uFF09\u3002</p>
            </div>
          </div>
        </details>

        <details class="card collapsible-sub" style="margin:0 0 14px;padding:14px;" open>
          <summary class="sub-summary">
            <span>\u{1F4F1} \u5B89\u5353\u5BA2\u6237\u7AEF JSON \u4E13\u5C5E\u914D\u7F6E\u9009\u533A\uFF08\u7EDD\u4E0D\u6DF7\u653E \xB7 \u4E00\u952E\u5207\u6362\u4E0E\u4E0B\u8F7D\uFF09</span>
            <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
          </summary>
          <div id="warpClientSelectorBar" class="client-selector-bar">
            <button class="tab-btn active" type="button" data-client="singbox" onclick="selectWarpClientFormat('singbox', this)">sing-box (SFA 1.12\u20131.14+)</button>
            <button class="tab-btn" type="button" data-client="karing" onclick="selectWarpClientFormat('karing', this)">Karing (\u5B89\u5353/\u5168\u5E73\u53F0)</button>
            <button class="tab-btn" type="button" data-client="nekobox" onclick="selectWarpClientFormat('nekobox', this)">NekoBox (\u5B89\u5353 NB4A)</button>
            <button class="tab-btn" type="button" data-client="v2rayng" onclick="selectWarpClientFormat('v2rayng', this)">v2rayNG (Xray JSON)</button>
          </div>
          <div class="card-title" style="margin-bottom:8px;">
            <span id="warpClientTitle" style="font-size:13px;">\u5F53\u524D\u663E\u793A\uFF1Asing-box (SFA 1.12\u20131.14+) \u72EC\u7ACB\u914D\u7F6E\u6587\u4EF6</span>
            <div class="sub-controls">
              <button class="btn-sm" type="button" onclick="downloadActiveWarpClientJson()">\u2B07\uFE0F \u4E0B\u8F7D <span id="warpClientFileNameBadge">beijihu-warp-singbox.json</span></button>
              <button class="btn-sm btn-primary" type="button" onclick="copyText('warpClientViewer')">\u{1F4CB} \u590D\u5236\u5F53\u524D JSON</button>
            </div>
          </div>
          <textarea id="warpClientViewer" rows="16" readonly>\u751F\u6210 WARP \u914D\u7F6E\u540E\u5728\u6B64\u5355\u72EC\u663E\u793A\u6240\u9009\u5BA2\u6237\u7AEF\u7684\u5B8C\u6574 JSON\uFF08\u7EDD\u4E0D\u4E0E\u5176\u4ED6\u8F6F\u4EF6\u914D\u7F6E\u6DF7\u6DC6\uFF09\u3002</textarea>
          <p id="warpClientHelp" class="help-note"><strong>sing-box (SFA 1.12\u20131.14+)\uFF1A</strong>\u4E0B\u8F7D\u540E\u5728\u5B89\u5353 sing-box \u2192 Profiles \u2192 New \u2192 Local \u2192 Import File \u5BFC\u5165\u5373\u53EF\uFF1B\u5DF2\u4FEE\u590D DNS <code>8.8.8.8</code> \u4E0E\u591A\u56FD\u843D\u5730\u76F4\u8FBE\u8DEF\u7531\u3002</p>
        </details>
      </div>

      <details class="card collapsible-sub" style="margin:0;padding:14px;" open>
        <summary class="sub-summary">
          <span>\u{1F558} WireGuard &amp; \u591A\u5BA2\u6237\u7AEF\u5386\u53F2\u8BB0\u5F55\uFF08\u751F\u6210\u65B0\u8282\u70B9\u4E0D\u4E22\u5931\u65E7\u8BB0\u5F55\uFF09</span>
          <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
        </summary>
        <div class="sub-bar" style="margin-top:0;margin-bottom:10px;">
          <span id="warpHistorySyncBadge" style="font-size:12px;color:var(--muted);">\u8BFB\u53D6\u5386\u53F2\u4E2D\u2026</span>
          <button class="btn-sm" type="button" onclick="saveCurrentWarpToHistory()">\u{1F4BE} \u4FDD\u5B58\u5F53\u524D\u914D\u7F6E</button>
          <button class="btn-sm btn-primary" type="button" onclick="syncWarpHistoryNow(true)">\u{1F504} \u7ACB\u5373\u4E91\u7AEF\u540C\u6B65</button>
          <button class="btn-sm" type="button" onclick="clearWarpHistoryAll()">\u{1F9F9} \u6E05\u7A7A\u5386\u53F2</button>
        </div>
        <p class="help-note" style="margin-top:0;margin-bottom:10px;">\u6BCF\u6B21\u6CE8\u518C\u751F\u6210\u65B0 WARP \u8282\u70B9\u65F6\u4F1A\u81EA\u52A8\u8FFD\u52A0\u4FDD\u5B58\uFF08\u6700\u591A\u4FDD\u7559 30 \u6761\uFF09\uFF0C\u518D\u4E5F\u4E0D\u4F1A\u6E05\u7A7A\u5386\u53F2\u8001\u8282\u70B9\uFF01\u7ED1\u5B9A Cloudflare <code>KV</code> / <code>D1 \u6570\u636E\u5E93</code>\uFF08\u6216 Docker <code>/data</code>\uFF09\u540E\u81EA\u52A8\u8DE8\u8BBE\u5907\u4E91\u7AEF\u53CC\u5411\u540C\u6B65\u3002</p>
        <div id="warpHistoryList" class="node-list">\u6B63\u5728\u52A0\u8F7D\u5386\u53F2\u8BB0\u5F55\u2026</div>
      </details>
    </div>

    <div class="card" id="vpsWgSection" style="border-color:${udpRelaySupported ? "rgba(16,185,129,0.5)" : "rgba(245,158,11,0.55)"};">
      <div class="card-title">
        <span>\u{1F5A5}\uFE0F VPS / Docker \u4E00\u952E\u6CE8\u518C\u81EA\u5EFA WireGuard \u8282\u70B9\uFF08X25519 + PSK + UDP Relay\uFF09</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="loadVpsWgState(true)">\u{1F504} \u5237\u65B0\u72B6\u6001</button>
          <button class="btn-sm" type="button" onclick="resetVpsWgAll()">\u{1F5D1}\uFE0F \u91CD\u7F6E\u670D\u52A1\u7AEF\u5BC6\u94A5</button>
        </div>
      </div>

      <div class="meta-item" style="margin-bottom:12px;border-color:${udpRelaySupported ? "rgba(16,185,129,0.45)" : "rgba(245,158,11,0.5)"};">
        <div class="meta-label" style="color:${udpRelaySupported ? "var(--green)" : "var(--yellow)"};">
          ${udpRelaySupported ? `\u2705 \u5F53\u524D\u8FD0\u884C\u5728\u652F\u6301\u539F\u751F UDP \u7684\u5E73\u53F0 (${escapeHtml(String(platform).toUpperCase())})\uFF1A\u53EF\u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\u5E76\u751F\u6210 wg0.conf` : `\u26A0\uFE0F \u5F53\u524D\u5E73\u53F0 (${escapeHtml(String(platform).toUpperCase())}) \u4E0D\u652F\u6301\u51FA\u7AD9 UDP\uFF1A\u65E0\u6CD5\u542F\u7528 VPS \u4E00\u952E WireGuard\uFF0C\u8BF7\u6539\u7528 Docker / \u72EC\u7ACB VPS \u6216\u652F\u6301 UDP \u7684\u5BB9\u5668\u5E73\u53F0`}
        </div>
        <div id="vpsWgStatusBanner" style="font-size:12px;color:var(--muted);line-height:1.65;">
          ${udpRelaySupported ? "\u70B9\u51FB\u4E0B\u65B9\u300C\u26A1 \u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\u300D\u4F1A\u81EA\u52A8\u4E3A\u4F60\u7684\u670D\u52A1\u5668\u5206\u914D X25519 \u5BC6\u94A5\u5BF9\u3001PresharedKey \u4E0E\u552F\u4E00\u96A7\u9053\u5185\u7F51 IP\uFF0810.66.66.x/32\uFF09\uFF0C\u540C\u65F6\u8F93\u51FA\u5BA2\u6237\u7AEF .conf / \u56DB\u7AEF JSON\uFF08\u652F\u6301 WSS 443 \u5C01\u88C5\u7A7F\u8FC7 VPS UDP Relay\uFF09\u548C\u670D\u52A1\u7AEF wg0.conf \u90E8\u7F72\u547D\u4EE4\u3002" : "\u5728 Cloudflare Workers / Pages \u6216 Vercel Serverless \u4E0A\u8FD0\u884C\u65F6\u7981\u6B62\u53D1\u8D77\u666E\u901A UDP \u8FDE\u63A5\uFF0C\u56E0\u6B64\u4EC5\u4FDD\u7559\u4E0A\u65B9 Cloudflare WARP \u6CE8\u518C\u4E0E VLESS WSS \u591A\u56FD\u51FA\u7AD9\uFF1B\u90E8\u7F72\u5230 Docker / VPS \u540E\u8BE5\u533A\u57DF\u81EA\u52A8\u89E3\u9501\u3002"}
        </div>
      </div>

      <div class="meta-grid" style="margin-bottom:12px;">
        <div class="meta-item">
          <div class="meta-label">\u8BBE\u5907\u5907\u6CE8\u540D\u79F0 (Peer Name)</div>
          <input class="region-input" style="margin:0;" id="vpsWgPeerName" type="text" placeholder="\u4F8B\u5982 iphone-15 \u6216 home-router" value="bjh-device-1">
        </div>
        <div class="meta-item">
          <div class="meta-label">\u670D\u52A1\u5668\u8FDE\u63A5\u5730\u5740 (\u516C\u7F51 IP \u6216\u57DF\u540D Endpoint)</div>
          <input class="region-input" style="margin:0;" id="vpsWgEndpointHost" type="text" placeholder="\u4F8B\u5982 ${escapeHtml(effectiveHost)}" value="${escapeHtml(effectiveHost)}">
        </div>
        <div class="meta-item">
          <div class="meta-label">WireGuard \u76D1\u542C\u7AEF\u53E3 (UDP Port)</div>
          <input class="region-input" style="margin:0;" id="vpsWgListenPort" type="number" min="1" max="65535" value="51820">
        </div>
        <div class="meta-item">
          <div class="meta-label">\u5DF2\u6709 VPS wg0 \u516C\u94A5\uFF08\u53EF\u9009\uFF0C\u7559\u7A7A\u81EA\u52A8\u751F\u6210\u670D\u52A1\u7AEF\u5BC6\u94A5\u5BF9\uFF09</div>
          <input class="region-input" style="margin:0;" id="vpsWgCustomPub" type="text" placeholder="\u5982\u5DF2\u6709 wg0 \u53EF\u586B wg show wg0 public-key \u8F93\u51FA">
        </div>
      </div>

      <div class="sub-bar" style="margin-bottom:12px;">
        <label style="display:flex;align-items:center;gap:8px;font-size:13px;cursor:pointer;margin:0;flex:1;min-width:220px;">
          <input type="checkbox" id="vpsWgWssTunnel" checked style="width:auto;">
          <span>\u{1F512} \u56DB\u7AEF JSON \u540C\u65F6\u5C01\u88C5\u8D70 <code>VLESS WSS 443</code> + VPS <code>UDP Relay</code>\uFF08\u514D\u66B4\u9732 UDP 51820 \u9632\u5899\uFF09</span>
        </label>
        <button class="btn-sm btn-primary" type="button" onclick="registerVpsWgNode()">\u26A1 \u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9</button>
      </div>

      <div class="warp-result-grid" style="margin-bottom:14px;">
        <div>
          <textarea id="vpsWgConf" rows="9" readonly placeholder="\u70B9\u51FB\u4E0A\u65B9\u300C\u26A1 \u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\u300D\u540E\u5728\u6B64\u751F\u6210\u4E13\u5C5E .conf \u914D\u7F6E\u6587\u4EF6\u2026"></textarea>
          <div class="sub-bar">
            <button class="btn-sm" type="button" onclick="copyText('vpsWgConf')">\u590D\u5236 .conf</button>
            <button class="btn-sm" type="button" onclick="downloadVpsWgConf()">\u2B07\uFE0F \u4E0B\u8F7D .conf</button>
            <button class="btn-sm" type="button" onclick="downloadVpsWgZip()">\u{1F4E6} \u4E0B\u8F7D .zip</button>
            <button class="btn-sm" type="button" onclick="copyVpsWgLink()">\u590D\u5236 wireguard:// \u94FE\u63A5</button>
          </div>
        </div>
        <div class="warp-qr-card">
          <div class="meta-label">VPS WireGuard \u626B\u7801\u5BFC\u5165</div>
          <img id="vpsWgQr" class="warp-qr" alt="VPS WireGuard \u4E8C\u7EF4\u7801" style="display:none;">
          <p id="vpsWgQrNote" class="help-note">\u6CE8\u518C\u6210\u529F\u540E\u751F\u6210\u4E8C\u7EF4\u7801\uFF0C\u53EF\u7528\u5B98\u65B9 WireGuard App \u76F4\u63A5\u626B\u7801\u5BFC\u5165\u3002</p>
        </div>
      </div>

      <details class="meta-item collapsible-sub" style="margin-bottom:14px;">
        <summary class="sub-summary">
          <span>\u{1F4F1} VPS WireGuard \xB7 \u56DB\u7AEF JSON \u72EC\u7ACB\u9009\u533A (sing-box / Karing / NekoBox / v2rayNG)</span>
          <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
        </summary>
        <div id="vpsWgClientSelectorBar" class="client-selector-bar">
          <button class="tab-btn active" type="button" data-client="singbox" onclick="selectVpsWgClientFormat('singbox', this)">sing-box</button>
          <button class="tab-btn" type="button" data-client="karing" onclick="selectVpsWgClientFormat('karing', this)">Karing</button>
          <button class="tab-btn" type="button" data-client="nekobox" onclick="selectVpsWgClientFormat('nekobox', this)">NekoBox</button>
          <button class="tab-btn" type="button" data-client="v2rayng" onclick="selectVpsWgClientFormat('v2rayng', this)">v2rayNG</button>
        </div>
        <div class="sub-controls" style="margin-bottom:8px;">
          <button class="btn-sm" type="button" onclick="downloadActiveVpsWgClientJson()">\u2B07\uFE0F \u4E0B\u8F7D\u5F53\u524D JSON</button>
          <button class="btn-sm btn-primary" type="button" onclick="copyText('vpsWgClientViewer')">\u{1F4CB} \u590D\u5236\u5F53\u524D JSON</button>
        </div>
        <textarea id="vpsWgClientViewer" rows="12" readonly>\u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\u540E\u5728\u6B64\u751F\u6210\u56DB\u6B3E\u5B89\u5353\u5BA2\u6237\u7AEF\u4E13\u5C5E\u914D\u7F6E\u3002</textarea>
      </details>

      <details class="meta-item collapsible-sub" style="margin-bottom:14px;">
        <summary class="sub-summary">
          <span>\u{1F6E0}\uFE0F \u670D\u52A1\u7AEF /etc/wireguard/wg0.conf \u4E0E\u589E\u91CF wg set \u751F\u6548\u547D\u4EE4\uFF08\u590D\u5236\u5230 VPS \u6267\u884C\uFF09</span>
          <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
        </summary>
        <div class="sub-controls" style="margin-bottom:8px;">
          <button class="btn-sm" type="button" onclick="copyText('vpsWgAddCmd')">\u590D\u5236\u589E\u91CF wg set \u547D\u4EE4</button>
          <button class="btn-sm btn-primary" type="button" onclick="copyText('vpsWgServerConf')">\u590D\u5236\u5B8C\u6574 wg0.conf</button>
        </div>
        <div class="meta-label">\u5DF2\u8FD0\u884C wg0 \u65F6\u76F4\u63A5\u8FFD\u52A0\u65B0\u8BBE\u5907\u547D\u4EE4\uFF1A</div>
        <input class="region-input" id="vpsWgAddCmd" type="text" readonly placeholder="\u6CE8\u518C\u8BBE\u5907\u540E\u751F\u6210 wg set wg0 peer ... \u547D\u4EE4">
        <div class="meta-label">\u5168\u65B0 VPS \u5B8C\u6574 /etc/wireguard/wg0.conf \u6A21\u677F\uFF1A</div>
        <textarea id="vpsWgServerConf" rows="9" readonly placeholder="\u6CE8\u518C\u8BBE\u5907\u540E\u81EA\u52A8\u6C47\u603B\u6240\u6709 Peer \u751F\u6210\u5B8C\u6574 wg0.conf"></textarea>
        <p class="help-note">Docker \u90E8\u7F72\u65F6\u8BF7\u786E\u4FDD\u5BBF\u4E3B\u673A\u6216 WireGuard \u5BB9\u5668\u653E\u884C UDP \u7AEF\u53E3\uFF08\u5982 <code>-p 51820:51820/udp</code>\uFF09\uFF1B\u82E5\u5F00\u542F\u4E86\u4E0A\u65B9\u7684 WSS 443 \u5C01\u88C5\uFF0C\u5BA2\u6237\u7AEF\u7ECF\u7531 443 HTTPS \u96A7\u9053\u63A5\u5165\u672C\u670D\u52A1\uFF0C\u518D\u7531\u672C\u673A <code>nodeUdpConnect</code> \u4E2D\u7EE7\u5230 <code>51820/udp</code>\u3002</p>
      </details>

      <details class="meta-item collapsible-sub" open>
        <summary class="sub-summary">
          <span>\u{1F4CB} \u5DF2\u6CE8\u518C\u7684 VPS WireGuard \u8BBE\u5907\u5217\u8868 (Peers)</span>
          <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00 \u25BE</span></span>
        </summary>
        <div id="vpsWgPeerList" class="node-list">\u6B63\u5728\u8BFB\u53D6\u8BBE\u5907\u5217\u8868\u2026</div>
      </details>
    </div>
  </div>

  <!-- TAB 3: CLIENTS -->
  <div id="tab-clients" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>\u{1F4F1} \u5B89\u5353 / \u684C\u9762\u5BA2\u6237\u7AEF\u72EC\u7ACB JSON \u9009\u533A\uFF08sing-box / Karing / NekoBox / v2rayNG \u7EDD\u4E0D\u6DF7\u653E\uFF09</span>
      </div>
      <div id="nodesClientSelectorBar" class="client-selector-bar">
        <button class="tab-btn active" type="button" data-client="singbox" onclick="selectNodesClientFormat('singbox', this)">sing-box (1.12+ \u5B8C\u6574\u914D\u7F6E)</button>
        <button class="tab-btn" type="button" data-client="karing" onclick="selectNodesClientFormat('karing', this)">Karing (TUN + Mixed)</button>
        <button class="tab-btn" type="button" data-client="nekobox" onclick="selectNodesClientFormat('nekobox', this)">NekoBox (\u5B89\u5353 NB4A)</button>
        <button class="tab-btn" type="button" data-client="v2rayng" onclick="selectNodesClientFormat('v2rayng', this)">v2rayNG (Xray-core)</button>
      </div>
      <div class="card-title" style="margin-bottom:8px;">
        <span id="nodesClientTitle" style="font-size:13px;">\u5F53\u524D\u663E\u793A\uFF1Asing-box \u5B8C\u6574\u914D\u7F6E (config.json)</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="downloadActiveNodesClientJson()">\u2B07\uFE0F \u4E0B\u8F7D <span id="nodesClientFileNameBadge">beijihu-singbox-config.json</span></button>
          <button class="btn-sm btn-primary" type="button" onclick="copyText('nodesClientViewer')">\u{1F4CB} \u590D\u5236\u5F53\u524D JSON</button>
        </div>
      </div>
      <textarea id="nodesClientViewer" rows="16" readonly>\u6B63\u5728\u751F\u6210\u5BA2\u6237\u7AEF\u914D\u7F6E\u2026</textarea>
      <p id="nodesClientHelp" class="help-note">\u4E0D\u540C\u5B89\u5353\u8F6F\u4EF6\u6838\u5FC3\u683C\u5F0F\u5DEE\u5F02\u6781\u5927\uFF0C\u8BF7\u53EA\u4E0B\u8F7D\u4E0E\u81EA\u5DF1 App \u5339\u914D\u7684 JSON \u6587\u4EF6\u5BFC\u5165\uFF08NekoBox \u7528\u65E7\u7248 DNS \u5B57\u6BB5\uFF0Cv2rayNG \u7528 Xray JSON\uFF0Csing-box / Karing \u7528\u65B0\u7248 Typed DNS\uFF09\u3002</p>
    </div>

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>Clash Meta (Mihomo) YAML &amp; sing-box Outbounds \u7247\u6BB5</span>
        <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00\u67E5\u770B \u25BE</span></span>
      </summary>
      <div class="sub-controls" style="margin-bottom:8px;">
        <button class="btn-sm" type="button" onclick="copyText('clashYaml')">\u590D\u5236 Clash YAML</button>
        <button class="btn-sm" type="button" onclick="copyText('singboxJson')">\u590D\u5236 sing-box Outbounds</button>
      </div>
      <div class="meta-label">Clash Meta (Mihomo) \u914D\u7F6E (YAML)</div>
      <textarea id="clashYaml" rows="8" readonly style="margin-bottom:12px;">\u70B9\u51FB\u751F\u6210\u540E\u83B7\u53D6\u2026</textarea>
      <div class="meta-label">sing-box Outbounds \u7247\u6BB5 (JSON)</div>
      <textarea id="singboxJson" rows="8" readonly>\u70B9\u51FB\u751F\u6210\u540E\u83B7\u53D6\u2026</textarea>
    </details>

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>\u26A1 \u53EF\u9009\u589E\u5F3A\uFF1A\u81EA\u5EFA\u72EC\u7ACB VPS VLESS + XTLS-Vision \u5BA2\u6237\u7AEF\u6A21\u677F (JSON)</span>
        <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00\u67E5\u770B \u25BE</span></span>
      </summary>
      <div class="sub-controls" style="margin-bottom:8px;">
        <button class="btn-sm" type="button" onclick="copyText('xrayVisionJson')">\u590D\u5236\u6A21\u677F</button>
      </div>
      <textarea id="xrayVisionJson" rows="12" readonly>${escapeHtml(buildXrayVisionTemplate({ uuid, domain: effectiveHost }))}</textarea>
      <p class="help-note">Cloudflare Pages / Workers CDN\uFF08<code>_worker.js</code>\uFF09\u4F7F\u7528 <strong>VLESS / Shadowsocks + WS + TLS 1.3</strong>\uFF1B\u72EC\u7ACB\u6D77\u5916 VPS\uFF08\u76F4\u8FDE\u4E0D\u5957 Cloudflare CDN\uFF09\u53EF\u4F7F\u7528\u4E0A\u65B9 <code>xtls-rprx-vision</code>\u3002</p>
    </details>
  </div>

  <!-- TAB 4: SHADOWSOCKS NODES -->
  <div id="tab-ss" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>\u{1F510} Shadowsocks (AEAD aes-128-gcm + v2ray-plugin WS + TLS 1.3) \u8282\u70B9</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="copySsSub()">\u590D\u5236 Shadowsocks \u8BA2\u9605</button>
          <button class="btn-sm btn-primary" type="button" onclick="copyAllSs()">\u{1F4CB} \u590D\u5236\u5168\u90E8 ss:// \u8282\u70B9</button>
        </div>
      </div>
      <p class="help-note proxy-explainer">\u76F4\u63A5\u590D\u5236\u4E0B\u65B9 <code>ss://</code> \u94FE\u63A5\u6216\u8BA2\u9605\u5BFC\u5165 <strong>Clash Meta (Mihomo)\u3001Karing\u3001Shadowrocket\u3001v2rayN\u3001NekoBox\u3001sing-box</strong> \u5373\u53EF\u76F4\u8FDE\u4F7F\u7528\uFF0C\u652F\u6301\u4F18\u9009 IP\u3001\u968F\u673A\u4F18\u9009\u3001PROXYIP \u7A7F\u900F\u4E0E 12 \u56FD\u72EC\u7ACB\u843D\u5730\u3002</p>
      <div class="meta-grid local-proxy-grid">
        <div class="meta-item"><div class="meta-label">\u52A0\u5BC6\u534F\u8BAE (Cipher)</div><div class="meta-value">aes-128-gcm (AEAD)</div></div>
        <div class="meta-item"><div class="meta-label">\u4F20\u8F93\u63D2\u4EF6 (SIP003 Plugin)</div><div class="meta-value">v2ray-plugin (WebSocket + TLS 1.3)</div></div>
        <div class="meta-item"><div class="meta-label">\u8FDE\u63A5\u5BC6\u7801 (SS_PASSWORD)</div><div class="meta-value">${escapeHtml(ssPassword || uuid)}</div></div>
      </div>
      <div class="sub-bar" style="margin-bottom:14px;">
        <input type="text" id="ssSubUrl" readonly value="${subPrefix}/sub/${uuid}?type=ss&count=12" style="flex:1;min-width:180px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);font:12px ui-monospace,monospace;">
        <button class="btn-sm" type="button" onclick="testAllSs()">\u26A1 \u672C\u673A\u5B9E\u6D4B\u5168\u90E8 SS</button>
      </div>
      <div id="ssNodeList" class="node-list" style="margin-bottom:16px;">\u6B63\u5728\u751F\u6210 Shadowsocks \u8282\u70B9\u2026</div>
    </div>

    <div class="card">
      <div class="card-title">
        <span>Shadowsocks \u5BA2\u6237\u7AEF\u5BFC\u5165\u914D\u7F6E (Clash Meta YAML / sing-box Outbounds JSON)</span>
        <div class="sub-controls">
          <button class="btn-sm" type="button" onclick="copyText('ssClashYaml')">\u590D\u5236 Clash YAML</button>
          <button class="btn-sm" type="button" onclick="copyText('ssSingboxJson')">\u590D\u5236 sing-box JSON</button>
        </div>
      </div>
      <textarea id="ssClashYaml" rows="10" readonly style="margin-bottom:12px;">\u6B63\u5728\u751F\u6210 Clash Shadowsocks \u914D\u7F6E\u2026</textarea>
      <textarea id="ssSingboxJson" rows="10" readonly>\u6B63\u5728\u751F\u6210 sing-box Shadowsocks \u51FA\u7AD9\u2026</textarea>
    </div>
  </div>

  <!-- TAB 5: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">\u{1F6E1}\uFE0F \u5F53\u524D\u90E8\u7F72\u6297\u4FA6\u6D4B\u4E0E\u591A\u5E73\u53F0\u652F\u6301\u72B6\u6001</div>
      <div class="meta-grid" style="margin-bottom:16px;">
        <div class="meta-item"><div class="meta-label">\u9690\u85CF\u7BA1\u7406\u8DEF\u5F84 (ADMIN_PATH)</div><div class="meta-value">${antiDetection.adminPathSet ? "\u2705 \u5DF2\u542F\u7528\uFF08\u6839\u8DEF\u5F84\u5BF9\u5916\u4F2A\u88C5\uFF09" : "\u26A0\uFE0F \u672A\u8BBE\u7F6E\uFF08\u5EFA\u8BAE\u914D\u7F6E ADMIN_PATH\uFF09"}</div></div>
        <div class="meta-item"><div class="meta-label">\u4E3B\u52A8\u4F2A\u88C5\u6A21\u5F0F (FAKE_WEBSITE / CAMOUFLAGE)</div><div class="meta-value">${escapeHtml(antiDetection.camouflageMode || "blog")}</div></div>
        <div class="meta-item"><div class="meta-label">\u9690\u8EAB WebSocket \u8DEF\u5F84 (WS_PATH)</div><div class="meta-value">${antiDetection.wsPathSet ? "\u2705 \u5DF2\u542F\u7528\u81EA\u5B9A\u4E49\u8DEF\u5F84\u6821\u9A8C" : "\u9ED8\u8BA4 /?ed=2560"}</div></div>
        <div class="meta-item"><div class="meta-label">\u5DF2\u914D\u7F6E\u72EC\u7ACB\u843D\u5730\u56FD\u5BB6\u6570</div><div class="meta-value">${Number(antiDetection.configuredRegionCount || 0)} / 12 \u4E2A\u70ED\u95E8\u56FD\u5BB6</div></div>
        <div class="meta-item"><div class="meta-label">\u5168\u5C40\u515C\u5E95 PROXYIP / \u4E0A\u6E38\u4EE3\u7406</div><div class="meta-value">${escapeHtml(antiDetection.globalProxyIP || "\u5185\u7F6E\u9ED8\u8BA4")} \xB7 ${escapeHtml(antiDetection.globalUpstream || "\u672A\u914D\u7F6E")}</div></div>
        <div class="meta-item"><div class="meta-label">\u4E25\u683C\u9501\u533A\u9632\u6CC4\u9732 (STRICT_REGION)</div><div class="meta-value">${antiDetection.strictRegion ? "\u2705 \u5DF2\u5F00\u542F\uFF08\u7981\u6B62\u8DE8\u533A\u56DE\u9000\uFF09" : "\u81EA\u52A8\u6545\u969C\u8F6C\u79FB\uFF08\u672A\u901A\u65F6\u56DE\u9000\u515C\u5E95\uFF09"}</div></div>
      </div>
      <div style="font-size:13px;line-height:1.85;color:var(--text);">
        <p><strong>\u{1F680} \u652F\u6301\u4EA7\u751F\u6709\u6548 TCP \u8282\u70B9\u7684\u9002\u914D\u5E73\u53F0\u4E00\u89C8\uFF1A</strong><br>
        \u2022 <strong>Cloudflare Workers / Pages</strong>\uFF1A\u2705 \u5B8C\u6574\u652F\u6301 <strong>VLESS / Shadowsocks TCP \u771F\u8FDE\u63A5</strong>\uFF08\u5DF2\u542F\u7528 <code>ctx.waitUntil</code> \u5F02\u6B65\u4FDD\u6D3B\u30016 \u7EC4\u5185\u7F6E <code>PROXYIP</code> \u5065\u5EB7\u8BB0\u5FC6\u5BB9\u707E\u3001CF IPv4/IPv6 \u4E0E DoH \u6781\u901F\u8BC6\u522B\u3001<code>_routes.json</code> \u5168\u91CF\u63A5\u7BA1\u4E0E 10 \u4E2A\u4F18\u9009 IP\uFF1B\u5927\u9646\u4F7F\u7528 <code>*.pages.dev</code> \u9700\u7ED1\u5B9A\u81EA\u5B9A\u4E49\u57DF\u540D\u907F\u514D SNI \u963B\u65AD\uFF09\u3002<em>WireGuard \u6307\u5B9A\u843D\u5730 IP \u5728 CF \u4EC5\u4E3A\u5B9E\u9A8C\u6027\u9009\u9879\uFF08\u5E73\u53F0\u7981\u6B62\u666E\u901A UDP\uFF09</em>\u3002<br>
        \u2022 <strong>\u72EC\u7ACB VPS / Docker / Docker Compose (+ Caddy / Nginx)</strong>\uFF1A\u2705 \u5B8C\u6574\u652F\u6301 <strong>TCP \u8282\u70B9\u76F4\u8FDE + \u539F\u751F UDP Relay + \u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9</strong>\uFF08\u672A\u914D <code>PREFERRED_IPS</code> \u65F6\u81EA\u52A8\u76F4\u8FDE\u539F\u57DF\u540D/IP\uFF0C\u65E0\u9700\u627E PROXYIP\uFF09\u3002<br>
        \u2022 <strong>cloady.io / ClawCloud / Zeabur / Koyeb / Render / Railway / Fly.io</strong>\uFF1A\u2705 \u652F\u6301 <strong>TCP \u8282\u70B9\u76F4\u8FDE</strong>\uFF08\u975E CF \u8BBF\u95EE\u81EA\u52A8\u8D70 <code>direct</code>\uFF1B\u652F\u6301\u7C98\u8D34 Docker \u955C\u50CF\u540D <code>ghcr.io/&lt;\u7528\u6237\u540D&gt;/&lt;\u4ED3\u5E93\u540D&gt;:latest</code> \u4E00\u952E\u8FD0\u884C\uFF0C\u5BB9\u5668 <code>/data</code> \u5DF2\u5F00\u653E\u975E root \u5199\u5165\u6743\u9650\uFF09\u3002<br>
        \u2022 <strong>\u72EC\u89D2\u9CB8\u5E73\u53F0\u7B49\u5C0F\u578B\u670D\u52A1\u5668</strong>\uFF1A\u2705 \u652F\u6301 <strong>TCP \u8282\u70B9\u76F4\u8FDE</strong>\uFF08Node.js 20/22 \u8FD0\u884C <code>npm start</code>\uFF0C\u81EA\u52A8\u5339\u914D\u5206\u914D\u7AEF\u53E3\u4E0E <code>TLS_MODE</code>\uFF09\u3002<br>
        \u2022 <strong>Vercel Serverless</strong>\uFF1A\u274C <strong>\u4E0D\u652F\u6301\u4EA7\u751F TCP/WS \u4EE3\u7406\u8282\u70B9</strong>\uFF08Serverless \u65E0\u957F\u8FDE\u63A5 WS/UDP\uFF09\uFF0C\u4EC5\u6258\u7BA1\u7BA1\u7406\u9762\u677F\u4E0E <code>/sub/&lt;UUID&gt;</code> \u8BA2\u9605\u4E2D\u5FC3\u3002</p>
        <p style="margin-top:8px;"><strong>\u{1F433} GitHub Actions \u81EA\u52A8\u6784\u5EFA Docker \u955C\u50CF + cloady.io \u4E00\u952E\u7C98\u8D34\u90E8\u7F72\uFF08\u5DF2\u4FEE\u590D\u65E0\u6CD5\u90E8\u7F72\u4E0E\u5DE5\u4F5C\u6D41\u95EE\u9898\uFF09\uFF1A</strong><br>
        1. <strong>\u5DF2\u4FEE\u590D\u5E38\u89C1\u90E8\u7F72\u62A5\u9519\uFF1A</strong><code>docker-compose.yml</code> \u4E0E <code>docker-compose.image.yml</code> \u5DF2\u7EDF\u4E00\u6539\u4E3A\u547D\u540D\u5377 <code>beijihu_data:/data</code>\uFF08\u5E26 <code>driver: local</code>\uFF09\u3001\u79FB\u9664\u786C\u7F16\u7801 <code>container_name</code> \u5E76\u4FEE\u590D <code>image:</code> \u5B57\u9762\u91CF\u89E3\u6790\uFF1B<code>server.mjs</code> \u5DF2\u517C\u5BB9 PaaS \u6CE8\u5165\u7684 <code>HOST</code>/<code>wss</code> \u5934\u4E0E\u53EA\u8BFB\u5377\u56DE\u9000\uFF0C\u5E76\u652F\u6301 <code>SIGTERM</code> \u4F18\u96C5\u9000\u51FA\u3002<br>
        2. <strong>\u5DF2\u4FEE\u590D\u5DE5\u4F5C\u6D41\u6784\u5EFA\u4E0E\u6807\u7B7E\u95EE\u9898\uFF1A</strong><code>.github/workflows/docker-publish.yml</code> \u652F\u6301\u4EFB\u610F\u5206\u652F\u624B\u52A8\u89E6\u53D1\u5747\u751F\u6210 <code>:latest</code>\u3001\u53EF\u9009\u5355\u67B6\u6784\u6781\u901F\u7F16\u8BD1\uFF0C\u5E76\u4FEE\u590D\u672A\u914D Token \u65F6\u7684 Docker Hub \u767B\u5F55\u62A5\u9519\uFF1B<code>Dockerfile</code> \u7CBE\u7B80\u5C42\u5E76\u65B0\u589E\u5B89\u88C5\u91CD\u8BD5\u3002<br>
        3. <strong>\u62C9\u53D6\u955C\u50CF\u662F\u5426\u9700\u8981\u516C\u5F00\uFF1F\u5EFA\u8BAE\u8BBE\u4E3A Public\uFF1A</strong>GitHub Packages \u9ED8\u8BA4\u79C1\u6709\uFF0C\u4E0D\u516C\u5F00\u4F1A\u5BFC\u81F4 <code>cloady.io</code> \u533F\u540D\u62C9\u53D6\u62A5\u9519\uFF1B\u955C\u50CF\u5185<strong>\u4E0D\u542B\u4EFB\u4F55\u5BC6\u7801/UUID</strong>\uFF0C\u6253\u5F00\u4ED3\u5E93\u53F3\u4FA7 <strong>Packages \u2192 Package settings \u2192 Change visibility \u2192 Public</strong> \u5373\u53EF\u514D\u5BC6\u62C9\u53D6\uFF08\u82E5\u575A\u6301\u79C1\u6709\uFF0C\u9700\u914D\u7F6E <code>ghcr.io</code> + <code>read:packages</code> PAT\uFF09\u3002\u82E5\u5DE5\u4F5C\u6D41\u63A8\u9001\u62A5\u6743\u9650\u9519\u8BEF\uFF0C\u8BF7\u5728\u4ED3\u5E93 <strong>Settings \u2192 Actions \u2192 General \u2192 Workflow permissions</strong> \u52FE\u9009 <strong>Read and write permissions</strong>\u3002</p>
        <p style="margin-top:8px;"><strong>\u{1F570}\uFE0F \u5168\u5C40\u65F6\u533A\u3001SSL/TLS \u5339\u914D\u4E0E\u72EC\u89D2\u9CB8\u5E73\u53F0 4 \u6B65\u90E8\u7F72\uFF1A</strong><br>
        \u2022 <strong>\u534F\u8BAE\u65F6\u95F4\u6233\uFF1A</strong>VLESS \u4E0E Shadowsocks AEAD \u4E0D\u4F9D\u8D56\u65F6\u95F4\u6233\u6821\u9A8C\uFF0C\u5168\u7403\u4EFB\u610F\u65F6\u533A\u5747\u53EF\u76F4\u63A5\u771F\u8FDE\u63A5\uFF1B\u5728\u300C\u{1F1E8}\u{1F1F3} \u5927\u9646\u4F18\u9009\u300D\u6216\u300C\u2699\uFE0F \u8BBE\u7F6E\u300D\u4E2D\u5207\u6362\u65F6\u533A\u53EF\u540C\u6B65\u6821\u51C6\u65F6\u95F4\u3002<br>
        \u2022 <strong>\u72EC\u89D2\u9CB8\u5E73\u53F0\u90E8\u7F72\uFF1A</strong>\u2460 \u9009 Node.js 20/22 \u73AF\u5883\u5E76\u4E0A\u4F20/\u62C9\u53D6\u4EE3\u7801\uFF1B\u2461 \u8BBE\u73AF\u5883\u53D8\u91CF <code>UUID</code>\u3001<code>PASSWORD</code>\u3001<code>PREFERRED_IPS=direct</code>\u3001<code>DATA_DIR=./data</code>\u3001<code>DEPLOY_PLATFORM=docker</code>\uFF1B\u2462 \u6784\u5EFA\u547D\u4EE4 <code>npm install --omit=dev</code>\uFF0C\u542F\u52A8\u547D\u4EE4 <code>npm start</code>\uFF1B\u2463 \u6709 HTTPS \u57DF\u540D\u8BBE <code>TLS_MODE=tls</code>\uFF0C\u4EC5\u5E73\u53F0 HTTP \u7AEF\u53E3\u8BBE <code>TLS_MODE=auto</code> \u6216 <code>none</code>\uFF0C\u767B\u5F55\u540E\u8FDB\u300C\u771F\u8FDE\u63A5\u8BCA\u65AD\u300D\u6838\u9A8C\u3002</p>
      </div>
    </div>

    <details class="card collapsible-card">
      <summary class="card-title collapsible-summary">
        <span>\u{1F433} Docker \u5DE5\u4F5C\u6D41 (.github/workflows/docker-publish.yml) \u4E0E\u7EAF\u955C\u50CF Compose \u4E00\u952E\u751F\u6210\u5668</span>
        <span class="chev-hint"><span class="chev-open">\u6536\u8D77 \u25B4</span><span class="chev-close">\u5C55\u5F00\u751F\u6210 \u25BE</span></span>
      </summary>
      <p class="help-note" style="margin-top:0;margin-bottom:10px;">\u5982\u679C\u4ED3\u5E93\u5BFC\u5165\u65F6\u56E0 Token \u7F3A\u5C11 <code>workflow</code> \u6743\u9650\u5BFC\u81F4 Actions \u4E2D\u6CA1\u6709\u5DE5\u4F5C\u6D41\u6587\u4EF6\uFF0C\u53EF\u5728 GitHub \u4ED3\u5E93\u70B9\u51FB <strong>Add file \u2192 Create new file</strong>\uFF0C\u8DEF\u5F84\u586B <code>.github/workflows/docker-publish.yml</code> \u5E76\u4E00\u952E\u590D\u5236\u4E0B\u65B9\u5DE5\u4F5C\u6D41\u4FDD\u5B58\uFF1B\u968F\u540E\u8F93\u5165\u4F60\u7684 GitHub \u7528\u6237\u540D\u4E0E\u4ED3\u5E93\u540D\uFF0C\u5373\u53EF\u590D\u5236\u4E13\u5C5E\u5C0F\u5199\u955C\u50CF\u540D\u4E0E\u7EAF\u955C\u50CF <code>docker-compose.yml</code> \u7C98\u8D34\u5230 <code>cloady.io</code> \u90E8\u7F72\u3002</p>
      <div class="meta-grid" style="margin-bottom:10px;">
        <div class="meta-item">
          <div class="meta-label">GitHub \u7528\u6237\u540D\uFF08\u81EA\u52A8\u8F6C\u5C0F\u5199\uFF09</div>
          <input class="region-input" style="margin:0;" id="dockerGhOwner" type="text" placeholder="\u4F8B\u5982 your-name" oninput="updateDockerTemplates()">
        </div>
        <div class="meta-item">
          <div class="meta-label">GitHub \u4ED3\u5E93\u540D\uFF08\u81EA\u52A8\u8F6C\u5C0F\u5199\uFF09</div>
          <input class="region-input" style="margin:0;" id="dockerGhRepo" type="text" value="beijihu" placeholder="\u4F8B\u5982 beijihu" oninput="updateDockerTemplates()">
        </div>
      </div>
      <div class="sub-bar" style="margin-bottom:10px;">
        <input type="text" id="dockerImageOut" readonly style="flex:1;min-width:200px;padding:8px 10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);font:12px ui-monospace,monospace;">
        <button class="btn-sm btn-primary" type="button" onclick="copyText('dockerImageOut')">\u{1F4CB} \u590D\u5236\u955C\u50CF\u540D\u79F0</button>
      </div>
      <div class="meta-item" style="margin-bottom:10px;">
        <div class="card-title" style="margin-bottom:6px;">
          <span style="font-size:13px;">\u7EAF\u955C\u50CF <code>docker-compose.yml</code>\uFF08\u9002\u914D cloady.io / ClawCloud / Zeabur / 1Panel\uFF09</span>
          <button class="btn-sm" type="button" onclick="copyText('dockerComposeOut')">\u{1F4CB} \u590D\u5236 Compose YAML</button>
        </div>
        <textarea id="dockerComposeOut" rows="10" readonly></textarea>
      </div>
      <div class="meta-item">
        <div class="card-title" style="margin-bottom:6px;">
          <span style="font-size:13px;">GitHub Actions \u5DE5\u4F5C\u6D41 <code>.github/workflows/docker-publish.yml</code></span>
          <button class="btn-sm" type="button" onclick="copyText('dockerWorkflowOut')">\u{1F4CB} \u590D\u5236\u5DE5\u4F5C\u6D41 YAML</button>
        </div>
        <textarea id="dockerWorkflowOut" rows="12" readonly></textarea>
      </div>
    </details>

    <div class="card">
      <div class="card-title">\u26A1 WireGuard vs. VLESS \u6027\u80FD\u3001\u7A7F\u900F\u4E0E\u9002\u7528\u573A\u666F\u5BF9\u6BD4</div>
      <div style="overflow-x:auto;">
        <table style="width:100%;border-collapse:collapse;font-size:12.5px;line-height:1.7;">
          <thead>
            <tr style="border-bottom:1px solid var(--border);text-align:left;color:var(--muted);">
              <th style="padding:8px 10px;">\u5BF9\u6BD4\u7EF4\u5EA6</th>
              <th style="padding:8px 10px;">WireGuard (\u539F\u751F <code>.conf</code>/<code>.zip</code> / WARP)</th>
              <th style="padding:8px 10px;">VLESS / Shadowsocks + WS + TLS 1.3 + ECH</th>
            </tr>
          </thead>
          <tbody>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">\u4F20\u8F93\u4E0E\u6297\u963B\u65AD</td>
              <td style="padding:8px 10px;">\u539F\u751F UDP 2408 \u6781\u6613\u88AB\u9650\u901F\u963B\u65AD\uFF1BCF/\u4E0D\u9002\u914D\u5E73\u53F0\u6307\u5B9A\u843D\u5730\u4EC5\u4E3A\u5B9E\u9A8C\u6027\u9009\u9879\uFF1B<strong>VPS \u4E0A\u914D\u5408 WSS/UDP Relay \u771F\u6B63\u6709\u6548</strong></td>
              <td style="padding:8px 10px;"><strong>\u6781\u5F3A</strong>\uFF1ACloudflare / \u817E\u8BAF\u4E91 / \u963F\u91CC\u4E91 CDN HTTPS \u4F2A\u88C5 + ECH \u9690\u85CF SNI + \u968F\u673A\u4F18\u9009 + \u5168\u7403\u4EFB\u610F\u65F6\u533A\u771F\u8FDE\u63A5</td>
            </tr>
            <tr style="border-bottom:1px solid var(--border);">
              <td style="padding:8px 10px;font-weight:600;">\u591A\u56FD\u7EAF\u51C0\u843D\u5730 IP</td>
              <td style="padding:8px 10px;">VPS \u90E8\u7F72\u65F6\u6709\u6548\uFF1BCF \u4E0B\u9009\u4E2D\u300C\u{1F30D} WARP \u8282\u70B9\u843D\u5730\u56FD\u5BB6/\u5730\u533A\u9009\u62E9\u300D\u5BFC\u51FA\u7684 JSON \u4F1A\u5207\u6362\u81F3 VLESS WSS \u51FA\u53E3</td>
              <td style="padding:8px 10px;"><strong>\u539F\u751F\u652F\u6301 12 \u56FD</strong>\u72EC\u7ACB\u4F4F\u5B85 SOCKS5/HTTP/PROXYIP \u7CBE\u786E\u51FA\u7AD9</td>
            </tr>
            <tr>
              <td style="padding:8px 10px;font-weight:600;">\u9009\u578B\u5EFA\u8BAE</td>
              <td style="padding:8px 10px;">\u6D77\u5916\u4F4E\u5EF6\u8FDF/\u7701\u7535\u7EED\u822A\uFF1BVPS \u4E0A\u53EF\u642D\u914D WSS \u9690\u85CF\u6E90\u7AD9\u5E76\u5207\u533A</td>
              <td style="padding:8px 10px;"><strong>\u4E2D\u56FD\u5927\u9646\u4E3B\u529B\u7A7F\u5899\u3001ChatGPT/TikTok \u89E3\u9501\u3001\u56FA\u5B9A\u56FD\u5BB6 IP \u9996\u9009</strong></td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- TAB 6: SETTINGS -->
  <div id="tab-settings" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">\u2699\uFE0F \u9762\u677F\u8BBE\u7F6E\u4E0E\u65F6\u533A\u6821\u51C6</div>
      <div class="uuid-hint" style="margin:0 0 20px;padding:0;border:0;">
        <div>\u5F53\u524D\u8282\u70B9 UUID\uFF1A<code>${escapeHtml(uuid)}</code>\u3002\u5982\u9700\u66F4\u6362\uFF0C\u8BF7\u751F\u6210\u540E\u5728\u6258\u7BA1\u5E73\u53F0\u66F4\u65B0\u52A0\u5BC6\u53D8\u91CF <code>UUID</code> \u5E76\u91CD\u65B0\u90E8\u7F72\u3002</div>
        <div class="uuid-tools"><input id="newUuid" type="text" readonly aria-label="\u65B0\u751F\u6210\u7684 UUID"><button class="btn-sm" type="button" onclick="generatePanelUuid()">\u751F\u6210 UUID</button><button class="btn-sm" type="button" onclick="copyPanelUuid()">\u590D\u5236 UUID</button></div>
        <div class="help-note">\u6B64\u5904\u751F\u6210\u4E0D\u4F1A\u7ACB\u5373\u8F6E\u6362\u670D\u52A1\u7AEF UUID\uFF0C\u907F\u514D\u5F53\u524D\u8282\u70B9\u548C\u8BA2\u9605\u7A81\u7136\u5931\u6548\u3002</div>
      </div>
      <div style="max-width:480px;margin-bottom:22px;">
        <div class="meta-label">\u5168\u5C40\u65F6\u533A\u5FEB\u901F\u8BBE\u5B9A\uFF08\u8DE8\u8BBE\u5907\u6301\u4E45\u5316\u540C\u6B65\uFF09</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
          <select id="settingsTimezone" class="btn-sm" style="flex:1;min-width:210px;" onchange="syncTimezoneFromSettings(this.value)">
            ${TIMEZONE_OPTIONS.map((tz) => `<option value="${escapeHtml(tz.value)}" ${activeTimezone === tz.value ? "selected" : ""}>${escapeHtml(tz.label)}</option>`).join("")}
          </select>
          <button class="btn-sm btn-primary" type="button" onclick="saveTimezoneQuick()">\u{1F4BE} \u4FDD\u5B58\u65F6\u533A</button>
        </div>
        <div class="help-note">\u5207\u6362\u540E\u5373\u65F6\u66F4\u65B0\u5386\u53F2\u65F6\u95F4\u663E\u793A\u3001\u5BFC\u51FA ZIP \u65F6\u95F4\u6233\u53CA\u5730\u533A\u51FA\u53E3\u771F\u8FDE\u63A5\u65F6\u533A\u4E0A\u4E0B\u6587\u3002</div>
      </div>
      <div style="max-width:400px;">
        <div class="meta-label">\u5728\u7EBF\u4FEE\u6539\u9762\u677F\u5BC6\u7801</div>
        <input type="password" id="newPass" placeholder="\u8F93\u5165\u65B0\u5BC6\u7801" style="width:100%;padding:10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);margin-bottom:10px;">
        <button class="btn-sm btn-primary" type="button" onclick="updatePassword()">\u4FDD\u5B58\u5BC6\u7801</button>
        <div id="passMsg" style="font-size:12px;margin-top:8px;"></div>
      </div>
    </div>
  </div>

  <footer>
    &copy; \u5317\u6781\u72D0 \xB7 \u5317\u6781\u6B22\u8FCE\u4F60 \xB7 VLESS / Shadowsocks / WireGuard + WebSocket + TLS 1.3
  </footer>
</div>

<script>
const TEST_UUID=${JSON.stringify(uuid)};
const SS_KEY_HEX=${JSON.stringify(bytesToHex(evpBytesToKey(ssPassword || uuid, 16)))};
const BUILTIN_PROXYIPS=${JSON.stringify(BUILTIN_PROXYIPS)};
const DEFAULT_PREFERRED_TEXT=${JSON.stringify(defaultPreferredText)};
const RAW_WS_PATH=${JSON.stringify(wsPath || "/?ed=2560")};
const TEST_WS_PATH=RAW_WS_PATH.startsWith('/')?RAW_WS_PATH:('/'+RAW_WS_PATH);
const SUB_PREFIX=${JSON.stringify(subPrefix)};
const WARP_REGIONS=${JSON.stringify(POPULAR_REGIONS)};
const REGION_TIMEZONES=${JSON.stringify(REGION_TIMEZONES)};
const SERVER_CLOCK_OFFSET_MS=${Number(serverEpochMs || Date.now())} - Date.now();
const DEPLOY_PLATFORM=${JSON.stringify(String(platform || "cloudflare"))};
const TCP_SUPPORTED=${Boolean(tcpSupported)};
const UDP_RELAY_SUPPORTED=${Boolean(udpRelaySupported)};
const WARP_AVOID_PRESETS=['CN','HK','MO','TW','RU','US','JP','SG','KR','DE','GB'];
const WARP_HISTORY_STORAGE_KEY='bjh-warp-history-v1';

let activeTimezoneSetting=${JSON.stringify(runtimeSettings.timezone || "")};
let selectedWarpRegion=${JSON.stringify(runtimeSettings.warpRegion || "")};
let avoidWarpRegions=${JSON.stringify(runtimeSettings.warpAvoidRegions || [])};
let lastWarpProfile = null;
let lastWarpBundle = null;
let activeWarpClientFormat = 'singbox';
let activeNodesClientFormat = 'singbox';
let nodesClientPayloads = {
  singbox: { text: '', filename: 'beijihu-singbox-config.json', title: 'sing-box \u5B8C\u6574\u914D\u7F6E (config.json)', help: 'sing-box 1.12\u20131.14+ / SFA\uFF1AProfiles \u2192 New \u2192 Local \u2192 Import File \u5BFC\u5165\u5373\u53EF\u3002' },
  karing: { text: '', filename: 'beijihu-karing-config.json', title: 'Karing \u4E13\u5C5E\u914D\u7F6E (JSON)', help: 'Karing\uFF1A\u8BBE\u7F6E \u2192 \u914D\u7F6E\u7BA1\u7406 \u2192 \u4ECE\u6587\u4EF6\u5BFC\u5165\u8BE5 JSON\uFF08\u542B TUN + Mixed 2080 \u5165\u7AD9\uFF09\u3002' },
  nekobox: { text: '', filename: 'beijihu-nekobox-config.json', title: 'NekoBox (\u5B89\u5353 NB4A) \u4E13\u5C5E\u914D\u7F6E (JSON)', help: 'NekoBox\uFF1A\u53F3\u4E0A\u89D2\u300C+\u300D\u2192 \u624B\u52A8\u8F93\u5165\u6216\u4ECE\u6587\u4EF6\u5BFC\u5165\u81EA\u5B9A\u4E49 sing-box \u914D\u7F6E\uFF08\u5DF2\u9002\u914D\u65E7\u7248 address DNS \u4E0E dns-out\uFF09\u3002' },
  v2rayng: { text: '', filename: 'beijihu-v2rayng-config.json', title: 'v2rayNG (Xray-core) \u4E13\u5C5E\u914D\u7F6E (JSON)', help: 'v2rayNG\uFF1A\u53F3\u4E0A\u89D2\u300C+\u300D\u2192 \u5BFC\u5165\u672C\u5730\u81EA\u5B9A\u4E49\u914D\u7F6E\uFF08\u7EAF Xray JSON \u683C\u5F0F\uFF0C\u542B 10808/10809 \u5165\u7AD9\u4E0E VLESS \u8282\u70B9\uFF09\u3002' }
};
let lastWarpFiles = {
  conf: 'bjh-warp.conf',
  zip: 'bjh-warp.zip',
  singbox: 'beijihu-warp-singbox.json',
  karing: 'beijihu-warp-karing.json',
  nekobox: 'beijihu-warp-nekobox.json',
  v2rayng: 'beijihu-warp-v2rayng.json'
};
let warpHistoryItems = [];
let allNodes = [];
let allSsNodes = [];
let allRegions = [];
let currentRegionFilter = 'ALL';
let currentProtoFilter = 'ALL';
let currentCdnFilter = 'ALL';

function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
function showToast(msg){let el=document.getElementById('bjh-toast');if(!el){el=document.createElement('div');el.id='bjh-toast';el.style.cssText='position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#1e293b;color:#f8fafc;border:1px solid rgba(148,163,184,0.3);padding:10px 16px;border-radius:10px;font-size:13px;z-index:9999;box-shadow:0 10px 25px rgba(0,0,0,0.4);transition:opacity .2s';document.body.appendChild(el);}el.textContent=msg;el.style.opacity='1';clearTimeout(el._t);el._t=setTimeout(()=>{el.style.opacity='0';},2600);}
function generatePanelUuid(){document.getElementById('newUuid').value=crypto.randomUUID();}
async function copyPanelUuid(){const input=document.getElementById('newUuid');try{await navigator.clipboard.writeText(input.value);showToast('UUID \u5DF2\u590D\u5236');}catch{input.select();document.execCommand('copy');showToast('UUID \u5DF2\u590D\u5236');}}
generatePanelUuid();

function showExpiryRefreshAlert(detailText){
  const banner = document.getElementById('subRefreshNotice');
  if(banner){
    banner.innerHTML = '\u26A0\uFE0F <strong>\u5386\u53F2\u8282\u70B9\u5DF2\u8FC7\u6709\u6548\u671F\uFF0C\u8BF7\u5728\u5BF9\u5E94\u8F6F\u4EF6\uFF08v2rayNG / Karing / NekoBox / sing-box / Clash\uFF09\u5237\u65B0\u8BA2\u9605\u3002</strong>' + (detailText ? ('<div style="margin-top:4px;font-weight:500;">' + escapeMarkup(detailText) + '</div>') : '');
    banner.classList.add('show');
  }
  showToast('\u5386\u53F2\u8282\u70B9\u5DF2\u8FC7\u6709\u6548\u671F\uFF0C\u8BF7\u5728\u5BF9\u5E94\u8F6F\u4EF6\u5237\u65B0\u8BA2\u9605');
}

function switchTab(name,button){
  document.querySelectorAll('.tab-btn').forEach(b => {
    if(b.closest('.nav-tabs')) b.classList.remove('active');
  });
  document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');
  if(button) button.classList.add('active');
  const target = document.getElementById('tab-' + name);
  if(target) target.style.display = 'block';
}

function updateSubUrl(){
  const count = document.getElementById('nodeCountSelect')?.value || '12';
  const subType = document.getElementById('subTypeSelect')?.value || 'all';
  const subCdn = document.getElementById('subCdnSelect')?.value || '';
  const regionParam = currentRegionFilter !== 'ALL' ? '&region=' + encodeURIComponent(currentRegionFilter) : '';
  const cdnParam = subCdn ? '&cdn=' + encodeURIComponent(subCdn) : '';
  const el = document.getElementById('subUrl');
  if(el) el.value = SUB_PREFIX + '/sub/' + TEST_UUID + '?type=' + encodeURIComponent(subType) + '&count=' + count + regionParam + cdnParam;
  const ssUrlEl = document.getElementById('ssSubUrl');
  if(ssUrlEl){
    ssUrlEl.value = SUB_PREFIX + '/sub/' + TEST_UUID + '?type=ss&count=' + count + regionParam + cdnParam;
  }
}

function onSubCdnChange(){ updateSubUrl(); loadNodes(); }
function onSubConfigChange(){ updateSubUrl(); loadNodes(); }

function filterProto(proto,button){
  currentProtoFilter = proto;
  document.querySelectorAll('#protoFilterBar .pill').forEach(p => p.classList.remove('active'));
  if(button) button.classList.add('active');
  renderNodes();
}

function filterCdn(cdn,button){
  currentCdnFilter = cdn;
  document.querySelectorAll('#cdnFilterBar .pill').forEach(p => p.classList.remove('active'));
  if(button) button.classList.add('active');
  renderNodes();
  renderSsNodes();
}

function filterRegion(code,button){
  currentRegionFilter = code;
  document.querySelectorAll('#regionFilterBar .pill').forEach(p => p.classList.remove('active'));
  if(button) button.classList.add('active');
  updateSubUrl();
  renderNodes();
  renderSsNodes();
}

function applyStorageHealth(health){
  if(!health || typeof health !== 'object') return;
  const setIndicator = (dotId, textId, item) => {
    const dot = document.getElementById(dotId);
    const txt = document.getElementById(textId);
    if(!item) return;
    if(dot){
      dot.className = 'status-dot ' + (item.state === 'connected' ? 'dot-ok' : item.state === 'error' ? 'dot-err' : 'dot-idle');
    }
    if(txt){
      txt.textContent = item.label || '\u672A\u77E5\u72B6\u6001';
      txt.style.color = item.state === 'connected' ? 'var(--green)' : item.state === 'error' ? 'var(--red)' : 'var(--muted)';
    }
  };
  setIndicator('kvStatusDot', 'kvStatusText', health.kv);
  setIndicator('dbStatusDot', 'dbStatusText', health.db);
}

async function refreshStorageHealth(){
  try{
    const res = await fetch('${base}/api/storage-health');
    const data = await res.json();
    if(data && data.ok){
      applyStorageHealth(data);
      showToast('KV / \u6570\u636E\u5E93\u72B6\u6001\u5DF2\u5237\u65B0');
    }
  }catch(e){
    showToast('\u5B58\u50A8\u72B6\u6001\u63A2\u6D4B\u5931\u8D25: ' + e.message);
  }
}

function renderActiveNodesClientViewer(){
  const info = nodesClientPayloads[activeNodesClientFormat] || nodesClientPayloads.singbox;
  const title = document.getElementById('nodesClientTitle');
  const badge = document.getElementById('nodesClientFileNameBadge');
  const ta = document.getElementById('nodesClientViewer');
  const help = document.getElementById('nodesClientHelp');
  if(title) title.textContent = '\u5F53\u524D\u663E\u793A\uFF1A' + info.title;
  if(badge) badge.textContent = info.filename;
  if(ta) ta.value = info.text || '\u70B9\u51FB\u300C\u91CD\u65B0\u751F\u6210\u300D\u540E\u5728\u6B64\u67E5\u770B\u8BE5\u5BA2\u6237\u7AEF\u4E13\u5C5E JSON\u2026';
  if(help) help.textContent = info.help;
}

function selectNodesClientFormat(fmt, button){
  activeNodesClientFormat = fmt;
  document.querySelectorAll('#nodesClientSelectorBar .tab-btn').forEach(b => b.classList.remove('active'));
  if(button) button.classList.add('active');
  renderActiveNodesClientViewer();
}

function downloadActiveNodesClientJson(){
  const info = nodesClientPayloads[activeNodesClientFormat] || nodesClientPayloads.singbox;
  if(!info.text || !info.text.trim().startsWith('{')){
    showToast('\u5F53\u524D\u5BA2\u6237\u7AEF\u914D\u7F6E\u5C1A\u672A\u52A0\u8F7D\u5B8C\u6210');
    return;
  }
  downloadBlob(new Blob([info.text], { type: 'application/json;charset=utf-8' }), info.filename);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + info.filename);
}

async function toggleEchQuick(enabled){
  const cfgBox = document.getElementById('cfgEnableEch');
  if(cfgBox) cfgBox.checked = Boolean(enabled);
  const quickBox = document.getElementById('quickEchToggle');
  if(quickBox) quickBox.checked = Boolean(enabled);
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ enableEch: Boolean(enabled) }),
    });
    const d = await res.json();
    if(d.ok){
      showExpiryRefreshAlert('ECH \u72B6\u6001\u5DF2\u5207\u6362\u4E3A\uFF1A' + (enabled ? '\u5DF2\u5F00\u542F' : '\u5DF2\u5173\u95ED') + '\uFF08\u5B58\u50A8\u4E8E ' + d.backend + '\uFF09\u3002');
      await loadNodes();
      if(lastWarpProfile) await rebuildWarpProfile();
    }
  }catch(e){
    showToast('\u5207\u6362 ECH \u5931\u8D25: ' + e.message);
  }
}

async function toggleRandomPreferredQuick(enabled, forceToast){
  const cfgBox = document.getElementById('cfgRandomPreferred');
  if(cfgBox) cfgBox.checked = Boolean(enabled);
  const quickBox = document.getElementById('quickRandomToggle');
  if(quickBox) quickBox.checked = Boolean(enabled);
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ randomPreferred: Boolean(enabled) }),
    });
    const d = await res.json();
    if(d.ok){
      showExpiryRefreshAlert('\u300C\u968F\u673A\u4F18\u9009\u300D\u5DF2\u5207\u6362\u4E3A\uFF1A' + (enabled ? '\u5F00\u542F\uFF08\u8BA2\u9605\u6309\u5BA2\u6237\u7AEF\u8FD0\u8425\u5546\u7F51\u7EDC\u968F\u673A\u4E0B\u53D1\u5B98\u65B9\u4F18\u9009 IP\uFF09' : '\u5173\u95ED\uFF08\u4F7F\u7528\u56FA\u5B9A 10 \u4E2A\u4F18\u9009 IP / \u81EA\u5B9A\u4E49\u5217\u8868\uFF09') + '\u3002');
      await loadNodes();
    }
  }catch(e){
    if(forceToast) showToast('\u5207\u6362\u968F\u673A\u4F18\u9009\u5931\u8D25: ' + e.message);
  }
}

async function loadNodes(){
  const container = document.getElementById('nodeList');
  container.innerHTML = '\u6B63\u5728\u751F\u6210\u591A\u533A\u57DF VLESS / Shadowsocks \u8282\u70B9\u5217\u8868\u2026';
  const count = document.getElementById('nodeCountSelect')?.value || '12';
  const subCdn = document.getElementById('subCdnSelect')?.value || '';
  const qs = new URLSearchParams({ count, ...(subCdn ? { cdn: subCdn } : {}) });
  updateSubUrl();
  try{
    const res = await fetch('${base}/api/nodes?' + qs.toString());
    const data = await res.json();
    allNodes = [...(data.items || []), ...(data.shadowsocks || [])];
    allSsNodes = data.shadowsocks || [];
    allRegions = data.regions || [];
    if(data.storageHealth) applyStorageHealth(data.storageHealth);
    const netBadge = document.getElementById('detectedNetBadge');
    if(netBadge && data.detectedNetwork){
      netBadge.textContent = '\u5F53\u524D\u63A2\u6D4B\u7F51\u7EDC: ' + (data.detectedNetwork.label || '\u5168\u7403\u968F\u673A\u4F18\u9009');
    }
    const badge = document.getElementById('nodeCountBadge');
    if(badge) badge.textContent = String(allNodes.length);
    const ssBadge = document.getElementById('ssCountBadge');
    if(ssBadge) ssBadge.textContent = String(allSsNodes.length);

    if(data.singbox) document.getElementById('singboxJson').value = data.singbox;
    if(data.clash) document.getElementById('clashYaml').value = data.clash;
    nodesClientPayloads.singbox.text = data.singboxClientConfig || '';
    nodesClientPayloads.karing.text = data.karingClientConfig || '';
    nodesClientPayloads.nekobox.text = data.nekoboxClientConfig || '';
    nodesClientPayloads.v2rayng.text = data.v2rayngClientConfig || '';
    renderActiveNodesClientViewer();

    if(data.ssSingbox) document.getElementById('ssSingboxJson').value = data.ssSingbox;
    if(data.ssClash) document.getElementById('ssClashYaml').value = data.ssClash;
    renderRegionFilters();
    renderRegionGrid();
    renderBuiltinProxyIPs();
    renderWarpRegionQuickPills();
    renderWarpAvoidPills();
    renderNodes();
    renderSsNodes();
  }catch(e){
    container.innerHTML = '<div style="color:var(--red);">\u8282\u70B9\u62C9\u53D6\u5931\u8D25: ' + e.message + '</div>';
  }
}

function escapeMarkup(value){return String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');}

function renderRegionFilters(){
  const bar = document.getElementById('regionFilterBar');
  if(!bar || !allRegions.length) return;
  const pills = ['<span style="font-size:12px;color:var(--muted);">\u6309\u56FD\u5BB6/\u5730\u533A\u7B5B\u9009\uFF1A</span>',
    \`<span class="pill \${currentRegionFilter==='ALL'?'active':''}" onclick="filterRegion('ALL',this)">\u5168\u90E8 (\${allNodes.length})</span>\`];
  for(const r of allRegions){
    const active = currentRegionFilter === r.code ? 'active' : '';
    pills.push(\`<span class="pill \${active}" onclick="filterRegion('\${r.code}',this)">\${r.flag} \${escapeMarkup(r.name)}</span>\`);
  }
  bar.innerHTML = pills.join('');
}

function renderRegionGrid(){
  const grid = document.getElementById('regionGrid');
  if(!grid) return;
  if(!allRegions.length){
    grid.innerHTML = '<div style="color:var(--muted);">\u6682\u65E0\u5730\u533A\u6570\u636E</div>';
    return;
  }
  grid.innerHTML = allRegions.map(r => \`
    <div class="region-card">
      <div class="region-head">
        <span>\${r.flag} \${escapeMarkup(r.name)} (\${r.code})</span>
        <span class="tag-badge \${r.configured?'tag-best':'tag-proto'}">\${r.configured?('\u5DF2\u7ED1\u5B9A '+escapeMarkup(r.exitType.toUpperCase())):'\u9ED8\u8BA4\u51FA\u53E3'}</span>
      </div>
      <input class="region-input" id="exit-\${r.code}" type="text" placeholder="socks5://user:pass@ip:port \u6216 proxyip:port" value="\${escapeMarkup(r.maskedExit && !r.maskedExit.includes('***') ? r.maskedExit : '')}" data-configured="\${r.configured?'1':'0'}">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
        <div class="region-status" id="ipstat-\${r.code}">\${r.configured ? ('\u5F53\u524D: ' + escapeMarkup(r.maskedExit)) : '\u672A\u8BBE\u7F6E\u72EC\u7ACB\u843D\u5730 IP'}</div>
        <div style="display:flex;gap:6px;">
          \${r.configured ? \`<button class="btn-sm" type="button" onclick="clearRegionExit('\${r.code}')">\u6E05\u7A7A</button>\` : ''}
          <button class="btn-sm" type="button" onclick="checkRegionIp('\${r.code}')">\u68C0\u6D4B\u51FA\u53E3 IP</button>
        </div>
      </div>
    </div>
  \`).join('');
}

function clearRegionExit(code){
  const input = document.getElementById('exit-' + code);
  if(input){
    input.value = '';
    input.dataset.touched = '1';
  }
  const stat = document.getElementById('ipstat-' + code);
  if(stat){
    stat.style.color = 'var(--yellow)';
    stat.textContent = '\u5F85\u4FDD\u5B58\uFF1A\u5C06\u6E05\u9664\u8BE5\u56FD\u5BB6\u72EC\u7ACB\u843D\u5730\u914D\u7F6E';
  }
}

async function saveRegions(){
  const exits = {};
  for(const r of allRegions){
    const input = document.getElementById('exit-' + r.code);
    if(!input) continue;
    const val = input.value.trim();
    if(val || input.dataset.configured === '0' || input.dataset.touched === '1'){
      if(val || input.dataset.touched === '1') exits[r.code] = val;
    }
  }
  const msg = document.getElementById('regionSaveMsg');
  try{
    const res = await fetch('${base}/api/regions', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ exits }),
    });
    const d = await res.json();
    if(d.ok){
      msg.style.color = 'var(--green)';
      msg.textContent = '\u5DF2\u4FDD\u5B58\u5730\u533A\u843D\u5730\u914D\u7F6E (\u5B58\u50A8\u4E8E ' + d.backend + ')\uFF0C\u8282\u70B9\u4E0E\u8BA2\u9605\u5DF2\u66F4\u65B0\u3002';
      showToast('\u843D\u5730\u914D\u7F6E\u5DF2\u4FDD\u5B58');
      await loadNodes();
      if(lastWarpProfile) await rebuildWarpProfile();
    }else{
      msg.style.color = 'var(--red)';
      msg.textContent = d.error || '\u4FDD\u5B58\u5931\u8D25';
    }
  }catch(e){
    msg.style.color = 'var(--red)';
    msg.textContent = '\u4FDD\u5B58\u5931\u8D25: ' + e.message;
  }
}

document.addEventListener('input', (ev) => {
  if(ev.target && ev.target.id && ev.target.id.startsWith('exit-')){
    ev.target.dataset.touched = '1';
  }
});

async function checkRegionIp(code){
  const el = document.getElementById('ipstat-' + code);
  if(el){el.style.color='var(--muted)';el.textContent='\u6B63\u5728\u901A\u8FC7\u8BE5\u5730\u533A\u94FE\u8DEF\u68C0\u6D4B\u771F\u5B9E\u51FA\u53E3 IP\u2026';}
  try{
    const res = await fetch('${base}/api/ip-check?region=' + encodeURIComponent(code));
    const d = await res.json();
    if(d.ok){
      const risk = d.hosting || d.proxy ? '\u673A\u623F/\u4EE3\u7406IP' : '\u7EAF\u51C0\u4F4F\u5B85/ISP';
      const match = d.countryCode === code ? '\u2705 \u5730\u533A\u4E00\u81F4' : ('\u26A0\uFE0F \u5B9E\u9645\u5730\u533A ' + d.countryCode);
      el.style.color = d.countryCode === code && !d.hosting ? 'var(--green)' : 'var(--yellow)';
      el.textContent = d.ip + ' \xB7 ' + d.countryCode + ' (' + (d.isp || d.asn || '') + ') \xB7 ' + risk + ' \xB7 ' + match + ' \xB7 ' + d.latencyMs + 'ms';
    }else{
      el.style.color = 'var(--red)';
      el.textContent = '\u68C0\u6D4B\u5931\u8D25: ' + (d.error || '\u672A\u77E5\u9519\u8BEF');
    }
  }catch(e){
    if(el){el.style.color='var(--red)';el.textContent='\u68C0\u6D4B\u5F02\u5E38: ' + e.message;}
  }
}

function checkCoreRegions(){
  ['US','JP','SG','HK','GB','EG'].forEach(c => checkRegionIp(c));
}

function getFilteredNodes(){
  let filtered = allNodes;
  if(currentProtoFilter !== 'ALL'){
    filtered = filtered.filter(n => n.type === currentProtoFilter);
  }
  if(currentCdnFilter !== 'ALL'){
    filtered = filtered.filter(n => (n.cdn || 'cloudflare') === currentCdnFilter);
  }
  if(currentRegionFilter !== 'ALL'){
    filtered = filtered.filter(n => n.region === currentRegionFilter);
  }
  return filtered;
}

function renderNodes(){
  const container = document.getElementById('nodeList');
  const filtered = getFilteredNodes();

  if(filtered.length === 0){
    container.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;">\u6682\u65E0\u5339\u914D\u8282\u70B9</div>';
    return;
  }

  container.innerHTML = filtered.map((n, i) => \`
    <div class="node-card" data-idx="\${i}" data-proto="\${escapeMarkup(n.type || 'vless')}" data-wspath="\${escapeMarkup(n.wsPath || TEST_WS_PATH)}">
      <div class="node-info">
        <div class="node-name">
          <span class="status-dot dot-idle" id="dot-\${i}"></span>
          <span class="tag-badge tag-proto">\${escapeMarkup((n.type || 'vless').toUpperCase())}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup(n.cdnLabel || 'Cloudflare')}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup((n.regionFlag || '') + ' ' + (n.region || ''))}</span>
          \${n.enableEch ? '<span class="tag-badge tag-best">ECH</span>' : ''}
          \${n.landingConfigured ? '<span class="tag-badge tag-best">\u{1F30D} ' + escapeMarkup((n.landingType || 'PROXY').toUpperCase()) + ' \u843D\u5730</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">\u5165\u53E3: \${escapeMarkup(n.address)}:\${n.port} \xB7 SNI: \${escapeMarkup(n.sniHost || '')} \xB7 TLS: \${n.tls === false ? '\u65E0(80)' : 'TLS 1.3'} \xB7 \u8DEF\u5F84: \${escapeMarkup(n.wsPath || TEST_WS_PATH)} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" type="button" onclick="testTunnel(\${i})">\u672C\u673A\u6D4B\u8BD5</button>
        <button class="btn-sm btn-primary" type="button" onclick="copyLink('\${encodeURIComponent(n.link)}')">\u590D\u5236\u8282\u70B9</button>
      </div>
    </div>
  \`).join('');
}

function hexToBytes(hex){const out=new Uint8Array(hex.length/2);for(let i=0;i<out.length;i++)out[i]=parseInt(hex.slice(i*2,i*2+2),16);return out;}
function incNonceLE(n){for(let i=0;i<n.length;i++){n[i]=(n[i]+1)&0xff;if(n[i]!==0)break;}}
async function ssDeriveKey(salt,usage){const ikm=await crypto.subtle.importKey('raw',hexToBytes(SS_KEY_HEX),'HKDF',false,['deriveKey']);return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-1',salt,info:new TextEncoder().encode('ss-subkey')},ikm,{name:'AES-GCM',length:128},false,[usage]);}

async function runWsProbe({ nodePath, proto, onResult }){
  if(!TCP_SUPPORTED){
    onResult(false,'\u26A0\uFE0F \u5F53\u524D\u5E73\u53F0 (' + DEPLOY_PLATFORM + ') \u4E0D\u652F\u6301\u5165\u7AD9 WebSocket \u96A7\u9053\uFF0C\u8BF7\u90E8\u7F72\u5230 Workers / Docker / VPS \u8FDB\u884C\u771F\u8FDE\u63A5\u6D4B\u901F');
    return;
  }
  const wsUrl=new URL(nodePath.startsWith('/')?nodePath:('/'+nodePath),location.href);
  wsUrl.protocol=location.protocol==='https:'?'wss:':'ws:';
  const startedAt=performance.now();
  const ws=new WebSocket(wsUrl);ws.binaryType='arraybuffer';
  let settled=false;let rx=new Uint8Array(0);
  let ssRxKey=null;let ssRxNonce=new Uint8Array(12);let ssRxStage=0;let ssRxTargetLen=0;let ssPlain='';
  const finish=(ok,msg)=>{if(settled)return;settled=true;clearTimeout(timer);try{ws.close();}catch{}onResult(ok,msg);};
  const timer=setTimeout(()=>finish(false,'\u771F\u8FDE\u63A5\u8D85\u65F6/\u5F53\u524D\u7F51\u7EDC\u4E0D\u53EF\u8FBE'),10000);
  ws.onopen=async()=>{
    const enc=new TextEncoder();
    const target=enc.encode('www.gstatic.com');
    const req=enc.encode('GET /generate_204 HTTP/1.1\\r\\nHost: www.gstatic.com\\r\\nConnection: close\\r\\n\\r\\n');
    if(proto==='ss'){
      try{
        const salt=crypto.getRandomValues(new Uint8Array(16));
        const txKey=await ssDeriveKey(salt,'encrypt');
        const txNonce=new Uint8Array(12);
        const plain=new Uint8Array(1+1+target.length+2+req.length);let i=0;
        plain[i++]=3;plain[i++]=target.length;plain.set(target,i);i+=target.length;plain[i++]=0;plain[i++]=80;plain.set(req,i);
        const lenBuf=new Uint8Array([(plain.length>>8)&0xff,plain.length&0xff]);
        const encLen=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:txNonce},txKey,lenBuf));incNonceLE(txNonce);
        const encPay=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:txNonce},txKey,plain));
        const out=new Uint8Array(16+encLen.length+encPay.length);
        out.set(salt,0);out.set(encLen,16);out.set(encPay,16+encLen.length);
        ws.send(out);
      }catch(err){finish(false,'SS \u52A0\u5BC6\u5931\u8D25: '+err.message);}
    }else{
      const id=TEST_UUID.replaceAll('-','').match(/../g).map(x=>parseInt(x,16));
      const packet=new Uint8Array(1+16+1+1+2+1+1+target.length+req.length);let i=0;
      packet[i++]=0;packet.set(id,i);i+=16;packet[i++]=0;packet[i++]=1;packet[i++]=0;packet[i++]=80;packet[i++]=2;packet[i++]=target.length;packet.set(target,i);i+=target.length;packet.set(req,i);
      ws.send(packet);
    }
  };
  ws.onmessage=async(event)=>{
    const chunk=new Uint8Array(event.data);
    const merged=new Uint8Array(rx.length+chunk.length);merged.set(rx,0);merged.set(chunk,rx.length);rx=merged;
    if(proto==='ss'){
      try{
        while(true){
          if(ssRxStage===0){
            if(rx.length<16)return;
            ssRxKey=await ssDeriveKey(rx.subarray(0,16),'decrypt');
            rx=rx.subarray(16);ssRxStage=1;
          }else if(ssRxStage===1){
            if(rx.length<18)return;
            const lb=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:ssRxNonce},ssRxKey,rx.subarray(0,18)));
            incNonceLE(ssRxNonce);
            ssRxTargetLen=((lb[0]<<8)|lb[1])&0x3fff;
            rx=rx.subarray(18);ssRxStage=2;
          }else{
            if(rx.length<ssRxTargetLen+16)return;
            const pb=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:ssRxNonce},ssRxKey,rx.subarray(0,ssRxTargetLen+16)));
            incNonceLE(ssRxNonce);
            rx=rx.subarray(ssRxTargetLen+16);ssRxStage=1;
            ssPlain+=new TextDecoder().decode(pb);
            if(/^HTTP\\/1\\.[01]\\s+(200|204|30[12])\\b/.test(ssPlain)){
              finish(true,'SS \u771F\u8FDE\u63A5 204 \u6B63\u5E38 ('+Math.round(performance.now()-startedAt)+'ms)');
              return;
            }
          }
        }
      }catch{finish(false,'SS \u54CD\u5E94\u89E3\u5BC6\u5931\u8D25');}
      return;
    }
    if(rx.length<14)return;
    const text=new TextDecoder().decode(rx.slice(2));
    const statusMatch=text.match(/^HTTP\\/1\\.[01]\\s+(\\d{3})/);
    if(statusMatch){
      const code=Number(statusMatch[1]);
      if(code===200||code===204||code===301||code===302){
        const ms=Math.round(performance.now()-startedAt);
        finish(true,'VLESS \u771F\u8FDE\u63A5 '+code+' \u6B63\u5E38 ('+ms+'ms)');
      }else{
        finish(false,'VLESS \u8FDC\u7AEF\u8FD4\u56DE HTTP '+code+'\uFF08\u8BF7\u66F4\u6362 PROXYIP\uFF09');
      }
    }else if(rx.length>256){
      finish(false,'\u96A7\u9053\u672A\u8FD4\u56DE\u6709\u6548 HTTP \u54CD\u5E94');
    }
  };
  ws.onclose=()=>{if(!settled)finish(false,'\u96A7\u9053\u8FDE\u63A5\u5DF2\u5173\u95ED\uFF08\u5EFA\u8BAE\u914D\u7F6E PROXYIP \u6216\u5F00\u542F NAT64\uFF09');};
  ws.onerror=()=>finish(false,'WebSocket \u5EFA\u8FDE\u5931\u8D25');
}

async function testTunnel(idx){
  const card = document.querySelector('.node-card[data-idx="' + idx + '"]');
  const nodePath = (card && card.dataset.wspath) ? card.dataset.wspath : TEST_WS_PATH;
  const proto = (card && card.dataset.proto) ? card.dataset.proto : 'vless';
  const dot=document.getElementById('dot-'+idx),lat=document.getElementById('lat-'+idx);
  if(lat){lat.innerText='\u6B63\u5728\u53D1\u8D77 ' + proto.toUpperCase() + ' HTTP 204 \u771F\u8FDE\u63A5\u5B9E\u6D4B\u2026';lat.style.color='var(--muted)';}
  runWsProbe({
    nodePath,
    proto,
    onResult:(ok,msg)=>{
      if(dot)dot.className='status-dot '+(ok?'dot-ok':'dot-err');
      if(lat){lat.innerText=msg;lat.style.color=ok?'var(--green)':'var(--red)';}
    }
  });
}
function testAllLatency(){document.querySelectorAll('#nodeList .node-card').forEach((el)=>{const idx=el.dataset.idx;if(idx!==undefined)testTunnel(Number(idx));});}

function resolveActiveTimezone(){
  if(activeTimezoneSetting) return activeTimezoneSetting;
  const code = (selectedWarpRegion || (currentRegionFilter !== 'ALL' ? currentRegionFilter : '') || '').toUpperCase();
  return REGION_TIMEZONES[code] || Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
}

function formatDateInActiveTz(isoOrDate){
  const tz = resolveActiveTimezone();
  const d = isoOrDate ? new Date(isoOrDate) : new Date();
  if(Number.isNaN(d.getTime())) return '\u672A\u77E5\u65F6\u95F4';
  try{
    return new Intl.DateTimeFormat('zh-CN', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(d) + ' (' + tz + ')';
  }catch{
    return d.toLocaleString('zh-CN', { hour12: false });
  }
}

function updateTimezonePreview(){
  const tz = resolveActiveTimezone();
  const prev = document.getElementById('timezonePreview');
  const skewSec = Math.round(Math.abs(SERVER_CLOCK_OFFSET_MS) / 1000);
  if(prev){
    prev.textContent = '\u751F\u6548\u65F6\u533A ' + tz + ' \xB7 \u5F53\u524D\u65F6\u95F4: ' + formatDateInActiveTz(Date.now() + SERVER_CLOCK_OFFSET_MS) + '\uFF08\u7AEF\u4E91\u65F6\u5DEE\u7EA6 ' + skewSec + 's\uFF09';
  }
}

function syncTimezoneSelectors(val){
  activeTimezoneSetting = val || '';
  const a = document.getElementById('cfgTimezone');
  const b = document.getElementById('settingsTimezone');
  if(a && a.value !== activeTimezoneSetting) a.value = activeTimezoneSetting;
  if(b && b.value !== activeTimezoneSetting) b.value = activeTimezoneSetting;
  updateTimezonePreview();
  renderWarpHistory();
}

function onTimezoneChanged(val){ syncTimezoneSelectors(val); }
function syncTimezoneFromSettings(val){ syncTimezoneSelectors(val); }

function autoMatchRegionTimezone(){
  const regionCode = (selectedWarpRegion || (currentRegionFilter !== 'ALL' ? currentRegionFilter : '') || '').toUpperCase();
  const matched = REGION_TIMEZONES[regionCode] || '';
  syncTimezoneSelectors(matched);
  showToast(matched ? ('\u5DF2\u5339\u914D\u5730\u533A ' + regionCode + ' \u65F6\u533A\uFF1A' + matched + '\uFF08\u70B9\u51FB\u4FDD\u5B58\u751F\u6548\uFF09') : '\u5DF2\u5207\u6362\u4E3A\u6309\u8282\u70B9\u5730\u533A/\u6D4F\u89C8\u5668\u81EA\u52A8\u5339\u914D');
}

async function saveTimezoneQuick(){
  const tz = document.getElementById('settingsTimezone')?.value ?? activeTimezoneSetting;
  syncTimezoneSelectors(tz);
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ timezone: tz }),
    });
    const d = await res.json();
    if(d.ok){
      showToast('\u5DF2\u4FDD\u5B58\u5168\u5C40\u65F6\u533A\uFF1A' + (tz || '\u81EA\u52A8\u5339\u914D') + '\uFF08\u5B58\u50A8\u4E8E ' + d.backend + '\uFF09');
    }else{
      showToast(d.error || '\u4FDD\u5B58\u65F6\u533A\u5931\u8D25');
    }
  }catch(e){
    showToast('\u4FDD\u5B58\u65F6\u533A\u5F02\u5E38: ' + e.message);
  }
}

async function runTrueConnDiag(){
  const gEl = document.getElementById('diagGstatic');
  const cEl = document.getElementById('diagCfCdn');
  const clkEl = document.getElementById('diagClockStatus');
  const tlsEl = document.getElementById('diagTlsStatus');
  const rtEl = document.getElementById('diagRouteStatus');
  if(gEl){ gEl.style.color='var(--muted)'; gEl.textContent='\u5B9E\u6D4B\u4E2D\u2026'; }
  if(cEl){ cEl.style.color='var(--muted)'; cEl.textContent='\u5B9E\u6D4B\u4E2D\u2026'; }
  try{
    const res = await fetch('${base}/api/diag?region=' + encodeURIComponent(selectedWarpRegion || ''));
    const d = await res.json();
    const g = d.directGstatic || {};
    const c = d.cfCdnCheck || {};
    if(gEl){
      gEl.style.color = g.ok ? 'var(--green)' : 'var(--red)';
      gEl.textContent = g.ok ? ('\u2705 HTTP ' + g.statusCode + ' via ' + g.via + ' (' + g.latencyMs + 'ms)') : ('\u274C ' + (g.error || '\u5931\u8D25'));
    }
    if(cEl){
      cEl.style.color = c.ok ? 'var(--green)' : 'var(--yellow)';
      cEl.textContent = c.ok
        ? ('\u2705 \u5DF2\u7A7F\u900F CF CDN (HTTP ' + c.statusCode + ' via ' + c.via + ' ' + (c.viaTarget || '') + ', ' + c.latencyMs + 'ms)')
        : ('\u26A0\uFE0F \u672A\u7A7F\u900F CF CDN\uFF08\u9700\u914D\u7F6E PROXYIP \u6216\u5F00\u542F NAT64\uFF09: ' + (c.error || ''));
    }
    if(clkEl){
      const skewMs = d.serverEpochMs ? Math.abs(Date.now() - Number(d.serverEpochMs)) : 0;
      const tzLabel = d.effectiveTimezone || resolveActiveTimezone();
      clkEl.style.color = skewMs > 60000 ? 'var(--yellow)' : 'var(--green)';
      clkEl.textContent = (skewMs > 60000 ? '\u26A0\uFE0F \u65F6\u5DEE\u504F\u5927 (' + Math.round(skewMs / 1000) + 's\uFF0C\u5EFA\u8BAE\u6821\u65F6) \xB7 ' : '\u2705 \u65F6\u5DEE\u6B63\u5E38 (' + Math.round(skewMs / 1000) + 's) \xB7 ') +
        'VLESS/SS \u5168\u7403\u65F6\u533A\u901A\u7528 \xB7 \u5F53\u524D\u65F6\u533A: ' + tzLabel;
    }
    if(tlsEl && d.tlsDiagnostics){
      const td = d.tlsDiagnostics;
      tlsEl.style.color = td.mismatchWarning ? 'var(--yellow)' : 'var(--green)';
      tlsEl.textContent = td.mismatchWarning
        ? ('\u26A0\uFE0F ' + td.mismatchWarning)
        : ('\u2705 ' + (td.directTls === false ? ('\u660E\u6587 HTTP/WS \u7AEF\u53E3 ' + td.directPort) : ('TLS 1.3 \u7AEF\u53E3 ' + td.directPort)) + ' \xB7 \u6A21\u5F0F: ' + td.tlsMode + ' \xB7 \u63A2\u6D4B\u534F\u8BAE: ' + String(td.detectedProto || 'https').toUpperCase());
    }
    if(rtEl && d.routeDiagnostics){
      const rd = d.routeDiagnostics;
      rtEl.style.color = rd.ok ? 'var(--green)' : 'var(--yellow)';
      rtEl.textContent = rd.ok
        ? ('\u2705 \u8DEF\u7531\u7CBE\u51C6\u5339\u914D\u65E0\u51B2\u7A81 (\u7BA1\u7406: ' + rd.adminBase + ' \xB7 WS: ' + rd.wsPrefix + ')')
        : ('\u26A0\uFE0F ' + (rd.warnings || []).join('\uFF1B'));
    }
  }catch(e){
    if(gEl){ gEl.style.color='var(--red)'; gEl.textContent='\u8BCA\u65AD\u5F02\u5E38: ' + e.message; }
  }
}

async function testCandidateProxyIP(){
  const val = (document.getElementById('cfgProxyIP')?.value || '').trim();
  const msg = document.getElementById('proxyIpDiagMsg');
  if(!val){ showToast('\u8BF7\u5148\u8F93\u5165\u5F85\u6D4B\u7684 PROXYIP'); return; }
  if(msg){ msg.style.color='var(--muted)'; msg.textContent='\u6B63\u5728\u901A\u8FC7\u8BE5 PROXYIP \u6D4B\u8BD5\u7A7F\u900F cp.cloudflare.com\u2026'; }
  try{
    const res = await fetch('${base}/api/diag', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ testProxyIP: val }),
    });
    const d = await res.json();
    if(msg){
      msg.style.color = d.ok ? 'var(--green)' : 'var(--red)';
      msg.textContent = (d.ok ? '\u2705 ' : '\u274C ') + (d.note || d.error || '\u6D4B\u8BD5\u5B8C\u6210');
    }
  }catch(e){
    if(msg){ msg.style.color='var(--red)'; msg.textContent='\u6D4B\u8BD5\u5931\u8D25: ' + e.message; }
  }
}

async function saveChinaSettings(){
  const msg = document.getElementById('chinaSaveMsg');
  const cdnMode = document.getElementById('cfgCdnMode')?.value || 'cloudflare';
  const enableEch = Boolean(document.getElementById('cfgEnableEch')?.checked);
  const randomPreferred = Boolean(document.getElementById('cfgRandomPreferred')?.checked);
  const disableEarlyData = Boolean(document.getElementById('cfgDisableEarlyData')?.checked);
  const timezone = (document.getElementById('cfgTimezone')?.value || '').trim();
  const tlsMode = (document.getElementById('cfgTlsMode')?.value || 'auto').trim();
  const payload = {
    domain: (document.getElementById('cfgDomain')?.value || '').trim(),
    wsPath: (document.getElementById('cfgWsPath')?.value || '').trim(),
    preferredIPs: (document.getElementById('cfgPreferredIPs')?.value || '').trim(),
    proxyIP: (document.getElementById('cfgProxyIP')?.value || '').trim(),
    nat64: (document.getElementById('cfgNat64')?.value || '').trim(),
    enableEch,
    randomPreferred,
    disableEarlyData,
    enableFragment: Boolean(document.getElementById('cfgEnableFragment')?.checked),
    includeNoTls: Boolean(document.getElementById('cfgIncludeNoTls')?.checked),
    cdnMode,
    tencentDomain: (document.getElementById('cfgTencentDomain')?.value || '').trim(),
    tencentPreferredIPs: (document.getElementById('cfgTencentPreferredIPs')?.value || '').trim(),
    aliyunDomain: (document.getElementById('cfgAliyunDomain')?.value || '').trim(),
    aliyunPreferredIPs: (document.getElementById('cfgAliyunPreferredIPs')?.value || '').trim(),
    timezone,
    tlsMode,
  };
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const d = await res.json();
    if(d.ok){
      syncTimezoneSelectors(timezone);
      const subCdn = document.getElementById('subCdnSelect');
      if(subCdn) subCdn.value = cdnMode === 'cloudflare' ? '' : cdnMode;
      const qe = document.getElementById('quickEchToggle');
      if(qe) qe.checked = enableEch;
      const qr = document.getElementById('quickRandomToggle');
      if(qr) qr.checked = randomPreferred;
      msg.style.color = 'var(--green)';
      msg.textContent = '\u5DF2\u4FDD\u5B58\u8BBE\u7F6E (\u5B58\u50A8\u4E8E ' + d.backend + ')\uFF0C\u8282\u70B9\u4E0E\u8BA2\u9605\u5DF2\u5373\u65F6\u5237\u65B0\uFF01';
      showExpiryRefreshAlert('\u914D\u7F6E\u5DF2\u66F4\u65B0\u4FDD\u5B58\uFF08\u5B58\u50A8\u4E8E ' + d.backend + '\uFF09\u3002');
      await loadNodes();
      if(lastWarpProfile) await rebuildWarpProfile();
    }else{
      msg.style.color = 'var(--red)';
      msg.textContent = d.error || '\u4FDD\u5B58\u5931\u8D25';
    }
  }catch(e){
    msg.style.color = 'var(--red)';
    msg.textContent = '\u4FDD\u5B58\u5F02\u5E38: ' + e.message;
  }
}

async function copyRawText(text, successMsg){
  try{
    await navigator.clipboard.writeText(text);
    showToast(successMsg);
    return true;
  }catch{
    const ta=document.createElement('textarea');
    ta.value=text;
    ta.style.cssText='position:fixed;left:-9999px;top:0';
    document.body.appendChild(ta);
    ta.focus();ta.select();
    const ok=document.execCommand('copy');
    document.body.removeChild(ta);
    showToast(ok?successMsg:'\u590D\u5236\u5931\u8D25\uFF0C\u8BF7\u957F\u6309\u6216\u624B\u52A8\u9009\u62E9\u6587\u672C');
    return ok;
  }
}

function renderBuiltinProxyIPs(){
  const grid = document.getElementById('builtinProxyIpGrid');
  if(!grid) return;
  const current = (document.getElementById('cfgProxyIP')?.value || '').split(/[\\n,;]+/).map(s=>s.trim()).filter(Boolean);
  grid.innerHTML = BUILTIN_PROXYIPS.map((item) => {
    const checked = current.includes(item.value) ? 'checked' : '';
    return \`
      <div class="region-card">
        <div class="region-head">
          <label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin:0;color:var(--text);font-size:13px;">
            <input type="checkbox" class="builtin-proxyip-cb" value="\${escapeMarkup(item.value)}" \${checked} style="width:auto;">
            <span>\${escapeMarkup(item.label)}</span>
          </label>
          <button class="btn-sm" type="button" onclick="testSingleBuiltinProxyIP('\${escapeMarkup(item.id)}','\${escapeMarkup(item.value)}')">\u5B9E\u6D4B</button>
        </div>
        <div class="node-detail" style="margin-bottom:4px;">\${escapeMarkup(item.value)}</div>
        <div class="region-status" id="pipstat-\${escapeMarkup(item.id)}">\${escapeMarkup(item.note)}</div>
      </div>
    \`;
  }).join('');
}

function selectAllBuiltinProxyIPs(flag){
  document.querySelectorAll('.builtin-proxyip-cb').forEach((cb) => { cb.checked = flag; });
}

function applySelectedProxyIPs(){
  const selected = [...document.querySelectorAll('.builtin-proxyip-cb:checked')].map((cb) => cb.value);
  const input = document.getElementById('cfgProxyIP');
  if(input) input.value = selected.join(',');
  showToast('\u5DF2\u586B\u5165 ' + selected.length + ' \u4E2A\u5185\u7F6E PROXYIP\uFF0C\u8BF7\u70B9\u51FB\u300C\u4FDD\u5B58\u5E76\u5237\u65B0\u8282\u70B9\u300D');
}

async function testSingleBuiltinProxyIP(id, value){
  const el = document.getElementById('pipstat-' + id);
  if(el){ el.style.color = 'var(--muted)'; el.textContent = '\u7A7F\u900F\u5B9E\u6D4B\u4E2D\u2026'; }
  try{
    const res = await fetch('${base}/api/diag', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ testProxyIP: value }),
    });
    const d = await res.json();
    if(el){
      el.style.color = d.ok ? 'var(--green)' : 'var(--red)';
      el.textContent = d.ok ? ('\u2705 \u53EF\u7528 \xB7 HTTP ' + d.statusCode + ' (' + d.latencyMs + 'ms)') : ('\u274C \u4E0D\u53EF\u7528: ' + (d.error || '\u8D85\u65F6'));
    }
    return d.ok;
  }catch(e){
    if(el){ el.style.color = 'var(--red)'; el.textContent = '\u274C \u8BF7\u6C42\u5F02\u5E38: ' + e.message; }
    return false;
  }
}

async function batchTestBuiltinProxyIPs(){
  showToast('\u6B63\u5728\u5E76\u884C\u5B9E\u6D4B 10 \u4E2A\u5185\u7F6E PROXYIP\u2026');
  await Promise.all(BUILTIN_PROXYIPS.map((item) => testSingleBuiltinProxyIP(item.id, item.value)));
  showToast('10 \u4E2A\u5185\u7F6E PROXYIP \u5B9E\u6D4B\u5B8C\u6210');
}

function fillDefaultPreferred(){
  const ta = document.getElementById('cfgPreferredIPs');
  if(ta) ta.value = DEFAULT_PREFERRED_TEXT;
  showToast('\u5DF2\u586B\u5165 10 \u4E2A\u9ED8\u8BA4 Cloudflare \u4F18\u9009 IP');
}

function setDirectPreferred(){
  const ta = document.getElementById('cfgPreferredIPs');
  if(ta) ta.value = 'direct';
  showToast('\u5DF2\u8BBE\u4E3A direct\uFF08\u76F4\u8FDE\u5F53\u524D\u57DF\u540D\uFF0C\u9002\u7528\u4E8E Docker/\u65E0 CF VPS\uFF09');
}

function renderSsNodes(){
  const container = document.getElementById('ssNodeList');
  if(!container) return;
  let filtered = allSsNodes;
  if(currentCdnFilter !== 'ALL'){
    filtered = filtered.filter(n => (n.cdn || 'cloudflare') === currentCdnFilter);
  }
  if(currentRegionFilter !== 'ALL'){
    filtered = filtered.filter(n => n.region === currentRegionFilter);
  }
  if(!filtered.length){
    container.innerHTML = '<div style="color:var(--muted);padding:16px;text-align:center;">\u6682\u65E0\u5339\u914D Shadowsocks \u8282\u70B9</div>';
    return;
  }
  container.innerHTML = filtered.map((n, i) => \`
    <div class="node-card" data-ss-idx="\${i}" data-wspath="\${escapeMarkup(n.wsPath || TEST_WS_PATH)}">
      <div class="node-info">
        <div class="node-name">
          <span class="status-dot dot-idle" id="ss-dot-\${i}"></span>
          <span class="tag-badge tag-proto">SS \xB7 \${escapeMarkup((n.method || 'aes-128-gcm').toUpperCase())}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup(n.cdnLabel || 'Cloudflare')}</span>
          <span class="tag-badge tag-proto">\${escapeMarkup((n.regionFlag || '') + ' ' + (n.region || ''))}</span>
          \${n.landingConfigured ? '<span class="tag-badge tag-best">\u{1F30D} ' + escapeMarkup((n.landingType || 'PROXY').toUpperCase()) + ' \u843D\u5730</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">\u5165\u53E3: \${escapeMarkup(n.address)}:\${n.port} \xB7 SNI: \${escapeMarkup(n.sniHost || '')} \xB7 \u63D2\u4EF6: v2ray-plugin (\${n.tls === false ? 'WS \u660E\u6587 80' : 'WSS TLS 1.3'}) <span id="ss-lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" type="button" onclick="testSsNode(\${i})">\u672C\u673A\u6D4B\u8BD5</button>
        <button class="btn-sm btn-primary" type="button" onclick="copyLink('\${encodeURIComponent(n.link)}')">\u590D\u5236 ss://</button>
      </div>
    </div>
  \`).join('');
}

function testSsNode(idx){
  const card = document.querySelector('.node-card[data-ss-idx="' + idx + '"]');
  const nodePath = (card && card.dataset.wspath) ? card.dataset.wspath : TEST_WS_PATH;
  const dot = document.getElementById('ss-dot-' + idx);
  const lat = document.getElementById('ss-lat-' + idx);
  if(lat){ lat.innerText = '\u6B63\u5728\u53D1\u8D77 Shadowsocks AEAD \u771F\u8FDE\u63A5 204 \u5B9E\u6D4B\u2026'; lat.style.color = 'var(--muted)'; }
  runWsProbe({
    nodePath,
    proto: 'ss',
    onResult: (ok, msg) => {
      if(dot) dot.className = 'status-dot ' + (ok ? 'dot-ok' : 'dot-err');
      if(lat){ lat.innerText = msg; lat.style.color = ok ? 'var(--green)' : 'var(--red)'; }
    },
  });
}

function testAllSs(){
  document.querySelectorAll('#ssNodeList .node-card').forEach((el) => {
    const idx = el.dataset.ssIdx;
    if(idx !== undefined) testSsNode(Number(idx));
  });
}

function copyLink(encLink){ copyRawText(decodeURIComponent(encLink), '\u8282\u70B9\u94FE\u63A5\u5DF2\u590D\u5236\u5230\u526A\u8D34\u677F\uFF01'); }
function copyAllCurrent(){
  const filtered = getFilteredNodes();
  const links = filtered.map(n => n.link).join('\\n');
  copyRawText(links, '\u5DF2\u590D\u5236\u5F53\u524D\u7B5B\u9009\u7684 ' + filtered.length + ' \u4E2A\u8282\u70B9\uFF01');
}
function copyAllSs(){
  let filtered = allSsNodes;
  if(currentRegionFilter !== 'ALL') filtered = filtered.filter(n => n.region === currentRegionFilter);
  const links = filtered.map(n => n.link).join('\\n');
  copyRawText(links, '\u5DF2\u590D\u5236 ' + filtered.length + ' \u4E2A Shadowsocks \u8282\u70B9\u94FE\u63A5\uFF01');
}
function copySsSub(){
  const subUrl = window.location.origin + document.getElementById('ssSubUrl').value;
  copyRawText(subUrl, 'Shadowsocks \u8BA2\u9605\u5730\u5740\u5DF2\u590D\u5236\uFF1A' + subUrl);
}

function zipCrc32(bytes){
  if(!zipCrc32._table){
    const t=new Uint32Array(256);
    for(let i=0;i<256;i++){
      let c=i;
      for(let k=0;k<8;k++)c=(c&1)!==0?(0xedb88320^(c>>>1)):(c>>>1);
      t[i]=c>>>0;
    }
    zipCrc32._table=t;
  }
  const table=zipCrc32._table;
  let crc=0xffffffff;
  for(let i=0;i<bytes.length;i++)crc=table[(crc^bytes[i])&0xff]^(crc>>>8);
  return (crc^0xffffffff)>>>0;
}

function getDosDatePartsInTz(date, tz){
  try{
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz || 'UTC',
      year: 'numeric',
      month: 'numeric',
      day: 'numeric',
      hour: 'numeric',
      minute: 'numeric',
      second: 'numeric',
      hour12: false,
    }).formatToParts(date);
    const map = {};
    for(const p of parts){ if(p.type !== 'literal') map[p.type] = Number(p.value); }
    return {
      year: map.year || date.getFullYear(),
      month: map.month || (date.getMonth() + 1),
      day: map.day || date.getDate(),
      hours: (map.hour || 0) % 24,
      minutes: map.minute || 0,
      seconds: map.second || 0,
    };
  }catch{
    return {
      year: date.getFullYear(),
      month: date.getMonth() + 1,
      day: date.getDate(),
      hours: date.getHours(),
      minutes: date.getMinutes(),
      seconds: date.getSeconds(),
    };
  }
}

function buildClientZipArchive(entries, options){
  const enc=new TextEncoder();
  const now=new Date();
  const dp=getDosDatePartsInTz(now, (options && options.timezone) || resolveActiveTimezone());
  const dosTime=((dp.hours&0x1f)<<11)|((dp.minutes&0x3f)<<5)|((dp.seconds>>1)&0x1f);
  const dosDate=(((Math.max(1980,dp.year)-1980)&0x7f)<<9)|((dp.month&0x0f)<<5)|(dp.day&0x1f);
  const localParts=[];
  const centralParts=[];
  let offset=0;
  let centralSize=0;
  let count=0;
  for(const entry of entries){
    if(!entry||!entry.name)continue;
    const nameBytes=enc.encode(String(entry.name));
    const dataBytes=entry.data instanceof Uint8Array?entry.data:enc.encode(String(entry.data??''));
    const sum=zipCrc32(dataBytes);
    const size=dataBytes.length;
    const lh=new Uint8Array(30+nameBytes.length);
    const lv=new DataView(lh.buffer);
    lv.setUint32(0,0x04034b50,true);lv.setUint16(4,20,true);lv.setUint16(6,0x0800,true);lv.setUint16(8,0,true);
    lv.setUint16(10,dosTime,true);lv.setUint16(12,dosDate,true);lv.setUint32(14,sum,true);
    lv.setUint32(18,size,true);lv.setUint32(22,size,true);lv.setUint16(26,nameBytes.length,true);lv.setUint16(28,0,true);
    lh.set(nameBytes,30);
    localParts.push(lh,dataBytes);
    const ch=new Uint8Array(46+nameBytes.length);
    const cv=new DataView(ch.buffer);
    cv.setUint32(0,0x02014b50,true);cv.setUint16(4,20,true);cv.setUint16(6,20,true);cv.setUint16(8,0x0800,true);
    cv.setUint16(10,0,true);cv.setUint16(12,dosTime,true);cv.setUint16(14,dosDate,true);cv.setUint32(16,sum,true);
    cv.setUint32(20,size,true);cv.setUint32(24,size,true);cv.setUint16(28,nameBytes.length,true);
    cv.setUint16(30,0,true);cv.setUint16(32,0,true);cv.setUint16(34,0,true);cv.setUint16(36,0,true);cv.setUint32(38,0,true);
    cv.setUint32(42,offset,true);
    ch.set(nameBytes,46);
    centralParts.push(ch);
    offset+=lh.length+size;centralSize+=ch.length;count+=1;
  }
  const end=new Uint8Array(22);
  const ev=new DataView(end.buffer);
  ev.setUint32(0,0x06054b50,true);ev.setUint16(4,0,true);ev.setUint16(6,0,true);
  ev.setUint16(8,count,true);ev.setUint16(10,count,true);ev.setUint32(12,centralSize,true);ev.setUint32(16,offset,true);ev.setUint16(20,0,true);
  const out=new Uint8Array(offset+centralSize+end.length);
  let cursor=0;
  for(const p of localParts){out.set(p,cursor);cursor+=p.length;}
  for(const p of centralParts){out.set(p,cursor);cursor+=p.length;}
  out.set(end,cursor);
  return out;
}

function downloadBlob(blob, filename){
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}

function copyFullSub(){
  const subUrl = window.location.origin + document.getElementById('subUrl').value;
  copyRawText(subUrl, '\u8BA2\u9605\u5730\u5740\u5DF2\u590D\u5236\uFF1A' + subUrl);
}
async function copyText(elemId){
  const field = document.getElementById(elemId);
  await copyRawText(field.value, '\u914D\u7F6E\u5DF2\u590D\u5236\uFF01');
}

let warpLinkCache = '';

function parseAvoidCodeList(raw){
  const list = Array.isArray(raw) ? raw : String(raw || '').split(/[\\s,;]+/);
  const seen = new Set();
  const out = [];
  for(const item of list){
    let cc = String(item || '').trim().toUpperCase();
    if(cc === 'UK') cc = 'GB';
    if(!/^[A-Z]{2}$/.test(cc) || seen.has(cc)) continue;
    seen.add(cc);
    out.push(cc);
  }
  return out;
}

function renderWarpAvoidPills(){
  const input = document.getElementById('warpAvoidRegionsInput');
  const box = document.getElementById('warpAvoidPills');
  if(!box) return;
  const active = new Set(parseAvoidCodeList(input ? input.value : avoidWarpRegions));
  avoidWarpRegions = Array.from(active);
  const pills = ['<span style="font-size:12px;color:var(--muted);">\u5FEB\u6377\u907F\u5F00\u56FD\u5BB6\u4EE3\u7801\uFF1A</span>'];
  for(const cc of WARP_AVOID_PRESETS){
    const on = active.has(cc) ? 'active' : '';
    const meta = WARP_REGIONS.find((r) => r.code === cc);
    const label = cc === 'CN' ? '\u{1F1E8}\u{1F1F3} CN \u4E2D\u56FD' : cc === 'RU' ? '\u{1F1F7}\u{1F1FA} RU \u4FC4\u7F57\u65AF' : cc === 'MO' ? '\u{1F1F2}\u{1F1F4} MO \u6FB3\u95E8' : (meta ? (meta.flag + ' ' + cc + ' ' + meta.name) : cc);
    pills.push(\`<span class="pill \${on}" onclick="toggleAvoidRegion('\${cc}')">\${escapeMarkup(label)}</span>\`);
  }
  box.innerHTML = pills.join('');
}

function toggleAvoidRegion(cc){
  const input = document.getElementById('warpAvoidRegionsInput');
  const current = parseAvoidCodeList(input ? input.value : avoidWarpRegions);
  const next = current.includes(cc) ? current.filter((c) => c !== cc) : [...current, cc];
  avoidWarpRegions = next;
  if(input) input.value = next.join(',');
  renderWarpAvoidPills();
  updateWarpStatusBanner();
}

function clearAvoidRegions(){
  avoidWarpRegions = [];
  const input = document.getElementById('warpAvoidRegionsInput');
  if(input) input.value = '';
  renderWarpAvoidPills();
  saveAvoidRegions();
}

async function saveAvoidRegions(){
  const input = document.getElementById('warpAvoidRegionsInput');
  const msg = document.getElementById('warpAvoidSaveMsg');
  avoidWarpRegions = parseAvoidCodeList(input ? input.value : avoidWarpRegions);
  if(input) input.value = avoidWarpRegions.join(',');
  renderWarpAvoidPills();
  updateWarpStatusBanner();
  try{
    const res = await fetch('${base}/api/settings', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ warpAvoidRegions: avoidWarpRegions }),
    });
    const d = await res.json();
    if(d.ok){
      if(msg){
        msg.style.color = 'var(--green)';
        msg.textContent = (avoidWarpRegions.length ? ('\u2705 \u5DF2\u4FDD\u5B58\u907F\u5F00\u56FD\u5BB6: ' + avoidWarpRegions.join(', ')) : '\u2705 \u5DF2\u6E05\u7A7A\u907F\u5F00\u56FD\u5BB6\u8FC7\u6EE4') + '\uFF08\u5B58\u50A8\u4E8E ' + d.backend + '\uFF09';
      }
      showToast('WARP \u907F\u5F00\u56FD\u5BB6\u914D\u7F6E\u5DF2\u4FDD\u5B58');
      await rebuildWarpProfile();
    }else if(msg){
      msg.style.color = 'var(--red)';
      msg.textContent = d.error || '\u4FDD\u5B58\u5931\u8D25';
    }
  }catch(e){
    if(msg){
      msg.style.color = 'var(--red)';
      msg.textContent = '\u4FDD\u5B58\u5F02\u5E38: ' + e.message;
    }
  }
}

document.addEventListener('input', (ev) => {
  if(ev.target && ev.target.id === 'warpAvoidRegionsInput'){
    renderWarpAvoidPills();
    updateWarpStatusBanner();
  }
});

function updateWarpStatusBanner(){
  const el = document.getElementById('warpRegionStatus');
  if(!el) return;
  const wssEnabled = document.getElementById('cfgWgWssTunnel')?.checked !== false;
  const strictEnabled = Boolean(document.getElementById('warpStrictRegion')?.checked);
  const avoidList = parseAvoidCodeList(document.getElementById('warpAvoidRegionsInput')?.value || avoidWarpRegions);
  const meta = WARP_REGIONS.find((r) => r.code === selectedWarpRegion);
  const configuredMap = new Map(allRegions.map((r) => [r.code, r]));
  const regInfo = selectedWarpRegion ? configuredMap.get(selectedWarpRegion) : null;
  if(!meta){
    el.style.color = avoidList.length ? 'var(--green)' : 'var(--muted)';
    el.textContent = '\u5F53\u524D\u6A21\u5F0F\uFF1ACloudflare WARP \u9ED8\u8BA4\u5C31\u8FD1\u8C03\u5EA6' +
      (avoidList.length ? (' \xB7 \u{1F6AB} \u907F\u5F00 ' + avoidList.join(',')) : '') +
      (wssEnabled ? ' + TCP 443 WSS TLS 1.3 \u5C01\u88C5' : '\uFF08\u539F\u751F UDP 2408\uFF09');
    return;
  }
  const hasExit = Boolean(regInfo && regInfo.configured);
  el.style.color = hasExit ? 'var(--green)' : 'var(--yellow)';
  el.textContent = '\u5DF2\u9009\u843D\u5730\uFF1A' + meta.flag + ' ' + meta.name + ' (' + meta.code + ') \xB7 ' +
    (hasExit ? ('\u5DF2\u76F4\u8FDE ' + regInfo.exitType.toUpperCase() + ' \u72EC\u7ACB\u843D\u5730\uFF08JSON \u5C06\u9ED8\u8BA4\u8D70 /region=' + meta.code + '\uFF09') : '\u672A\u7ED1\u5B9A\u72EC\u7ACB\u843D\u5730\uFF08\u8BF7\u5148\u524D\u5F80\u300C\u{1F30D} \u56FD\u5BB6\u843D\u5730 IP \u5207\u6362\u300D\u4E3A ' + meta.code + ' \u7ED1\u5B9A\u51FA\u53E3\uFF09') +
    (strictEnabled ? ' \xB7 \u4E25\u683C\u9501\u533A' : '') +
    (wssEnabled ? ' \xB7 WSS 443 \u96A7\u9053' : '');
}

// Country quick-switch inside #warpRegionSection ("WARP \u8282\u70B9\u843D\u5730\u56FD\u5BB6/\u5730\u533A\u9009\u62E9") ONLY
function renderWarpRegionQuickPills(){
  const container = document.getElementById('warpRegionQuickPills');
  if(!container) return;
  const configuredSet = new Set(allRegions.filter((r) => r.configured).map((r) => r.code));
  const pills = [
    '<span style="font-size:12px;color:var(--muted);">\u5FEB\u6377\u5207\u6362\uFF1A</span>',
    \`<span class="pill \${selectedWarpRegion===''?'active':''}" onclick="selectWarpRegion('')">\u{1F310} WARP \u81EA\u52A8</span>\`
  ];
  for(const r of WARP_REGIONS){
    const active = selectedWarpRegion === r.code ? 'active' : '';
    const mark = configuredSet.has(r.code) ? ' \xB7 \u5DF2\u914D\u843D\u5730' : '';
    pills.push(\`<span class="pill \${active}" onclick="selectWarpRegion('\${r.code}')">\${r.flag} \${escapeMarkup(r.name)}\${mark}</span>\`);
  }
  container.innerHTML = pills.join('');
  const sel = document.getElementById('warpRegionSelect');
  if(sel) sel.value = selectedWarpRegion;
  updateWarpStatusBanner();
}

const WARP_CLIENT_META = {
  singbox: {
    title: 'sing-box (SFA 1.12\u20131.14+) \u72EC\u7ACB\u914D\u7F6E\u6587\u4EF6',
    help: 'sing-box (SFA 1.12\u20131.14+)\uFF1A\u4E0B\u8F7D\u540E\u6253\u5F00 Profiles \u2192 New \u2192 Local \u2192 Import File \u9009\u62E9\u6B64 .json\uFF08\u4F7F\u7528 Typed DNS 8.8.8.8\uFF0C\u5DF2\u89E3\u51B3\u591A\u56FD\u843D\u5730\u5207\u6362\uFF09\u3002',
    fileKey: 'singbox',
    defaultFile: 'beijihu-warp-singbox.json',
  },
  karing: {
    title: 'Karing \u4E13\u5C5E\u914D\u7F6E\u6587\u4EF6 (JSON)',
    help: 'Karing\uFF1A\u70B9\u51FB\u4E0B\u8F7D\u540E\u5728 Karing \u8BBE\u7F6E \u2192 \u914D\u7F6E\u7BA1\u7406 \u2192 \u5BFC\u5165\u672C\u5730 JSON \u6587\u4EF6\u5373\u53EF\uFF08\u542B TUN + Mixed 2080 \u5165\u7AD9\uFF09\u3002',
    fileKey: 'karing',
    defaultFile: 'beijihu-warp-karing.json',
  },
  nekobox: {
    title: 'NekoBox (\u5B89\u5353 NB4A) \u4E13\u5C5E\u914D\u7F6E\u6587\u4EF6 (JSON)',
    help: 'NekoBox (NB4A)\uFF1A\u5728 NekoBox \u70B9\u51FB\u300C+\u300D\u2192 \u5BFC\u5165\u81EA\u5B9A\u4E49 sing-box \u914D\u7F6E\uFF08\u5C06 WireGuard \u653E\u5728 outbounds \u5E76\u4F7F\u7528\u517C\u5BB9\u65E7\u7248 DNS \u7ED3\u6784\uFF09\u3002',
    fileKey: 'nekobox',
    defaultFile: 'beijihu-warp-nekobox.json',
  },
  v2rayng: {
    title: 'v2rayNG (Xray-core) \u4E13\u5C5E\u914D\u7F6E\u6587\u4EF6 (JSON)',
    help: 'v2rayNG\uFF1A\u70B9\u51FB\u4E0B\u8F7D\u540E\u5728 v2rayNG \u53F3\u4E0A\u89D2\u300C+\u300D\u2192 \u5BFC\u5165\u672C\u5730\u81EA\u5B9A\u4E49\u914D\u7F6E JSON\uFF08\u539F\u751F Xray JSON\uFF0C\u652F\u6301 WireGuard \u4E0E\u591A\u56FD VLESS WSS \u5207\u6362\uFF09\u3002',
    fileKey: 'v2rayng',
    defaultFile: 'beijihu-warp-v2rayng.json',
  },
};

function renderActiveWarpClientViewer(){
  const meta = WARP_CLIENT_META[activeWarpClientFormat] || WARP_CLIENT_META.singbox;
  const titleEl = document.getElementById('warpClientTitle');
  const badgeEl = document.getElementById('warpClientFileNameBadge');
  const ta = document.getElementById('warpClientViewer');
  const helpEl = document.getElementById('warpClientHelp');
  const filename = lastWarpFiles[meta.fileKey] || meta.defaultFile;
  if(titleEl) titleEl.textContent = '\u5F53\u524D\u663E\u793A\uFF1A' + meta.title;
  if(badgeEl) badgeEl.textContent = filename;
  if(helpEl) helpEl.textContent = meta.help;
  if(ta){
    const content = lastWarpBundle ? (lastWarpBundle[activeWarpClientFormat] || '') : '';
    ta.value = content || '\u8BF7\u5148\u70B9\u51FB\u4E0A\u65B9\u300C\u26A1 \u6CE8\u518C / \u751F\u6210 WARP \u8282\u70B9\u300D\u6216\u4ECE\u4E0B\u65B9\u5386\u53F2\u8BB0\u5F55\u8F7D\u5165\uFF1B\u6B64\u5904\u4EC5\u72EC\u7ACB\u663E\u793A\u6240\u9009\u5BA2\u6237\u7AEF\u7684 JSON\u3002';
  }
}

function selectWarpClientFormat(fmt, button){
  activeWarpClientFormat = fmt;
  document.querySelectorAll('#warpClientSelectorBar .tab-btn').forEach(b => b.classList.remove('active'));
  if(button) button.classList.add('active');
  renderActiveWarpClientViewer();
}

function downloadActiveWarpClientJson(){
  const meta = WARP_CLIENT_META[activeWarpClientFormat] || WARP_CLIENT_META.singbox;
  const text = document.getElementById('warpClientViewer')?.value || '';
  if(!text || !text.trim().startsWith('{')){
    showToast('\u8BF7\u5148\u751F\u6210\u6216\u8F7D\u5165 WARP \u914D\u7F6E');
    return;
  }
  const filename = lastWarpFiles[meta.fileKey] || meta.defaultFile;
  downloadBlob(new Blob([text], { type: 'application/json;charset=utf-8' }), filename);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + filename);
}

function readLocalWarpHistory(){
  try{
    const raw = localStorage.getItem(WARP_HISTORY_STORAGE_KEY);
    if(!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  }catch{
    return [];
  }
}

function writeLocalWarpHistory(items){
  try{
    localStorage.setItem(WARP_HISTORY_STORAGE_KEY, JSON.stringify((items || []).slice(0, 30)));
  }catch{}
}

function mergeClientHistoryArrays(primaryList, secondaryList){
  const map = new Map();
  for(const list of [secondaryList || [], primaryList || []]){
    for(const item of list){
      if(!item || !item.id) continue;
      map.set(item.id, item);
    }
  }
  return Array.from(map.values())
    .sort((a, b) => Date.parse(b.updatedAt || b.createdAt || 0) - Date.parse(a.updatedAt || a.createdAt || 0))
    .slice(0, 30);
}

function buildWarpHistoryPayload(data){
  const avoidList = parseAvoidCodeList(data.avoidRegions || avoidWarpRegions);
  const now = new Date().toISOString();
  const v4Short = String(data.v4 || '').split('/')[0].replace(/[^0-9a-z]/gi, '').slice(-6) || 'node';
  const regionSuffix = data.region ? ('-' + data.region) : '';
  return {
    id: data.historyId || ('warp-' + Date.now().toString(36) + '-' + v4Short + '-' + Math.random().toString(36).slice(2, 6)),
    label: data.name || ('\u5317\u6781\u72D0-WARP' + (regionSuffix || '-Cloudflare')),
    createdAt: now,
    updatedAt: now,
    profile: {
      privateKey: data.privateKey,
      v4: data.v4,
      v6: data.v6,
      peerPublicKey: data.peerPublicKey,
      reserved: data.reserved,
      endpoint: data.endpoint,
    },
    options: {
      region: data.region || '',
      strictRegion: Boolean(document.getElementById('warpStrictRegion')?.checked),
      wssTunnel: Boolean(data.wssTunnel),
      avoidRegions: avoidList,
      endpoint: data.endpoint || '',
    },
    wireguardConf: data.wireguardConf || data.conf || '',
    singbox: data.singbox || '',
    karing: data.karing || '',
    nekobox: data.nekobox || '',
    v2rayng: data.v2rayng || '',
    wireguardLink: data.wireguardLink || data.link || '',
    confFileName: data.confFileName || 'bjh-warp.conf',
    zipFileName: data.zipFileName || 'bjh-warp.zip',
    singboxFileName: data.singboxFileName || 'beijihu-warp-singbox.json',
    karingFileName: data.karingFileName || 'beijihu-warp-karing.json',
    nekoboxFileName: data.nekoboxFileName || 'beijihu-warp-nekobox.json',
    v2rayngFileName: data.v2rayngFileName || 'beijihu-warp-v2rayng.json',
  };
}

function renderWarpHistory(){
  const container = document.getElementById('warpHistoryList');
  if(!container) return;
  if(!warpHistoryItems.length){
    container.innerHTML = '<div style="color:var(--muted);padding:14px;text-align:center;">\u6682\u65E0 WireGuard / sing-box \u5386\u53F2\u8BB0\u5F55\uFF1B\u70B9\u51FB\u4E0A\u65B9\u300C\u26A1 \u6CE8\u518C / \u751F\u6210 WARP \u8282\u70B9\u300D\u540E\u4F1A\u81EA\u52A8\u4FDD\u5B58\u3002</div>';
    return;
  }
  container.innerHTML = warpHistoryItems.map((item, idx) => {
    const opts = item.options || {};
    const timeStr = item.createdAt ? formatDateInActiveTz(item.createdAt) : '\u672A\u77E5\u65F6\u95F4';
    const regionTag = opts.region ? opts.region : 'WARP \u667A\u80FD';
    const avoidTag = Array.isArray(opts.avoidRegions) && opts.avoidRegions.length ? (' \xB7 \u907F\u5F00 ' + opts.avoidRegions.join(',')) : '';
    const v4Addr = (item.profile && item.profile.v4) ? item.profile.v4 : '';
    return \`
      <div class="node-card">
        <div class="node-info">
          <div class="node-name">
            <span class="tag-badge tag-proto">WG + 4\u7AEFJSON</span>
            <span class="tag-badge tag-best">\${escapeMarkup(regionTag)}\${escapeMarkup(avoidTag)}</span>
            <span>\${escapeMarkup(item.label || '\u5317\u6781\u72D0-WARP')}</span>
          </div>
          <div class="node-detail">\u65F6\u95F4: \${escapeMarkup(timeStr)} \xB7 Endpoint: \${escapeMarkup(opts.endpoint || item.profile?.endpoint || '')} \xB7 IPv4: \${escapeMarkup(v4Addr)} \xB7 \${opts.wssTunnel !== false ? 'TCP 443 WSS' : '\u539F\u751F UDP'}</div>
        </div>
        <div class="node-actions" style="flex-wrap:wrap;">
          <button class="btn-sm btn-primary" type="button" onclick="loadWarpHistoryItem(\${idx})">\u{1F4E5} \u8F7D\u5165</button>
          <button class="btn-sm" type="button" onclick="downloadWarpHistoryConf(\${idx})">\u2B07\uFE0F .conf</button>
          <button class="btn-sm" type="button" onclick="downloadWarpHistorySingbox(\${idx})">\u2B07\uFE0F JSON</button>
          <button class="btn-sm" type="button" onclick="deleteWarpHistoryByIndex(\${idx})">\u{1F5D1}\uFE0F \u5220\u9664</button>
        </div>
      </div>
    \`;
  }).join('');
}

async function syncWarpHistoryNow(showFeedback = false){
  const badge = document.getElementById('warpHistorySyncBadge');
  const localItems = readLocalWarpHistory();
  try{
    const res = await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'sync', items: localItems }),
    });
    const d = await res.json();
    if(d.ok){
      const serverItems = Array.isArray(d.items) ? d.items : [];
      warpHistoryItems = d.persistent ? serverItems : mergeClientHistoryArrays(localItems, serverItems);
      writeLocalWarpHistory(warpHistoryItems);
      renderWarpHistory();
      if(badge){
        badge.style.color = d.persistent ? 'var(--green)' : 'var(--yellow)';
        badge.textContent = d.persistent ? ('\u2705 \u5DF2\u4E0E\u4E91\u7AEF ' + d.backend + ' \u53CC\u5411\u540C\u6B65 (' + warpHistoryItems.length + ' \u6761)') : ('\u26A0\uFE0F ' + d.backend + ' (' + warpHistoryItems.length + ' \u6761)');
      }
      if(showFeedback) showToast('\u5386\u53F2\u8BB0\u5F55\u5DF2\u53CC\u5411\u540C\u6B65\uFF08\u5171 ' + warpHistoryItems.length + ' \u6761\uFF09');
    }
  }catch(e){
    warpHistoryItems = localItems;
    renderWarpHistory();
    if(badge){
      badge.style.color = 'var(--yellow)';
      badge.textContent = '\u4EC5\u672C\u5730\u6D4F\u89C8\u5668\u7F13\u5B58 (' + warpHistoryItems.length + ' \u6761)';
    }
    if(showFeedback) showToast('\u4E91\u7AEF\u540C\u6B65\u5931\u8D25\uFF0C\u5DF2\u663E\u793A\u672C\u5730\u7F13\u5B58');
  }
}

async function persistWarpHistoryRecord(entry, silent = false){
  const existingLocal = readLocalWarpHistory();
  const mergedLocal = mergeClientHistoryArrays([entry], existingLocal);
  warpHistoryItems = mergedLocal;
  writeLocalWarpHistory(mergedLocal);
  renderWarpHistory();
  try{
    const res = await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'save', item: entry, items: mergedLocal }),
    });
    const d = await res.json();
    if(d.ok && Array.isArray(d.items)){
      warpHistoryItems = d.persistent ? d.items : mergeClientHistoryArrays(d.items, mergedLocal);
      writeLocalWarpHistory(warpHistoryItems);
      renderWarpHistory();
      const badge = document.getElementById('warpHistorySyncBadge');
      if(badge){
        badge.style.color = d.persistent ? 'var(--green)' : 'var(--yellow)';
        badge.textContent = d.persistent ? ('\u2705 \u5DF2\u4E0E\u4E91\u7AEF ' + d.backend + ' \u53CC\u5411\u540C\u6B65 (' + warpHistoryItems.length + ' \u6761)') : ('\u26A0\uFE0F ' + d.backend + ' (' + warpHistoryItems.length + ' \u6761)');
      }
      if(!silent) showToast('\u5DF2\u4FDD\u5B58\u5F53\u524D WireGuard \u4E0E\u5BA2\u6237\u7AEF\u914D\u7F6E\u5230\u5386\u53F2\uFF08\u5171 ' + warpHistoryItems.length + ' \u6761\uFF09');
    }
  }catch{
    if(!silent) showToast('\u5DF2\u4FDD\u5B58\u5230\u672C\u5730\u6D4F\u89C8\u5668\u5386\u53F2\uFF08\u5171 ' + warpHistoryItems.length + ' \u6761\uFF09');
  }
}

async function saveCurrentWarpToHistory(){
  if(!lastWarpProfile || !warpLinkCache){
    showToast('\u8BF7\u5148\u6CE8\u518C/\u751F\u6210\u6216\u8F7D\u5165\u4E00\u4EFD WARP \u914D\u7F6E');
    return;
  }
  const conf = document.getElementById('warpConf')?.value || '';
  const entry = buildWarpHistoryPayload({
    ...lastWarpProfile,
    name: selectedWarpRegion ? ('\u5317\u6781\u72D0-WARP-' + selectedWarpRegion) : '\u5317\u6781\u72D0-WARP-Cloudflare',
    region: selectedWarpRegion,
    avoidRegions: avoidWarpRegions,
    wssTunnel: document.getElementById('cfgWgWssTunnel')?.checked !== false,
    wireguardConf: conf,
    singbox: lastWarpBundle?.singbox || '',
    karing: lastWarpBundle?.karing || '',
    nekobox: lastWarpBundle?.nekobox || '',
    v2rayng: lastWarpBundle?.v2rayng || '',
    wireguardLink: warpLinkCache,
    ...lastWarpFiles,
    confFileName: lastWarpFiles.conf,
    zipFileName: lastWarpFiles.zip,
    singboxFileName: lastWarpFiles.singbox,
  });
  await persistWarpHistoryRecord(entry, false);
}

async function loadWarpHistoryItem(idx){
  const item = warpHistoryItems[idx];
  if(!item || !item.profile) return;
  const opts = item.options || {};
  selectedWarpRegion = opts.region || '';
  avoidWarpRegions = parseAvoidCodeList(opts.avoidRegions || []);
  const avoidInput = document.getElementById('warpAvoidRegionsInput');
  if(avoidInput) avoidInput.value = avoidWarpRegions.join(',');
  const wssBox = document.getElementById('cfgWgWssTunnel');
  if(wssBox && opts.wssTunnel !== undefined) wssBox.checked = Boolean(opts.wssTunnel);
  const strictBox = document.getElementById('warpStrictRegion');
  if(strictBox) strictBox.checked = Boolean(opts.strictRegion);
  const epSel = document.getElementById('warpEndpointSelect');
  if(epSel && (opts.endpoint || item.profile.endpoint)) epSel.value = opts.endpoint || item.profile.endpoint;

  lastWarpProfile = { ...item.profile };
  lastWarpBundle = {
    singbox: item.singbox || '',
    karing: item.karing || '',
    nekobox: item.nekobox || '',
    v2rayng: item.v2rayng || '',
  };
  lastWarpFiles = {
    conf: item.confFileName || 'bjh-warp.conf',
    zip: item.zipFileName || 'bjh-warp.zip',
    singbox: item.singboxFileName || 'beijihu-warp-singbox.json',
    karing: item.karingFileName || 'beijihu-warp-karing.json',
    nekobox: item.nekoboxFileName || 'beijihu-warp-nekobox.json',
    v2rayng: item.v2rayngFileName || 'beijihu-warp-v2rayng.json',
  };
  warpLinkCache = item.wireguardLink || '';
  const confArea = document.getElementById('warpConf');
  if(confArea) confArea.value = item.wireguardConf || '';
  renderActiveWarpClientViewer();
  renderWarpAvoidPills();
  renderWarpRegionQuickPills();
  try{
    const res = await fetch('${base}/api/warp', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        profile: lastWarpProfile,
        ...(epSel?.value ? { endpoint: epSel.value } : {}),
        region: selectedWarpRegion,
        avoidRegions: avoidWarpRegions,
        strictRegion: Boolean(strictBox?.checked),
        wssTunnel: wssBox?.checked !== false,
      }),
    });
    const data = await res.json();
    if(data.ok) applyWarpBundle(data);
  }catch{}
  showToast('\u5DF2\u8F7D\u5165\u5386\u53F2\u8BB0\u5F55\uFF1A' + (item.label || item.id));
}

function downloadWarpHistoryConf(idx){
  const item = warpHistoryItems[idx];
  if(!item || !item.wireguardConf){ showToast('\u8BE5\u8BB0\u5F55\u7F3A\u5C11 .conf \u5185\u5BB9'); return; }
  const filename = item.confFileName || 'bjh-warp.conf';
  downloadBlob(new Blob([item.wireguardConf], { type: 'text/plain;charset=utf-8' }), filename);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + filename);
}

function downloadWarpHistorySingbox(idx){
  const item = warpHistoryItems[idx];
  if(!item){ showToast('\u5386\u53F2\u8BB0\u5F55\u4E0D\u5B58\u5728'); return; }
  const fmt = activeWarpClientFormat || 'singbox';
  const content = item[fmt] || item.singbox || '';
  if(!content){ showToast('\u8BE5\u8BB0\u5F55\u7F3A\u5C11\u5F53\u524D\u5BA2\u6237\u7AEF JSON \u5185\u5BB9\uFF08\u8BF7\u5148\u70B9\u300C\u8F7D\u5165\u300D\u751F\u6210\uFF09'); return; }
  const meta = WARP_CLIENT_META[fmt] || WARP_CLIENT_META.singbox;
  const filename = item[meta.fileKey + 'FileName'] || meta.defaultFile;
  downloadBlob(new Blob([content], { type: 'application/json;charset=utf-8' }), filename);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + filename);
}

async function deleteWarpHistoryByIndex(idx){
  const item = warpHistoryItems[idx];
  if(!item) return;
  warpHistoryItems = warpHistoryItems.filter((_, i) => i !== idx);
  writeLocalWarpHistory(warpHistoryItems);
  renderWarpHistory();
  try{
    const res = await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'delete', id: item.id }),
    });
    const d = await res.json();
    if(d.ok && Array.isArray(d.items) && d.persistent){
      warpHistoryItems = d.items;
      writeLocalWarpHistory(warpHistoryItems);
      renderWarpHistory();
    }
  }catch{}
  showToast('\u5DF2\u5220\u9664\u5E76\u540C\u6B65\u8BE5\u6761\u5386\u53F2\u8BB0\u5F55');
}

async function clearWarpHistoryAll(){
  warpHistoryItems = [];
  writeLocalWarpHistory([]);
  renderWarpHistory();
  try{
    await fetch('${base}/api/warp-history', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'clear' }),
    });
  }catch{}
  showToast('\u5DF2\u6E05\u7A7A WireGuard \u4E0E\u5BA2\u6237\u7AEF\u5386\u53F2\u8BB0\u5F55');
}

function applyWarpBundle(data){
  lastWarpProfile = {
    endpoint: data.endpoint,
    v4: data.v4,
    v6: data.v6,
    peerPublicKey: data.peerPublicKey,
    privateKey: data.privateKey,
    reserved: data.reserved,
  };
  lastWarpBundle = {
    singbox: data.singbox || '',
    karing: data.karing || '',
    nekobox: data.nekobox || '',
    v2rayng: data.v2rayng || '',
  };
  lastWarpFiles = {
    conf: data.confFileName || 'bjh-warp.conf',
    zip: data.zipFileName || 'bjh-warp.zip',
    singbox: data.singboxFileName || 'beijihu-warp-singbox.json',
    karing: data.karingFileName || 'beijihu-warp-karing.json',
    nekobox: data.nekoboxFileName || 'beijihu-warp-nekobox.json',
    v2rayng: data.v2rayngFileName || 'beijihu-warp-v2rayng.json',
  };
  const confArea = document.getElementById('warpConf');
  const conf = data.wireguardConf || data.conf || '';
  if(confArea) confArea.value = conf || '\u751F\u6210\u54CD\u5E94\u4E2D\u7F3A\u5C11 WireGuard \u914D\u7F6E\uFF0C\u8BF7\u91CD\u8BD5\u3002';
  renderActiveWarpClientViewer();
  warpLinkCache = data.wireguardLink || data.link || '';
  const qr = document.getElementById('warpQr');
  const note = document.getElementById('warpQrNote');
  if(data.qrSvg && qr){
    qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qrSvg);
    qr.style.display = 'block';
    if(note) note.innerText = '\u4E8C\u7EF4\u7801\u7F16\u7801\u6807\u51C6 .conf\uFF0C\u4E0D\u542B WARP reserved \u5B57\u8282\uFF1B\u5982\u9700\u6297\u5C01\u9501\u4E0E\u591A\u56FD\u843D\u5730\u5207\u6362\u8BF7\u4F7F\u7528\u4E0B\u65B9\u5B89\u5353 JSON \u9009\u533A\u3002';
  }else if(qr){
    qr.removeAttribute('src');
    qr.style.display = 'none';
    if(note) note.innerText = '\u4E8C\u7EF4\u7801\u751F\u6210\u5931\u8D25\uFF0C\u8BF7\u590D\u5236 .conf \u6587\u4EF6\u5BFC\u5165\u3002';
  }
  updateWarpStatusBanner();
}

async function rebuildWarpProfile(){
  const wssTunnel = document.getElementById('cfgWgWssTunnel')?.checked !== false;
  const strictRegion = Boolean(document.getElementById('warpStrictRegion')?.checked);
  const endpoint = document.getElementById('warpEndpointSelect')?.value || '';
  const avoidList = parseAvoidCodeList(document.getElementById('warpAvoidRegionsInput')?.value || avoidWarpRegions);
  if(!lastWarpProfile){
    try{
      await fetch('${base}/api/settings', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({ wgWssTunnel: wssTunnel, warpRegion: selectedWarpRegion, warpAvoidRegions: avoidList }),
      });
    }catch{}
    updateWarpStatusBanner();
    return;
  }
  try{
    const res = await fetch('${base}/api/warp', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        profile: lastWarpProfile,
        ...(endpoint ? { endpoint } : {}),
        region: selectedWarpRegion,
        avoidRegions: avoidList,
        strictRegion,
        wssTunnel,
      }),
    });
    const data = await res.json();
    if(data.ok){
      applyWarpBundle(data);
      const meta = WARP_REGIONS.find((r) => r.code === selectedWarpRegion);
      showToast(meta ? ('\u5DF2\u5207\u6362 WARP \u843D\u5730\u4E3A ' + meta.flag + ' ' + meta.name) : '\u5DF2\u66F4\u65B0 WARP \u591A\u5BA2\u6237\u7AEF\u914D\u7F6E');
    }
  }catch(e){
    showToast('\u5207\u6362 WARP \u843D\u5730\u5931\u8D25: ' + e.message);
  }
}

function selectWarpRegion(code){
  selectedWarpRegion = code || '';
  renderWarpRegionQuickPills();
  rebuildWarpProfile();
}

function onWarpOptionChange(){
  updateWarpStatusBanner();
  rebuildWarpProfile();
}

async function genWarp(){
  const confArea = document.getElementById('warpConf');
  const clientTa = document.getElementById('warpClientViewer');
  confArea.value = '\u6B63\u5728\u5411 Cloudflare \u7533\u8BF7\u5168\u65B0 WARP \u8282\u70B9\u51ED\u8BC1\u2026';
  if(clientTa) clientTa.value = '\u6B63\u5728\u751F\u6210\u56DB\u6B3E\u5B89\u5353\u5BA2\u6237\u7AEF\u4E13\u5C5E\u914D\u7F6E\u2026';
  warpLinkCache = '';
  document.getElementById('warpQr').removeAttribute('src');
  document.getElementById('warpQr').style.display = 'none';
  document.getElementById('warpQrNote').innerText = '\u6B63\u5728\u751F\u6210\u914D\u7F6E\u4E8C\u7EF4\u7801\u2026';
  try{
    const wssEnabled = document.getElementById('cfgWgWssTunnel')?.checked !== false;
    const strictEnabled = Boolean(document.getElementById('warpStrictRegion')?.checked);
    const endpoint = document.getElementById('warpEndpointSelect')?.value || '';
    const avoidList = parseAvoidCodeList(document.getElementById('warpAvoidRegionsInput')?.value || avoidWarpRegions);
    const qs = new URLSearchParams({
      wss: wssEnabled ? '1' : '0',
      region: selectedWarpRegion || '',
      avoid: avoidList.join(','),
      strict: strictEnabled ? '1' : '0',
      ...(endpoint ? { endpoint } : {}),
    });
    const res = await fetch('${base}/api/warp?' + qs.toString());
    const data = await res.json();
    if(data.ok){
      applyWarpBundle(data);
      const entry = buildWarpHistoryPayload(data);
      await persistWarpHistoryRecord(entry, true);
      showToast('\u5DF2\u751F\u6210 WARP \u4E0E\u5168\u90E8\u5BA2\u6237\u7AEF JSON\uFF0C\u5E76\u8FFD\u52A0\u4FDD\u5B58\u5230\u5386\u53F2\uFF08\u4E0D\u8986\u76D6\u65E7\u8282\u70B9\uFF09');
    }else{
      confArea.value = '\u751F\u6210\u5931\u8D25: ' + (data.error || '\u672A\u77E5\u9519\u8BEF');
      if(clientTa) clientTa.value = '\u751F\u6210\u5931\u8D25\uFF0C\u8BF7\u67E5\u770B\u4E0A\u65B9\u9519\u8BEF\u4FE1\u606F\u5E76\u91CD\u8BD5\u3002';
    }
  }catch(e){
    confArea.value = '\u8BF7\u6C42\u51FA\u9519: ' + e.message;
    if(clientTa) clientTa.value = '\u8BF7\u6C42\u5931\u8D25\uFF0C\u8BF7\u68C0\u67E5\u7F51\u7EDC\u540E\u91CD\u8BD5\u3002';
  }
}

function copyWarpConf(){
  if(!warpLinkCache){showToast('\u8BF7\u5148\u6210\u529F\u751F\u6210 WireGuard \u914D\u7F6E');return;}
  copyText('warpConf');
}

function downloadWarpConf(){
  const text = document.getElementById('warpConf')?.value || '';
  if(!warpLinkCache || !text || !text.includes('[Interface]')){
    showToast('\u8BF7\u5148\u6210\u529F\u751F\u6210 WireGuard \u914D\u7F6E');
    return;
  }
  const filename = lastWarpFiles.conf || 'bjh-warp.conf';
  downloadBlob(new Blob([text], { type: 'text/plain;charset=utf-8' }), filename);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + filename);
}

function downloadWarpZip(){
  const text = document.getElementById('warpConf')?.value || '';
  if(!warpLinkCache || !text || !text.includes('[Interface]')){
    showToast('\u8BF7\u5148\u6210\u529F\u751F\u6210 WireGuard \u914D\u7F6E');
    return;
  }
  const confName = lastWarpFiles.conf || 'bjh-warp.conf';
  const zipName = lastWarpFiles.zip || 'bjh-warp.zip';
  const zipBytes = buildClientZipArchive([{ name: confName, data: text }], { timezone: resolveActiveTimezone() });
  downloadBlob(new Blob([zipBytes], { type: 'application/zip' }), zipName);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + zipName + '\uFF08\u5185\u542B ' + confName + '\uFF09');
}

function copyWarpLink(){
  if(warpLinkCache){
    copyRawText(warpLinkCache, 'wireguard:// \u94FE\u63A5\u5DF2\u590D\u5236\uFF01');
  }else{
    showToast('\u8BF7\u5148\u751F\u6210\u8282\u70B9');
  }
}

updateTimezonePreview();
renderWarpAvoidPills();
renderWarpRegionQuickPills();
renderActiveWarpClientViewer();
renderActiveNodesClientViewer();
syncWarpHistoryNow(false);

async function updatePassword(){
  const pass = document.getElementById('newPass').value;
  const msg = document.getElementById('passMsg');
  if(!pass){ showToast('\u8BF7\u8F93\u5165\u5BC6\u7801'); return; }
  try{
    const res = await fetch('${base}/api/password', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ password: pass }),
    });
    const d = await res.json();
    if(d.ok){
      msg.style.color = 'var(--green)';
      msg.innerText = '\u5BC6\u7801\u4FEE\u6539\u6210\u529F (\u5B58\u50A8\u4E8E ' + d.backend + ')';
    }else{
      msg.style.color = 'var(--red)';
      msg.innerText = d.error || '\u4FEE\u6539\u5931\u8D25';
    }
  }catch(e){
    msg.style.color = 'var(--red)';
    msg.innerText = '\u8BF7\u6C42\u5931\u8D25: ' + e.message;
  }
}

let activeVpsWgClientFormat = 'singbox';
let lastVpsWgBundle = null;
let vpsWgPeersList = [];

function renderActiveVpsWgClientViewer(){
  const ta = document.getElementById('vpsWgClientViewer');
  if(!ta) return;
  const text = lastVpsWgBundle ? (lastVpsWgBundle[activeVpsWgClientFormat] || '') : '';
  ta.value = text || '\u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\u540E\u5728\u6B64\u751F\u6210\u56DB\u6B3E\u5B89\u5353\u5BA2\u6237\u7AEF\u4E13\u5C5E\u914D\u7F6E\u3002';
}

function selectVpsWgClientFormat(fmt, button){
  activeVpsWgClientFormat = fmt;
  document.querySelectorAll('#vpsWgClientSelectorBar .tab-btn').forEach(b => b.classList.remove('active'));
  if(button) button.classList.add('active');
  renderActiveVpsWgClientViewer();
}

function downloadActiveVpsWgClientJson(){
  const text = document.getElementById('vpsWgClientViewer')?.value || '';
  if(!text || !text.trim().startsWith('{')){
    showToast('\u8BF7\u5148\u6CE8\u518C\u4E00\u4E2A VPS WireGuard \u8282\u70B9');
    return;
  }
  const fname = (lastVpsWgBundle && lastVpsWgBundle[activeVpsWgClientFormat + 'FileName']) || ('beijihu-vpswg-' + activeVpsWgClientFormat + '.json');
  downloadBlob(new Blob([text], { type: 'application/json;charset=utf-8' }), fname);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + fname);
}

function renderVpsWgPeers(){
  const box = document.getElementById('vpsWgPeerList');
  if(!box) return;
  if(!vpsWgPeersList.length){
    box.innerHTML = '<div style="color:var(--muted);padding:12px;text-align:center;">\u6682\u65E0\u5DF2\u6CE8\u518C VPS WireGuard \u8BBE\u5907\uFF1B\u5728\u652F\u6301\u7684 VPS / Docker \u5E73\u53F0\u70B9\u51FB\u4E0A\u65B9\u300C\u26A1 \u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\u300D\u5373\u53EF\u5206\u914D\u3002</div>';
    return;
  }
  box.innerHTML = vpsWgPeersList.map((p) => \`
    <div class="node-card">
      <div class="node-info">
        <div class="node-name">
          <span class="tag-badge tag-best">VPS WG</span>
          <span>\${escapeMarkup(p.name || p.id)}</span>
        </div>
        <div class="node-detail">\u5185\u7F51 IP: \${escapeMarkup(p.v4 || '')} \xB7 IPv6: \${escapeMarkup(p.v6 || '')} \xB7 \u516C\u94A5: \${escapeMarkup((p.publicKey || '').slice(0, 16))}\u2026 \xB7 \u65F6\u95F4: \${escapeMarkup(p.createdAt ? formatDateInActiveTz(p.createdAt) : '')}</div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" type="button" onclick="deleteVpsWgPeer('\${escapeMarkup(p.id)}')">\u{1F5D1}\uFE0F \u5220\u9664\u8BBE\u5907</button>
      </div>
    </div>
  \`).join('');
}

async function loadVpsWgState(showFeedback){
  try{
    const res = await fetch('${base}/api/vps-wg?setup=1');
    const d = await res.json();
    if(d && d.ok){
      vpsWgPeersList = Array.isArray(d.peers) ? d.peers : [];
      renderVpsWgPeers();
      const epInput = document.getElementById('vpsWgEndpointHost');
      if(epInput && d.endpointHost && !epInput.value) epInput.value = d.endpointHost;
      const portInput = document.getElementById('vpsWgListenPort');
      if(portInput && d.listenPort) portInput.value = String(d.listenPort);
      if(d.serverSetup && d.serverSetup.wg0Conf){
        const sc = document.getElementById('vpsWgServerConf');
        if(sc && !sc.value) sc.value = d.serverSetup.wg0Conf;
      }
      if(showFeedback) showToast('\u5DF2\u5237\u65B0 VPS WireGuard \u72B6\u6001\uFF08\u5171 ' + vpsWgPeersList.length + ' \u53F0\u8BBE\u5907\uFF09');
    }
  }catch(e){
    if(showFeedback) showToast('\u5237\u65B0 VPS WireGuard \u72B6\u6001\u5931\u8D25: ' + e.message);
  }
}

async function registerVpsWgNode(){
  const confArea = document.getElementById('vpsWgConf');
  const qr = document.getElementById('vpsWgQr');
  const note = document.getElementById('vpsWgQrNote');
  if(!UDP_RELAY_SUPPORTED){
    showToast('\u5F53\u524D\u5E73\u53F0\u4E0D\u652F\u6301\u51FA\u7AD9 UDP\uFF0C\u8BF7\u5728 Docker / VPS \u5E73\u53F0\u8FD0\u884C\u4E00\u952E\u6CE8\u518C');
    return;
  }
  const peerName = (document.getElementById('vpsWgPeerName')?.value || '').trim();
  const endpointHost = (document.getElementById('vpsWgEndpointHost')?.value || '').trim();
  const listenPort = Number(document.getElementById('vpsWgListenPort')?.value || 51820) || 51820;
  const serverPublicKey = (document.getElementById('vpsWgCustomPub')?.value || '').trim();
  const wssTunnel = Boolean(document.getElementById('vpsWgWssTunnel')?.checked);
  if(confArea) confArea.value = '\u6B63\u5728\u751F\u6210 X25519 \u5BC6\u94A5\u5BF9\u4E0E\u5206\u914D WireGuard Peer\u2026';
  try{
    const res = await fetch('${base}/api/vps-wg', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({
        action: 'register',
        peerName,
        endpointHost,
        listenPort,
        serverPublicKey,
        wssTunnel,
        region: selectedWarpRegion || '',
        strictRegion: Boolean(document.getElementById('warpStrictRegion')?.checked),
      }),
    });
    const d = await res.json();
    if(!d.ok){
      if(confArea) confArea.value = '\u6CE8\u518C\u5931\u8D25: ' + (d.error || '\u672A\u77E5\u9519\u8BEF');
      showToast(d.error || '\u6CE8\u518C\u5931\u8D25');
      return;
    }
    lastVpsWgBundle = d;
    if(confArea) confArea.value = d.conf || d.wireguardConf || '';
    if(qr && d.qrSvg){
      qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(d.qrSvg);
      qr.style.display = 'block';
    }
    if(note) note.textContent = '\u5DF2\u751F\u6210 ' + (d.v4 || '') + ' \u4E13\u5C5E\u914D\u7F6E\uFF0C\u53EF\u626B\u7801\u6216\u5BFC\u51FA\u56DB\u7AEF JSON\uFF08\u542B PSK \u4E0E WSS UDP Relay \u652F\u6301\uFF09\u3002';
    renderActiveVpsWgClientViewer();
    if(d.serverSetup){
      const addCmd = document.getElementById('vpsWgAddCmd');
      const srvConf = document.getElementById('vpsWgServerConf');
      if(addCmd) addCmd.value = d.serverSetup.wgAddPeerCmd || '';
      if(srvConf) srvConf.value = d.serverSetup.wg0Conf || '';
    }
    vpsWgPeersList = Array.isArray(d.peers) ? d.peers : vpsWgPeersList;
    renderVpsWgPeers();
    showToast('\u5DF2\u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\uFF1A' + (d.v4 || ''));
  }catch(e){
    if(confArea) confArea.value = '\u8BF7\u6C42\u5F02\u5E38: ' + e.message;
    showToast('\u6CE8\u518C\u5F02\u5E38: ' + e.message);
  }
}

async function deleteVpsWgPeer(id){
  try{
    const res = await fetch('${base}/api/vps-wg', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'delete', id }),
    });
    const d = await res.json();
    if(d.ok){
      vpsWgPeersList = Array.isArray(d.peers) ? d.peers : [];
      renderVpsWgPeers();
      showToast('\u5DF2\u5220\u9664 WireGuard Peer \u8BBE\u5907');
    }
  }catch(e){
    showToast('\u5220\u9664\u5931\u8D25: ' + e.message);
  }
}

async function resetVpsWgAll(){
  try{
    const res = await fetch('${base}/api/vps-wg', {
      method: 'POST',
      headers: {'content-type': 'application/json'},
      body: JSON.stringify({ action: 'reset' }),
    });
    const d = await res.json();
    if(d.ok){
      lastVpsWgBundle = null;
      vpsWgPeersList = [];
      renderVpsWgPeers();
      renderActiveVpsWgClientViewer();
      const confArea = document.getElementById('vpsWgConf');
      if(confArea) confArea.value = '';
      const addCmd = document.getElementById('vpsWgAddCmd');
      if(addCmd) addCmd.value = '';
      const srvConf = document.getElementById('vpsWgServerConf');
      if(srvConf) srvConf.value = '';
      showToast('\u5DF2\u91CD\u7F6E VPS WireGuard \u670D\u52A1\u7AEF\u5BC6\u94A5\u4E0E\u8BBE\u5907\u5217\u8868');
    }
  }catch(e){
    showToast('\u91CD\u7F6E\u5931\u8D25: ' + e.message);
  }
}

function downloadVpsWgConf(){
  const text = document.getElementById('vpsWgConf')?.value || '';
  if(!text || !text.includes('[Interface]')){ showToast('\u8BF7\u5148\u6CE8\u518C VPS WireGuard \u8282\u70B9'); return; }
  const fname = (lastVpsWgBundle && lastVpsWgBundle.confFileName) || 'bjh-vps.conf';
  downloadBlob(new Blob([text], { type: 'text/plain;charset=utf-8' }), fname);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + fname);
}

function downloadVpsWgZip(){
  const text = document.getElementById('vpsWgConf')?.value || '';
  if(!text || !text.includes('[Interface]')){ showToast('\u8BF7\u5148\u6CE8\u518C VPS WireGuard \u8282\u70B9'); return; }
  const cname = (lastVpsWgBundle && lastVpsWgBundle.confFileName) || 'bjh-vps.conf';
  const zname = (lastVpsWgBundle && lastVpsWgBundle.zipFileName) || 'bjh-vps.zip';
  const zipBytes = buildClientZipArchive([{ name: cname, data: text }], { timezone: resolveActiveTimezone() });
  downloadBlob(new Blob([zipBytes], { type: 'application/zip' }), zname);
  showToast('\u5DF2\u5F00\u59CB\u4E0B\u8F7D ' + zname);
}

function copyVpsWgLink(){
  const link = (lastVpsWgBundle && (lastVpsWgBundle.wireguardLink || lastVpsWgBundle.link)) || '';
  if(!link){ showToast('\u8BF7\u5148\u6CE8\u518C VPS WireGuard \u8282\u70B9'); return; }
  copyRawText(link, 'VPS WireGuard \u5206\u4EAB\u94FE\u63A5\u5DF2\u590D\u5236\uFF01');
}

function updateDockerTemplates(){
  const rawOwner = (document.getElementById('dockerGhOwner')?.value || 'your-github-username').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '-') || 'your-github-username';
  const rawRepo = (document.getElementById('dockerGhRepo')?.value || 'beijihu').trim().toLowerCase().replace(/[^a-z0-9._-]/g, '-') || 'beijihu';
  const img = 'ghcr.io/' + rawOwner + '/' + rawRepo + ':latest';
  const imgInput = document.getElementById('dockerImageOut');
  if(imgInput) imgInput.value = img;
  const composeEl = document.getElementById('dockerComposeOut');
  if(composeEl){
    composeEl.value = [
      'services:',
      '  beijihu:',
      '    image: ' + img,
      '    restart: unless-stopped',
      '    ports:',
      '      - "8787:8787"',
      '    volumes:',
      '      - beijihu_data:/data',
      '    environment:',
      '      UUID: "\u8BF7\u66FF\u6362\u4E3A\u4F60\u768436\u4F4DUUID"',
      '      PASSWORD: "\u8BF7\u66FF\u6362\u4E3A\u9AD8\u5F3A\u5EA6\u5BC6\u7801"',
      '      DEPLOY_PLATFORM: "docker"',
      '      PREFERRED_IPS: "direct"',
      '      TLS_MODE: "auto"',
      '      TIMEZONE: "Asia/Shanghai"',
      '      WS_PATH: "/vless"',
      '      DISABLE_EARLY_DATA: "true"',
      '      DATA_DIR: "/data"',
      '      PORT: "8787"',
      '',
      'volumes:',
      '  beijihu_data:',
      '    driver: local',
    ].join('\\n');
  }
  const wfEl = document.getElementById('dockerWorkflowOut');
  if(wfEl && !wfEl.dataset.initialized){
    wfEl.dataset.initialized = '1';
    const d = String.fromCharCode(36);
    wfEl.value = [
      'name: Build and Publish Docker Image',
      '',
      'on:',
      '  workflow_dispatch:',
      '    inputs:',
      '      tag:',
      '        description: "Image tag (default latest)"',
      '        required: false',
      '        default: "latest"',
      '        type: string',
      '      platforms:',
      '        description: "Target platforms"',
      '        required: false',
      '        default: "linux/amd64,linux/arm64"',
      '        type: choice',
      '        options:',
      '          - "linux/amd64,linux/arm64"',
      '          - "linux/amd64"',
      '          - "linux/arm64"',
      '  push:',
      '    branches: [main, master]',
      '    tags: ["v*"]',
      '',
      'permissions:',
      '  contents: read',
      '  packages: write',
      '',
      'jobs:',
      '  docker:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      '      - uses: actions/checkout@v4',
      '      - uses: docker/setup-qemu-action@v3',
      '      - uses: docker/setup-buildx-action@v3',
      '      - id: meta_name',
      '        run: |',
      '          FULL_REPO=' + d + '(echo "' + d + '{{ github.repository }}" | tr "[:upper:]" "[:lower:]")',
      '          echo "ghcr_image=ghcr.io/' + d + '{FULL_REPO}" >> "' + d + 'GITHUB_OUTPUT"',
      '      - uses: docker/login-action@v3',
      '        with:',
      '          registry: ghcr.io',
      '          username: ' + d + '{{ github.actor }}',
      '          password: ' + d + '{{ secrets.GITHUB_TOKEN }}',
      '      - id: meta',
      '        uses: docker/metadata-action@v5',
      '        with:',
      '          images: ' + d + '{{ steps.meta_name.outputs.ghcr_image }}',
      '          tags: |',
      '            type=raw,value=latest,enable={{is_default_branch}}',
      '            type=raw,value=' + d + "{{ inputs.tag || 'latest' }},enable=" + d + "{{ github.event_name == 'workflow_dispatch' }}",
      '            type=ref,event=branch',
      '            type=semver,pattern={{version}}',
      '            type=sha,prefix=sha-',
      '      - uses: docker/build-push-action@v6',
      '        with:',
      '          context: .',
      '          file: ./Dockerfile',
      '          platforms: ' + d + "{{ inputs.platforms || 'linux/amd64,linux/arm64' }}",
      '          push: true',
      '          provenance: false',
      '          sbom: false',
      '          tags: ' + d + '{{ steps.meta.outputs.tags }}',
      '          labels: ' + d + '{{ steps.meta.outputs.labels }}',
      '          cache-from: type=gha',
      '          cache-to: type=gha,mode=max',
    ].join('\\n');
  }
}

updateDockerTemplates();
loadVpsWgState(false);
loadNodes();
</script>
</body>
</html>`;
}

// src/vps-wg.js
var WG_KEY_RE = /^[A-Za-z0-9+/]{42,44}=$/;
var DEFAULT_SUBNET_PREFIX = "10.66.66";
var DEFAULT_V6_PREFIX = "fd42:42:42::";
var DEFAULT_PORT = 51820;
var DEFAULT_MTU = 1280;
var DEFAULT_DNS = "8.8.8.8, 1.1.1.1";
var WSS_TUNNEL_TAG2 = "\u5317\u6781\u72D0-VPS-WSS-TLS13-443";
function toB642(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
async function generateX25519KeyPair2() {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const privateKey = toB642(pkcs8.slice(-32));
  const publicKey = toB642(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
  return { privateKey, publicKey };
}
function generatePresharedKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return toB642(bytes);
}
function sanitizeEndpoint(raw, defaultPort = DEFAULT_PORT) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end === -1) return "";
    const host = s.slice(1, end).trim();
    const rest = s.slice(end + 1).trim();
    const port = rest.startsWith(":") ? Number(rest.slice(1)) : defaultPort;
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return "";
    return `[${host}]:${port}`;
  }
  const firstColon = s.indexOf(":");
  const lastColon = s.lastIndexOf(":");
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = s.slice(0, lastColon).trim();
    const port = Number(s.slice(lastColon + 1).trim());
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return "";
    return `${host}:${port}`;
  }
  return `${s.replace(/[/:?#\s].*$/, "")}:${defaultPort}`;
}
function splitEndpointHostPort2(endpoint, defaultPort = DEFAULT_PORT) {
  const clean = sanitizeEndpoint(endpoint, defaultPort);
  if (!clean) return { server: "", port: defaultPort };
  if (clean.startsWith("[")) {
    const end = clean.indexOf("]");
    return {
      server: clean.slice(1, end),
      port: Number(clean.slice(end + 2)) || defaultPort
    };
  }
  const idx = clean.lastIndexOf(":");
  return {
    server: clean.slice(0, idx),
    port: Number(clean.slice(idx + 1)) || defaultPort
  };
}
function sanitizeSubnetPrefix(raw) {
  const clean = String(raw || "").trim();
  const match = clean.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.\d{1,3}(?:\/\d{1,2})?)?$/);
  if (!match) return DEFAULT_SUBNET_PREFIX;
  const octets = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (octets.some((n) => n < 0 || n > 255)) return DEFAULT_SUBNET_PREFIX;
  return octets.join(".");
}
function sanitizeWgPublicKey(raw) {
  const s = String(raw || "").trim();
  return WG_KEY_RE.test(s) ? s : "";
}
function sanitizeIface(raw) {
  const s = String(raw || "wg0").trim();
  return /^wg[0-9a-z_-]{0,12}$/i.test(s) ? s : "wg0";
}
var memoryVpsWgState = null;
function defaultStateFromEnv(env = {}) {
  const port = Math.max(1, Math.min(Number(env.WG_VPS_PORT) || DEFAULT_PORT, 65535));
  return {
    iface: sanitizeIface(env.WG_VPS_INTERFACE || "wg0"),
    endpoint: env.WG_VPS_ENDPOINT ? sanitizeEndpoint(env.WG_VPS_ENDPOINT, port) : "",
    port,
    subnetPrefix: sanitizeSubnetPrefix(env.WG_VPS_SUBNET || DEFAULT_SUBNET_PREFIX),
    v6Prefix: DEFAULT_V6_PREFIX,
    dns: String(env.WG_VPS_DNS || DEFAULT_DNS).trim() || DEFAULT_DNS,
    mtu: Math.max(576, Math.min(Number(env.WG_VPS_MTU) || DEFAULT_MTU, 1500)),
    publicKey: sanitizeWgPublicKey(env.WG_VPS_PUBLIC_KEY || ""),
    privateKey: "",
    nextHostOctet: 2,
    peers: []
  };
}
async function loadVpsWgConfig(env = {}) {
  const state = defaultStateFromEnv(env);
  let persisted = null;
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ?").bind("vps_wg_config").first();
      if (row && row.value) persisted = JSON.parse(String(row.value));
    } catch {
    }
  }
  if (!persisted && env.KV && typeof env.KV.get === "function") {
    try {
      const raw = await env.KV.get("vps_wg_config");
      if (raw) persisted = JSON.parse(raw);
    } catch {
    }
  }
  if (!persisted && memoryVpsWgState) {
    persisted = memoryVpsWgState;
  }
  if (persisted && typeof persisted === "object") {
    if (persisted.iface) state.iface = sanitizeIface(persisted.iface);
    if (persisted.port && !env.WG_VPS_PORT) {
      state.port = Math.max(1, Math.min(Number(persisted.port) || DEFAULT_PORT, 65535));
    }
    if (persisted.endpoint && !env.WG_VPS_ENDPOINT) {
      state.endpoint = sanitizeEndpoint(persisted.endpoint, state.port);
    }
    if (persisted.subnetPrefix && !env.WG_VPS_SUBNET) {
      state.subnetPrefix = sanitizeSubnetPrefix(persisted.subnetPrefix);
    }
    if (persisted.dns && !env.WG_VPS_DNS) state.dns = String(persisted.dns).trim() || DEFAULT_DNS;
    if (persisted.mtu) state.mtu = Math.max(576, Math.min(Number(persisted.mtu) || DEFAULT_MTU, 1500));
    if (persisted.publicKey && !env.WG_VPS_PUBLIC_KEY) {
      state.publicKey = sanitizeWgPublicKey(persisted.publicKey);
    }
    if (persisted.privateKey && typeof persisted.privateKey === "string") {
      state.privateKey = persisted.privateKey.trim();
    }
    if (Number.isInteger(Number(persisted.nextHostOctet)) && Number(persisted.nextHostOctet) >= 2) {
      state.nextHostOctet = Math.min(254, Number(persisted.nextHostOctet));
    }
    if (Array.isArray(persisted.peers)) {
      state.peers = persisted.peers.slice(0, 50);
    }
  }
  return state;
}
async function saveVpsWgConfig(env = {}, updates = {}) {
  const current = await loadVpsWgConfig(env);
  const next = { ...current };
  if (updates.iface !== void 0) next.iface = sanitizeIface(updates.iface);
  if (updates.port !== void 0) {
    const p = Number(updates.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) {
      throw new Error("WireGuard \u76D1\u542C\u7AEF\u53E3\u5FC5\u987B\u5728 1\u201365535 \u4E4B\u95F4");
    }
    next.port = p;
  }
  if (updates.endpoint !== void 0) {
    const rawEp = String(updates.endpoint || "").trim();
    if (!rawEp) {
      next.endpoint = "";
    } else {
      const cleanEp = sanitizeEndpoint(rawEp, next.port);
      if (!cleanEp) throw new Error("VPS Endpoint \u683C\u5F0F\u65E0\u6548\uFF08\u793A\u4F8B\uFF1A1.2.3.4:51820 \u6216 wg.example.com:51820\uFF09");
      next.endpoint = cleanEp;
    }
  }
  if (updates.publicKey !== void 0) {
    const rawPk = String(updates.publicKey || "").trim();
    if (!rawPk) {
      next.publicKey = "";
    } else {
      const cleanPk = sanitizeWgPublicKey(rawPk);
      if (!cleanPk) throw new Error("VPS \u670D\u52A1\u7AEF\u516C\u94A5\u683C\u5F0F\u65E0\u6548\uFF08\u5E94\u4E3A 44 \u4F4D Base64 X25519 \u516C\u94A5\uFF09");
      next.publicKey = cleanPk;
    }
  }
  if (updates.privateKey !== void 0) {
    next.privateKey = String(updates.privateKey || "").trim();
  }
  if (updates.subnetPrefix !== void 0 || updates.subnet !== void 0) {
    next.subnetPrefix = sanitizeSubnetPrefix(updates.subnetPrefix ?? updates.subnet);
  }
  if (updates.dns !== void 0) {
    next.dns = String(updates.dns || DEFAULT_DNS).trim().slice(0, 120) || DEFAULT_DNS;
  }
  if (updates.mtu !== void 0) {
    next.mtu = Math.max(576, Math.min(Number(updates.mtu) || DEFAULT_MTU, 1500));
  }
  if (updates.nextHostOctet !== void 0) {
    const oct = Number(updates.nextHostOctet);
    if (Number.isInteger(oct) && oct >= 2 && oct <= 254) next.nextHostOctet = oct;
  }
  if (Array.isArray(updates.peers)) {
    next.peers = updates.peers.slice(0, 50);
  }
  memoryVpsWgState = next;
  const serialized = JSON.stringify(next);
  if (env.DB && typeof env.DB.prepare === "function") {
    try {
      await env.DB.prepare("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)").run();
      await env.DB.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).bind("vps_wg_config", serialized).run();
      return { backend: "D1", persistent: true, config: next };
    } catch {
    }
  }
  if (env.KV && typeof env.KV.put === "function") {
    try {
      await env.KV.put("vps_wg_config", serialized);
      return { backend: "KV", persistent: true, config: next };
    } catch {
    }
  }
  return { backend: "\u5185\u5B58\u4F1A\u8BDD (\u5EFA\u8BAE\u6302\u8F7D /data \u6216\u7ED1\u5B9A KV \u6301\u4E45\u4FDD\u5B58)", persistent: false, config: next };
}
function sanitizePeerSummary(p) {
  if (!p || typeof p !== "object") return null;
  const octet = Number(p.octet) || 0;
  const id = String(p.id || `vpswg-${octet || "peer"}`).trim();
  const name = String(p.name || p.label || `\u5317\u6781\u72D0-VPS-WG-${octet || "peer"}`).trim();
  return {
    id,
    name,
    label: p.label || name,
    octet,
    publicKey: p.publicKey || "",
    v4: p.v4 || "",
    v6: p.v6 || "",
    createdAt: p.createdAt || ""
  };
}
function buildVpsWgServerSetup(cfg = {}, latestPeer = null) {
  const iface = sanitizeIface(cfg.iface || "wg0");
  const listenPort = Number(cfg.port) || DEFAULT_PORT;
  const serverPrivateKey = cfg.privateKey || "<\u66FF\u6362\u4E3A\u4F60\u7684_VPS_WireGuard_PrivateKey>";
  const peers = Array.isArray(cfg.peers) ? cfg.peers : [];
  const wg0Conf = buildHostWgSetupScript({
    privateKey: serverPrivateKey,
    subnetPrefix: cfg.subnetPrefix || DEFAULT_SUBNET_PREFIX,
    v6Prefix: cfg.v6Prefix || DEFAULT_V6_PREFIX,
    port: listenPort,
    iface,
    peers
  });
  let wgAddPeerCmd = "";
  if (latestPeer && latestPeer.publicKey) {
    const allowed = [latestPeer.v4, latestPeer.v6].filter(Boolean).join(",");
    wgAddPeerCmd = latestPeer.presharedKey ? `wg set ${iface} peer ${latestPeer.publicKey} preshared-key <(echo '${latestPeer.presharedKey}') allowed-ips ${allowed}` : `wg set ${iface} peer ${latestPeer.publicKey} allowed-ips ${allowed}`;
  }
  return {
    iface,
    listenPort,
    serverPublicKey: cfg.publicKey || "",
    wg0Conf,
    wgAddPeerCmd
  };
}
function redactPublicConfig(cfg) {
  return {
    iface: cfg.iface,
    endpoint: cfg.endpoint,
    port: cfg.port,
    subnetPrefix: cfg.subnetPrefix,
    v6Prefix: cfg.v6Prefix,
    dns: cfg.dns,
    mtu: cfg.mtu,
    publicKey: cfg.publicKey,
    hasServerPrivateKey: Boolean(cfg.privateKey),
    nextHostOctet: cfg.nextHostOctet,
    registeredCount: Array.isArray(cfg.peers) ? cfg.peers.length : 0
  };
}
async function deleteVpsWgPeer(env = {}, targetId = "") {
  const cleanId = String(targetId || "").trim();
  const current = await loadVpsWgConfig(env);
  const nextPeers = (current.peers || []).filter((p) => {
    const summary = sanitizePeerSummary(p);
    return summary && summary.id !== cleanId;
  });
  const saved = await saveVpsWgConfig(env, { peers: nextPeers });
  return {
    ok: true,
    backend: saved.backend,
    persistent: saved.persistent,
    config: redactPublicConfig(saved.config),
    peers: (saved.config.peers || []).map(sanitizePeerSummary).filter(Boolean),
    serverSetup: buildVpsWgServerSetup(saved.config)
  };
}
async function resetVpsWgConfig(env = {}) {
  memoryVpsWgState = null;
  const saved = await saveVpsWgConfig(env, {
    endpoint: "",
    publicKey: "",
    privateKey: "",
    nextHostOctet: 2,
    peers: []
  });
  return {
    ok: true,
    backend: saved.backend,
    persistent: saved.persistent,
    initialized: false,
    serverPublicKey: "",
    config: redactPublicConfig(saved.config),
    peers: []
  };
}
async function detectVpsWgCapabilities({
  env = {},
  platform = "cloudflare",
  udpRelaySupported = false,
  reqHost = "",
  vpsWgHost = null
} = {}) {
  const activePlatform = String(env.DEPLOY_PLATFORM || platform || "cloudflare").toLowerCase();
  const saved = await loadVpsWgConfig(env);
  const canHostNode = Boolean(udpRelaySupported) && activePlatform !== "cloudflare" && activePlatform !== "vercel";
  let kernel = {
    runtime: canHostNode ? "node" : activePlatform,
    wgCliAvailable: false,
    wgInterfaceUp: false,
    iface: saved.iface,
    listenPort: null,
    publicKey: ""
  };
  let detectedPublicIp = "";
  if (canHostNode && vpsWgHost) {
    const [kProbe, pubIp] = await Promise.all([
      typeof vpsWgHost.probeKernelInterface === "function" ? vpsWgHost.probeKernelInterface(saved.iface).catch(() => kernel) : kernel,
      !saved.endpoint && typeof vpsWgHost.detectPublicIp === "function" ? vpsWgHost.detectPublicIp().catch(() => "") : ""
    ]);
    kernel = { ...kernel, ...kProbe };
    detectedPublicIp = pubIp || "";
  }
  const effectivePort = kernel.listenPort || saved.port || DEFAULT_PORT;
  const fallbackHost = detectedPublicIp || String(reqHost || "").split(":")[0] || "";
  const suggestedEndpoint = saved.endpoint || (fallbackHost && !/^(?:localhost|127\.0\.0\.1|0\.0\.0\.0)$/i.test(fallbackHost) ? `${fallbackHost}:${effectivePort}` : "");
  const effectivePublicKey = kernel.publicKey || saved.publicKey || "";
  let mode = "unsupported";
  let statusText = "";
  if (!canHostNode) {
    mode = "unsupported";
    statusText = activePlatform === "vercel" ? "\u5F53\u524D\u4E3A Vercel Serverless \u73AF\u5883\uFF0C\u4E0D\u652F\u6301\u672C\u673A UDP/WireGuard \u670D\u52A1\u7AEF\uFF0C\u8BF7\u6539\u7528 Docker / cloady.io / VPS \u90E8\u7F72\uFF0C\u6216\u624B\u52A8\u586B\u5165\u5916\u90E8 VPS \u516C\u94A5/Endpoint \u751F\u6210\u5BA2\u6237\u7AEF\u914D\u7F6E\u3002" : "\u5F53\u524D\u4E3A Cloudflare Workers / Pages \u8FB9\u7F18\u65E0\u670D\u52A1\u5668\u73AF\u5883\uFF0C\u4E0D\u5141\u8BB8\u76F4\u63A5\u8FD0\u884C\u672C\u673A WireGuard \u670D\u52A1\u7AEF\u6216\u975E 53 UDP \u4E2D\u7EE7\u3002\u8BF7\u4F7F\u7528 Docker / cloady.io / VPS \u90E8\u7F72\u542F\u7528\u4E00\u952E\u6CE8\u518C\uFF0C\u6216\u4F7F\u7528\u4E0A\u65B9 WARP \u6CE8\u518C\u3002";
  } else if (kernel.wgInterfaceUp) {
    mode = "kernel";
    statusText = `\u2705 \u5BBF\u4E3B\u673A\u5185\u6838\u63A5\u53E3 ${kernel.iface} \u5DF2\u8FD0\u884C\uFF08\u7AEF\u53E3 ${effectivePort}\uFF09\uFF0C\u70B9\u51FB\u4E00\u952E\u6CE8\u518C\u5C06\u5B9E\u65F6\u4E0B\u53D1\u5BA2\u6237\u7AEF\u5BC6\u94A5\u5E76\u5199\u5165\u5185\u6838 Peer \u767D\u540D\u5355\u3002`;
  } else {
    mode = "container";
    statusText = "\u{1F433} \u5DF2\u8FD0\u884C\u5728 Node.js / Docker \u5BB9\u5668\u73AF\u5883\uFF08\u652F\u6301 TCP 443 WSS-UDP \u4E2D\u7EE7 & \u5BA2\u6237\u7AEF\u4E00\u952E\u6CE8\u518C\uFF09\uFF1A\u53EF\u70B9\u51FB\u300C\u{1F511} \u4E00\u952E\u751F\u6210\u670D\u52A1\u7AEF wg0.conf\u300D\u5728\u5BBF\u4E3B\u673A\u542F\u7528\u5185\u6838 WireGuard\uFF0C\u6216\u76F4\u63A5\u586B\u5165\u5DF2\u6709 VPS \u7684\u516C\u94A5\u4E0E Endpoint \u4E00\u952E\u6CE8\u518C\u8282\u70B9\u3002";
  }
  const peers = (saved.peers || []).map(sanitizePeerSummary).filter(Boolean);
  const mergedCfg = {
    ...saved,
    endpoint: saved.endpoint || suggestedEndpoint,
    port: effectivePort,
    publicKey: effectivePublicKey
  };
  return {
    supported: canHostNode,
    platform: activePlatform,
    mode,
    statusText,
    kernel,
    detectedPublicIp,
    suggestedEndpoint,
    effectivePublicKey,
    serverReady: Boolean(effectivePublicKey && (saved.endpoint || suggestedEndpoint)),
    peers,
    ...effectivePublicKey ? { serverSetup: buildVpsWgServerSetup(mergedCfg) } : {},
    config: redactPublicConfig(mergedCfg)
  };
}
function buildHostWgSetupScript({ privateKey, subnetPrefix, v6Prefix, port, iface, peers = [] }) {
  const peerBlocks = peers.map(
    (p) => `
[Peer]
# ${p.label || p.v4}
PublicKey = ${p.publicKey}
${p.presharedKey ? `PresharedKey = ${p.presharedKey}
` : ""}AllowedIPs = ${p.v4}, ${p.v6}
`
  ).join("");
  return [
    `[Interface]`,
    `PrivateKey = ${privateKey}`,
    `Address = ${subnetPrefix}.1/24, ${v6Prefix}1/64`,
    `ListenPort = ${port}`,
    `SaveConfig = false`,
    `PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -A FORWARD -i %i -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE`,
    `PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE`,
    peerBlocks
  ].join("\n");
}
async function initVpsWgServer({
  env = {},
  platform = "docker",
  udpRelaySupported = false,
  reqHost = "",
  vpsWgHost = null,
  overrides = {}
} = {}) {
  const current = await loadVpsWgConfig(env);
  const { privateKey, publicKey } = await generateX25519KeyPair2();
  let detectedIp = "";
  if (!overrides.endpoint && !current.endpoint && vpsWgHost && typeof vpsWgHost.detectPublicIp === "function") {
    detectedIp = await vpsWgHost.detectPublicIp().catch(() => "");
  }
  const cleanPort = Math.max(1, Math.min(Number(overrides.port || current.port || DEFAULT_PORT), 65535));
  const fallbackHost = detectedIp || String(reqHost || "").split(":")[0] || "YOUR_VPS_IP";
  const endpoint = overrides.endpoint ? sanitizeEndpoint(overrides.endpoint, cleanPort) : current.endpoint || `${fallbackHost}:${cleanPort}`;
  const subnetPrefix = sanitizeSubnetPrefix(overrides.subnetPrefix || overrides.subnet || current.subnetPrefix);
  const dns = String(overrides.dns || current.dns || DEFAULT_DNS).trim() || DEFAULT_DNS;
  const mtu = Math.max(576, Math.min(Number(overrides.mtu || current.mtu || DEFAULT_MTU), 1500));
  const iface = sanitizeIface(overrides.iface || current.iface);
  const saved = await saveVpsWgConfig(env, {
    iface,
    port: cleanPort,
    endpoint,
    subnetPrefix,
    dns,
    mtu,
    publicKey,
    privateKey
  });
  const serverConf = buildHostWgSetupScript({
    privateKey,
    subnetPrefix,
    v6Prefix: saved.config.v6Prefix,
    port: cleanPort,
    iface,
    peers: saved.config.peers
  });
  const oneLineInstallCmd = [
    `cat <<'EOF' > /etc/wireguard/${iface}.conf`,
    serverConf.trim(),
    `EOF`,
    `chmod 600 /etc/wireguard/${iface}.conf && wg-quick down ${iface} 2>/dev/null || true; wg-quick up ${iface}`
  ].join("\n");
  const caps = await detectVpsWgCapabilities({ env, platform, udpRelaySupported, reqHost, vpsWgHost });
  return {
    ok: true,
    backend: saved.backend,
    persistent: saved.persistent,
    publicKey,
    endpoint,
    iface,
    serverConf,
    oneLineInstallCmd,
    serverSetup: buildVpsWgServerSetup(saved.config),
    peers: caps.peers,
    capabilities: caps
  };
}
function buildConf2({ privateKey, v4, v6, peerPublicKey, presharedKey = "", endpoint, mtu = 1280, dns = DEFAULT_DNS }) {
  const addresses = [v4, v6].filter(Boolean).join(", ");
  const lines = [
    "[Interface]",
    `PrivateKey = ${privateKey}`,
    `Address = ${addresses}`,
    ...dns ? [`DNS = ${dns}`] : [],
    `MTU = ${mtu}`,
    "",
    "[Peer]",
    `PublicKey = ${peerPublicKey}`,
    ...presharedKey ? [`PresharedKey = ${presharedKey}`] : [],
    "AllowedIPs = 0.0.0.0/0, ::/0",
    `Endpoint = ${endpoint}`,
    "PersistentKeepalive = 25",
    ""
  ];
  return lines.join("\n");
}
function isIpAddress2(host) {
  const clean = String(host || "").replace(/^\[|\]$/g, "").trim();
  if (!clean) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)) return true;
  return clean.includes(":");
}
function buildVlessDetourOutbound({ tunnel, omitEarlyData = false, enableEch = false, includeDomainResolver = true }) {
  const cleanHost = String(tunnel.host || "").trim() || "your-domain.example.com";
  const targetServer = String(tunnel.server || "").trim() || cleanHost;
  const path = String(tunnel.wsPath || (omitEarlyData ? "/" : "/?ed=2560"));
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const useTls = tunnel.tls !== false;
  const out = {
    type: "vless",
    tag: WSS_TUNNEL_TAG2,
    server: targetServer,
    server_port: Number(tunnel.port) || (useTls ? 443 : 80),
    uuid: tunnel.uuid,
    ...includeDomainResolver && !isIpAddress2(targetServer) ? { domain_resolver: "direct-dns" } : {},
    transport: {
      type: "ws",
      path: normalizedPath,
      headers: { Host: cleanHost },
      ...!omitEarlyData ? {
        max_early_data: 2560,
        early_data_header_name: "Sec-WebSocket-Protocol"
      } : {}
    }
  };
  if (useTls) {
    out.tls = {
      enabled: true,
      server_name: cleanHost,
      alpn: ["http/1.1"],
      min_version: "1.3",
      utls: { enabled: true, fingerprint: "chrome" },
      ...enableEch ? { ech: { enabled: true } } : {}
    };
  }
  return out;
}
function buildModernVpsWgJson({
  name,
  v4,
  v6,
  privateKey,
  peerPublicKey,
  presharedKey,
  server,
  serverPort,
  mtu,
  useDetour,
  tunnel,
  includeMixedInbound = false
}) {
  const omitEarlyData = Boolean(tunnel?.disableEarlyData);
  const enableEch = Boolean(tunnel?.enableEch);
  const wgEndpoint = {
    type: "wireguard",
    tag: name,
    system: false,
    mtu,
    address: [v4, v6].filter(Boolean),
    private_key: privateKey,
    peers: [
      {
        address: server,
        port: serverPort,
        public_key: peerPublicKey,
        ...presharedKey ? { pre_shared_key: presharedKey } : {},
        allowed_ips: ["0.0.0.0/0", "::/0"],
        persistent_keepalive_interval: 25
      }
    ],
    ...!isIpAddress2(server) ? { domain_resolver: "direct-dns" } : {},
    ...useDetour ? { detour: WSS_TUNNEL_TAG2 } : {}
  };
  const outbounds = [];
  if (useDetour && tunnel?.host && tunnel?.uuid) {
    outbounds.push(buildVlessDetourOutbound({ tunnel, omitEarlyData, enableEch, includeDomainResolver: true }));
  }
  outbounds.push({ type: "direct", tag: "direct" });
  const bootstrapDomains = [
    ...new Set(
      [server, useDetour ? tunnel?.host : "", useDetour ? tunnel?.server : ""].filter((h) => h && !isIpAddress2(h))
    )
  ];
  const dnsRules = bootstrapDomains.length ? [{ domain: bootstrapDomains, action: "route", server: "direct-dns" }] : [];
  const inbounds = [
    {
      type: "tun",
      tag: "tun-in",
      address: ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
      mtu: 1400,
      auto_route: true,
      strict_route: false,
      stack: "mixed"
    }
  ];
  if (includeMixedInbound) {
    inbounds.push({ type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 });
  }
  return JSON.stringify(
    {
      log: { level: "warn" },
      dns: {
        servers: [
          {
            tag: "wg-doh",
            type: "https",
            server: "8.8.8.8",
            server_port: 443,
            path: "/dns-query",
            detour: name
          },
          { tag: "direct-dns", type: "local" }
        ],
        rules: dnsRules,
        final: "wg-doh",
        strategy: "prefer_ipv4"
      },
      inbounds,
      endpoints: [wgEndpoint],
      outbounds,
      route: {
        rules: [
          { action: "sniff" },
          { protocol: "dns", action: "hijack-dns" },
          { ip_is_private: true, outbound: "direct" }
        ],
        default_domain_resolver: "direct-dns",
        final: name,
        auto_detect_interface: true
      }
    },
    null,
    2
  );
}
function buildNekoboxVpsWgJson({
  name,
  v4,
  v6,
  privateKey,
  peerPublicKey,
  presharedKey,
  server,
  serverPort,
  mtu,
  useDetour,
  tunnel
}) {
  const omitEarlyData = Boolean(tunnel?.disableEarlyData);
  const enableEch = Boolean(tunnel?.enableEch);
  const wgOutbound = {
    type: "wireguard",
    tag: name,
    server,
    server_port: serverPort,
    local_address: [v4, v6].filter(Boolean),
    private_key: privateKey,
    peer_public_key: peerPublicKey,
    ...presharedKey ? { pre_shared_key: presharedKey } : {},
    mtu,
    ...useDetour ? { detour: WSS_TUNNEL_TAG2 } : {}
  };
  const outbounds = [wgOutbound];
  if (useDetour && tunnel?.host && tunnel?.uuid) {
    outbounds.push(buildVlessDetourOutbound({ tunnel, omitEarlyData, enableEch, includeDomainResolver: false }));
  }
  outbounds.push({ type: "direct", tag: "direct" }, { type: "dns", tag: "dns-out" }, { type: "block", tag: "block" });
  return JSON.stringify(
    {
      log: { level: "warn" },
      dns: {
        servers: [
          { tag: "remote-dns", address: "https://8.8.8.8/dns-query", detour: name },
          { tag: "local-dns", address: "local", detour: "direct" }
        ],
        rules: [{ outbound: "any", server: "local-dns" }],
        final: "remote-dns",
        strategy: "prefer_ipv4"
      },
      inbounds: [
        {
          type: "tun",
          tag: "tun-in",
          inet4_address: "172.19.0.1/30",
          mtu: 1400,
          auto_route: true,
          strict_route: false,
          stack: "system",
          sniff: true
        },
        { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080, sniff: true }
      ],
      outbounds,
      route: {
        rules: [
          { protocol: "dns", outbound: "dns-out" },
          { ip_is_private: true, outbound: "direct" }
        ],
        final: name,
        auto_detect_interface: true
      }
    },
    null,
    2
  );
}
function buildV2rayngVpsWgJson({
  name,
  v4,
  v6,
  privateKey,
  peerPublicKey,
  presharedKey,
  server,
  serverPort,
  mtu,
  useDetour,
  tunnel
}) {
  const useTls = tunnel?.tls !== false;
  const cleanHost = String(tunnel?.host || "").trim() || "your-domain.example.com";
  const targetServer = String(tunnel?.server || "").trim() || cleanHost;
  const wsPath = String(tunnel?.wsPath || "/?ed=2560");
  const outbounds = [
    {
      tag: name,
      protocol: "wireguard",
      settings: {
        secretKey: privateKey,
        address: [v4, v6].filter(Boolean),
        peers: [
          {
            publicKey: peerPublicKey,
            ...presharedKey ? { preSharedKey: presharedKey } : {},
            allowedIPs: ["0.0.0.0/0", "::/0"],
            endpoint: `${server}:${serverPort}`,
            keepAlive: 25
          }
        ],
        mtu
      },
      ...useDetour && tunnel?.host && tunnel?.uuid ? { proxySettings: { tag: WSS_TUNNEL_TAG2 } } : {}
    }
  ];
  if (useDetour && tunnel?.host && tunnel?.uuid) {
    outbounds.push({
      tag: WSS_TUNNEL_TAG2,
      protocol: "vless",
      settings: {
        vnext: [{ address: targetServer, port: Number(tunnel.port) || (useTls ? 443 : 80), users: [{ id: tunnel.uuid, encryption: "none" }] }]
      },
      streamSettings: {
        network: "ws",
        security: useTls ? "tls" : "none",
        ...useTls ? {
          tlsSettings: {
            serverName: cleanHost,
            allowInsecure: false,
            fingerprint: "chrome",
            alpn: ["http/1.1"],
            ...tunnel.enableEch ? { echConfigList: DEFAULT_ECH_CONFIG } : {}
          }
        } : {},
        wsSettings: {
          path: wsPath.startsWith("/") ? wsPath : `/${wsPath}`,
          host: cleanHost,
          headers: { Host: cleanHost }
        }
      }
    });
  }
  outbounds.push({ tag: "direct", protocol: "freedom", settings: {} }, { tag: "block", protocol: "blackhole", settings: {} });
  return JSON.stringify(
    {
      log: { loglevel: "warning" },
      dns: { servers: ["https+local://8.8.8.8/dns-query", "localhost"] },
      inbounds: [
        {
          tag: "socks-in",
          port: 10808,
          listen: "127.0.0.1",
          protocol: "socks",
          sniffing: { enabled: true, destOverride: ["http", "tls"] },
          settings: { auth: "noauth", udp: true }
        },
        {
          tag: "http-in",
          port: 10809,
          listen: "127.0.0.1",
          protocol: "http",
          sniffing: { enabled: true, destOverride: ["http", "tls"] },
          settings: { allowTransparent: false }
        }
      ],
      outbounds,
      routing: {
        domainStrategy: "IPIfNonMatch",
        rules: [
          { type: "field", ip: ["geoip:private"], outboundTag: "direct" },
          { type: "field", port: "0-65535", outboundTag: name }
        ]
      }
    },
    null,
    2
  );
}
function buildQrSvg2(conf) {
  const qr = qrcode_default(0, "M");
  qr.addData(conf, "Byte");
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}
async function registerVpsWgPeer({
  env = {},
  platform = "cloudflare",
  udpRelaySupported = false,
  reqHost = "",
  vpsWgHost = null,
  tunnel = null,
  wssTunnel = true,
  usePsk = true,
  peerName = "",
  serverOverride = {}
} = {}) {
  const caps = await detectVpsWgCapabilities({ env, platform, udpRelaySupported, reqHost, vpsWgHost });
  let cfg = await loadVpsWgConfig(env);
  const mergedPort = Math.max(1, Math.min(Number(serverOverride?.port || caps.kernel.listenPort || cfg.port || DEFAULT_PORT), 65535));
  let peerPublicKey = sanitizeWgPublicKey(serverOverride?.publicKey || caps.effectivePublicKey || "");
  let autoInitedServerConf = "";
  if (!peerPublicKey) {
    if (!caps.supported) {
      throw new Error("\u5F53\u524D\u8FD0\u884C\u5E73\u53F0\uFF08Cloudflare Workers / Pages / Vercel\uFF09\u65E0\u6CD5\u81EA\u52A8\u5EFA\u7ACB VPS WireGuard \u670D\u52A1\u7AEF\uFF0C\u8BF7\u90E8\u7F72\u5230 Docker / VPS\uFF0C\u6216\u624B\u52A8\u586B\u5199\u5916\u90E8 VPS \u516C\u94A5\u3002");
    }
    const initRes = await initVpsWgServer({
      env,
      platform,
      udpRelaySupported,
      reqHost,
      vpsWgHost,
      overrides: { ...serverOverride, port: mergedPort }
    });
    cfg = await loadVpsWgConfig(env);
    peerPublicKey = initRes.publicKey;
    autoInitedServerConf = initRes.serverConf;
  }
  const endpoint = sanitizeEndpoint(
    serverOverride?.endpoint || cfg.endpoint || caps.suggestedEndpoint,
    mergedPort
  );
  if (!endpoint) {
    throw new Error("\u7F3A\u5C11 VPS WireGuard \u5BF9\u7AEF\u63A5\u5165\u5730\u5740 (Endpoint)\uFF0C\u8BF7\u5148\u586B\u5199 VPS \u516C\u7F51 IP:\u7AEF\u53E3\uFF08\u5982 1.2.3.4:51820\uFF09");
  }
  const subnetPrefix = sanitizeSubnetPrefix(serverOverride?.subnetPrefix || serverOverride?.subnet || cfg.subnetPrefix);
  const v6Prefix = cfg.v6Prefix || DEFAULT_V6_PREFIX;
  const mtu = Math.max(576, Math.min(Number(serverOverride?.mtu || cfg.mtu || DEFAULT_MTU), 1500));
  const dns = String(serverOverride?.dns || cfg.dns || DEFAULT_DNS).trim() || DEFAULT_DNS;
  const usedOctets = new Set((cfg.peers || []).map((p) => Number(p.octet)).filter(Boolean));
  let octet = Number(cfg.nextHostOctet) || 2;
  for (let attempt = 0; attempt < 252; attempt++) {
    const candidate = (octet - 2 + attempt) % 253 + 2;
    if (!usedOctets.has(candidate)) {
      octet = candidate;
      break;
    }
  }
  const v4 = `${subnetPrefix}.${octet}/32`;
  const v6 = `${v6Prefix}${octet}/128`;
  const { privateKey, publicKey: clientPublicKey } = await generateX25519KeyPair2();
  const presharedKey = usePsk ? generatePresharedKey() : "";
  const cleanLabel = String(peerName || `\u5317\u6781\u72D0-VPS-WG-${octet}`).trim().slice(0, 64);
  let kernelStatus = { kernelApplied: false, detail: "container/manual mode" };
  if (caps.supported && caps.kernel.wgInterfaceUp && vpsWgHost && typeof vpsWgHost.authorizePeer === "function") {
    kernelStatus = await vpsWgHost.authorizePeer({
      iface: cfg.iface || "wg0",
      publicKey: clientPublicKey,
      presharedKey,
      allowedIps: `${v4},${v6}`
    });
  }
  const peerId = `vpswg-${octet}-${Date.now().toString(36)}`;
  const peerRecord = {
    id: peerId,
    octet,
    name: cleanLabel,
    label: cleanLabel,
    publicKey: clientPublicKey,
    ...presharedKey ? { presharedKey } : {},
    v4,
    v6,
    createdAt: (/* @__PURE__ */ new Date()).toISOString()
  };
  const nextOctet = octet >= 254 ? 2 : octet + 1;
  const nextPeers = [peerRecord, ...(cfg.peers || []).filter((p) => p.octet !== octet)].slice(0, 50);
  const saveRes = await saveVpsWgConfig(env, {
    endpoint,
    publicKey: peerPublicKey,
    port: mergedPort,
    subnetPrefix,
    dns,
    mtu,
    nextHostOctet: nextOctet,
    peers: nextPeers
  });
  const { server, port: serverPort } = splitEndpointHostPort2(endpoint, mergedPort);
  const useDetour = Boolean(wssTunnel && udpRelaySupported && tunnel?.host && tunnel?.uuid);
  const conf = buildConf2({ privateKey, v4, v6, peerPublicKey, presharedKey, endpoint, mtu, dns });
  const uriHost = server.includes(":") && !server.startsWith("[") ? `[${server}]` : server;
  const linkParams = new URLSearchParams({
    address: `${v4},${v6}`,
    publickey: peerPublicKey,
    ...presharedKey ? { presharedkey: presharedKey } : {},
    mtu: String(mtu)
  });
  const link = `wireguard://${encodeURIComponent(privateKey)}@${uriHost}:${serverPort}/?${linkParams.toString()}#${encodeURIComponent(cleanLabel)}`;
  const serverPeerSnippet = [
    `[Peer]`,
    `# ${cleanLabel} (${peerRecord.createdAt})`,
    `PublicKey = ${clientPublicKey}`,
    ...presharedKey ? [`PresharedKey = ${presharedKey}`] : [],
    `AllowedIPs = ${v4}, ${v6}`
  ].join("\n");
  const singbox = buildModernVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel,
    includeMixedInbound: false
  });
  const karing = buildModernVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel,
    includeMixedInbound: true
  });
  const nekobox = buildNekoboxVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel
  });
  const v2rayng = buildV2rayngVpsWgJson({
    name: cleanLabel,
    v4,
    v6,
    privateKey,
    peerPublicKey,
    presharedKey,
    server,
    serverPort,
    mtu,
    useDetour,
    tunnel
  });
  const slug = `vps-${octet}`;
  const peerSummary = sanitizePeerSummary(peerRecord);
  const peerSummaries = (saveRes.config.peers || []).map(sanitizePeerSummary).filter(Boolean);
  const serverSetup = buildVpsWgServerSetup(saveRes.config, peerRecord);
  return {
    kind: "vps-wg",
    id: peerId,
    name: cleanLabel,
    endpoint,
    v4,
    v6,
    privateKey,
    clientPublicKey,
    peerPublicKey,
    ...presharedKey ? { presharedKey } : {},
    reserved: [],
    wssTunnel: useDetour,
    udpRelaySupported,
    kernelApplied: kernelStatus.kernelApplied,
    kernelDetail: kernelStatus.detail || "",
    serverPeerSnippet,
    ...autoInitedServerConf ? { autoInitedServerConf } : {},
    serverSetup,
    peer: peerSummary,
    peers: peerSummaries,
    backend: saveRes.backend,
    persistent: saveRes.persistent,
    confFileName: `bjh-${slug}.conf`,
    zipFileName: `bjh-${slug}.zip`,
    singboxFileName: `beijihu-${slug}-singbox.json`,
    karingFileName: `beijihu-${slug}-karing.json`,
    nekoboxFileName: `beijihu-${slug}-nekobox.json`,
    v2rayngFileName: `beijihu-${slug}-v2rayng.json`,
    conf,
    wireguardConf: conf,
    singbox,
    karing,
    nekobox,
    v2rayng,
    link,
    wireguardLink: link,
    qrSvg: buildQrSvg2(conf)
  };
}

// src/camouflage.js
var SCANNER_UA_RE = /sqlmap|nikto|wappalyzer|censys|shodan|masscan|zgrab|nmap|acunetix|nuclei|httpx|gobuster|dirsearch|ffuf|feroxbuster|nessus|openvas|whatweb/i;
var PROBE_PATH_RE = /^\/(?:\.env|\.git|\.htaccess|\.svn|wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|adminer|actuator|v2\/_catalog|telescope|debug\/vars)/i;
var BLOG_INDEX = `<!doctype html><html lang="en"><head><meta charset="utf-8">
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
<div class="date">Published on November 2025 \xB7 6 min read</div>
<p>Modern edge runtimes minimize tail latency by keeping read-heavy state close to end users while isolating origin writes behind idempotent queues.</p>
</article>
<article>
<h2><a href="/posts/tls-session-resumption">Measuring TLS 1.3 Handshake Overhead Across Regions</a></h2>
<div class="date">Published on October 2025 \xB7 4 min read</div>
<p>Empirical notes from comparing 0-RTT resumption hit rates and TCP congestion windows across transatlantic and APAC POPs.</p>
</article>
<footer><p>&copy; 2025 Northstar Notes. Built with static HTML.</p></footer>
</body></html>`;
var BLOG_ABOUT = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>About \xB7 Northstar Engineering Notes</title>
<style>body{max-width:740px;margin:52px auto;padding:0 20px;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;line-height:1.65;color:#24292e}a{color:#0366d6;text-decoration:none}</style>
</head><body>
<h1>About</h1>
<p>Independent systems engineering notebook covering HTTP caching, DNS observability, and reproducible builds.</p>
<p><a href="/">&larr; Back to Articles</a></p>
</body></html>`;
var BLOG_POST = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Designing Resilient HTTP Cache Primitives \xB7 Northstar Notes</title>
<style>body{max-width:740px;margin:52px auto;padding:0 20px;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Helvetica,Arial,sans-serif;line-height:1.65;color:#24292e}a{color:#0366d6;text-decoration:none}</style>
</head><body>
<h1>Designing Resilient HTTP Cache Primitives at the Edge</h1>
<p>Using stale-while-revalidate directives alongside deterministic cache keys allows static documentation sites to absorb traffic spikes without overloading upstream origins.</p>
<p><a href="/">&larr; Back to Articles</a></p>
</body></html>`;
var DOCS_INDEX = `<!doctype html><html lang="en"><head><meta charset="utf-8">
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
var NGINX_404 = `<!doctype html><html><head><meta charset="utf-8"><title>404 Not Found</title></head>
<body bgcolor="white"><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0 (Ubuntu)</center></body></html>`;
async function camouflage(request, env, url) {
  const userAgent = request.headers.get("user-agent") || "";
  if (SCANNER_UA_RE.test(userAgent) || PROBE_PATH_RE.test(url.pathname)) {
    return new Response(NGINX_404, {
      status: 404,
      headers: {
        "content-type": "text/html;charset=utf-8",
        server: "nginx/1.24.0"
      }
    });
  }
  const target = env.FAKE_WEBSITE;
  if (target) {
    try {
      const base = target.startsWith("http") ? target : `https://${target}`;
      const upstream = new URL(base);
      const proxied = new URL(url.pathname + url.search, upstream.origin);
      const res = await fetch(proxied.toString(), {
        method: request.method,
        headers: filterHeaders(request.headers, upstream.host),
        body: ["GET", "HEAD"].includes(request.method) ? void 0 : request.body,
        redirect: "manual"
      });
      const headers = new Headers(res.headers);
      headers.delete("content-security-policy");
      headers.delete("content-security-policy-report-only");
      headers.delete("content-encoding");
      headers.delete("content-length");
      headers.delete("x-powered-by");
      const loc = headers.get("location");
      if (loc) {
        try {
          const parsedLoc = new URL(loc, upstream.origin);
          if (parsedLoc.origin === upstream.origin) {
            headers.set("location", parsedLoc.pathname + parsedLoc.search + parsedLoc.hash);
          }
        } catch {
        }
      }
      headers.set("server", "nginx/1.24.0");
      return new Response(res.body, { status: res.status, headers });
    } catch {
    }
  }
  if (url.pathname === "/robots.txt") {
    return new Response("User-agent: *\nAllow: /\n", {
      status: 200,
      headers: { "content-type": "text/plain;charset=utf-8", server: "nginx/1.24.0" }
    });
  }
  if (url.pathname === "/favicon.ico") {
    return new Response(null, { status: 204, headers: { server: "nginx/1.24.0" } });
  }
  const mode = String(env.CAMOUFLAGE_MODE || "blog").toLowerCase();
  if (mode === "nginx") {
    return new Response(NGINX_404, {
      status: 404,
      headers: { "content-type": "text/html;charset=utf-8", server: "nginx/1.24.0" }
    });
  }
  if (mode === "docs" && (url.pathname === "/" || url.pathname === "/index.html")) {
    return new Response(DOCS_INDEX, {
      status: 200,
      headers: {
        "content-type": "text/html;charset=utf-8",
        server: "nginx/1.24.0",
        "cache-control": "public, max-age=3600"
      }
    });
  }
  let body = NGINX_404;
  let status = 404;
  if (url.pathname === "/" || url.pathname === "/index.html") {
    body = BLOG_INDEX;
    status = 200;
  } else if (url.pathname === "/about") {
    body = BLOG_ABOUT;
    status = 200;
  } else if (url.pathname.startsWith("/posts/")) {
    body = BLOG_POST;
    status = 200;
  }
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html;charset=utf-8",
      server: "nginx/1.24.0",
      "cache-control": "public, max-age=3600"
    }
  });
}
function filterHeaders(headers, host) {
  const out = new Headers();
  for (const [k, v] of headers) {
    const lk = k.toLowerCase();
    if (lk === "host" || lk === "cf-connecting-ip" || lk.startsWith("cf-") || lk === "x-forwarded-for" || lk === "x-real-ip") {
      continue;
    }
    out.set(k, v);
  }
  out.set("host", host);
  return out;
}

// src/app.js
function detectRouteConflicts({ adminBase = "", wsPath = "", hideSub = false } = {}) {
  const warnings = [];
  const normAdmin = String(adminBase || "").replace(/\/+$/, "");
  const wsPrefix = String(wsPath || "").split("?")[0].replace(/\/+$/, "");
  const reserved = ["/api", "/login", "/logout"];
  if (normAdmin) {
    if (normAdmin === "/sub" || normAdmin.startsWith("/sub/")) {
      warnings.push(`ADMIN_PATH (${normAdmin}) \u4E0E\u9ED8\u8BA4\u8BA2\u9605\u8DEF\u5F84 /sub \u51B2\u7A81\uFF0C\u5EFA\u8BAE\u6539\u4E3A\u72EC\u7ACB\u524D\u7F00\uFF08\u5982 /admin-panel\uFF09\u3002`);
    }
    if (reserved.some((r) => normAdmin === r || normAdmin.startsWith(`${r}/`))) {
      warnings.push(`ADMIN_PATH (${normAdmin}) \u4F7F\u7528\u4E86\u7CFB\u7EDF\u4FDD\u7559\u8DEF\u7531\u524D\u7F00\uFF0C\u53EF\u80FD\u5BFC\u81F4\u767B\u5F55\u6216\u63A5\u53E3\u62E6\u622A\u51B2\u7A81\u3002`);
    }
  }
  if (wsPrefix && wsPrefix !== "/") {
    if (wsPrefix === "/sub" || wsPrefix.startsWith("/sub/") || reserved.some((r) => wsPrefix === r || wsPrefix.startsWith(`${r}/`))) {
      warnings.push(`WS_PATH (${wsPrefix}) \u4E0E\u9762\u677F\u8DEF\u7531\u91CD\u53E0\uFF1B\u867D\u4F1A\u6309 Upgrade \u8BF7\u6C42\u5934\u533A\u5206\uFF0C\u4ECD\u5EFA\u8BAE\u6539\u4E3A\u72EC\u7ACB\u8DEF\u5F84\uFF08\u5982 /vless\uFF09\u3002`);
    }
    if (normAdmin && (wsPrefix === normAdmin || wsPrefix.startsWith(`${normAdmin}/`))) {
      warnings.push(`WS_PATH (${wsPrefix}) \u843D\u5728 ADMIN_PATH (${normAdmin}) \u4E0B\uFF0C\u5EFA\u8BAE\u5C06 WebSocket \u8DEF\u5F84\u4E0E\u7BA1\u7406\u5165\u53E3\u5206\u79BB\u3002`);
    }
  }
  if (hideSub && !normAdmin) {
    warnings.push("\u5DF2\u5F00\u542F HIDE_SUB=true \u4F46\u672A\u8BBE\u7F6E ADMIN_PATH\uFF0C\u8BA2\u9605\u8DEF\u5F84\u4ECD\u4F4D\u4E8E /sub/\uFF0C\u8BF7\u540C\u65F6\u914D\u7F6E ADMIN_PATH\u3002");
  }
  return {
    ok: warnings.length === 0,
    adminBase: normAdmin || "/",
    wsPrefix: wsPrefix || "/",
    warnings
  };
}
function resolveEffectiveTlsContext({ request, url, runtimeSettings = {}, activePlatform = "cloudflare" } = {}) {
  const tlsMode = normalizeTlsMode(runtimeSettings.tlsMode || "auto");
  const xfProto = (request?.headers?.get("x-forwarded-proto") || "").split(",")[0].trim().toLowerCase();
  let cfVisitorScheme = "";
  const cfVisitorRaw = request?.headers?.get("cf-visitor") || "";
  if (cfVisitorRaw) {
    try {
      cfVisitorScheme = String(JSON.parse(cfVisitorRaw)?.scheme || "").toLowerCase();
    } catch {
    }
  }
  const forwarded = request?.headers?.get("forwarded") || "";
  const fwdMatch = forwarded.match(/\bproto=(https?)\b/i);
  const forwardedProto = fwdMatch ? fwdMatch[1].toLowerCase() : "";
  const detectedProto = xfProto || cfVisitorScheme || forwardedProto || url.protocol.replace(":", "").toLowerCase();
  const explicitDomain = Boolean(runtimeSettings.domain);
  const xfHostRaw = (request?.headers?.get("x-forwarded-host") || "").split(",")[0].trim();
  const xfPortRaw = (request?.headers?.get("x-forwarded-port") || "").split(",")[0].trim();
  const xfHostPortMatch = xfHostRaw.match(/:(\d{1,5})$/);
  const parsedXfPort = Number(xfPortRaw || (xfHostPortMatch ? xfHostPortMatch[1] : ""));
  const validXfPort = Number.isInteger(parsedXfPort) && parsedXfPort >= 1 && parsedXfPort <= 65535 ? parsedXfPort : 0;
  const urlPort = validXfPort || Number(url.port) || (detectedProto === "http" ? 80 : 443);
  const isCfFlexibleHint = cfVisitorScheme === "https" && url.protocol === "http:" || xfProto === "https" && url.protocol === "http:" && activePlatform !== "cloudflare";
  let directTls = true;
  let directPort = 443;
  let forceNoTls = false;
  let mismatchWarning = "";
  if (tlsMode === "none") {
    directTls = false;
    directPort = urlPort;
    forceNoTls = true;
  } else if (tlsMode === "tls" || tlsMode === "flexible") {
    directTls = true;
    directPort = detectedProto === "https" && validXfPort && validXfPort !== 443 ? validXfPort : 443;
  } else if (detectedProto === "http" && !explicitDomain && activePlatform !== "cloudflare") {
    directTls = false;
    directPort = urlPort;
  } else if (detectedProto === "https" && !explicitDomain && activePlatform !== "cloudflare") {
    const httpsCustomPort = validXfPort || (url.port ? Number(url.port) : 443);
    directTls = true;
    directPort = httpsCustomPort || 443;
  }
  if (tlsMode === "flexible" || isCfFlexibleHint && activePlatform !== "cloudflare") {
    mismatchWarning = "\u68C0\u6D4B\u5230\u5904\u4E8E Cloudflare Flexible\uFF08\u7075\u6D3B\uFF09SSL \u6A21\u5F0F\uFF08\u8FB9\u7F18 HTTPS\u3001\u56DE\u6E90 HTTP\uFF09\uFF1A\u82E5\u6E90\u7AD9\u5F00\u542F HTTPS \u5F3A\u5236\u8DF3\u8F6C\u4F1A\u89E6\u53D1\u91CD\u5B9A\u5411\u5FAA\u73AF\uFF1B\u82E5\u51FA\u73B0 525/526 \u8BF7\u5207\u6362 Cloudflare SSL \u4E3A Full / Full (Strict)\u3002";
  } else if (!directTls && !/^(?:direct|host)$/i.test(String(runtimeSettings.preferredIPs || "").trim()) && activePlatform !== "cloudflare") {
    mismatchWarning = `\u5F53\u524D\u4EE5 HTTP (\u7AEF\u53E3 ${directPort}) \u8BBF\u95EE\u76F4\u8FDE\u670D\u52A1\u5668\uFF0C\u5EFA\u8BAE\u70B9\u51FB\u300C\u8BBE\u4E3A\u76F4\u8FDE\u539F\u57DF\u540D (direct)\u300D\u6216\u914D\u7F6E HTTPS \u53CD\u5411\u4EE3\u7406\u540E\u5207\u56DE TLS \u6A21\u5F0F\u3002`;
  } else if (directTls && detectedProto === "http" && !explicitDomain && tlsMode !== "flexible" && tlsMode !== "tls") {
    mismatchWarning = "\u5F53\u524D\u8BF7\u6C42\u534F\u8BAE\u4E3A HTTP\uFF0C\u82E5\u6E90\u7AD9\u5C1A\u672A\u542F\u7528 443 TLS \u8BC1\u4E66\uFF0C\u5BA2\u6237\u7AEF\u5C06\u65E0\u6CD5\u5B8C\u6210 TLS \u63E1\u624B\uFF1B\u8BF7\u914D\u7F6E HTTPS \u6216\u5C06 SSL/TLS \u6A21\u5F0F\u6539\u4E3A\u300C\u660E\u6587 WS (\u65E0 TLS)\u300D\u3002";
  }
  return {
    tlsMode,
    detectedProto,
    cfVisitorScheme: cfVisitorScheme || void 0,
    directTls,
    directPort,
    forceNoTls,
    mismatchWarning
  };
}
function json(data, init = {}) {
  return new Response(JSON.stringify(data), {
    headers: {
      "content-type": "application/json;charset=utf-8",
      "x-robots-tag": "noindex, nofollow"
    },
    ...init
  });
}
function html(body, init = {}) {
  const { headers: extraHeaders, ...rest } = init;
  const headers = new Headers({
    "content-type": "text/html;charset=utf-8",
    "x-robots-tag": "noindex, nofollow"
  });
  if (extraHeaders) {
    for (const [k, v] of new Headers(extraHeaders)) headers.set(k, v);
  }
  return new Response(body, { headers, ...rest });
}
function passwordBackendLabel(env) {
  if (env.DB) return "D1 \u6570\u636E\u5E93";
  if (env.KV) return "KV \u5B58\u50A8";
  return "\u73AF\u5883\u53D8\u91CF (PASSWORD)";
}
function hasValidOrigin(request) {
  const origin = request.headers.get("origin");
  if (!origin) return true;
  const expectedHost = (request.headers.get("x-forwarded-host") || "").split(",")[0].trim() || request.headers.get("host") || new URL(request.url).host;
  try {
    return new URL(origin).host === expectedHost;
  } catch {
    return false;
  }
}
function createApp({ connect: connect2, udpConnect = null, platform = "cloudflare", vpsWgHost = null } = {}) {
  const runtime = createProxyRuntime(connect2, udpConnect);
  async function handleFetch2(request, env = {}, wsExtras = null) {
    const url = new URL(request.url);
    const activePlatform = env.DEPLOY_PLATFORM || platform;
    if (url.pathname === "/healthz" && (request.method === "GET" || request.method === "HEAD")) {
      const configuredUuid = Boolean(env.UUID && isValidUUID(env.UUID));
      const configuredPass = Boolean(env.PASSWORD || env.DB || env.KV);
      return json({
        ok: true,
        platform: activePlatform,
        configured: configuredUuid && configuredPass,
        tcpSupported: activePlatform !== "vercel",
        udpRelaySupported: Boolean(udpConnect),
        timestamp: (/* @__PURE__ */ new Date()).toISOString()
      });
    }
    const userID = env.UUID && isValidUUID(env.UUID) ? env.UUID.toLowerCase() : "";
    if (!userID) {
      return new Response("\u914D\u7F6E\u9519\u8BEF\uFF1A\u8BF7\u5728\u90E8\u7F72\u5E73\u53F0\u8BBE\u7F6E UUID\uFF08\u6807\u51C6 UUIDv4\uFF09\u548C PASSWORD\u3002", { status: 503 });
    }
    if (!env.PASSWORD && !env.DB && !env.KV) {
      return new Response("\u914D\u7F6E\u9519\u8BEF\uFF1A\u8BF7\u5728\u90E8\u7F72\u5E73\u53F0\u8BBE\u7F6E PASSWORD\u3002", { status: 503 });
    }
    const runtimeSettings = await loadRuntimeSettings(env);
    const proxyIP = runtimeSettings.proxyIP || "";
    const upstreamProxy = env.SOCKS5 || env.UPSTREAM_PROXY || "";
    const socks5Relay = env.SOCKS5_RELAY === "true" || env.SOCKS5_RELAY === "1";
    const landingFirst = env.LANDING_FIRST === "true" || env.LANDING_FIRST === "1";
    const strictRegion = env.STRICT_REGION === "true" || env.STRICT_REGION === "1";
    const nat64 = runtimeSettings.nat64 || "";
    const dohUrl = env.DOH_URL || "";
    const rawWsPath = runtimeSettings.wsPath || env.WS_PATH || "";
    const wsPath = rawWsPath ? rawWsPath.startsWith("/") ? rawWsPath : `/${rawWsPath}` : "";
    const adminBase = (env.ADMIN_PATH || "").replace(/\/+$/, "");
    const forwardedHost = request.headers.get("x-forwarded-host");
    let reqHost = url.hostname;
    if (forwardedHost) {
      try {
        reqHost = new URL(`https://${forwardedHost.split(",")[0].trim()}`).hostname;
      } catch {
        reqHost = url.hostname;
      }
    }
    const host = runtimeSettings.domain || reqHost;
    const path = url.pathname;
    const trojanPasswords = [...new Set([env.TROJAN_PASSWORD, env.TUIC_PASSWORD, userID].filter(Boolean))];
    const ssPassword = env.SS_PASSWORD || env.TROJAN_PASSWORD || env.TUIC_PASSWORD || userID;
    const ssPasswords = [...new Set([env.SS_PASSWORD, env.TROJAN_PASSWORD, env.TUIC_PASSWORD, userID].filter(Boolean))];
    const hideSub = env.HIDE_SUB === "true" || env.HIDE_SUB === "1";
    const wsPrefix = wsPath ? wsPath.split("?")[0].replace(/\/+$/, "") : "";
    const routeDiagnostics = detectRouteConflicts({ adminBase, wsPath, hideSub });
    const tlsCtx = resolveEffectiveTlsContext({ request, url, runtimeSettings, activePlatform });
    if ((request.headers.get("Upgrade") || "").toLowerCase() === "websocket") {
      if (wsPrefix && wsPrefix !== "/" && path !== wsPrefix && !path.startsWith(`${wsPrefix}/`)) {
        return camouflage(request, env, url);
      }
      const regionExits = await loadRegionExits(env);
      return runtime.vlessOverWSHandler(request, userID, {
        trojanPasswords,
        ssPasswords,
        proxyIP,
        upstreamProxy,
        socks5Relay,
        landingFirst,
        strictRegion,
        preferProxyOverCfIp: activePlatform === "cloudflare",
        nat64,
        dohUrl,
        regionExits,
        avoidRegions: runtimeSettings.warpAvoidRegions || [],
        ...wsExtras || {}
      });
    }
    const subPath = hideSub && adminBase ? `${adminBase}/sub/` : "/sub/";
    if (path.startsWith(subPath)) {
      const subUuid = path.slice(subPath.length).split("/")[0];
      if (!isValidUUID(subUuid) || !timingSafeEqual(subUuid.toLowerCase(), userID)) {
        return camouflage(request, env, url);
      }
      const regionExits = await loadRegionExits(env);
      const type = url.searchParams.get("type") || "all";
      const count = Math.max(10, Math.min(Number(url.searchParams.get("count")) || 12, 50));
      const regionFilter = url.searchParams.get("region") || "";
      const subStrict = url.searchParams.get("strict") === "1" || strictRegion;
      const cdnParam = url.searchParams.get("cdn");
      const cdn = cdnParam ? normalizeCdnMode(cdnParam) : runtimeSettings.cdnMode || "cloudflare";
      const echParam = url.searchParams.get("ech");
      const enableEch = echParam === null ? Boolean(runtimeSettings.enableEch) : echParam === "1" || echParam === "true";
      const randParam = url.searchParams.get("rand");
      const randomPreferred = randParam === null ? Boolean(runtimeSettings.randomPreferred) : randParam === "1" || randParam === "true";
      const networkInfo = detectClientNetwork(request);
      const resolvedWsPath = wsPath ? runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath) : "";
      const viaCloudflare = Boolean(request.headers.get("cf-ray") || request.headers.get("cf-visitor"));
      const effectivePreferred = !runtimeSettings.preferredIPs && !randomPreferred && activePlatform !== "cloudflare" && !viaCloudflare && cdn === "cloudflare" ? "direct" : runtimeSettings.preferredIPs;
      const body = buildSubscription(
        {
          uuid: subUuid,
          host,
          ssPassword: ssPassword || subUuid,
          preferred: effectivePreferred,
          randomPreferred,
          networkKey: networkInfo.key,
          cdn,
          tencentDomain: runtimeSettings.tencentDomain,
          tencentPreferredIPs: runtimeSettings.tencentPreferredIPs,
          aliyunDomain: runtimeSettings.aliyunDomain,
          aliyunPreferredIPs: runtimeSettings.aliyunPreferredIPs,
          wsPath: resolvedWsPath,
          disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
          count,
          region: regionFilter,
          regionExits,
          strictRegion: subStrict,
          enableFragment: runtimeSettings.enableFragment,
          enableEch,
          includeNoTls: runtimeSettings.includeNoTls,
          upstreamProxy,
          directPort: tlsCtx.directPort,
          directTls: tlsCtx.directTls,
          forceNoTls: tlsCtx.forceNoTls
        },
        type
      );
      return new Response(body, {
        headers: {
          "content-type": "text/plain;charset=utf-8",
          "cache-control": "no-store",
          "profile-update-interval": "6",
          "subscription-userinfo": "upload=0; download=0; total=0",
          "x-robots-tag": "noindex, nofollow"
        }
      });
    }
    const ctx = {
      userID,
      ssPassword,
      host,
      reqHost,
      wsPath,
      proxyIP,
      upstreamProxy,
      socks5Relay,
      landingFirst,
      strictRegion,
      nat64,
      dohUrl,
      hideSub,
      adminBase,
      runtimeSettings,
      tlsCtx,
      routeDiagnostics,
      platform: activePlatform
    };
    if (adminBase) {
      if (path === adminBase || path.startsWith(`${adminBase}/`)) {
        return handleAdmin(request, env, url, path.slice(adminBase.length) || "/", adminBase, ctx);
      }
    } else {
      const adminResp = await handleAdmin(request, env, url, path, "", ctx);
      if (adminResp) return adminResp;
    }
    return camouflage(request, env, url);
  }
  async function handleAdmin(request, env, url, route, base, ctx) {
    const {
      userID,
      ssPassword,
      host,
      reqHost,
      wsPath,
      proxyIP,
      upstreamProxy,
      socks5Relay,
      landingFirst,
      strictRegion,
      nat64,
      dohUrl,
      hideSub,
      runtimeSettings,
      tlsCtx,
      routeDiagnostics,
      platform: activePlatform
    } = ctx;
    if (route === "/login" && request.method === "POST") {
      const clientIp = getClientIp(request);
      if (isLoginRateLimited(clientIp)) {
        return html(loginPage("\u5C1D\u8BD5\u6B21\u6570\u8FC7\u591A\uFF0C\u8BF7 10 \u5206\u949F\u540E\u518D\u8BD5\u3002", base), { status: 429 });
      }
      const form = await request.formData();
      const password = String(form.get("password") || "");
      const real = await resolvePassword(env);
      if (!real) return html(loginPage("\u8BF7\u5148\u5728\u5E73\u53F0\u914D\u7F6E\u6709\u6548\u7684 PASSWORD Secret\u3002", base), { status: 503 });
      if (password && timingSafeEqual(password, real)) {
        clearLoginFailures(clientIp);
        const token = await createToken(env, real);
        return html(redirectTo(base + "/"), {
          status: 302,
          headers: { Location: base + "/", "Set-Cookie": sessionCookie(token, 7 * 24 * 3600, request) }
        });
      }
      recordLoginFailure(clientIp);
      return html(loginPage("\u5BC6\u7801\u9519\u8BEF\uFF0C\u8BF7\u91CD\u8BD5", base), { status: 401 });
    }
    if (route === "/logout") {
      return new Response(null, {
        status: 302,
        headers: { Location: base + "/", "Set-Cookie": clearCookie(request) }
      });
    }
    if (route.startsWith("/api/")) {
      if (!await isAuthed(request, env)) return json({ error: "unauthorized" }, { status: 401 });
      if (request.method !== "GET" && request.method !== "HEAD" && !hasValidOrigin(request)) {
        return json({ error: "invalid origin" }, { status: 403 });
      }
      if (route === "/api/nodes") {
        const uuid = url.searchParams.get("uuid") || userID;
        if (!isValidUUID(uuid)) return json({ error: "invalid uuid" }, { status: 400 });
        const [regionExits, storageHealth] = await Promise.all([
          loadRegionExits(env),
          checkStorageHealth(env, activePlatform)
        ]);
        const count = Math.max(10, Math.min(Number(url.searchParams.get("count")) || 12, 50));
        const regionFilter = url.searchParams.get("region") || "";
        const cdnParam = url.searchParams.get("cdn");
        const cdn = cdnParam ? normalizeCdnMode(cdnParam) : runtimeSettings.cdnMode || "cloudflare";
        const networkInfo = detectClientNetwork(request);
        const resolvedWsPath = wsPath ? runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath) : "";
        const viaCloudflare = Boolean(request.headers.get("cf-ray") || request.headers.get("cf-visitor"));
        const autoDirectApplied = Boolean(
          !runtimeSettings.preferredIPs && !runtimeSettings.randomPreferred && activePlatform !== "cloudflare" && !viaCloudflare && cdn === "cloudflare"
        );
        const cfg = {
          uuid,
          host,
          ssPassword: ssPassword || uuid,
          preferred: autoDirectApplied ? "direct" : runtimeSettings.preferredIPs,
          randomPreferred: Boolean(runtimeSettings.randomPreferred),
          networkKey: networkInfo.key,
          cdn,
          tencentDomain: runtimeSettings.tencentDomain,
          tencentPreferredIPs: runtimeSettings.tencentPreferredIPs,
          aliyunDomain: runtimeSettings.aliyunDomain,
          aliyunPreferredIPs: runtimeSettings.aliyunPreferredIPs,
          wsPath: resolvedWsPath,
          disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
          count,
          region: regionFilter,
          regionExits,
          strictRegion,
          enableFragment: runtimeSettings.enableFragment,
          enableEch: Boolean(runtimeSettings.enableEch),
          includeNoTls: runtimeSettings.includeNoTls,
          upstreamProxy,
          directPort: tlsCtx.directPort,
          directTls: tlsCtx.directTls,
          forceNoTls: tlsCtx.forceNoTls
        };
        const nodesData = buildNodes(cfg);
        return json({
          ...nodesData,
          platform: activePlatform,
          tcpSupported: activePlatform !== "vercel",
          udpRelaySupported: Boolean(udpConnect),
          viaCloudflare,
          autoDirectApplied,
          host,
          cdn,
          detectedNetwork: networkInfo,
          runtimeSettings,
          serverTimeUtc: (/* @__PURE__ */ new Date()).toISOString(),
          serverEpochMs: Date.now(),
          effectiveTimezone: resolveEffectiveTimezone(runtimeSettings.timezone, regionFilter),
          tlsDiagnostics: tlsCtx,
          routeDiagnostics,
          storageHealth,
          builtinProxyIPs: BUILTIN_PROXYIPS,
          defaultPreferredIPs: DEFAULT_PREFERRED.map((p) => `${p.addr}:${p.port}#${p.note}`),
          regions: summarizeRegions(regionExits),
          singbox: buildSingboxOutbounds(cfg),
          singboxClientConfig: buildSingboxClientConfig(cfg),
          karingClientConfig: buildKaringClientConfig(cfg),
          nekoboxClientConfig: buildNekoboxClientConfig(cfg),
          v2rayngClientConfig: buildV2rayngClientConfig(cfg),
          ssSingbox: buildSingboxShadowsocksOutbounds(cfg),
          ssClash: buildClashShadowsocksProxies(cfg),
          clash: buildClashMetaProxies(cfg)
        });
      }
      if (route === "/api/storage-health") {
        const storageHealth = await checkStorageHealth(env, activePlatform);
        return json({ ok: true, ...storageHealth });
      }
      if (route === "/api/settings") {
        if (request.method === "POST") {
          const body = await request.json().catch(() => ({}));
          const saved = await saveRuntimeSettings(env, body || {});
          return json({ ok: true, backend: saved.backend, settings: saved.settings });
        }
        return json({ ok: true, settings: runtimeSettings });
      }
      if (route === "/api/diag") {
        let testProxyIP = url.searchParams.get("testProxyIP") || "";
        if (request.method === "POST") {
          const body = await request.json().catch(() => ({}));
          if (body && typeof body.testProxyIP === "string") testProxyIP = body.testProxyIP.trim();
        }
        const diag = await runtime.runConnectionDiagnostics({
          proxyIP,
          upstreamProxy,
          socks5Relay,
          nat64,
          landingFirst,
          dohUrl,
          testProxyIP
        });
        const now = /* @__PURE__ */ new Date();
        const regionHint = url.searchParams.get("region") || runtimeSettings.warpRegion || "";
        return json({
          ...diag,
          serverTimeUtc: now.toISOString(),
          serverEpochMs: now.getTime(),
          timezone: runtimeSettings.timezone || "",
          effectiveTimezone: resolveEffectiveTimezone(runtimeSettings.timezone, regionHint),
          protocolTimestampInfo: {
            vless: "\u65E0\u65F6\u95F4\u6233\u7A97\u53E3\u6821\u9A8C\uFF08\u5168\u7403\u4EFB\u610F\u65F6\u533A\u76F4\u63A5\u771F\u8FDE\u63A5\uFF09",
            shadowsocks: "AEAD \u968F\u673A\u76D0\u503C\u52A0\u5BC6\uFF0C\u65E0\u65F6\u95F4\u6233\u7A97\u53E3\u9650\u5236\uFF08\u5168\u7403\u4EFB\u610F\u65F6\u533A\u76F4\u63A5\u771F\u8FDE\u63A5\uFF09",
            wireguardWss: "\u53D7\u63A7\u4E8E\u7CFB\u7EDF\u65F6\u949F\u7528\u4E8E TLS 1.3 \u8BC1\u4E66\u4E0E WARP API \u6CE8\u518C\uFF08\u5EFA\u8BAE\u504F\u5DEE < 60s\uFF09"
          },
          tlsDiagnostics: tlsCtx,
          routeDiagnostics
        });
      }
      if (route === "/api/regions") {
        if (request.method === "POST") {
          const body = await request.json().catch(() => ({}));
          const exits = body && typeof body.exits === "object" ? body.exits : {};
          const saved = await saveRegionExits(env, exits);
          return json({
            ok: true,
            backend: saved.backend,
            regions: summarizeRegions(saved.exits)
          });
        }
        const regionExits = await loadRegionExits(env);
        return json({ ok: true, regions: summarizeRegions(regionExits) });
      }
      if (route === "/api/ip-check") {
        const region = normalizeRegionCode(url.searchParams.get("region") || "");
        const regionExits = await loadRegionExits(env);
        const result = await runtime.probeRegionEgress({
          region,
          regionExits,
          proxyIP,
          upstreamProxy,
          socks5Relay,
          nat64,
          landingFirst,
          strictRegion: url.searchParams.get("strict") === "1" || strictRegion,
          dohUrl
        });
        return json({
          ...result,
          requestedRegion: region || "GLOBAL",
          hasDedicatedExit: Boolean(region && regionExits[region])
        });
      }
      if (route === "/api/warp") {
        try {
          const regionExits = await loadRegionExits(env);
          const udpRelaySupported = Boolean(udpConnect);
          const rawPref = String(runtimeSettings.preferredIPs || "").trim();
          const parsedPref = parsePreferred(rawPref);
          const tunnelServer = /^(?:direct|host)$/i.test(rawPref) ? host : parsedPref.length > 0 ? parsedPref[0].addr : activePlatform === "cloudflare" ? DEFAULT_PREFERRED[0].addr : host;
          const tunnelWsPath = wsPath ? runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath) : runtimeSettings.disableEarlyData ? "/" : "/?ed=2560";
          const tunnel = {
            uuid: userID,
            host,
            server: tunnelServer,
            port: tlsCtx.directPort || (tlsCtx.directTls ? 443 : 80),
            tls: tlsCtx.directTls,
            wsPath: tunnelWsPath,
            disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
            enableEch: Boolean(runtimeSettings.enableEch)
          };
          if (request.method === "POST") {
            const body = await request.json().catch(() => ({}));
            const wssTunnel2 = body && body.wssTunnel !== void 0 ? Boolean(body.wssTunnel) : runtimeSettings.wgWssTunnel !== false;
            const region2 = normalizeRegionCode(body?.region ?? runtimeSettings.warpRegion ?? "");
            const avoidRegions2 = parseAvoidRegions(
              body?.avoidRegions !== void 0 ? body.avoidRegions : runtimeSettings.warpAvoidRegions || []
            );
            const warpStrict2 = body?.strictRegion !== void 0 ? Boolean(body.strictRegion) : strictRegion;
            const endpoint2 = body?.endpoint || WARP_ENDPOINTS[0];
            if (body && (body.wssTunnel !== void 0 || body.region !== void 0 || body.avoidRegions !== void 0)) {
              await saveRuntimeSettings(env, {
                ...body.wssTunnel !== void 0 ? { wgWssTunnel: wssTunnel2 } : {},
                ...body.region !== void 0 ? { warpRegion: region2 } : {},
                ...body.avoidRegions !== void 0 ? { warpAvoidRegions: avoidRegions2 } : {}
              });
            }
            const node2 = body?.profile && body.profile.privateKey ? buildWarpProfileBundle(body.profile, {
              endpoint: endpoint2,
              wssTunnel: wssTunnel2,
              udpRelaySupported,
              region: region2,
              avoidRegions: avoidRegions2,
              strictRegion: warpStrict2,
              regionExits,
              tunnel
            }) : await generateWarpNode({
              endpoint: endpoint2,
              wssTunnel: wssTunnel2,
              udpRelaySupported,
              region: region2,
              avoidRegions: avoidRegions2,
              strictRegion: warpStrict2,
              regionExits,
              tunnel
            });
            return json({
              ok: true,
              ...node2,
              wireguardConf: node2.wireguardConf || node2.conf,
              wireguardLink: node2.wireguardLink || node2.link
            });
          }
          const endpoint = url.searchParams.get("endpoint") || WARP_ENDPOINTS[0];
          const wssParam = url.searchParams.get("wss");
          const wssTunnel = wssParam === null ? runtimeSettings.wgWssTunnel !== false : wssParam === "1" || wssParam === "true";
          const regionParam = url.searchParams.get("region");
          const region = normalizeRegionCode(regionParam !== null ? regionParam : runtimeSettings.warpRegion || "");
          const avoidParam = url.searchParams.get("avoid");
          const avoidRegions = parseAvoidRegions(avoidParam !== null ? avoidParam : runtimeSettings.warpAvoidRegions || []);
          const strictParam = url.searchParams.get("strict");
          const warpStrict = strictParam === null ? strictRegion : strictParam === "1" || strictParam === "true";
          const node = await generateWarpNode({
            endpoint,
            wssTunnel,
            udpRelaySupported,
            region,
            avoidRegions,
            strictRegion: warpStrict,
            regionExits,
            tunnel
          });
          return json({
            ok: true,
            ...node,
            wireguardConf: node.wireguardConf || node.conf,
            wireguardLink: node.wireguardLink || node.link
          });
        } catch (e) {
          return json({ ok: false, error: String(e && e.message ? e.message : e) }, { status: 502 });
        }
      }
      if (route === "/api/warp-history") {
        if (request.method === "GET") {
          const hist = await loadWarpHistory(env);
          return json({
            ok: true,
            storageConnected: Boolean(env.DB || env.KV),
            ...hist
          });
        }
        if (request.method === "POST") {
          const body = await request.json().catch(() => ({}));
          const action = String(body?.action || "save").toLowerCase();
          try {
            if (action === "delete") {
              const id = String(body?.id || "").trim();
              if (!id) return json({ ok: false, error: "\u7F3A\u5C11\u8981\u5220\u9664\u7684\u8BB0\u5F55 ID" }, { status: 400 });
              const res2 = await deleteWarpHistoryItem(env, id);
              return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res2 });
            }
            if (action === "clear") {
              const res2 = await clearWarpHistory(env);
              return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res2 });
            }
            if (action === "sync") {
              const clientItems = Array.isArray(body?.items) ? body.items : [];
              const res2 = await syncWarpHistory(env, clientItems);
              return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res2 });
            }
            const res = await saveWarpHistoryItem(env, body?.item || body, body?.items);
            return json({ ok: true, storageConnected: Boolean(env.DB || env.KV), ...res });
          } catch (err) {
            return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
          }
        }
      }
      if (route === "/api/vps-wg") {
        const udpRelaySupported = Boolean(udpConnect);
        const persistBackend = env.DB ? "D1" : env.KV ? "KV" : "\u5185\u5B58\u4F1A\u8BDD (\u5EFA\u8BAE\u6302\u8F7D /data \u6216\u7ED1\u5B9A KV \u6301\u4E45\u4FDD\u5B58)";
        const isPersistent = Boolean(env.DB || env.KV);
        if (request.method === "GET") {
          const caps = await detectVpsWgCapabilities({
            env,
            platform: activePlatform,
            udpRelaySupported,
            reqHost: host,
            vpsWgHost
          });
          return json({
            ok: true,
            udpRelaySupported,
            backend: persistBackend,
            persistent: isPersistent,
            initialized: caps.serverReady,
            serverPublicKey: caps.effectivePublicKey,
            hasServerPrivateKey: caps.config.hasServerPrivateKey,
            listenPort: caps.config.port,
            endpointHost: (caps.config.endpoint || "").split(":")[0] || host,
            ...caps
          });
        }
        if (request.method === "DELETE") {
          const targetId = String(url.searchParams.get("id") || "").trim();
          if (!targetId) return json({ ok: false, error: "\u7F3A\u5C11 Peer ID" }, { status: 400 });
          const delRes = await deleteVpsWgPeer(env, targetId);
          return json({
            ...delRes,
            platform: activePlatform,
            udpRelaySupported,
            serverPublicKey: delRes.config.publicKey,
            listenPort: delRes.config.port,
            endpointHost: (delRes.config.endpoint || "").split(":")[0] || host
          });
        }
        if (request.method === "POST") {
          const body = await request.json().catch(() => ({}));
          const action = String(body?.action || "register").toLowerCase();
          if (action === "reset") {
            const resetRes = await resetVpsWgConfig(env);
            return json({
              ...resetRes,
              platform: activePlatform,
              udpRelaySupported,
              listenPort: resetRes.config.port,
              endpointHost: host
            });
          }
          if (action === "delete") {
            const targetId = String(body?.id || "").trim();
            if (!targetId) return json({ ok: false, error: "\u7F3A\u5C11\u8981\u5220\u9664\u7684 Peer ID" }, { status: 400 });
            const delRes = await deleteVpsWgPeer(env, targetId);
            return json({
              ...delRes,
              platform: activePlatform,
              udpRelaySupported,
              serverPublicKey: delRes.config.publicKey,
              listenPort: delRes.config.port,
              endpointHost: (delRes.config.endpoint || "").split(":")[0] || host
            });
          }
          const customServerPub = String(body?.serverPublicKey ?? body?.publicKey ?? "").trim();
          if (customServerPub && !/^[A-Za-z0-9+/]{42,44}=$/.test(customServerPub)) {
            return json({ ok: false, error: "\u81EA\u5B9A\u4E49\u670D\u52A1\u7AEF WireGuard \u516C\u94A5\u683C\u5F0F\u65E0\u6548\uFF08\u9700\u4E3A 44 \u4F4D Base64\uFF09" }, { status: 400 });
          }
          const rawPort = body?.listenPort ?? body?.port;
          let parsedPort;
          if (rawPort !== void 0 && rawPort !== "") {
            const p = Number(rawPort);
            if (!Number.isInteger(p) || p < 1 || p > 65535) {
              return json({ ok: false, error: "WireGuard \u76D1\u542C\u7AEF\u53E3\u5FC5\u987B\u5728 1\u201365535 \u4E4B\u95F4" }, { status: 400 });
            }
            parsedPort = p;
          }
          const cleanEndpointHost = body?.endpointHost !== void 0 ? sanitizeDomainInput(body.endpointHost) : "";
          const explicitEndpoint = body?.endpoint ? String(body.endpoint).trim() : "";
          const resolvedEndpoint = explicitEndpoint || (cleanEndpointHost ? `${cleanEndpointHost}:${parsedPort || 51820}` : void 0);
          if (!udpRelaySupported || activePlatform === "cloudflare" || activePlatform === "vercel") {
            return json(
              {
                ok: false,
                platform: activePlatform,
                supported: false,
                udpRelaySupported: false,
                error: "\u5F53\u524D\u8FD0\u884C\u5E73\u53F0\u4E0D\u652F\u6301\u51FA\u7AD9 UDP\uFF08\u5982 Cloudflare Workers/Pages \u6216 Vercel Serverless\uFF09\uFF0C\u65E0\u6CD5\u5728\u6B64\u4E00\u952E\u6CE8\u518C VPS WireGuard \u8282\u70B9\uFF1B\u8BF7\u90E8\u7F72\u5728\u72EC\u7ACB VPS\u3001Docker \u6216\u652F\u6301\u539F\u751F UDP \u7684\u5BB9\u5668\u5E73\u53F0\u3002"
              },
              { status: 400 }
            );
          }
          if (action === "init-server") {
            try {
              const initRes = await initVpsWgServer({
                env,
                platform: activePlatform,
                udpRelaySupported,
                reqHost: host,
                vpsWgHost,
                overrides: {
                  ...parsedPort !== void 0 ? { port: parsedPort } : {},
                  ...resolvedEndpoint !== void 0 ? { endpoint: resolvedEndpoint } : {},
                  ...body?.subnetPrefix !== void 0 ? { subnetPrefix: body.subnetPrefix } : {},
                  ...body?.subnet !== void 0 ? { subnet: body.subnet } : {},
                  ...body?.dns !== void 0 ? { dns: body.dns } : {},
                  ...body?.mtu !== void 0 ? { mtu: body.mtu } : {},
                  ...body?.iface !== void 0 ? { iface: body.iface } : {}
                }
              });
              return json({
                ...initRes,
                platform: activePlatform,
                udpRelaySupported
              });
            } catch (err) {
              return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
            }
          }
          if (action === "setserver" || action === "save-server") {
            try {
              const saved = await saveVpsWgConfig(env, {
                ...parsedPort !== void 0 ? { port: parsedPort } : {},
                ...resolvedEndpoint !== void 0 ? { endpoint: resolvedEndpoint } : {},
                ...customServerPub ? { publicKey: customServerPub, privateKey: "" } : {},
                ...body?.subnetPrefix !== void 0 ? { subnetPrefix: body.subnetPrefix } : {},
                ...body?.dns !== void 0 ? { dns: body.dns } : {},
                ...body?.mtu !== void 0 ? { mtu: body.mtu } : {}
              });
              return json({
                ok: true,
                platform: activePlatform,
                udpRelaySupported,
                backend: saved.backend,
                persistent: saved.persistent,
                initialized: Boolean(saved.config.publicKey),
                serverPublicKey: saved.config.publicKey,
                listenPort: saved.config.port,
                endpointHost: (saved.config.endpoint || "").split(":")[0] || host,
                peers: saved.config.peers
              });
            } catch (err) {
              return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
            }
          }
          const rawPref = String(runtimeSettings.preferredIPs || "").trim();
          const parsedPref = parsePreferred(rawPref);
          const tunnelServer = /^(?:direct|host)$/i.test(rawPref) || !rawPref && !runtimeSettings.randomPreferred ? host : parsedPref.length > 0 ? parsedPref[0].addr : host;
          const tunnelWsPath = wsPath ? runtimeSettings.disableEarlyData ? wsPath : normalizeWsPath(wsPath) : runtimeSettings.disableEarlyData ? "/" : "/?ed=2560";
          const wssTunnel = body?.wssTunnel !== void 0 ? Boolean(body.wssTunnel) : true;
          const usePsk = body?.usePsk !== void 0 ? Boolean(body.usePsk) : true;
          const tunnel = {
            uuid: userID,
            host,
            server: tunnelServer,
            port: tlsCtx.directPort || (tlsCtx.directTls ? 443 : 80),
            tls: tlsCtx.directTls,
            wsPath: tunnelWsPath,
            disableEarlyData: Boolean(runtimeSettings.disableEarlyData),
            enableEch: Boolean(runtimeSettings.enableEch)
          };
          try {
            const bundle = await registerVpsWgPeer({
              env,
              platform: activePlatform,
              udpRelaySupported,
              reqHost: host,
              vpsWgHost,
              tunnel,
              wssTunnel,
              usePsk,
              peerName: body?.peerName || "",
              serverOverride: {
                ...parsedPort !== void 0 ? { port: parsedPort } : {},
                ...resolvedEndpoint !== void 0 ? { endpoint: resolvedEndpoint } : {},
                ...customServerPub ? { publicKey: customServerPub } : {},
                ...body?.subnetPrefix !== void 0 ? { subnetPrefix: body.subnetPrefix } : {},
                ...body?.subnet !== void 0 ? { subnet: body.subnet } : {},
                ...body?.dns !== void 0 ? { dns: body.dns } : {},
                ...body?.mtu !== void 0 ? { mtu: body.mtu } : {}
              }
            });
            return json({
              ok: true,
              platform: activePlatform,
              serverPublicKey: bundle.peerPublicKey,
              listenPort: Number(bundle.endpoint.split(":").pop()) || 51820,
              endpointHost: (bundle.endpoint || "").split(":")[0] || host,
              ...bundle
            });
          } catch (err) {
            return json({ ok: false, error: String(err?.message || err) }, { status: 400 });
          }
        }
      }
      if (route === "/api/password" && request.method === "POST") {
        const { password } = await request.json().catch(() => ({}));
        if (!password) return json({ error: "\u5BC6\u7801\u4E0D\u80FD\u4E3A\u7A7A" }, { status: 400 });
        const backend = await savePassword(env, password);
        if (!backend) {
          return json({ error: "\u5F53\u524D\u672A\u7ED1\u5B9A D1/KV\uFF0C\u65E0\u6CD5\u5728\u7EBF\u4FEE\u6539\uFF1B\u8BF7\u6539\u7528 PASSWORD \u73AF\u5883\u53D8\u91CF" }, { status: 400 });
        }
        return json({ ok: true, backend });
      }
      return json({ error: "not found" }, { status: 404 });
    }
    if (route === "/" || route === "") {
      if (await isAuthed(request, env)) {
        const [regionExits, storageHealth] = await Promise.all([
          loadRegionExits(env),
          checkStorageHealth(env, activePlatform)
        ]);
        return html(
          panelPage({
            uuid: userID,
            ssPassword,
            host,
            reqHost,
            wsPath,
            passwordBackend: passwordBackendLabel(env),
            base,
            subPrefix: hideSub && base ? base : "",
            runtimeSettings,
            storageHealth,
            tlsDiagnostics: tlsCtx,
            routeDiagnostics,
            serverEpochMs: Date.now(),
            platform: activePlatform,
            tcpSupported: activePlatform !== "vercel",
            udpRelaySupported: Boolean(udpConnect),
            antiDetection: {
              adminPathSet: Boolean(base),
              wsPathSet: Boolean(wsPath),
              fakeWebsite: Boolean(env.FAKE_WEBSITE),
              camouflageMode: env.FAKE_WEBSITE ? "\u53CD\u5411\u4EE3\u7406\u771F\u7AD9" : String(env.CAMOUFLAGE_MODE || "blog"),
              hideSub,
              strictRegion,
              globalProxyIP: proxyIP ? "\u5DF2\u914D\u7F6E" : "\u672A\u914D\u7F6E",
              globalUpstream: upstreamProxy ? maskUpstreamProxy(upstreamProxy) : "\u672A\u914D\u7F6E",
              configuredRegionCount: Object.keys(regionExits).length
            }
          })
        );
      }
      const effectivePass = await resolvePassword(env);
      if (!effectivePass) {
        return new Response("\u914D\u7F6E\u9519\u8BEF\uFF1A\u8BF7\u5148\u5728\u90E8\u7F72\u5E73\u53F0\u8BBE\u7F6E PASSWORD Secret\uFF08\u9996\u6B21\u767B\u5F55\u5FC5\u987B\u914D\u7F6E\uFF09\u3002", { status: 503 });
      }
      return html(loginPage("", base));
    }
    return base ? camouflage(request, env, url) : null;
  }
  return { handleFetch: handleFetch2 };
}
function redirectTo(loc) {
  return `<!doctype html><meta http-equiv="refresh" content="0;url=${loc}">\u8DF3\u8F6C\u4E2D\u2026`;
}

// src/index.js
var { handleFetch } = createApp({ connect, platform: "cloudflare" });
var index_default = {
  async fetch(request, env, ctx) {
    try {
      const waitUntil = ctx && typeof ctx.waitUntil === "function" ? (promise) => ctx.waitUntil(promise) : null;
      return await handleFetch(request, env, waitUntil ? { waitUntil } : null);
    } catch (err) {
      return new Response("Error: " + (err && err.stack ? err.stack : err), { status: 500 });
    }
  }
};
export {
  index_default as default
};
