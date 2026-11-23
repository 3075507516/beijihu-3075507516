// src/vless.js
import { connect } from "cloudflare:sockets";
var WS_READY_STATE_OPEN = 1;
var WS_READY_STATE_CLOSING = 2;
function isValidUUID(uuid) {
  const re = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return typeof uuid === "string" && re.test(uuid);
}
function safeCloseWebSocket(socket) {
  try {
    if (socket && (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING)) {
      socket.close();
    }
  } catch {
  }
}
function stringifyUUID(arr, offset = 0) {
  const byteToHex = [];
  for (let i = 0; i < 256; ++i) {
    byteToHex.push((i + 256).toString(16).slice(1));
  }
  return (byteToHex[arr[offset + 0]] + byteToHex[arr[offset + 1]] + byteToHex[arr[offset + 2]] + byteToHex[arr[offset + 3]] + "-" + byteToHex[arr[offset + 4]] + byteToHex[arr[offset + 5]] + "-" + byteToHex[arr[offset + 6]] + byteToHex[arr[offset + 7]] + "-" + byteToHex[arr[offset + 8]] + byteToHex[arr[offset + 9]] + "-" + byteToHex[arr[offset + 10]] + byteToHex[arr[offset + 11]] + byteToHex[arr[offset + 12]] + byteToHex[arr[offset + 13]] + byteToHex[arr[offset + 14]] + byteToHex[arr[offset + 15]]).toLowerCase();
}
function decodeEarlyData(header) {
  if (!header) return null;
  try {
    const sanitized = header.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(sanitized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  } catch {
    return null;
  }
}
function processVlessHeader(buffer, expectedUUID) {
  if (!buffer || buffer.byteLength < 24) {
    return { hasError: true, message: "VLESS buffer too short" };
  }
  const view = new DataView(buffer);
  const version = new Uint8Array(buffer.slice(0, 1));
  const rawUUIDBytes = new Uint8Array(buffer.slice(1, 17));
  const clientUUID = stringifyUUID(rawUUIDBytes);
  if (expectedUUID && clientUUID !== expectedUUID.toLowerCase()) {
    return { hasError: true, message: `Invalid UUID: ${clientUUID}` };
  }
  const addonsLen = view.getUint8(17);
  let cursor = 18 + addonsLen;
  if (buffer.byteLength < cursor + 4) {
    return { hasError: true, message: "Incomplete VLESS header" };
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
    if (buffer.byteLength < cursor + 4) return { hasError: true, message: "Malformed IPv4" };
    remoteAddress = new Uint8Array(buffer.slice(cursor, cursor + 4)).join(".");
    cursor += 4;
  } else if (addressType === 2) {
    if (buffer.byteLength < cursor + 1) return { hasError: true, message: "Malformed domain" };
    const domainLen = view.getUint8(cursor);
    cursor += 1;
    if (buffer.byteLength < cursor + domainLen) return { hasError: true, message: "Domain truncated" };
    remoteAddress = new TextDecoder().decode(buffer.slice(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (addressType === 3) {
    if (buffer.byteLength < cursor + 16) return { hasError: true, message: "Malformed IPv6" };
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
    version,
    isUDP,
    remoteAddress,
    remotePort,
    payloadIndex: cursor
  };
}
async function vlessOverWSHandler(request, expectedUUID, proxyIP) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
  const earlyData = decodeEarlyData(earlyDataHeader);
  let remoteSocket = null;
  let isDnsQuery = false;
  let headerParsed = false;
  let remoteAddress = "";
  let remotePort = 443;
  let vlessVersion = new Uint8Array([0, 0]);
  const inboundStream = new ReadableStream({
    start(controller) {
      if (earlyData) {
        controller.enqueue(earlyData);
      }
      server.addEventListener("message", (event) => {
        controller.enqueue(event.data);
      });
      server.addEventListener("close", () => {
        safeCloseWebSocket(server);
        controller.close();
      });
      server.addEventListener("error", (err) => {
        console.error("Server WS Error:", err);
        controller.error(err);
      });
    },
    cancel() {
      safeCloseWebSocket(server);
      if (remoteSocket) {
        try {
          remoteSocket.close();
        } catch {
        }
      }
    }
  });
  (async () => {
    try {
      const reader = inboundStream.getReader();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value) continue;
        if (!headerParsed) {
          const parsed = processVlessHeader(value, expectedUUID);
          if (parsed.hasError) {
            console.error("VLESS Header Error:", parsed.message);
            safeCloseWebSocket(server);
            return;
          }
          headerParsed = true;
          vlessVersion = parsed.version;
          remoteAddress = parsed.remoteAddress;
          remotePort = parsed.remotePort;
          const initialPayload = value.slice(parsed.payloadIndex);
          if (parsed.isUDP) {
            if (remotePort === 53) {
              isDnsQuery = true;
              handleUdpDns(server, initialPayload, vlessVersion);
            } else {
              console.warn(`Non-DNS UDP requested: ${remoteAddress}:${remotePort}`);
              safeCloseWebSocket(server);
              return;
            }
            continue;
          }
          const success = await establishTcpProxy(
            server,
            remoteAddress,
            remotePort,
            initialPayload,
            vlessVersion,
            proxyIP,
            (sock) => {
              remoteSocket = sock;
            }
          );
          if (!success) {
            safeCloseWebSocket(server);
            return;
          }
        } else {
          if (isDnsQuery) {
            handleUdpDns(server, value, vlessVersion);
          } else if (remoteSocket && remoteSocket.writable) {
            const writer = remoteSocket.writable.getWriter();
            await writer.write(value);
            writer.releaseLock();
          }
        }
      }
    } catch (err) {
      console.error("Proxy loop exception:", err);
    } finally {
      safeCloseWebSocket(server);
      if (remoteSocket) {
        try {
          remoteSocket.close();
        } catch {
        }
      }
    }
  })();
  const responseHeaders = new Headers();
  if (earlyDataHeader) {
    responseHeaders.set("Sec-WebSocket-Protocol", earlyDataHeader);
  }
  return new Response(null, {
    status: 101,
    webSocket: client,
    headers: responseHeaders
  });
}
async function establishTcpProxy(server, targetHost, targetPort, initialPayload, version, proxyIP, onSocket) {
  async function dial(hostname, port) {
    const socket2 = connect({ hostname, port });
    await socket2.opened;
    return socket2;
  }
  let socket = null;
  try {
    socket = await dial(targetHost, targetPort);
  } catch (directErr) {
    console.warn(`Direct connection failed to ${targetHost}:${targetPort}, checking ProxyIP...`, directErr);
    if (proxyIP) {
      try {
        socket = await dial(proxyIP, targetPort);
      } catch (proxyErr) {
        console.error(`ProxyIP fallback failed to ${proxyIP}:${targetPort}:`, proxyErr);
        return false;
      }
    } else {
      return false;
    }
  }
  onSocket(socket);
  if (initialPayload && initialPayload.byteLength > 0) {
    const writer = socket.writable.getWriter();
    await writer.write(initialPayload);
    writer.releaseLock();
  }
  pipeSocketToWs(socket, server, version);
  return true;
}
async function pipeSocketToWs(socket, server, version) {
  let isFirstPacket = true;
  const vlessResponseHeader = new Uint8Array([version[0] || 0, 0]);
  try {
    const reader = socket.readable.getReader();
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (server.readyState !== WS_READY_STATE_OPEN) break;
      if (isFirstPacket) {
        isFirstPacket = false;
        const combined = new Uint8Array(vlessResponseHeader.length + value.byteLength);
        combined.set(vlessResponseHeader, 0);
        combined.set(new Uint8Array(value), vlessResponseHeader.length);
        server.send(combined.buffer);
      } else {
        server.send(value);
      }
    }
  } catch (err) {
    console.error("pipeSocketToWs exception:", err);
  } finally {
    safeCloseWebSocket(server);
  }
}
async function handleUdpDns(server, rawChunk, version) {
  try {
    let index = 0;
    while (index < rawChunk.byteLength) {
      if (index + 2 > rawChunk.byteLength) break;
      const lengthView = new DataView(rawChunk.slice(index, index + 2));
      const packetLen = lengthView.getUint16(0);
      index += 2;
      if (index + packetLen > rawChunk.byteLength) break;
      const dnsQuery = rawChunk.slice(index, index + packetLen);
      index += packetLen;
      const dohRes = await fetch("https://1.1.1.1/dns-query", {
        method: "POST",
        headers: {
          "content-type": "application/dns-message"
        },
        body: dnsQuery
      });
      if (!dohRes.ok) continue;
      const dnsAnswer = await dohRes.arrayBuffer();
      const ansLen = dnsAnswer.byteLength;
      const ansLenBuf = new Uint8Array([ansLen >> 8 & 255, ansLen & 255]);
      const vlessResponseHeader = new Uint8Array([version[0] || 0, 0]);
      const combined = new Uint8Array(vlessResponseHeader.length + ansLenBuf.length + ansLen);
      combined.set(vlessResponseHeader, 0);
      combined.set(ansLenBuf, vlessResponseHeader.length);
      combined.set(new Uint8Array(dnsAnswer), vlessResponseHeader.length + ansLenBuf.length);
      if (server.readyState === WS_READY_STATE_OPEN) {
        server.send(combined.buffer);
      }
    }
  } catch (e) {
    console.error("handleUdpDns error:", e);
  }
}

// src/nodes.js
var DEFAULT_PREFERRED = [];
var DEFAULT_WS_PATH = "/?ed=2560";
function toBase64(str) {
  if (typeof btoa === "function") {
    return btoa(unescape(encodeURIComponent(str)));
  }
  if (typeof globalThis.Buffer !== "undefined") {
    return globalThis.Buffer.from(str).toString("base64");
  }
  return "";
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
function parsePreferred(envValue) {
  if (!envValue) return [];
  const items = String(envValue).split(/[\n,]+/).map((s) => s.trim()).filter(Boolean).map((s) => {
    const [addr, note] = s.split("#");
    return { addr: addr.trim(), note: (note || "\u81EA\u5B9A\u4E49").trim() };
  });
  return items.length ? items : DEFAULT_PREFERRED;
}
function vlessLink({ uuid, address, port, host, name, wsPath }) {
  const params = new URLSearchParams({
    encryption: "none",
    security: "tls",
    sni: host,
    fp: "randomized",
    alpn: "h2,http/1.1",
    type: "ws",
    host,
    path: wsPath || DEFAULT_WS_PATH
  });
  return `vless://${uuid}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}
function buildNodes(cfg) {
  const uuid = cfg.uuid;
  const host = cfg.host;
  const preferred = parsePreferred(cfg.preferred);
  const endpoints = preferred.length ? preferred : [{
    addr: host,
    note: "\u90E8\u7F72\u57DF\u540D\u9ED8\u8BA4\u5165\u53E3\uFF08\u8BF7\u4ECE\u5927\u9646\u7F51\u7EDC\u5B9E\u6D4B\uFF09",
    tag: "stable",
    port: 443
  }];
  const wsPath = normalizeWsPath(cfg.wsPath);
  const requestedCount = Math.max(1, Math.min(Number(cfg.count) || endpoints.length, 50));
  const count = preferred.length ? requestedCount : 1;
  const vless = [];
  for (let i = 0; i < count; i++) {
    const p = endpoints[i % endpoints.length];
    const port = p.port || 443;
    const indexStr = String(i + 1).padStart(2, "0");
    const name = `\u5317\u6781\u72D0-VLESS-${indexStr}-${p.note}`;
    vless.push({
      type: "vless",
      name,
      address: p.addr,
      port,
      isBest: p.tag === "best" || p.note.includes("\u6700\u4F73\u63A8\u8350"),
      link: vlessLink({ uuid, address: p.addr, port, host, name, wsPath })
    });
  }
  const empty = [];
  return {
    vless,
    vmess: empty,
    trojan: empty,
    shadowsocks: empty,
    socks: empty,
    http: empty,
    wireguard: empty,
    hysteria2: empty,
    tuic: empty,
    items: vless
  };
}
function buildSingboxOutbounds(cfg) {
  const nodes = buildNodes(cfg);
  const outbounds = [];
  for (const n of nodes.vless) {
    outbounds.push({
      type: "vless",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      flow: "",
      tls: {
        enabled: true,
        server_name: cfg.host,
        utls: { enabled: true, fingerprint: "chrome" }
      },
      transport: {
        type: "ws",
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
        max_early_data: 2560,
        early_data_header_name: "Sec-WebSocket-Protocol"
      }
    });
  }
  for (const n of nodes.vmess) {
    outbounds.push({
      type: "vmess",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      uuid: cfg.uuid,
      security: "auto",
      alter_id: 0,
      tls: {
        enabled: true,
        server_name: cfg.host
      },
      transport: {
        type: "ws",
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host }
      }
    });
  }
  for (const n of nodes.trojan) {
    outbounds.push({
      type: "trojan",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      password: cfg.password || cfg.uuid,
      tls: {
        enabled: true,
        server_name: cfg.host
      },
      transport: {
        type: "ws",
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host }
      }
    });
  }
  for (const n of nodes.wireguard) {
    outbounds.push({
      type: "wireguard",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      system_interface: false,
      interface_name: "wg0",
      local_address: ["172.16.0.2/32", "2606:4700:110:8757:68b8:dfc4:405a:cb01/128"],
      private_key: "<YOUR_WARP_PRIVATE_KEY>",
      peer_public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wMbgyo="
    });
  }
  for (const n of nodes.hysteria2) {
    outbounds.push({
      type: "hysteria2",
      tag: n.name,
      server: n.address,
      server_port: n.port,
      password: cfg.password || cfg.uuid,
      tls: {
        enabled: true,
        server_name: cfg.host,
        insecure: true
      }
    });
  }
  return JSON.stringify(outbounds, null, 2);
}
function buildSingboxLocalProxyConfig(cfg) {
  const outbounds = JSON.parse(buildSingboxOutbounds(cfg));
  if (!outbounds.length) throw new Error("\u6CA1\u6709\u53EF\u7528\u7684 VLESS \u51FA\u7AD9\u914D\u7F6E");
  const vlessTag = outbounds[0].tag;
  return JSON.stringify(
    {
      log: { level: "warn" },
      inbounds: [
        { type: "http", tag: "local-http", listen: "127.0.0.1", listen_port: 2080 },
        { type: "socks", tag: "local-socks5", listen: "127.0.0.1", listen_port: 1080 }
      ],
      outbounds,
      route: { final: vlessTag, auto_detect_interface: true }
    },
    null,
    2
  );
}
function buildClashMetaProxies(cfg) {
  const nodes = buildNodes(cfg);
  const proxies = [];
  for (const n of nodes.vless) {
    proxies.push({
      name: n.name,
      type: "vless",
      server: n.address,
      port: n.port,
      uuid: cfg.uuid,
      cipher: "auto",
      tls: true,
      "client-fingerprint": "chrome",
      servername: cfg.host,
      network: "ws",
      "ws-opts": {
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host },
        "max-early-data": 2560,
        "early-data-header-name": "Sec-WebSocket-Protocol"
      },
      udp: true
    });
  }
  for (const n of nodes.vmess) {
    proxies.push({
      name: n.name,
      type: "vmess",
      server: n.address,
      port: n.port,
      uuid: cfg.uuid,
      alterId: 0,
      cipher: "auto",
      tls: true,
      servername: cfg.host,
      network: "ws",
      "ws-opts": {
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host }
      },
      udp: true
    });
  }
  for (const n of nodes.trojan) {
    proxies.push({
      name: n.name,
      type: "trojan",
      server: n.address,
      port: n.port,
      password: cfg.password || cfg.uuid,
      sni: cfg.host,
      network: "ws",
      "ws-opts": {
        path: normalizeWsPath(cfg.wsPath),
        headers: { Host: cfg.host }
      },
      udp: true
    });
  }
  for (const n of nodes.hysteria2) {
    proxies.push({
      name: n.name,
      type: "hysteria2",
      server: n.address,
      port: n.port,
      password: cfg.password || cfg.uuid,
      sni: cfg.host,
      "skip-cert-verify": true,
      alpn: ["h3"]
    });
  }
  const yamlLines = ["proxies:"];
  for (const p of proxies) {
    yamlLines.push(`  - name: "${p.name}"`);
    yamlLines.push(`    type: ${p.type}`);
    yamlLines.push(`    server: ${p.server}`);
    yamlLines.push(`    port: ${p.port}`);
    if (p.uuid) yamlLines.push(`    uuid: ${p.uuid}`);
    if (p.password) yamlLines.push(`    password: "${p.password}"`);
    if (p.alterId !== void 0) yamlLines.push(`    alterId: ${p.alterId}`);
    if (p.cipher) yamlLines.push(`    cipher: ${p.cipher}`);
    if (p.tls) yamlLines.push(`    tls: true`);
    if (p.servername) yamlLines.push(`    servername: ${p.servername}`);
    if (p.sni) yamlLines.push(`    sni: ${p.sni}`);
    if (p["client-fingerprint"]) yamlLines.push(`    client-fingerprint: ${p["client-fingerprint"]}`);
    if (p.network) yamlLines.push(`    network: ${p.network}`);
    if (p["skip-cert-verify"]) yamlLines.push(`    skip-cert-verify: true`);
    if (p["ws-opts"]) {
      yamlLines.push(`    ws-opts:`);
      yamlLines.push(`      path: "${p["ws-opts"].path}"`);
      yamlLines.push(`      headers:`);
      yamlLines.push(`        Host: ${p["ws-opts"].headers.Host}`);
    }
    if (p.udp) yamlLines.push(`    udp: true`);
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
    case "vmess":
      targetNodes = nodes.vmess;
      break;
    case "trojan":
      targetNodes = nodes.trojan;
      break;
    case "ss":
    case "shadowsocks":
      targetNodes = nodes.shadowsocks;
      break;
    case "socks":
      targetNodes = nodes.socks;
      break;
    case "http":
    case "https":
      targetNodes = nodes.http;
      break;
    case "wireguard":
    case "warp":
      targetNodes = nodes.wireguard;
      break;
    case "hysteria2":
    case "hy2":
      targetNodes = nodes.hysteria2;
      break;
    case "tuic":
      targetNodes = nodes.tuic;
      break;
    case "all":
    default:
      targetNodes = nodes.vless;
      break;
  }
  const plain = targetNodes.map((n) => n.link).join("\n");
  return toBase64(plain);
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
function getCookie(request, name = COOKIE_NAME) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp(`(?:^|; )${name}=([^;]+)`));
  return match ? decodeURIComponent(match[1]) : null;
}
function sessionCookie(token, maxAgeSec = 7 * 24 * 3600) {
  return `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}`;
}
function clearCookie() {
  return `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}
async function isAuthed(request, env) {
  const token = getCookie(request);
  return verifyToken(env, token);
}

// src/avatar.js
var FOX_AVATAR = "data:image/jpeg;base64,/9j/4QOoRXhpZgAASUkqAAgAAAAIAA8BAgAFAAAAfgAAABIBAwABAAAAAQAAABoBBQABAAAAbgAAABsBBQABAAAAdgAAACgBAwABAAAAAgAAABMCAwABAAAAAQAAAGmHBAABAAAAUgMAAIaSBwDNAgAAhAAAAAAAAABIAAAAAQAAAEgAAAABAAAAc2FuYQAAQVNDSUkAAAB7InByb21wdCI6ImZveCwgYW5pbWUgc3R5bGUsIGNsZWFuIGxpbmVhcnQsIHNoYXJwIGZvY3VzLCBoaWdoIGRldGFpbCwgY2VsIHNoYWRpbmcsIG9mZmljaWFsIGFydCwgbWFzdGVycGllY2UsIGJlc3QgcXVhbGl0eSwgdmlicmFudCBjb2xvciBiYWxhbmNlLCBnb2xkZW4gcmF0aW8gY29tcG9zaXRpb24sIHBlcmZlY3QgZXhwb3N1cmUiLCJvcmlnaW5hbFByb21wdCI6ImZveCwgYW5pbWUgc3R5bGUsIGNsZWFuIGxpbmVhcnQsIHNoYXJwIGZvY3VzLCBoaWdoIGRldGFpbCwgY2VsIHNoYWRpbmcsIG9mZmljaWFsIGFydCwgbWFzdGVycGllY2UsIGJlc3QgcXVhbGl0eSwgdmlicmFudCBjb2xvciBiYWxhbmNlLCBnb2xkZW4gcmF0aW8gY29tcG9zaXRpb24sIHBlcmZlY3QgZXhwb3N1cmUiLCJ3aWR0aCI6NzY4LCJoZWlnaHQiOjc2OCwic2VlZCI6NTEzNDAzOCwibW9kZWwiOiJzYW5hIiwiZW5oYW5jZSI6ZmFsc2UsIm5vbG9nbyI6dHJ1ZSwibmVnYXRpdmVfcHJvbXB0IjoidW5kZWZpbmVkIiwibm9mZWVkIjpmYWxzZSwic2FmZSI6ZmFsc2UsInF1YWxpdHkiOiJtZWRpdW0iLCJpbWFnZSI6W10sInRyYW5zcGFyZW50IjpmYWxzZSwiaXNNYXR1cmUiOmZhbHNlLCJpc0NoaWxkIjpmYWxzZSwidHJhY2tpbmdEYXRhIjp7ImFjdHVhbE1vZGVsIjoic2FuYSIsInVzYWdlIjp7ImNvbXBsZXRpb25JbWFnZVRva2VucyI6MSwidG90YWxUb2tlbkNvdW50IjoxfX19AAYAAJAHAAQAAAAwMjEwAZEHAAQAAAABAgMAAKAHAAQAAAAwMTAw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";

// src/html.js
var escapeHtml = (value) => String(value).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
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
.node-card,.meta-item,.tab-btn,.pill{transition:background .2s,border-color .2s,transform .2s}
.node-card:hover{transform:translateY(-1px);border-color:var(--accent)}
body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;--green:#059669;--yellow:#b45309;--red:#dc2626;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.9);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light .meta-item,body.theme-light .tab-btn,body.theme-light .pill,body.theme-light .node-card{background:#f5f7fb;color:var(--text);border-color:#dbe3ef}
body.theme-light input,body.theme-light textarea,body.theme-light pre{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .tag-proto{background:#eef2ff;color:#4338ca;border-color:#c7d2fe}
body.theme-light .tag-best{background:#fff7db;color:#92400e;border-color:#fde68a}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm,body.theme-light .card>.theme-toggle{background:#fff;color:#172033;border-color:#b8c5d8}body.theme-light .btn-sm:hover,body.theme-light .card>.theme-toggle:hover{background:#e9eff8;color:#111827}body.theme-light .btn-primary,body.theme-light .btn-primary:hover{background:linear-gradient(135deg,#4f46e5,#6d28d9);color:#fff;border-color:transparent}body.theme-light .err{background:#fff1f2;color:#9f1239;border-color:#fecdd3}.btn-sm:focus-visible,.tab-btn:focus-visible,.pill:focus-visible,.btn:focus-visible{outline:3px solid #a5b4fc;outline-offset:2px}.warp-result-grid{display:grid;grid-template-columns:minmax(0,1fr) 260px;gap:18px;align-items:start}.warp-qr-card{padding:14px;border:1px solid var(--border);border-radius:12px;background:rgba(15,23,42,.48);text-align:center}.warp-qr{display:block;width:min(100%,220px);aspect-ratio:1;margin:8px auto;padding:8px;border-radius:12px;background:#fff;image-rendering:pixelated}.local-proxy-grid{margin:14px 0}.proxy-explainer{font-size:13px;line-height:1.65;margin-bottom:14px}body.theme-light .warp-qr-card{background:#f5f7fb;border-color:#dbe3ef}@media(max-width:760px){.warp-result-grid{grid-template-columns:1fr}.warp-qr-card{max-width:320px;margin:0 auto;width:100%}}@media(max-width:640px){body{padding:14px}.card{padding:16px}.brand h1{font-size:17px}.node-card{align-items:flex-start;flex-direction:column}.node-actions{width:100%}.node-actions button{flex:1}.header-actions{gap:6px}}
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
  ${errorMessage ? `<div class="err">${errorMessage}</div>` : ""}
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
function generateUuid(){document.getElementById('sampleUuid').value=crypto.randomUUID();}
async function copyUuid(){const input=document.getElementById('sampleUuid');try{await navigator.clipboard.writeText(input.value);alert('UUID \u5DF2\u590D\u5236');}catch{input.select();document.execCommand('copy');alert('UUID \u5DF2\u590D\u5236');}}
function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
generateUuid();
</script>
</body>
</html>`;
}
function panelPage({ uuid, host, wsPath = "", passwordBackend, base = "" }) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>\u5317\u6781\u72D0 \xB7 VLESS \u8282\u70B9\u4E2D\u5FC3</title>
<meta name="theme-color" content="#111827">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937;--green:#10b981;--yellow:#f59e0b;--red:#ef4444}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:24px}
.container{max-width:1160px;margin:0 auto}
header{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px;padding-bottom:16px;border-bottom:1px solid rgba(255,255,255,0.06)}
.brand{display:flex;align-items:center;gap:12px}
.brand img{width:42px;height:42px;border-radius:10px}
.brand h1{font-size:20px;font-weight:700}
.brand p{font-size:11px;color:var(--muted);letter-spacing:3px}
.header-actions{display:flex;gap:10px}
.btn-sm{padding:8px 14px;border-radius:8px;border:1px solid var(--border);background:#1e293b;color:var(--text);font-size:13px;cursor:pointer;text-decoration:none;transition:all .15s}
.btn-sm:hover{background:#334155}
.btn-primary{background:linear-gradient(135deg,var(--accent),var(--accent-2));border:none;color:#fff}

.card{background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:20px;margin-bottom:20px;box-shadow:0 15px 35px -10px rgba(0,0,0,0.4)}
.card-title{font-size:15px;font-weight:600;margin-bottom:14px;display:flex;align-items:center;justify-content:space-between}

.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}
.meta-item{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:12px}
.meta-label{font-size:12px;color:var(--muted);margin-bottom:6px}
.meta-value{font-size:13px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}

.nav-tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}
.tab-btn{padding:8px 16px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--muted);font-size:13px;cursor:pointer;font-weight:500;transition:all .15s}
.tab-btn.active{background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#fff;border-color:transparent}

.filter-bar{display:flex;align-items:center;gap:10px;margin-bottom:14px;flex-wrap:wrap}
.pill{padding:5px 12px;border-radius:20px;font-size:12px;cursor:pointer;background:#1e293b;border:1px solid var(--border);color:var(--muted)}
.pill.active{background:var(--accent);color:#fff;border-color:var(--accent)}

.node-list{display:grid;grid-template-columns:1fr;gap:10px}
.node-card{background:#0f172a;border:1px solid var(--border);border-radius:10px;padding:14px;display:flex;align-items:center;justify-content:space-between;gap:14px}
.node-info{flex:1;min-width:0}
.node-name{font-size:14px;font-weight:600;margin-bottom:4px;display:flex;align-items:center;gap:8px}
.tag-badge{padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}
.tag-best{background:rgba(245,158,11,0.2);color:#fbbf24;border:1px solid rgba(245,158,11,0.4)}
.tag-proto{background:#1e293b;color:#a5b4fc;border:1px solid #3730a3}
.node-detail{font-size:12px;color:var(--muted);font-family:ui-monospace,monospace}
.node-actions{display:flex;align-items:center;gap:8px}

.status-dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:6px}
.dot-idle{background:var(--muted)}
.dot-ok{background:var(--green)}
.dot-err{background:var(--red)}

textarea,pre{width:100%;background:#0a0f1d;border:1px solid var(--border);border-radius:10px;padding:12px;color:#e2e8f0;font-family:ui-monospace,Menlo,monospace;font-size:12px;line-height:1.5;resize:vertical}
.sub-bar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:10px}

footer{text-align:center;font-size:12px;color:var(--muted);margin-top:40px;padding-top:20px;border-top:1px solid rgba(255,255,255,0.06)}

.brand-avatar{width:54px!important;height:54px!important;padding:0!important;object-fit:cover;border-radius:50%!important;border:2px solid rgba(255,255,255,.72);box-shadow:0 8px 24px #fb923c44;flex:none}
.theme-toggle{font-weight:700;white-space:nowrap}
.uuid-tools{display:flex;align-items:center;gap:7px;margin-top:9px;flex-wrap:wrap}
.uuid-tools input{min-width:180px;flex:1;padding:9px 10px;border:1px solid var(--border);border-radius:8px;background:#0f172a;color:var(--text);font:12px ui-monospace,monospace}
.help-note{font-size:11px;color:var(--muted);margin-top:8px}
.card{box-shadow:0 22px 60px -25px rgba(0,0,0,.55);border-color:rgba(148,163,184,.18)}
.node-card,.meta-item,.tab-btn,.pill{transition:background .2s,border-color .2s,transform .2s}
.node-card:hover{transform:translateY(-1px);border-color:var(--accent)}
body.theme-light{--bg:#f3f6fc;--card:#ffffffee;--accent:#4f46e5;--accent-2:#7c3aed;--text:#172033;--muted:#5c687b;--border:#d7dfeb;--green:#059669;--yellow:#b45309;--red:#dc2626;background:radial-gradient(ellipse at top,#e8edff 0%,#f6f8fc 56%,#eef2f8 100%);color:var(--text)}
body.theme-light .card{background:rgba(255,255,255,.9);border-color:#dbe3ef;box-shadow:0 18px 44px -25px #34415d44}
body.theme-light .meta-item,body.theme-light .tab-btn,body.theme-light .pill,body.theme-light .node-card{background:#f5f7fb;color:var(--text);border-color:#dbe3ef}
body.theme-light input,body.theme-light textarea,body.theme-light pre{background:#fff!important;color:#172033!important;border-color:#d7dfeb!important}
body.theme-light .tag-proto{background:#eef2ff;color:#4338ca;border-color:#c7d2fe}
body.theme-light .tag-best{background:#fff7db;color:#92400e;border-color:#fde68a}
body.theme-light .uuid-hint code{background:#eef2f7;color:#334155}
body.theme-light .btn-sm,body.theme-light .card>.theme-toggle{background:#fff;color:#172033;border-color:#b8c5d8}body.theme-light .btn-sm:hover,body.theme-light .card>.theme-toggle:hover{background:#e9eff8;color:#111827}body.theme-light .btn-primary,body.theme-light .btn-primary:hover{background:linear-gradient(135deg,#4f46e5,#6d28d9);color:#fff;border-color:transparent}body.theme-light .err{background:#fff1f2;color:#9f1239;border-color:#fecdd3}.btn-sm:focus-visible,.tab-btn:focus-visible,.pill:focus-visible,.btn:focus-visible{outline:3px solid #a5b4fc;outline-offset:2px}.warp-result-grid{display:grid;grid-template-columns:minmax(0,1fr) 260px;gap:18px;align-items:start}.warp-qr-card{padding:14px;border:1px solid var(--border);border-radius:12px;background:rgba(15,23,42,.48);text-align:center}.warp-qr{display:block;width:min(100%,220px);aspect-ratio:1;margin:8px auto;padding:8px;border-radius:12px;background:#fff;image-rendering:pixelated}.local-proxy-grid{margin:14px 0}.proxy-explainer{font-size:13px;line-height:1.65;margin-bottom:14px}body.theme-light .warp-qr-card{background:#f5f7fb;border-color:#dbe3ef}@media(max-width:760px){.warp-result-grid{grid-template-columns:1fr}.warp-qr-card{max-width:320px;margin:0 auto;width:100%}}@media(max-width:640px){body{padding:14px}.card{padding:16px}.brand h1{font-size:17px}.node-card{align-items:flex-start;flex-direction:column}.node-actions{width:100%}.node-actions button{flex:1}.header-actions{gap:6px}}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <img class="brand-avatar" src="${FOX_AVATAR}" alt="\u5317\u6781\u72D0\u5934\u50CF">
      <div>
        <h1>\u5317\u6781\u72D0 \xB7 VLESS \u8282\u70B9\u4E2D\u5FC3</h1>
        <p>VLESS over WebSocket \xB7 \u5728\u5F53\u524D\u7F51\u7EDC\u5B9E\u6D4B\u96A7\u9053</p>
      </div>
    </div>
    <div class="header-actions">
      <button class="btn-sm theme-toggle" type="button" onclick="toggleTheme()" aria-label="\u5207\u6362\u65E5\u95F4\u6216\u591C\u95F4\u6A21\u5F0F">\u263C / \u263E</button>
      <a class="btn-sm" href="${base}/logout">\u9000\u51FA\u767B\u5F55</a>
    </div>
  </header>

  <div class="card">
    <div class="card-title">
      <span>\u{1F511} \u5F53\u524D\u73AF\u5883\u4FE1\u606F</span>
      <span style="font-size:12px;color:var(--muted);">\u5BC6\u7801\u540E\u7AEF: ${passwordBackend}</span>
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
        <div class="meta-label">VLESS \u8BA2\u9605\u5730\u5740</div>
        <div class="meta-value" style="display:flex;gap:8px;align-items:center;">
          <input type="text" id="subUrl" readonly value="${base}/sub/${uuid}?type=all" style="flex:1;background:transparent;border:none;color:var(--text);font-size:12px;">
          <button class="btn-sm btn-primary" onclick="copyFullSub()">\u590D\u5236\u8BA2\u9605</button>
        </div>
      </div>
    </div>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes',this)">\u{1F310} VLESS \u8282\u70B9</button>
    <button class="tab-btn" onclick="switchTab('wireguard',this)">\u{1F6E1}\uFE0F WARP \u8D26\u6237</button>
    <button class="tab-btn" onclick="switchTab('clients',this)">\u{1F4D1} \u5BA2\u6237\u7AEF\u914D\u7F6E (sing-box / Clash)</button>
    <button class="tab-btn" onclick="switchTab('localproxies',this)">\u{1F50C} HTTP / SOCKS \u672C\u673A\u4EE3\u7406</button>
    <button class="tab-btn" onclick="switchTab('guide',this)">\u{1F4D6} \u534F\u8BAE\u8BF4\u660E\u4E0E\u6297\u63A2\u6D4B</button>
    <button class="tab-btn" onclick="switchTab('settings',this)">\u2699\uFE0F \u8BBE\u7F6E</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>VLESS over WebSocket \u8282\u70B9</span>
        <div style="display:flex;gap:8px;">
          <button class="btn-sm btn-primary" onclick="loadNodes()">\u{1F504} \u91CD\u65B0\u751F\u6210</button>
          <button class="btn-sm" onclick="testAllLatency()">\u26A1 \u4ECE\u672C\u673A\u6D4B\u8BD5\u96A7\u9053</button>
          <button class="btn-sm" onclick="copyAllCurrent()">\u{1F4CB} \u590D\u5236\u5F53\u524D\u534F\u8BAE\u8282\u70B9</button>
        </div>
      </div>
      <div class="filter-bar">
        <span style="font-size:12px;color:var(--muted);">\u5F53\u524D Worker \u5B9E\u73B0\u534F\u8BAE\uFF1AVLESS over WebSocket</span>
        <span class="pill active" onclick="filterProto('vless',this)">[VLESS]</span>
      </div>
      <div id="nodeList" class="node-list">\u52A0\u8F7D\u4E2D\u2026</div><p class="help-note">\u6D4B\u8BD5\u4F1A\u4ECE\u5F53\u524D\u6D4F\u89C8\u5668\u5B9E\u9645\u5EFA\u7ACB VLESS \u96A7\u9053\u5E76\u8BF7\u6C42 example.com\uFF0C\u56E0\u6B64\u53EF\u53CD\u6620\u5F53\u524D\u7F51\u7EDC\u5230\u6B64 Worker \u7684\u94FE\u8DEF\uFF1B\u4ECD\u9700\u7528\u76EE\u6807\u5BA2\u6237\u7AEF\u548C\u5F53\u5730\u8FD0\u8425\u5546\u590D\u6D4B\u3002</p><p class="help-note">\u6CE8\u610F\uFF1A\u63A2\u6D4B\u4F7F\u7528\u6D4F\u89C8\u5668\u6240\u5728\u7F51\u7EDC\uFF0C\u7ECF\u5F53\u524D\u90E8\u7F72\u57DF\u540D\u5EFA\u7ACB\u771F\u5B9E VLESS \u96A7\u9053\u5E76\u8BF7\u6C42 example.com\uFF1B\u8FD9\u6BD4\u670D\u52A1\u5668\u4FA7 TCP \u63A2\u6D4B\u66F4\u80FD\u53CD\u6620\u4F60\u5F53\u524D\u8FD0\u8425\u5546\u7684\u8BBF\u95EE\u60C5\u51B5\u3002\u5927\u9646\u7F51\u7EDC\u8868\u73B0\u4ECD\u9700\u5728\u5B9E\u9645\u4F7F\u7528\u5730\u70B9\u6D4B\u8BD5\u3002</p>
    </div>
  </div>

  <!-- TAB 2: WIREGUARD -->
  <div id="tab-wireguard" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>\u{1F6E1}\uFE0F Cloudflare WARP (WireGuard) \u914D\u7F6E\u7533\u8BF7</span>
        <button class="btn-sm btn-primary" onclick="genWarp()">\u7ACB\u5373\u514D\u5BC6\u6CE8\u518C\u5E76\u751F\u6210</button>
      </div>
      <p style="font-size:13px;color:var(--muted);margin-bottom:14px;">\u6B64\u64CD\u4F5C\u901A\u8FC7 Cloudflare WARP \u6CE8\u518C\u63A5\u53E3\u7533\u8BF7\u72EC\u7ACB WireGuard \u914D\u7F6E\u3002\u5B83\u4E0E\u672C\u9879\u76EE\u7684 VLESS Worker \u96A7\u9053\u72EC\u7ACB\u3002Cloudflare WARP \u4F7F\u7528 WireGuard reserved \u5B57\u8282\u8F85\u52A9\u8DEF\u7531\uFF1B\u6807\u51C6 .conf \u65E0\u6CD5\u643A\u5E26\u8FD9\u4E9B\u5B57\u8282\uFF0C\u9762\u677F\u53E6\u63D0\u4F9B\u65B0\u7248 sing-box endpoint \u914D\u7F6E\u4EE5\u4FDD\u7559\u5B83\u4EEC\u3002\u4E24\u79CD\u914D\u7F6E\u90FD\u4E0D\u80FD\u66FF\u4EE3\u771F\u5B9E\u7F51\u7EDC UDP \u63E1\u624B\u6D4B\u8BD5\u3002</p>
      <div id="warpResult" style="display:none;">
        <div class="warp-result-grid">
          <div>
            <div class="meta-label">WireGuard \u6807\u51C6\u914D\u7F6E\u6587\u4EF6 (.conf)</div>
            <textarea id="warpConf" rows="10" readonly></textarea>
            <div class="sub-bar">
              <button class="btn-sm btn-primary" onclick="copyWarpConf()">\u4E00\u952E\u590D\u5236 .conf</button>
              <button class="btn-sm" onclick="copyWarpLink()">\u590D\u5236\u5206\u4EAB\u94FE\u63A5</button>
            </div>
          </div>
          <div class="warp-qr-card">
            <div class="meta-label">WireGuard \u5BA2\u6237\u7AEF\u626B\u7801\u5BFC\u5165</div>
            <img id="warpQr" class="warp-qr" alt="WireGuard \u914D\u7F6E\u4E8C\u7EF4\u7801" style="display:none;">
            <p id="warpQrNote" class="help-note">\u4E8C\u7EF4\u7801\u7F16\u7801\u6807\u51C6 .conf\uFF0C\u4E0D\u542B WARP reserved \u5B57\u8282\uFF1B\u8BE5\u914D\u7F6E\u53EF\u7528\u6027\u9700\u5728\u76EE\u6807\u7F51\u7EDC\u9A8C\u8BC1\u3002</p>
          </div>
        </div>
        <div class="card" style="margin:16px 0 0;padding:14px;">
          <div class="card-title"><span>\u65B0\u7248 sing-box WireGuard endpoint \u914D\u7F6E</span><button class="btn-sm btn-primary" onclick="copyText('warpSingbox')">\u590D\u5236 sing-box JSON</button></div>
          <textarea id="warpSingbox" rows="18" readonly>\u751F\u6210 WARP \u914D\u7F6E\u540E\u663E\u793A\uFF1B\u5305\u542B Cloudflare WARP reserved \u5B57\u8282\u3002</textarea>
          <p class="help-note">\u4FDD\u5B58\u4E3A\u72EC\u7ACB\u7684 config.json \u540E\u8FD0\u884C sing-box\u3002\u4F7F\u7528\u652F\u6301 endpoint \u683C\u5F0F\u7684 sing-box 1.11+\uFF1B\u65E7\u7248 wireguard outbound \u5DF2\u5F03\u7528\uFF0C\u5E76\u4F1A\u5728 sing-box 1.13 \u79FB\u9664\u3002</p>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 3: CLIENTS -->
  <div id="tab-clients" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>sing-box VLESS Outbound \u914D\u7F6E (JSON)</span>
        <button class="btn-sm" onclick="copyText('singboxJson')">\u590D\u5236 JSON</button>
      </div>
      <textarea id="singboxJson" rows="8" readonly>\u70B9\u51FB\u751F\u6210\u540E\u83B7\u53D6\u2026</textarea>
    </div>
    <div class="card">
      <div class="card-title">
        <span>Clash Meta (Mihomo) VLESS Proxy \u914D\u7F6E (YAML)</span>
        <button class="btn-sm" onclick="copyText('clashYaml')">\u590D\u5236 YAML</button>
      </div>
      <textarea id="clashYaml" rows="8" readonly>\u70B9\u51FB\u751F\u6210\u540E\u83B7\u53D6\u2026</textarea>
    </div>
  </div>

  <!-- TAB 4: LOCAL HTTP/SOCKS -->
  <div id="tab-localproxies" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title"><span>\u{1F50C} HTTP / SOCKS5 \u672C\u673A\u4EE3\u7406</span><button class="btn-sm btn-primary" onclick="copyText('localProxyConfig')">\u590D\u5236 sing-box \u914D\u7F6E</button></div>
      <p class="help-note proxy-explainer">\u6B64\u914D\u7F6E\u5728\u4F60\u81EA\u5DF1\u7684\u8BBE\u5907\u4E0A\u7531 sing-box \u542F\u52A8\u672C\u673A HTTP \u4E0E SOCKS5 \u76D1\u542C\uFF0C\u5E76\u901A\u8FC7\u672C\u9879\u76EE\u7684 VLESS \u8282\u70B9\u51FA\u7AD9\u3002\u76D1\u542C\u5730\u5740\u4EC5\u7ED1\u5B9A 127.0.0.1\uFF0C\u4E0D\u4F1A\u516C\u5F00\u5230\u4E92\u8054\u7F51\uFF0C\u4E5F\u4E0D\u662F\u989D\u5916\u7684\u8FDC\u7AEF\u8282\u70B9\u3002</p>
      <div class="meta-grid local-proxy-grid">
        <div class="meta-item"><div class="meta-label">HTTP \u4EE3\u7406</div><div class="meta-value">http://127.0.0.1:2080</div></div>
        <div class="meta-item"><div class="meta-label">SOCKS5 \u4EE3\u7406</div><div class="meta-value">127.0.0.1:1080</div></div>
      </div>
      <textarea id="localProxyConfig" rows="18" readonly>\u6B63\u5728\u8BFB\u53D6\u914D\u7F6E\u2026</textarea>
      <p class="help-note">\u5148\u5B89\u88C5\u517C\u5BB9\u7248\u672C\u7684 sing-box\uFF0C\u5C06\u4EE5\u4E0A\u5B8C\u6574 JSON \u4FDD\u5B58\u4E3A config.json \u5E76\u542F\u52A8 sing-box\u3002\u82E5\u9700\u8BA9\u5C40\u57DF\u7F51\u5176\u4ED6\u8BBE\u5907\u8BBF\u95EE\uFF0C\u8BF7\u81EA\u884C\u914D\u7F6E\u9632\u706B\u5899\u548C\u8BA4\u8BC1\uFF0C\u4E0D\u8981\u76F4\u63A5\u66B4\u9732\u65E0\u5BC6\u7801\u4EE3\u7406\u3002</p>
    </div>
  </div>

  <!-- TAB 5: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">\u{1F4D6} \u534F\u8BAE\u80FD\u529B\u4E0E\u7F51\u7EDC\u8BF4\u660E</div>
      <div style="font-size:13px;line-height:1.8;color:var(--text);">
        <p><strong>\u5F53\u524D\u5B9E\u9645\u5B9E\u73B0\uFF1A</strong>\u672C Worker \u7684\u4EE3\u7406\u6838\u5FC3\u4EC5\u5904\u7406 VLESS over WebSocket\u3002\u8282\u70B9\u5730\u5740\u9ED8\u8BA4\u4F7F\u7528\u4F60\u90E8\u7F72\u7684\u57DF\u540D\uFF1B\u4E0D\u4F1A\u518D\u5C06\u65E0\u5173\u7684\u516C\u5171 Anycast IP \u6216\u7B2C\u4E09\u65B9\u57DF\u540D\u4F2A\u88C5\u6210\u53EF\u7528\u8282\u70B9\u3002</p>
        <p><strong>\u5927\u9646\u7F51\u7EDC\uFF1A</strong>Workers/Pages \u9ED8\u8BA4\u57DF\u540D\u548C\u5168\u7403\u8FB9\u7F18\u7EBF\u8DEF\u4E0D\u4FDD\u8BC1\u5728\u6240\u6709\u5927\u9646\u8FD0\u8425\u5546\u7F51\u7EDC\u53EF\u8FBE\u3002\u4F18\u5148\u7ED1\u5B9A\u4F60\u63A7\u5236\u7684\u81EA\u5B9A\u4E49\u57DF\u540D\uFF1B\u57DF\u540D\u63A5\u5165/\u5907\u6848\u53CA\u4E2D\u56FD\u5927\u9646\u52A0\u901F\u9700\u7B26\u5408\u5F53\u5730\u89C4\u5B9A\u3002\u5FC5\u987B\u4ECE\u5B9E\u9645\u4F7F\u7528\u7684\u7535\u4FE1\u3001\u8054\u901A\u3001\u79FB\u52A8\u7F51\u7EDC\u5206\u522B\u5BFC\u5165\u914D\u7F6E\u5E76\u6D4B\u8BD5\u3002\u5C06\u57DF\u540D\u6362\u6210\u4EFB\u610F Cloudflare IP \u4E0D\u4F1A\u81EA\u52A8\u89E3\u51B3\u963B\u65AD\u3002</p>
        <p><strong>\u5019\u9009\u5730\u5740\uFF1A</strong><code>PREFERRED_IPS</code> \u53EA\u5E94\u586B\u5199\u4F60\u81EA\u5DF1\u6D4B\u5F97\u53EF\u8FBE\u3001\u4E14 TLS SNI/Host \u4ECD\u80FD\u8DEF\u7531\u5230\u6B64 Worker \u7684\u5730\u5740\u3002\u63A7\u5236\u53F0\u4E2D\u7684\u672C\u673A\u96A7\u9053\u6D4B\u8BD5\u6D4B\u5F53\u524D\u90E8\u7F72\u57DF\u540D\uFF0C\u4E0D\u4F1A\u8BC1\u660E\u5217\u8868\u91CC\u7684\u6BCF\u4E2A\u5019\u9009 IP \u90FD\u53EF\u7528\u3002</p>
        <p><strong>HTTP / SOCKS\uFF1A</strong>\u672C\u9762\u677F\u53EF\u751F\u6210 sing-box \u672C\u673A HTTP \u548C SOCKS5 \u76D1\u542C\u914D\u7F6E\uFF0C\u7531\u672C\u673A sing-box \u8F6C\u53D1\u5230 VLESS\uFF1BCloudflare Worker \u4E0D\u4F1A\u56E0\u6B64\u53D8\u6210\u53EF\u8FDC\u7A0B\u76F4\u8FDE\u7684 HTTP/SOCKS \u670D\u52A1\u5668\u3002</p>
        <p><strong>WireGuard\uFF1A</strong>\u672C\u9762\u677F\u7533\u8BF7\u7684\u662F\u72EC\u7ACB Cloudflare WARP WireGuard \u914D\u7F6E\uFF0C\u4E0D\u662F\u672C Worker \u7684\u5165\u7AD9 WireGuard \u670D\u52A1\u3002WARP \u8D70 UDP\uFF0C\u5B9E\u9645\u7F51\u7EDC\u53EF\u80FD\u5C4F\u853D UDP \u6216\u76F8\u5173\u7AEF\u53E3\uFF0C\u8BF7\u7528\u5BA2\u6237\u7AEF\u5BFC\u5165\u5E76\u68C0\u67E5\u63E1\u624B\u3002</p>
        <p><strong>\u672A\u5B9E\u73B0\u534F\u8BAE\uFF1A</strong>\u672C Worker \u4E0D\u63D0\u4F9B\u72EC\u7ACB VMess\u3001Trojan\u3001Shadowsocks\u3001TUIC \u6216 Hysteria2 \u670D\u52A1\uFF1B\u4E0D\u4F1A\u751F\u6210\u8FD9\u4E9B\u534F\u8BAE\u7684\u4F2A\u8282\u70B9\u3002</p>
        <p><strong>\u9690\u85CF\u7BA1\u7406\u5165\u53E3\uFF1A</strong>\u53EF\u901A\u8FC7 <code>ADMIN_PATH</code> \u914D\u7F6E\u5165\u53E3\u8DEF\u5F84\uFF1B\u5B83\u662F\u964D\u4F4E\u65E0\u610F\u66B4\u9732\u7684\u63AA\u65BD\uFF0C\u4E0D\u66FF\u4EE3\u5F3A\u5BC6\u7801\u4E0E\u8BBF\u95EE\u63A7\u5236\u3002</p>
      </div>
    </div>
  </div>

  <!-- TAB 6: SETTINGS -->
  <div id="tab-settings" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">\u2699\uFE0F \u9762\u677F\u8BBE\u7F6E</div>
      <div class="uuid-hint" style="margin:0 0 20px;padding:0;border:0;">
        <div>\u5F53\u524D\u8282\u70B9 UUID\uFF1A<code>${escapeHtml(uuid)}</code>\u3002\u5982\u9700\u66F4\u6362\uFF0C\u8BF7\u751F\u6210\u540E\u5728\u6258\u7BA1\u5E73\u53F0\u66F4\u65B0\u52A0\u5BC6\u53D8\u91CF <code>UUID</code> \u5E76\u91CD\u65B0\u90E8\u7F72\u3002</div>
        <div class="uuid-tools"><input id="newUuid" type="text" readonly aria-label="\u65B0\u751F\u6210\u7684 UUID"><button class="btn-sm" type="button" onclick="generatePanelUuid()">\u751F\u6210 UUID</button><button class="btn-sm" type="button" onclick="copyPanelUuid()">\u590D\u5236 UUID</button></div>
        <div class="help-note">\u6B64\u5904\u751F\u6210\u4E0D\u4F1A\u7ACB\u5373\u8F6E\u6362\u670D\u52A1\u7AEF UUID\uFF0C\u907F\u514D\u5F53\u524D\u8282\u70B9\u548C\u8BA2\u9605\u7A81\u7136\u5931\u6548\u3002</div>
      </div>
      <div style="max-width:400px;">
        <div class="meta-label">\u5728\u7EBF\u4FEE\u6539\u9762\u677F\u5BC6\u7801</div>
        <input type="password" id="newPass" placeholder="\u8F93\u5165\u65B0\u5BC6\u7801" style="width:100%;padding:10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);margin-bottom:10px;">
        <button class="btn-sm btn-primary" onclick="updatePassword()">\u4FDD\u5B58\u5BC6\u7801</button>
        <div id="passMsg" style="font-size:12px;margin-top:8px;"></div>
      </div>
    </div>
  </div>

  <footer>
    &copy; \u5317\u6781\u72D0 \xB7 \u5317\u6781\u6B22\u8FCE\u4F60 \xB7 VLESS over WebSocket
  </footer>
</div>

<script>
const TEST_UUID=${JSON.stringify(uuid)};
const TEST_WS_PATH=${JSON.stringify(wsPath || "/?ed=2560")};
let allNodes = [];
function toggleTheme(){const light=document.body.classList.toggle('theme-light');localStorage.setItem('bjh-theme',light?'light':'dark');}
if(localStorage.getItem('bjh-theme')==='light')document.body.classList.add('theme-light');
function generatePanelUuid(){document.getElementById('newUuid').value=crypto.randomUUID();}
async function copyPanelUuid(){const input=document.getElementById('newUuid');try{await navigator.clipboard.writeText(input.value);alert('UUID \u5DF2\u590D\u5236');}catch{input.select();document.execCommand('copy');alert('UUID \u5DF2\u590D\u5236');}}
generatePanelUuid();
let currentProto = 'all';

function switchTab(name,button){
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');
  button.classList.add('active');
  const target = document.getElementById('tab-' + name);
  if(target) target.style.display = 'block';
}

function filterProto(proto,button){
  currentProto = proto;
  document.querySelectorAll('.filter-bar .pill').forEach(p => {
    p.classList.remove('active');
  });
  button.classList.add('active');
  renderNodes();
}


async function loadNodes(){
  const container = document.getElementById('nodeList');
  container.innerHTML = '\u6B63\u5728\u62C9\u53D6\u6700\u65B0\u9AD8\u53EF\u7528\u8282\u70B9\u5217\u8868\u2026';
  try{
    const res = await fetch('${base}/api/nodes');
    const data = await res.json();
    allNodes = data.items || [];
    if(data.singbox) document.getElementById('singboxJson').value = data.singbox;
    if(data.clash) document.getElementById('clashYaml').value = data.clash;
    if(data.localProxyConfig) document.getElementById('localProxyConfig').value = data.localProxyConfig;
    renderNodes();
  }catch(e){
    container.innerHTML = '<div style="color:var(--red);">\u8282\u70B9\u62C9\u53D6\u5931\u8D25: ' + e.message + '</div>';
  }
}

function escapeMarkup(value){return String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');}

function renderNodes(){
  const container = document.getElementById('nodeList');
  let filtered = allNodes;
  if(currentProto !== 'all'){
    filtered = filtered.filter(n => n.type === currentProto);
  }

  if(filtered.length === 0){
    container.innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center;">\u6682\u65E0\u5339\u914D\u8282\u70B9</div>';
    return;
  }

  container.innerHTML = filtered.map((n, i) => \`
    <div class="node-card">
      <div class="node-info">
        <div class="node-name">
          <span class="status-dot dot-idle" id="dot-\${i}"></span>
          <span class="tag-badge tag-proto">\${escapeMarkup(n.type.toUpperCase())}</span>
          \${n.isBest ? '<span class="tag-badge tag-best">\u2B50 \u6700\u4F73\u63A8\u8350</span>' : ''}
          <span>\${escapeMarkup(n.name)}</span>
        </div>
        <div class="node-detail">\u5730\u5740: \${escapeMarkup(n.address)}:\${n.port} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="testTunnel(\${i})">\u672C\u673A\u6D4B\u8BD5</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">\u590D\u5236\u8282\u70B9</button>
      </div>
    </div>
  \`).join('');
}

async function testTunnel(idx){
  const dot=document.getElementById('dot-'+idx),lat=document.getElementById('lat-'+idx);
  if(lat)lat.innerText='\u6B63\u5728\u4ECE\u672C\u673A\u5EFA\u7ACB\u96A7\u9053\u2026';
  const wsUrl=new URL(TEST_WS_PATH,location.href);
  wsUrl.protocol=location.protocol==='https:'?'wss:':'ws:';
  const ws=new WebSocket(wsUrl);ws.binaryType='arraybuffer';
  const timer=setTimeout(()=>{ws.close();if(lat){lat.innerText='\u8D85\u65F6/\u5F53\u524D\u7F51\u7EDC\u4E0D\u53EF\u8FBE';lat.style.color='var(--red)';}if(dot)dot.className='status-dot dot-err';},10000);
  ws.onopen=()=>{
    const id=TEST_UUID.replaceAll('-','').match(/../g).map(x=>parseInt(x,16));
    const target=new TextEncoder().encode('example.com');
    const req=new TextEncoder().encode('GET / HTTP/1.1\\r\\nHost: example.com\\r\\nConnection: close\\r\\n\\r\\n');
    const packet=new Uint8Array(1+16+1+1+2+1+1+target.length+req.length);let i=0;
    packet[i++]=0;packet.set(id,i);i+=16;packet[i++]=0;packet[i++]=1;packet[i++]=0;packet[i++]=80;packet[i++]=2;packet[i++]=target.length;packet.set(target,i);i+=target.length;packet.set(req,i);ws.send(packet);
  };
  ws.onmessage=(event)=>{clearTimeout(timer);const text=new TextDecoder().decode(new Uint8Array(event.data).slice(2));const ok=text.includes('HTTP/1.0 ')||text.includes('HTTP/1.1 ');if(dot)dot.className='status-dot '+(ok?'dot-ok':'dot-err');if(lat){lat.innerText=ok?'\u96A7\u9053\u4E0E\u76EE\u6807\u7AD9\u54CD\u5E94\u6B63\u5E38':'\u96A7\u9053\u672A\u8FD4\u56DE\u6709\u6548\u54CD\u5E94';lat.style.color=ok?'var(--green)':'var(--red)';}ws.close();};
  ws.onerror=()=>{clearTimeout(timer);if(dot)dot.className='status-dot dot-err';if(lat){lat.innerText='WebSocket \u5EFA\u8FDE\u5931\u8D25';lat.style.color='var(--red)';}};
}
function testAllLatency(){document.querySelectorAll('.node-card').forEach((_,i)=>testTunnel(i));}

function copyLink(encLink){
  navigator.clipboard.writeText(decodeURIComponent(encLink)).then(() => alert('\u8282\u70B9\u94FE\u63A5\u5DF2\u590D\u5236\u5230\u526A\u8D34\u677F\uFF01'));
}

function copyAllCurrent(){
  let filtered = allNodes;
  if(currentProto !== 'all') filtered = filtered.filter(n => n.type === currentProto);
  const links = filtered.map(n => n.link).join('\\n');
  navigator.clipboard.writeText(links).then(() => alert('\u5DF2\u590D\u5236\u5F53\u524D\u7B5B\u9009\u7684 ' + filtered.length + ' \u4E2A\u8282\u70B9\uFF01'));
}

function copyFullSub(){
  const subUrl = window.location.origin + document.getElementById('subUrl').value;
  navigator.clipboard.writeText(subUrl).then(() => alert('VLESS \u8BA2\u9605\u5730\u5740\u5DF2\u590D\u5236\uFF1A' + subUrl));
}

async function copyText(elemId){
  const field = document.getElementById(elemId);
  const text = field.value;
  try{
    await navigator.clipboard.writeText(text);
  }catch{
    field.focus();field.select();
    if(!document.execCommand('copy')){alert('\u590D\u5236\u5931\u8D25\uFF0C\u8BF7\u957F\u6309\u6216\u624B\u52A8\u9009\u62E9\u6587\u672C');return;}
  }
  alert('\u914D\u7F6E\u5DF2\u590D\u5236\uFF01');
}

let warpLinkCache = '';
async function genWarp(){
  const resultDiv = document.getElementById('warpResult');
  const confArea = document.getElementById('warpConf');
  resultDiv.style.display = 'block';
  confArea.value = '\u6B63\u5728\u5411 Cloudflare \u7533\u8BF7\u5168\u65B0 WARP \u8282\u70B9\u51ED\u8BC1\u2026';
  document.getElementById('warpSingbox').value = '\u6B63\u5728\u7533\u8BF7 WARP \u914D\u7F6E\u2026';
  warpLinkCache = '';
  document.getElementById('warpQr').removeAttribute('src');
  document.getElementById('warpQr').style.display = 'none';
  document.getElementById('warpQrNote').innerText = '\u6B63\u5728\u751F\u6210\u914D\u7F6E\u4E8C\u7EF4\u7801\u2026';
  try{
    const res = await fetch('${base}/api/warp');
    const data = await res.json();
    if(data.ok){
      const conf = data.wireguardConf || data.conf || '';
      confArea.value = conf || '\u751F\u6210\u54CD\u5E94\u4E2D\u7F3A\u5C11 WireGuard \u914D\u7F6E\uFF0C\u8BF7\u91CD\u8BD5\u3002';
      document.getElementById('warpSingbox').value = data.singbox || '\u54CD\u5E94\u4E2D\u7F3A\u5C11\u65B0\u7248 sing-box \u914D\u7F6E\u3002';
      warpLinkCache = data.wireguardLink || data.link || '';
      const qr = document.getElementById('warpQr');
      const note = document.getElementById('warpQrNote');
      if(data.qrSvg){
        qr.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(data.qrSvg);
        qr.style.display = 'block';
        note.innerText = '\u4E8C\u7EF4\u7801\u7F16\u7801\u6807\u51C6 .conf\uFF0C\u4E0D\u542B WARP reserved \u5B57\u8282\uFF1B\u9700\u5728\u76EE\u6807\u7F51\u7EDC\u6D4B\u8BD5\u63E1\u624B\u3002';
      }else{
        qr.removeAttribute('src');
        qr.style.display = 'none';
        note.innerText = '\u4E8C\u7EF4\u7801\u751F\u6210\u5931\u8D25\uFF0C\u8BF7\u590D\u5236 .conf \u6587\u4EF6\u5BFC\u5165\u3002';
      }
    }else{
      confArea.value = '\u751F\u6210\u5931\u8D25: ' + (data.error || '\u672A\u77E5\u9519\u8BEF');
      document.getElementById('warpSingbox').value = '\u751F\u6210\u5931\u8D25\uFF0C\u8BF7\u67E5\u770B\u4E0A\u65B9\u9519\u8BEF\u4FE1\u606F\u5E76\u91CD\u8BD5\u3002';
    }
  }catch(e){
    confArea.value = '\u8BF7\u6C42\u51FA\u9519: ' + e.message;
    document.getElementById('warpSingbox').value = '\u8BF7\u6C42\u5931\u8D25\uFF0C\u8BF7\u68C0\u67E5\u7F51\u7EDC\u540E\u91CD\u8BD5\u3002';
  }
}

function copyWarpConf(){
  if(!warpLinkCache){alert('\u8BF7\u5148\u6210\u529F\u751F\u6210 WireGuard \u914D\u7F6E');return;}
  copyText('warpConf');
}

function copyWarpLink(){
  if(warpLinkCache){
    navigator.clipboard.writeText(warpLinkCache).then(() => alert('wireguard:// \u94FE\u63A5\u5DF2\u590D\u5236\uFF01'));
  }else{
    alert('\u8BF7\u5148\u751F\u6210\u8282\u70B9');
  }
}

async function updatePassword(){
  const pass = document.getElementById('newPass').value;
  const msg = document.getElementById('passMsg');
  if(!pass){ alert('\u8BF7\u8F93\u5165\u5BC6\u7801'); return; }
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

loadNodes();
</script>
</body>
</html>`;
}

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
async function generateKeyPair() {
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
function buildConf({ privateKey, v4, v6, peerPublicKey, endpoint }) {
  return `[Interface]
PrivateKey = ${privateKey}
Address = ${v4}, ${v6}
DNS = 1.1.1.1, 2606:4700:4700::1111
MTU = 1280

[Peer]
PublicKey = ${peerPublicKey}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = ${endpoint}
PersistentKeepalive = 25
`;
}
function buildSingbox({ privateKey, v4, v6, peerPublicKey, endpoint, reserved, name }) {
  const separator = endpoint.lastIndexOf(":");
  const server = endpoint.slice(0, separator);
  const serverPort = Number(endpoint.slice(separator + 1));
  return JSON.stringify(
    {
      log: { level: "warn" },
      endpoints: [
        {
          type: "wireguard",
          tag: name,
          system: false,
          mtu: 1280,
          address: [v4, v6],
          private_key: privateKey,
          peers: [
            {
              address: server,
              port: serverPort,
              public_key: peerPublicKey,
              allowed_ips: ["0.0.0.0/0", "::/0"],
              persistent_keepalive_interval: 25,
              reserved
            }
          ]
        }
      ],
      route: { final: name, auto_detect_interface: true }
    },
    null,
    2
  );
}
function buildShareLink({ privateKey, v4, v6, peerPublicKey, endpoint, reserved, name }) {
  const separator = endpoint.lastIndexOf(":");
  const server = endpoint.slice(0, separator);
  const port = endpoint.slice(separator + 1);
  const params = new URLSearchParams({
    address: `${v4},${v6}`,
    publickey: peerPublicKey,
    reserved: reserved.join(","),
    mtu: "1280"
  });
  return `wireguard://${encodeURIComponent(privateKey)}@${server}:${port}/?${params.toString()}#${encodeURIComponent(name)}`;
}
function buildQrSvg(conf) {
  const qr = qrcode_default(0, "M");
  qr.addData(conf, "Byte");
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}
async function generateWarpNode(options = {}) {
  const endpoint = WARP_ENDPOINTS.includes(options.endpoint) ? options.endpoint : WARP_ENDPOINTS[0];
  const name = options.name || "\u5317\u6781\u72D0-Cloudflare-WARP";
  const { privateKey, publicKey } = await generateKeyPair();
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
  const profile = { privateKey, v4, v6, peerPublicKey, endpoint, reserved, name };
  const conf = buildConf(profile);
  const link = buildShareLink(profile);
  return {
    name,
    endpoint,
    v4,
    v6,
    reserved,
    conf,
    wireguardConf: conf,
    singbox: buildSingbox(profile),
    link,
    wireguardLink: link,
    qrSvg: buildQrSvg(conf),
    endpoints: WARP_ENDPOINTS
  };
}

// src/camouflage.js
var DEFAULT_CAMOUFLAGE_TEMPLATES = [
  {
    title: "Minimalist Blog - Tech Notes & Articles",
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
<div class="date">Published on November 2024 \xB7 5 min read</div>
<p>Modern serverless and edge computing architectures have fundamentally shifted the way web services are delivered. By moving compute closer to end-users across global points of presence, latency is minimized and resilience is naturally maximized.</p>
<p>This space documents experiments in network routing, cache-control primitives, and minimal zero-dependency web applications.</p>
</article>
<footer><p>\xA9 2024 Tech Notes. Powered by open web standards.</p></footer>
</body></html>`
  },
  {
    title: "404 Not Found - Standard Nginx",
    body: `<!doctype html><html><head><meta charset="utf-8"><title>404 Not Found</title></head>
<body bgcolor="white"><center><h1>404 Not Found</h1></center><hr><center>nginx/1.24.0 (Ubuntu)</center></body></html>`
  }
];
async function camouflage(request, env, url) {
  const userAgent = (request.headers.get("user-agent") || "").toLowerCase();
  const isScanner = /sqlmap|nikto|wappalyzer|censys|shodan|masscan|zgrab|nmap|acunetix/i.test(userAgent);
  if (isScanner) {
    return new Response(null, { status: 403 });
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
        redirect: "follow"
      });
      const headers = new Headers(res.headers);
      headers.delete("content-security-policy");
      headers.delete("content-security-policy-report-only");
      headers.delete("content-encoding");
      headers.delete("content-length");
      headers.set("server", "nginx/1.24.0");
      return new Response(res.body, { status: res.status, headers });
    } catch {
    }
  }
  const tpl = url.pathname === "/" ? DEFAULT_CAMOUFLAGE_TEMPLATES[0] : DEFAULT_CAMOUFLAGE_TEMPLATES[1];
  const status = url.pathname === "/" ? 200 : 404;
  return new Response(tpl.body, {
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

// src/index.js
function json(data, init = {}) {
  return new Response(JSON.stringify(data), {
    headers: { "content-type": "application/json;charset=utf-8" },
    ...init
  });
}
function html(body, init = {}) {
  return new Response(body, {
    headers: { "content-type": "text/html;charset=utf-8" },
    ...init
  });
}
function passwordBackendLabel(env) {
  if (env.DB) return "D1 \u6570\u636E\u5E93";
  if (env.KV) return "KV \u547D\u540D\u7A7A\u95F4";
  return "\u73AF\u5883\u53D8\u91CF (PASSWORD)";
}
async function handleFetch(request, env) {
  const userID = env.UUID && isValidUUID(env.UUID) ? env.UUID.toLowerCase() : "";
  if (!userID) return new Response("\u914D\u7F6E\u9519\u8BEF\uFF1A\u8BF7\u5728\u90E8\u7F72\u5E73\u53F0\u8BBE\u7F6E UUID\uFF08\u6807\u51C6 UUIDv4\uFF09\u548C PASSWORD\u3002", { status: 503 });
  if (!env.PASSWORD && !env.DB && !env.KV) return new Response("\u914D\u7F6E\u9519\u8BEF\uFF1A\u8BF7\u5728\u90E8\u7F72\u5E73\u53F0\u8BBE\u7F6E PASSWORD\u3002", { status: 503 });
  const proxyIP = env.PROXYIP || "";
  const wsPath = env.WS_PATH || "";
  const adminBase = (env.ADMIN_PATH || "").replace(/\/+$/, "");
  const url = new URL(request.url);
  const host = env.DOMAIN || url.hostname;
  const path = url.pathname;
  if (request.headers.get("Upgrade") === "websocket") {
    if (wsPath && !path.startsWith(wsPath.split("?")[0])) {
      return camouflage(request, env, url);
    }
    return vlessOverWSHandler(request, userID, proxyIP);
  }
  if (path.startsWith("/sub/")) {
    const subUuid = path.slice("/sub/".length).split("/")[0];
    if (!isValidUUID(subUuid)) return new Response("invalid uuid", { status: 400 });
    const type = url.searchParams.get("type") || "all";
    const count = Math.min(Number(url.searchParams.get("count")) || 10, 50);
    const body = buildSubscription(
      {
        uuid: subUuid,
        host,
        password: env.TUIC_PASSWORD || subUuid,
        preferred: env.PREFERRED_IPS,
        wsPath,
        count
      },
      type
    );
    return new Response(body, {
      headers: {
        "content-type": "text/plain;charset=utf-8",
        "profile-update-interval": "6",
        "subscription-userinfo": "upload=0; download=0; total=0"
      }
    });
  }
  if (adminBase && path.startsWith(adminBase)) {
    return handleAdmin(request, env, url, path.slice(adminBase.length) || "/", adminBase, {
      userID,
      host,
      wsPath
    });
  }
  if (!adminBase) {
    const adminResp = await handleAdmin(request, env, url, path, "", { userID, host, wsPath });
    if (adminResp) return adminResp;
  }
  return camouflage(request, env, url);
}
async function handleAdmin(request, env, url, route, base, ctx) {
  const { userID, host, wsPath } = ctx;
  if (route === "/login" && request.method === "POST") {
    const form = await request.formData();
    const password = String(form.get("password") || "");
    const real = await resolvePassword(env);
    if (!real) return html(loginPage("\u8BF7\u5148\u5728\u5E73\u53F0\u914D\u7F6E\u6709\u6548\u7684 PASSWORD Secret\u3002", base), { status: 503 });
    if (password && password === real) {
      const token = await createToken(env, real);
      return html(redirectTo(base + "/"), {
        status: 302,
        headers: { Location: base + "/", "Set-Cookie": sessionCookie(token) }
      });
    }
    return html(loginPage("\u5BC6\u7801\u9519\u8BEF\uFF0C\u8BF7\u91CD\u8BD5", base), { status: 401 });
  }
  if (route === "/logout") {
    return new Response(null, {
      status: 302,
      headers: { Location: base + "/", "Set-Cookie": clearCookie() }
    });
  }
  if (route.startsWith("/api/")) {
    if (!await isAuthed(request, env)) return json({ error: "unauthorized" }, { status: 401 });
    if (route === "/api/nodes") {
      const uuid = url.searchParams.get("uuid") || userID;
      if (!isValidUUID(uuid)) return json({ error: "invalid uuid" }, { status: 400 });
      const count = Math.min(Number(url.searchParams.get("count")) || 10, 50);
      const cfg = {
        uuid,
        host,
        password: env.TUIC_PASSWORD || uuid,
        preferred: env.PREFERRED_IPS,
        wsPath,
        count
      };
      const nodesData = buildNodes(cfg);
      return json({
        ...nodesData,
        singbox: buildSingboxOutbounds(cfg),
        localProxyConfig: buildSingboxLocalProxyConfig(cfg),
        clash: buildClashMetaProxies(cfg)
      });
    }
    if (route === "/api/warp") {
      try {
        const endpoint = url.searchParams.get("endpoint") || WARP_ENDPOINTS[0];
        const node = await generateWarpNode({ endpoint });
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
      return html(panelPage({ uuid: userID, host, wsPath, passwordBackend: passwordBackendLabel(env), base }));
    }
    return html(loginPage("", base));
  }
  return base ? camouflage(request, env, url) : null;
}
function redirectTo(loc) {
  return `<!doctype html><meta http-equiv="refresh" content="0;url=${loc}">\u8DF3\u8F6C\u4E2D\u2026`;
}
var index_default = {
  async fetch(request, env) {
    try {
      return await handleFetch(request, env);
    } catch (err) {
      return new Response("Error: " + (err && err.stack ? err.stack : err), { status: 500 });
    }
  }
};
export {
  index_default as default
};
