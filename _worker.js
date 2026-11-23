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

.brand-avatar{width:48px;height:48px;display:grid;place-items:center;border-radius:15px;background:linear-gradient(135deg,#fb923c,#e11d48);box-shadow:0 8px 24px #fb718544;flex:none}.brand-avatar svg{width:40px;height:40px}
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
@media(max-width:640px){body{padding:14px}.card{padding:16px}.brand h1{font-size:17px}.node-card{align-items:flex-start;flex-direction:column}.node-actions{width:100%}.node-actions button{flex:1}.header-actions{gap:6px}}
</style>
</head>
<body>
<div class="card">
  <button class="theme-toggle" type="button" onclick="toggleTheme()" aria-label="\u5207\u6362\u65E5\u95F4\u6216\u591C\u95F4\u6A21\u5F0F">\u263C / \u263E</button>
  <div class="brand">
    <div class="brand-avatar" role="img" aria-label="\u5317\u6781\u72D0"><svg viewBox="0 0 64 64" aria-hidden="true"><path d="M9 8 27 17q5-3 10 0L55 8l-3 22q6 8 1 18L32 59 11 48q-5-10 1-18L9 8Z" fill="#fb923c"/><path d="M15 31q17-11 34 0-1 13-17 22Q16 44 15 31Z" fill="#fff7ed"/><path d="M20 34q5-4 10 0-1 7-5 8-5-2-5-8Zm14 0q5-4 10 0-1 7-5 8-5-2-5-8Z" fill="#1f2937"/><path d="m28 44 4-3 4 3-4 4-4-4Z" fill="#e11d48"/></svg></div>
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

.brand-avatar{width:48px;height:48px;display:grid;place-items:center;border-radius:15px;background:linear-gradient(135deg,#fb923c,#e11d48);box-shadow:0 8px 24px #fb718544;flex:none}.brand-avatar svg{width:40px;height:40px}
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
@media(max-width:640px){body{padding:14px}.card{padding:16px}.brand h1{font-size:17px}.node-card{align-items:flex-start;flex-direction:column}.node-actions{width:100%}.node-actions button{flex:1}.header-actions{gap:6px}}
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <div class="brand-avatar" role="img" aria-label="\u5317\u6781\u72D0"><svg viewBox="0 0 64 64" aria-hidden="true"><path d="M9 8 27 17q5-3 10 0L55 8l-3 22q6 8 1 18L32 59 11 48q-5-10 1-18L9 8Z" fill="#fb923c"/><path d="M15 31q17-11 34 0-1 13-17 22Q16 44 15 31Z" fill="#fff7ed"/><path d="M20 34q5-4 10 0-1 7-5 8-5-2-5-8Zm14 0q5-4 10 0-1 7-5 8-5-2-5-8Z" fill="#1f2937"/><path d="m28 44 4-3 4 3-4 4-4-4Z" fill="#e11d48"/></svg></div>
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
      <p style="font-size:13px;color:var(--muted);margin-bottom:14px;">\u6B64\u64CD\u4F5C\u901A\u8FC7 Cloudflare WARP \u6CE8\u518C\u63A5\u53E3\u7533\u8BF7\u72EC\u7ACB WireGuard \u914D\u7F6E\u3002\u5B83\u4E0E\u672C\u9879\u76EE\u7684 VLESS Worker \u96A7\u9053\u72EC\u7ACB\uFF0C\u63A5\u53E3\u53EF\u7528\u6027\u53CA\u5BA2\u6237\u7AEF\u8FDE\u901A\u6027\u53D6\u51B3\u4E8E Cloudflare \u670D\u52A1\u548C\u4F60\u7684\u7F51\u7EDC\uFF0C\u8BF7\u5728\u5B9E\u9645\u5BA2\u6237\u7AEF\u4E2D\u6D4B\u8BD5\u3002</p>
      <div id="warpResult" style="display:none;">
        <div class="meta-label">WireGuard \u6807\u51C6\u914D\u7F6E\u6587\u4EF6 (.conf)</div>
        <textarea id="warpConf" rows="7" readonly></textarea>
        <div class="sub-bar">
          <button class="btn-sm btn-primary" onclick="copyWarpConf()">\u590D\u5236 .conf \u5185\u5BB9</button>
          <button class="btn-sm" onclick="copyWarpLink()">\u590D\u5236 wireguard:// \u94FE\u63A5</button>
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

  <!-- TAB 4: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">\u{1F4D6} \u534F\u8BAE\u80FD\u529B\u4E0E\u7F51\u7EDC\u8BF4\u660E</div>
      <div style="font-size:13px;line-height:1.8;color:#cbd5e1;">
        <p><strong>\u5F53\u524D\u5B9E\u9645\u5B9E\u73B0\uFF1A</strong>\u672C Worker \u7684\u4EE3\u7406\u6838\u5FC3\u4EC5\u5904\u7406 VLESS over WebSocket\u3002\u8282\u70B9\u5730\u5740\u9ED8\u8BA4\u4F7F\u7528\u4F60\u90E8\u7F72\u7684\u57DF\u540D\uFF1B\u4E0D\u4F1A\u518D\u5C06\u65E0\u5173\u7684\u516C\u5171 Anycast IP \u6216\u7B2C\u4E09\u65B9\u57DF\u540D\u4F2A\u88C5\u6210\u53EF\u7528\u8282\u70B9\u3002</p>
        <p><strong>\u5927\u9646\u7F51\u7EDC\uFF1A</strong>Workers/Pages \u9ED8\u8BA4\u57DF\u540D\u548C\u5168\u7403\u8FB9\u7F18\u7EBF\u8DEF\u4E0D\u4FDD\u8BC1\u5728\u6240\u6709\u5927\u9646\u8FD0\u8425\u5546\u7F51\u7EDC\u53EF\u8FBE\u3002\u4F18\u5148\u7ED1\u5B9A\u4F60\u63A7\u5236\u7684\u81EA\u5B9A\u4E49\u57DF\u540D\uFF1B\u57DF\u540D\u63A5\u5165/\u5907\u6848\u53CA\u4E2D\u56FD\u5927\u9646\u52A0\u901F\u9700\u7B26\u5408\u5F53\u5730\u89C4\u5B9A\u3002\u5FC5\u987B\u4ECE\u5B9E\u9645\u4F7F\u7528\u7684\u7535\u4FE1\u3001\u8054\u901A\u3001\u79FB\u52A8\u7F51\u7EDC\u5206\u522B\u5BFC\u5165\u914D\u7F6E\u5E76\u6D4B\u8BD5\u3002\u5C06\u57DF\u540D\u6362\u6210\u4EFB\u610F Cloudflare IP \u4E0D\u4F1A\u81EA\u52A8\u89E3\u51B3\u963B\u65AD\u3002</p>
        <p><strong>\u5019\u9009\u5730\u5740\uFF1A</strong><code>PREFERRED_IPS</code> \u53EA\u5E94\u586B\u5199\u4F60\u81EA\u5DF1\u6D4B\u5F97\u53EF\u8FBE\u3001\u4E14 TLS SNI/Host \u4ECD\u80FD\u8DEF\u7531\u5230\u6B64 Worker \u7684\u5730\u5740\u3002\u63A7\u5236\u53F0\u4E2D\u7684\u672C\u673A\u96A7\u9053\u6D4B\u8BD5\u6D4B\u5F53\u524D\u90E8\u7F72\u57DF\u540D\uFF0C\u4E0D\u4F1A\u8BC1\u660E\u5217\u8868\u91CC\u7684\u6BCF\u4E2A\u5019\u9009 IP \u90FD\u53EF\u7528\u3002</p>
        <p><strong>\u5176\u4ED6\u534F\u8BAE\uFF1A</strong>\u672C\u4ED3\u5E93\u4E0D\u4F1A\u751F\u6210 VMess\u3001Trojan\u3001Shadowsocks\u3001SOCKS\u3001HTTP\u3001TUIC \u6216 Hysteria2 \u7684\u865A\u5047\u914D\u7F6E\u3002Cloudflare Workers \u5165\u7AD9\u5E76\u4E0D\u63D0\u4F9B QUIC/TUIC \u670D\u52A1\uFF1BWARP \u51ED\u636E\u767B\u8BB0\u4E0E\u672C Worker \u7684 VLESS \u5165\u7AD9\u662F\u4E24\u4EF6\u4E8B\u3002</p>
        <p><strong>\u9690\u85CF\u7BA1\u7406\u5165\u53E3\uFF1A</strong>\u53EF\u901A\u8FC7 <code>ADMIN_PATH</code> \u914D\u7F6E\u5165\u53E3\u8DEF\u5F84\uFF1B\u5B83\u662F\u964D\u4F4E\u65E0\u610F\u66B4\u9732\u7684\u63AA\u65BD\uFF0C\u4E0D\u66FF\u4EE3\u5F3A\u5BC6\u7801\u4E0E\u8BBF\u95EE\u63A7\u5236\u3002</p>
      </div>
    </div>
  </div>

  <!-- TAB 5: SETTINGS -->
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
  if(onlyBest) filtered = filtered.filter(n => n.isBest);
  const links = filtered.map(n => n.link).join('\\n');
  navigator.clipboard.writeText(links).then(() => alert('\u5DF2\u590D\u5236\u5F53\u524D\u7B5B\u9009\u7684 ' + filtered.length + ' \u4E2A\u8282\u70B9\uFF01'));
}

function copyFullSub(){
  const subUrl = window.location.origin + document.getElementById('subUrl').value;
  navigator.clipboard.writeText(subUrl).then(() => alert('VLESS \u8BA2\u9605\u5730\u5740\u5DF2\u590D\u5236\uFF1A' + subUrl));
}

function copyText(elemId){
  const text = document.getElementById(elemId).value;
  navigator.clipboard.writeText(text).then(() => alert('\u914D\u7F6E\u5DF2\u590D\u5236\uFF01'));
}

let warpLinkCache = '';
async function genWarp(){
  const resultDiv = document.getElementById('warpResult');
  const confArea = document.getElementById('warpConf');
  resultDiv.style.display = 'block';
  confArea.value = '\u6B63\u5728\u5411 Cloudflare \u7533\u8BF7\u5168\u65B0 WARP \u8282\u70B9\u51ED\u8BC1\u2026';
  try{
    const res = await fetch('${base}/api/warp');
    const data = await res.json();
    if(data.ok){
      confArea.value = data.wireguardConf;
      warpLinkCache = data.wireguardLink;
    }else{
      confArea.value = '\u751F\u6210\u5931\u8D25: ' + (data.error || '\u672A\u77E5\u9519\u8BEF');
    }
  }catch(e){
    confArea.value = '\u8BF7\u6C42\u51FA\u9519: ' + e.message;
  }
}

function copyWarpConf(){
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

// src/warp.js
var WARP_PEER_PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
var WARP_ENDPOINTS = [
  "engage.cloudflareclient.com:2408",
  "162.159.192.1:2408",
  "162.159.193.10:2408",
  "188.114.96.1:2408",
  "188.114.97.1:2408"
];
function toB64(bytes) {
  let bin = "";
  bytes.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin);
}
function fromB64(b64) {
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
async function generateKeyPair() {
  const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  const rawPriv = pkcs8.slice(pkcs8.length - 32);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return { privateKey: toB64(rawPriv), publicKey: toB64(rawPub) };
}
async function registerWarp(publicKeyB64) {
  const res = await fetch("https://api.cloudflareclient.com/v0a2158/reg", {
    method: "POST",
    headers: {
      "CF-Client-Version": "a-6.11-2223",
      "User-Agent": "okhttp/3.12.1",
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      key: publicKeyB64,
      install_id: "",
      fcm_token: "",
      tos: (/* @__PURE__ */ new Date()).toISOString(),
      model: "PC",
      serial_number: "",
      locale: "en_US"
    })
  });
  if (!res.ok) {
    throw new Error(`WARP \u6CE8\u518C\u5931\u8D25: HTTP ${res.status}`);
  }
  return res.json();
}
function reservedFromClientId(clientId) {
  try {
    const bytes = fromB64(clientId);
    return [bytes[0], bytes[1], bytes[2]];
  } catch {
    return [0, 0, 0];
  }
}
function wgConf({ privateKey, v4, v6, peerPub, endpoint }) {
  return `[Interface]
PrivateKey = ${privateKey}
Address = ${v4}/32, ${v6}/128
DNS = 1.1.1.1, 2606:4700:4700::1111
MTU = 1280

[Peer]
PublicKey = ${peerPub}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = ${endpoint}
`;
}
function singboxOutbound({ privateKey, v4, v6, peerPub, endpoint, reserved, name }) {
  const [host, port] = endpoint.split(":");
  return JSON.stringify(
    {
      type: "wireguard",
      tag: name,
      server: host,
      server_port: Number(port),
      local_address: [`${v4}/32`, `${v6}/128`],
      private_key: privateKey,
      peer_public_key: peerPub,
      reserved,
      mtu: 1280
    },
    null,
    2
  );
}
function wgLink({ privateKey, v4, v6, peerPub, endpoint, reserved, name }) {
  const [host, port] = endpoint.split(":");
  const params = new URLSearchParams({
    address: `${v4}/32,${v6}/128`,
    publickey: peerPub,
    reserved: reserved.join(","),
    mtu: "1280"
  });
  return `wireguard://${encodeURIComponent(privateKey)}@${host}:${port}/?${params.toString()}#${encodeURIComponent(name)}`;
}
async function generateWarpNode(opts = {}) {
  const endpoint = opts.endpoint && WARP_ENDPOINTS.includes(opts.endpoint) ? opts.endpoint : WARP_ENDPOINTS[0];
  const name = opts.name || "\u5317\u6781\u72D0-WireGuard-WARP";
  const { privateKey, publicKey } = await generateKeyPair();
  const reg = await registerWarp(publicKey);
  const iface = reg.config && reg.config.interface;
  const v4 = iface && iface.addresses && iface.addresses.v4;
  const v6 = iface && iface.addresses && iface.addresses.v6;
  const clientId = reg.config && reg.config.client_id;
  const peerPub = reg.config && reg.config.peers && reg.config.peers[0] && reg.config.peers[0].public_key || WARP_PEER_PUBKEY;
  if (!v4 || !v6) throw new Error("WARP \u6CE8\u518C\u8FD4\u56DE\u6570\u636E\u5F02\u5E38");
  const reserved = reservedFromClientId(clientId);
  const fields = { privateKey, publicKey, v4, v6, peerPub, endpoint, reserved, name };
  return {
    ...fields,
    conf: wgConf(fields),
    singbox: singboxOutbound(fields),
    link: wgLink(fields),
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
        clash: buildClashMetaProxies(cfg)
      });
    }
    if (route === "/api/warp") {
      try {
        const endpoint = url.searchParams.get("endpoint") || WARP_ENDPOINTS[0];
        const node = await generateWarpNode({ endpoint });
        return json({ ok: true, ...node });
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
