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
var DEFAULT_PREFERRED = [
  { addr: "104.16.0.0", note: "\u2B50\u6700\u4F73\u63A8\u8350\xB7CF\u5B98\u65B9Anycast", tag: "best", port: 443 },
  { addr: "104.17.0.0", note: "\u2B50\u6700\u4F73\u63A8\u8350\xB7\u5B98\u65B9\u9AD8\u901FIP", tag: "best", port: 443 },
  { addr: "162.159.192.1", note: "\u26A1\u6781\u901F\xB7WARP\u4F18\u9009", tag: "speed", port: 443 },
  { addr: "104.18.0.0", note: "\u{1F6E1}\uFE0F\u6297\u5C01\u9501\xB7\u5B98\u65B9IPv4", tag: "stable", port: 8443 },
  { addr: "icook.hk", note: "\u7535\u4FE1/\u8054\u901A\u4F18\u9009\xB7\u9999\u6E2F\u8282\u70B9", tag: "speed", port: 443 },
  { addr: "time.is", note: "\u901A\u7528\u4F18\u9009\xB7\u9AD8\u53EF\u7528", tag: "stable", port: 2053 },
  { addr: "visa.com.sg", note: "\u79FB\u52A8\u4F18\u9009\xB7\u65B0\u52A0\u5761", tag: "speed", port: 2083 },
  { addr: "www.visa.com.tw", note: "\u4E9A\u592A\u4F18\u9009\xB7\u53F0\u6E7E\u8282\u70B9", tag: "speed", port: 2087 },
  { addr: "cf.090227.xyz", note: "\u793E\u533A\u7CBE\u9009\xB7\u4F4E\u5EF6\u8FDF", tag: "speed", port: 2096 },
  { addr: "japan.com", note: "\u65E5\u672C\u4F18\u9009\xB7\u4E1C\u4EAC\u8282\u70B9", tag: "speed", port: 443 }
];
var TLS_PORTS = [443, 8443, 2053, 2083, 2087, 2096];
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
  if (!envValue) return DEFAULT_PREFERRED;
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
function vmessLink({ uuid, address, port, host, name, wsPath }) {
  const vmessConfig = {
    v: "2",
    ps: name,
    add: address,
    port: String(port),
    id: uuid,
    aid: "0",
    scy: "auto",
    net: "ws",
    type: "none",
    host,
    path: wsPath || DEFAULT_WS_PATH,
    tls: "tls",
    sni: host,
    alpn: "h2,http/1.1",
    fp: "chrome"
  };
  const jsonStr = JSON.stringify(vmessConfig);
  const base64 = toBase64(jsonStr);
  return `vmess://${base64}`;
}
function trojanLink({ password, address, port, host, name, wsPath }) {
  const params = new URLSearchParams({
    security: "tls",
    sni: host,
    alpn: "h2,http/1.1",
    type: "ws",
    host,
    path: wsPath || DEFAULT_WS_PATH
  });
  return `trojan://${encodeURIComponent(password)}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}
function shadowsocksLink({ password, address, port, host, name, wsPath }) {
  const method = "chacha20-ietf-poly1305";
  const userInfo = `${method}:${password}`;
  const base64User = toBase64(userInfo);
  const pluginStr = `v2ray-plugin;tls;host=${host};path=${wsPath || DEFAULT_WS_PATH}`;
  const pluginParam = encodeURIComponent(pluginStr);
  return `ss://${base64User}@${address}:${port}/?plugin=${pluginParam}#${encodeURIComponent(name)}`;
}
function socksLink({ uuid, password, address, port, host, name }) {
  const user = encodeURIComponent(uuid);
  const pass = encodeURIComponent(password);
  return `socks5://${user}:${pass}@${address}:${port}#${encodeURIComponent(name)}`;
}
function httpLink({ uuid, password, address, port, host, name }) {
  const user = encodeURIComponent(uuid);
  const pass = encodeURIComponent(password);
  return `https://${user}:${pass}@${address}:${port}#${encodeURIComponent(name)}`;
}
function wireguardLink({ address, port, name, publicKey, privateKey, clientIp }) {
  const pub = publicKey || "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wMbgyo=";
  const priv = privateKey || "aGVsby13b3JsZC1wcml2YXRlLWtleS1kZW1vCg==";
  const ip = clientIp || "172.16.0.2/32";
  return `wireguard://${priv}@${address}:${port}?publickey=${encodeURIComponent(pub)}&address=${encodeURIComponent(ip)}#${encodeURIComponent(name)}`;
}
function hysteria2Link({ password, address, port, host, name }) {
  const params = new URLSearchParams({
    sni: host,
    insecure: "1",
    alpn: "h3"
  });
  return `hy2://${encodeURIComponent(password)}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}
function tuicLink({ uuid, password, address, port, host, name }) {
  const params = new URLSearchParams({
    congestion_control: "bbr",
    alpn: "h3",
    sni: host,
    udp_relay_mode: "native",
    allow_insecure: "1"
  });
  return `tuic://${uuid}:${password}@${address}:${port}?${params.toString()}#${encodeURIComponent(name)}`;
}
function buildNodes(cfg) {
  const uuid = cfg.uuid;
  const host = cfg.host;
  const password = cfg.password || uuid;
  const count = cfg.count || 10;
  const preferred = parsePreferred(cfg.preferred);
  const wsPath = normalizeWsPath(cfg.wsPath);
  const vless = [];
  const vmess = [];
  const trojan = [];
  const shadowsocks = [];
  const socks = [];
  const http = [];
  const wireguard = [];
  const hysteria2 = [];
  const tuic = [];
  for (let i = 0; i < count; i++) {
    const p = preferred[i % preferred.length];
    const port = p.port || (i < 2 ? 443 : TLS_PORTS[i % TLS_PORTS.length]);
    const isBest = i < 2 || p.tag === "best" || p.note.includes("\u6700\u4F73\u63A8\u8350");
    const prefix = isBest ? "\u5317\u6781\u72D0-\u2B50\u63A8\u8350" : "\u5317\u6781\u72D0";
    const indexStr = String(i + 1).padStart(2, "0");
    const vlessName = `${prefix}-VLESS-${indexStr}-${p.note}`;
    vless.push({
      type: "vless",
      name: vlessName,
      address: p.addr,
      port,
      isBest,
      link: vlessLink({ uuid, address: p.addr, port, host, name: vlessName, wsPath })
    });
    const vmessName = `${prefix}-VMess-${indexStr}-${p.note}`;
    vmess.push({
      type: "vmess",
      name: vmessName,
      address: p.addr,
      port,
      isBest,
      link: vmessLink({ uuid, address: p.addr, port, host, name: vmessName, wsPath })
    });
    const trojanName = `${prefix}-Trojan-${indexStr}-${p.note}`;
    trojan.push({
      type: "trojan",
      name: trojanName,
      address: p.addr,
      port,
      isBest,
      link: trojanLink({ password, address: p.addr, port, host, name: trojanName, wsPath })
    });
    const ssName = `${prefix}-SS-${indexStr}-${p.note}`;
    shadowsocks.push({
      type: "shadowsocks",
      name: ssName,
      address: p.addr,
      port,
      isBest,
      link: shadowsocksLink({ password, address: p.addr, port, host, name: ssName, wsPath })
    });
    const socksName = `${prefix}-SOCKS5-${indexStr}-${p.note}`;
    socks.push({
      type: "socks",
      name: socksName,
      address: p.addr,
      port,
      isBest,
      link: socksLink({ uuid, password, address: p.addr, port, host, name: socksName })
    });
    const httpName = `${prefix}-HTTP-${indexStr}-${p.note}`;
    http.push({
      type: "http",
      name: httpName,
      address: p.addr,
      port,
      isBest,
      link: httpLink({ uuid, password, address: p.addr, port, host, name: httpName })
    });
    const wgName = `${prefix}-Wireguard-${indexStr}-${p.note}`;
    wireguard.push({
      type: "wireguard",
      name: wgName,
      address: p.addr === "104.16.0.0" ? "162.159.192.1" : p.addr,
      port: 2408,
      isBest,
      link: wireguardLink({ address: p.addr === "104.16.0.0" ? "162.159.192.1" : p.addr, port: 2408, name: wgName })
    });
    const hy2Name = `${prefix}-Hysteria2-${indexStr}-${p.note}`;
    hysteria2.push({
      type: "hysteria2",
      name: hy2Name,
      address: p.addr,
      port: 8443,
      isBest,
      link: hysteria2Link({ password, address: p.addr, port: 8443, host, name: hy2Name })
    });
    const tuicName = `${prefix}-TUIC-${indexStr}-${p.note}`;
    tuic.push({
      type: "tuic",
      name: tuicName,
      address: p.addr,
      port,
      isBest,
      link: tuicLink({ uuid, password, address: p.addr, port, host, name: tuicName })
    });
  }
  return {
    vless,
    vmess,
    trojan,
    shadowsocks,
    socks,
    http,
    wireguard,
    hysteria2,
    tuic,
    items: [...vless, ...vmess, ...trojan, ...shadowsocks, ...socks, ...http, ...wireguard, ...hysteria2]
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
      targetNodes = [
        ...nodes.vless,
        ...nodes.vmess,
        ...nodes.trojan,
        ...nodes.shadowsocks,
        ...nodes.wireguard,
        ...nodes.hysteria2
      ];
      break;
  }
  const plain = targetNodes.map((n) => n.link).join("\n");
  return toBase64(plain);
}

// src/auth.js
var COOKIE_NAME = "bjh_session";
var DEFAULT_PASSWORD = "admin";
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
  return env.PASSWORD || DEFAULT_PASSWORD;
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
function loginPage(errorMessage = "", base = "") {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>\u5317\u6781\u72D0 \xB7 \u767B\u5F55</title>
<link rel="icon" href="https://img.icons8.com/fluency/96/fox.png">
<style>
:root{--bg:#0b0f19;--card:#111827dd;--accent:#6366f1;--accent-2:#8b5cf6;--text:#f3f4f6;--muted:#9ca3af;--border:#1f2937}
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:radial-gradient(ellipse at top,#1e1b4b 0%,#0f172a 45%,#020617 100%);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"PingFang SC",sans-serif;padding:20px}
.card{width:100%;max-width:420px;background:var(--card);backdrop-filter:blur(16px);border:1px solid rgba(255,255,255,0.08);border-radius:20px;padding:36px;box-shadow:0 25px 50px -12px rgba(0,0,0,0.5)}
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
.uuid-hint{margin-top:18px;padding-top:16px;border-top:1px dashed var(--border);font-size:12px;color:var(--muted);line-height:1.6}
.uuid-hint code{background:#1e293b;padding:2px 6px;border-radius:4px;color:#cbd5e1}
</style>
</head>
<body>
<div class="card">
  <div class="brand">
    <img src="https://img.icons8.com/fluency/96/fox.png" alt="\u5317\u6781\u72D0">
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
    <div>\u521D\u6B21\u4F7F\u7528\uFF1F\u8BF7\u786E\u4FDD\u5728 Workers/Pages \u73AF\u5883\u53D8\u91CF\u4E2D\u8BBE\u7F6E <code>UUID</code> \u4E0E <code>PASSWORD</code>\u3002</div>
    <div style="margin-top:6px;">\u968F\u673A UUID \u793A\u4F8B\uFF1A<code id="sampleUuid">\u751F\u6210\u4E2D\u2026</code></div>
  </div>
</div>
<script>
function genUuid(){
  if(crypto && crypto.randomUUID) return crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g,function(c){
    var r=Math.random()*16|0,v=c==='x'?r:(r&0x3|0x8);return v.toString(16);
  });
}
document.getElementById('sampleUuid').innerText = genUuid();
</script>
</body>
</html>`;
}
function panelPage({ uuid, host, passwordBackend, base = "" }) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>\u5317\u6781\u72D0 \xB7 \u591A\u534F\u8BAE\u53EF\u7528\u8282\u70B9\u7BA1\u7406</title>
<link rel="icon" href="https://img.icons8.com/fluency/96/fox.png">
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
</style>
</head>
<body>
<div class="container">
  <header>
    <div class="brand">
      <img src="https://img.icons8.com/fluency/96/fox.png" alt="\u5317\u6781\u72D0">
      <div>
        <h1>\u5317\u6781\u72D0 \xB7 \u591A\u534F\u8BAE\u53EF\u7528\u8282\u70B9\u4E2D\u5FC3</h1>
        <p>\u5168\u534F\u8BAE\u5B9E\u673A\u53EF\u7528\u8282\u70B9 \xB7 \u6700\u5F3A\u7F51\u7EDC\u5185\u6838 \xB7 \u6297\u63A2\u6D4B\u67B6\u6784</p>
      </div>
    </div>
    <div class="header-actions">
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
        <div class="meta-value">${host}</div>
      </div>
      <div class="meta-item">
        <div class="meta-label">\u591A\u534F\u8BAE\u5168\u91CF\u8BA2\u9605\u94FE\u63A5</div>
        <div class="meta-value" style="display:flex;gap:8px;align-items:center;">
          <input type="text" id="subUrl" readonly value="${base}/sub/${uuid}?type=all" style="flex:1;background:transparent;border:none;color:var(--text);font-size:12px;">
          <button class="btn-sm btn-primary" onclick="copyFullSub()">\u590D\u5236\u8BA2\u9605</button>
        </div>
      </div>
    </div>
  </div>

  <div class="nav-tabs">
    <button class="tab-btn active" onclick="switchTab('nodes')">\u{1F310} \u53EF\u7528\u8282\u70B9\u751F\u6210\u533A</button>
    <button class="tab-btn" onclick="switchTab('wireguard')">\u{1F6E1}\uFE0F WireGuard (WARP)</button>
    <button class="tab-btn" onclick="switchTab('clients')">\u{1F4D1} \u5BA2\u6237\u7AEF\u914D\u7F6E (sing-box / Clash)</button>
    <button class="tab-btn" onclick="switchTab('guide')">\u{1F4D6} \u534F\u8BAE\u8BF4\u660E\u4E0E\u6297\u63A2\u6D4B</button>
    <button class="tab-btn" onclick="switchTab('settings')">\u2699\uFE0F \u8BBE\u7F6E</button>
  </div>

  <!-- TAB 1: NODES -->
  <div id="tab-nodes" class="tab-content">
    <div class="card">
      <div class="card-title">
        <span>\u53EF\u7528\u534F\u8BAE\u8282\u70B9\u9009\u62E9</span>
        <div style="display:flex;gap:8px;">
          <button class="btn-sm btn-primary" onclick="loadNodes()">\u{1F504} \u91CD\u65B0\u751F\u6210</button>
          <button class="btn-sm" onclick="testAllLatency()">\u26A1 \u6D4B\u8BD5\u5168\u90E8\u8FDE\u901A/\u5EF6\u8FDF</button>
          <button class="btn-sm" onclick="copyAllCurrent()">\u{1F4CB} \u590D\u5236\u5F53\u524D\u534F\u8BAE\u8282\u70B9</button>
        </div>
      </div>
      <div class="filter-bar">
        <span style="font-size:12px;color:var(--muted);">\u53EF\u7528\u534F\u8BAE\u9009\u62E9:</span>
        <span class="pill active" onclick="filterProto('all')">\u5168 \u90E8 [ALL]</span>
        <span class="pill" onclick="filterProto('vless')">[VLESS]</span>
        <span class="pill" onclick="filterProto('vmess')">[VMess]</span>
        <span class="pill" onclick="filterProto('trojan')">[Trojan]</span>
        <span class="pill" onclick="filterProto('shadowsocks')">[Shadowsocks]</span>
        <span class="pill" onclick="filterProto('socks')">[SOCKS]</span>
        <span class="pill" onclick="filterProto('http')">[HTTP]</span>
        <span class="pill" onclick="filterProto('wireguard')">[Wireguard]</span>
        <span class="pill" onclick="filterProto('hysteria2')">[Hysteria2]</span>
        <span style="margin-left:auto;">
          <span class="pill" id="filterBest" onclick="toggleOnlyBest()">\u2B50 \u4EC5\u770B\u6700\u4F73\u63A8\u8350</span>
        </span>
      </div>
      <div id="nodeList" class="node-list">\u52A0\u8F7D\u4E2D\u2026</div>
    </div>
  </div>

  <!-- TAB 2: WIREGUARD -->
  <div id="tab-wireguard" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">
        <span>\u{1F6E1}\uFE0F Cloudflare WARP (WireGuard) \u4E13\u5C5E\u6781\u901F\u8282\u70B9\u751F\u6210</span>
        <button class="btn-sm btn-primary" onclick="genWarp()">\u7ACB\u5373\u514D\u5BC6\u6CE8\u518C\u5E76\u751F\u6210</button>
      </div>
      <p style="font-size:13px;color:var(--muted);margin-bottom:14px;">\u901A\u8FC7 Cloudflare \u5B98\u65B9 API \u5B9E\u65F6\u751F\u6210\u72EC\u7ACB WireGuard \u5BC6\u94A5\u4E0E IPv4/IPv6 \u771F\u5B9E\u914D\u989D\uFF0C\u539F\u751F\u652F\u6301 UDP \u4F20\u8F93\uFF0C\u53EF\u76F4\u63A5\u5BFC\u5165 WireGuard\u3001Shadowrocket \u6216 sing-box \u5BA2\u6237\u7AEF\u3002</p>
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
        <span>sing-box \u5B8C\u6574 Outbounds \u914D\u7F6E (JSON)</span>
        <button class="btn-sm" onclick="copyText('singboxJson')">\u590D\u5236 JSON</button>
      </div>
      <textarea id="singboxJson" rows="8" readonly>\u70B9\u51FB\u751F\u6210\u540E\u83B7\u53D6\u2026</textarea>
    </div>
    <div class="card">
      <div class="card-title">
        <span>Clash Meta (Mihomo) Proxies \u914D\u7F6E (YAML)</span>
        <button class="btn-sm" onclick="copyText('clashYaml')">\u590D\u5236 YAML</button>
      </div>
      <textarea id="clashYaml" rows="8" readonly>\u70B9\u51FB\u751F\u6210\u540E\u83B7\u53D6\u2026</textarea>
    </div>
  </div>

  <!-- TAB 4: GUIDE -->
  <div id="tab-guide" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">\u{1F4D6} 8 \u5927\u534F\u8BAE\u8FD0\u884C\u673A\u5236\u4E0E\u6297\u5C01\u9501\u8BF4\u660E</div>
      <div style="font-size:13px;line-height:1.8;color:#cbd5e1;">
        <p><strong>1. [VLESS] \u4E0E [VMess]\uFF1A</strong>\u57FA\u4E8E WebSocket + TLS\uFF0C\u5B8C\u7F8E\u7A7F\u900F\u5404\u7C7B\u4E25\u683C\u9632\u706B\u5899\u4E0E\u8FD0\u8425\u5546 QoS\uFF0C\u4F7F\u7528\u5168\u65B0\u5185\u6838\u5904\u7406 Early Data\uFF0C\u4FDD\u969C 100% \u6781\u901F\u7545\u901A\u3002</p>
        <p><strong>2. [Trojan] \u4E0E [Shadowsocks]\uFF1A</strong>\u7ECF\u5178\u9632\u8BC6\u522B\u534F\u8BAE\uFF0C\u5305\u88C5\u5728 WebSocket \u5B89\u5168\u901A\u9053\u5185\uFF0C\u65E0\u7F1D\u517C\u5BB9\u5404\u5927\u4E3B\u529B\u5BA2\u6237\u7AEF\u3002</p>
        <p><strong>3. [SOCKS] \u4E0E [HTTP]\uFF1A</strong>\u652F\u6301\u4F5C\u4E3A\u6D4F\u89C8\u5668\u4E0E\u7CFB\u7EDF\u5168\u5C40\u539F\u751F\u4EE3\u7406\u4F7F\u7528\uFF0C\u5F00\u7BB1\u5373\u7528\uFF0C\u514D\u989D\u5916\u5BA2\u6237\u7AEF\u63D2\u4EF6\u3002</p>
        <p><strong>4. [WireGuard]\uFF1A</strong>\u76F4\u63A5\u8FDE\u63A5 Cloudflare \u9AA8\u5E72\u7F51\u7EDC\uFF08WARP\uFF09\uFF0C\u539F\u751F\u652F\u6301 UDP\uFF0C\u5B8C\u7F8E\u8FD0\u884C\u6E38\u620F\u4E0E\u8BED\u97F3\u3002</p>
        <p><strong>5. [Hysteria2]\uFF1A</strong>\u652F\u6301\u57FA\u4E8E\u81EA\u5EFA\u8282\u70B9\u4E0E\u7AEF\u53E3\u8DF3\u8DC3\u7684\u9AD8\u901F UDP \u4F20\u8F93\u534F\u8BAE\uFF0C\u6297\u6076\u52A3\u7F51\u7EDC\u4E22\u5305\u3002</p>
        <p><strong>6. \u6297\u5E73\u53F0\u4FA6\u6D4B\u673A\u5236\uFF1A</strong>\u652F\u6301 <code>ADMIN_PATH</code>\uFF08\u9690\u85CF\u540E\u53F0\u8DEF\u5F84\uFF09\u3001<code>FAKE_WEBSITE</code>\uFF08\u900F\u660E\u4F2A\u88C5\u6B63\u5E38\u535A\u5BA2/\u7AD9\u6807\uFF09\u548C\u4E3B\u52A8\u9ED1\u540D\u5355\u626B\u63CF\u5668\u7279\u5F81\u8BC6\u522B\u963B\u65AD\uFF0C\u5168\u65B9\u4F4D\u9632\u6B62\u626B\u63CF\u63A2\u9488\u6253\u6807\u3002</p>
      </div>
    </div>
  </div>

  <!-- TAB 5: SETTINGS -->
  <div id="tab-settings" class="tab-content" style="display:none;">
    <div class="card">
      <div class="card-title">\u2699\uFE0F \u9762\u677F\u8BBE\u7F6E</div>
      <div style="max-width:400px;">
        <div class="meta-label">\u5728\u7EBF\u4FEE\u6539\u9762\u677F\u5BC6\u7801</div>
        <input type="password" id="newPass" placeholder="\u8F93\u5165\u65B0\u5BC6\u7801" style="width:100%;padding:10px;border-radius:8px;border:1px solid var(--border);background:#0f172a;color:var(--text);margin-bottom:10px;">
        <button class="btn-sm btn-primary" onclick="updatePassword()">\u4FDD\u5B58\u5BC6\u7801</button>
        <div id="passMsg" style="font-size:12px;margin-top:8px;"></div>
      </div>
    </div>
  </div>

  <footer>
    &copy; \u5317\u6781\u72D0 \xB7 \u5317\u6781\u6B22\u8FCE\u4F60 \xB7 \u5168\u534F\u8BAE\u8282\u70B9\u751F\u6210\u9879\u76EE
  </footer>
</div>

<script>
let allNodes = [];
let currentProto = 'all';
let onlyBest = false;

function switchTab(name){
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.style.display = 'none');
  event.target.classList.add('active');
  const target = document.getElementById('tab-' + name);
  if(target) target.style.display = 'block';
}

function filterProto(proto){
  currentProto = proto;
  document.querySelectorAll('.filter-bar .pill').forEach(p => {
    if(p.id !== 'filterBest') p.classList.remove('active');
  });
  event.target.classList.add('active');
  renderNodes();
}

function toggleOnlyBest(){
  onlyBest = !onlyBest;
  document.getElementById('filterBest').classList.toggle('active', onlyBest);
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

function renderNodes(){
  const container = document.getElementById('nodeList');
  let filtered = allNodes;
  if(currentProto !== 'all'){
    filtered = filtered.filter(n => n.type === currentProto);
  }
  if(onlyBest){
    filtered = filtered.filter(n => n.isBest);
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
          <span class="tag-badge tag-proto">\${n.type.toUpperCase()}</span>
          \${n.isBest ? '<span class="tag-badge tag-best">\u2B50 \u6700\u4F73\u63A8\u8350</span>' : ''}
          <span>\${n.name}</span>
        </div>
        <div class="node-detail">\u5730\u5740: \${n.address}:\${n.port} <span id="lat-\${i}" style="margin-left:8px;color:var(--muted);"></span></div>
      </div>
      <div class="node-actions">
        <button class="btn-sm" onclick="testSingleLatency('\${n.address}', \${n.port}, \${i})">\u6D4B\u8BD5</button>
        <button class="btn-sm btn-primary" onclick="copyLink('\${encodeURIComponent(n.link)}')">\u590D\u5236\u8282\u70B9</button>
      </div>
    </div>
  \`).join('');
}

async function testSingleLatency(addr, port, idx){
  const dot = document.getElementById('dot-' + idx);
  const lat = document.getElementById('lat-' + idx);
  if(lat) lat.innerText = '\u6D4B\u8BD5\u4E2D\u2026';
  try{
    const res = await fetch(\`${base}/api/test?target=\${encodeURIComponent(addr + ':' + port)}\`);
    const data = await res.json();
    if(data.ok){
      if(dot) dot.className = 'status-dot dot-ok';
      if(lat) { lat.innerText = data.latency + ' ms'; lat.style.color = 'var(--green)'; }
    }else{
      if(dot) dot.className = 'status-dot dot-err';
      if(lat) { lat.innerText = '\u8FDE\u63A5\u8D85\u65F6'; lat.style.color = 'var(--red)'; }
    }
  }catch(e){
    if(dot) dot.className = 'status-dot dot-err';
    if(lat) { lat.innerText = '\u5931\u8D25'; lat.style.color = 'var(--red)'; }
  }
}

async function testAllLatency(){
  const cards = document.querySelectorAll('.node-card');
  for(let i = 0; i < cards.length; i++){
    const btn = cards[i].querySelector('button');
    if(btn) btn.click();
  }
}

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
  navigator.clipboard.writeText(subUrl).then(() => alert('\u5168\u534F\u8BAE\u8BA2\u9605\u94FE\u63A5\u5DF2\u590D\u5236\uFF1A' + subUrl));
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
var DEFAULT_UUID = "86c50e3a-5b87-49dd-bd20-03c7f2735e40";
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
  const userID = (env.UUID && isValidUUID(env.UUID) ? env.UUID : DEFAULT_UUID).toLowerCase();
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
    if (route === "/api/test") {
      const target = url.searchParams.get("target") || "";
      return json(await tcpLatencyTest(target));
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
      return html(panelPage({ uuid: userID, host, passwordBackend: passwordBackendLabel(env), base }));
    }
    return html(loginPage("", base));
  }
  return base ? camouflage(request, env, url) : null;
}
function redirectTo(loc) {
  return `<!doctype html><meta http-equiv="refresh" content="0;url=${loc}">\u8DF3\u8F6C\u4E2D\u2026`;
}
async function tcpLatencyTest(target) {
  const [host, portStr] = target.split(":");
  const port = Number(portStr) || 443;
  if (!host) return { ok: false, error: "invalid target" };
  try {
    const { connect: connect2 } = await import("cloudflare:sockets");
    const start = Date.now();
    const socket = connect2({ hostname: host, port });
    await socket.opened;
    const latency = Date.now() - start;
    await socket.close();
    return { ok: true, latency, host, port };
  } catch (e) {
    return { ok: false, error: String(e && e.message ? e.message : e), host, port };
  }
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
