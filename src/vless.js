// Modern, ultra-stable, edge-native proxy core for Cloudflare Workers / Pages.
// Supports VLESS over WebSocket, with seamless fallback, early-data (ed=2560),
// DNS over HTTPS (DoH), and resilient connection failover via PROXYIP.
import { connect } from 'cloudflare:sockets';

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;

/**
 * Validate a UUID string (v4-ish, 8-4-4-4-12 hex).
 * @param {string} uuid
 * @returns {boolean}
 */
export function isValidUUID(uuid) {
  const re = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return typeof uuid === 'string' && re.test(uuid);
}

/**
 * Safely close a WebSocket instance.
 * @param {WebSocket} socket
 */
export function safeCloseWebSocket(socket) {
  try {
    if (socket && (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING)) {
      socket.close();
    }
  } catch {
    // Ignore errors on closing
  }
}

/**
 * Convert raw UUID bytes into canonical lowercase string representation.
 */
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
 * Decodes base64 or base64url early-data header into ArrayBuffer.
 */
function decodeEarlyData(header) {
  if (!header) return null;
  try {
    const sanitized = header.replace(/-/g, '+').replace(/_/g, '/');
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

/**
 * Process and validate VLESS protocol header from client buffer.
 * Spec:
 *  1 byte: Version
 *  16 bytes: User UUID
 *  1 byte: Addons length M
 *  M bytes: Addons
 *  1 byte: Command (1=TCP, 2=UDP, 3=MUX)
 *  2 bytes: Remote Port
 *  1 byte: Address Type (1=IPv4, 2=Domain, 3=IPv6)
 *  Address bytes
 */
export function processVlessHeader(buffer, expectedUUID) {
  if (!buffer || buffer.byteLength < 24) {
    return { hasError: true, message: 'VLESS buffer too short' };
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
    return { hasError: true, message: 'Incomplete VLESS header' };
  }

  const command = view.getUint8(cursor);
  cursor += 1;

  // 1 = TCP, 2 = UDP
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
    // IPv4 (4 bytes)
    if (buffer.byteLength < cursor + 4) return { hasError: true, message: 'Malformed IPv4' };
    remoteAddress = new Uint8Array(buffer.slice(cursor, cursor + 4)).join('.');
    cursor += 4;
  } else if (addressType === 2) {
    // Domain (1 byte length + domain string)
    if (buffer.byteLength < cursor + 1) return { hasError: true, message: 'Malformed domain' };
    const domainLen = view.getUint8(cursor);
    cursor += 1;
    if (buffer.byteLength < cursor + domainLen) return { hasError: true, message: 'Domain truncated' };
    remoteAddress = new TextDecoder().decode(buffer.slice(cursor, cursor + domainLen));
    cursor += domainLen;
  } else if (addressType === 3) {
    // IPv6 (16 bytes)
    if (buffer.byteLength < cursor + 16) return { hasError: true, message: 'Malformed IPv6' };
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

/**
 * Handle incoming VLESS over WebSocket connection.
 * Completely redesigned for zero dropped connections, seamless DoH resolution,
 * and smart ProxyIP fallback.
 */
export async function vlessOverWSHandler(request, expectedUUID, proxyIP) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();

  // Try extracting early data from standard sec-websocket-protocol header
  const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
  const earlyData = decodeEarlyData(earlyDataHeader);

  let remoteSocket = null;
  let isDnsQuery = false;
  let headerParsed = false;
  let remoteAddress = '';
  let remotePort = 443;
  let vlessVersion = new Uint8Array([0, 0]);

  // Transform inbound WebSocket messages into a ReadableStream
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
        controller.close();
      });
      server.addEventListener('error', (err) => {
        console.error('Server WS Error:', err);
        controller.error(err);
      });
    },
    cancel() {
      safeCloseWebSocket(server);
      if (remoteSocket) {
        try { remoteSocket.close(); } catch {}
      }
    },
  });

  // Background pipe processor
  (async () => {
    try {
      const reader = inboundStream.getReader();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value) continue;

        // If header hasn't been parsed yet, parse from first chunk
        if (!headerParsed) {
          const parsed = processVlessHeader(value, expectedUUID);
          if (parsed.hasError) {
            console.error('VLESS Header Error:', parsed.message);
            safeCloseWebSocket(server);
            return;
          }

          headerParsed = true;
          vlessVersion = parsed.version;
          remoteAddress = parsed.remoteAddress;
          remotePort = parsed.remotePort;
          const initialPayload = value.slice(parsed.payloadIndex);

          // Check if this is a DNS request over UDP
          if (parsed.isUDP) {
            if (remotePort === 53) {
              isDnsQuery = true;
              handleUdpDns(server, initialPayload, vlessVersion);
            } else {
              // Workers do not support arbitrary outbound UDP
              console.warn(`Non-DNS UDP requested: ${remoteAddress}:${remotePort}`);
              safeCloseWebSocket(server);
              return;
            }
            continue;
          }

          // TCP Proxy flow
          const success = await establishTcpProxy(
            server,
            remoteAddress,
            remotePort,
            initialPayload,
            vlessVersion,
            proxyIP,
            (sock) => { remoteSocket = sock; },
          );
          if (!success) {
            safeCloseWebSocket(server);
            return;
          }
        } else {
          // Streaming subsequent client data chunks to remote socket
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
      console.error('Proxy loop exception:', err);
    } finally {
      safeCloseWebSocket(server);
      if (remoteSocket) {
        try { remoteSocket.close(); } catch {}
      }
    }
  })();

  // Response with 101 Switching Protocols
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

/**
 * Establish outbound TCP socket, send initial payload, and relay responses to WebSocket.
 */
async function establishTcpProxy(server, targetHost, targetPort, initialPayload, version, proxyIP, onSocket) {
  async function dial(hostname, port) {
    const socket = connect({ hostname, port });
    await socket.opened;
    return socket;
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

  // Send initial payload if present
  if (initialPayload && initialPayload.byteLength > 0) {
    const writer = socket.writable.getWriter();
    await writer.write(initialPayload);
    writer.releaseLock();
  }

  // Relay remote TCP back to WebSocket
  pipeSocketToWs(socket, server, version);
  return true;
}

/**
 * Pipe outbound TCP data into WebSocket with VLESS 2-byte response header.
 */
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
        // Prepend 2-byte VLESS response header
        const combined = new Uint8Array(vlessResponseHeader.length + value.byteLength);
        combined.set(vlessResponseHeader, 0);
        combined.set(new Uint8Array(value), vlessResponseHeader.length);
        server.send(combined.buffer);
      } else {
        server.send(value);
      }
    }
  } catch (err) {
    console.error('pipeSocketToWs exception:', err);
  } finally {
    safeCloseWebSocket(server);
  }
}

/**
 * Handle UDP DNS over HTTPS (DoH) via Cloudflare 1.1.1.1.
 */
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

      // Cloudflare DoH
      const dohRes = await fetch('https://1.1.1.1/dns-query', {
        method: 'POST',
        headers: {
          'content-type': 'application/dns-message',
        },
        body: dnsQuery,
      });

      if (!dohRes.ok) continue;
      const dnsAnswer = await dohRes.arrayBuffer();
      const ansLen = dnsAnswer.byteLength;
      const ansLenBuf = new Uint8Array([(ansLen >> 8) & 0xff, ansLen & 0xff]);

      // Combine response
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
    console.error('handleUdpDns error:', e);
  }
}
