// Edge-native VLESS / Trojan / Shadowsocks over WebSocket proxy handler for Cloudflare Workers / Pages.
import { connect } from 'cloudflare:sockets';
import { createProxyRuntime } from './proxy-handler.js';
import {
  isValidUUID,
  safeCloseWebSocket,
  processVlessHeader,
  processTrojanHeader,
  sha224Hex,
  parseProxyList,
  parseUpstreamProxy,
  maskUpstreamProxy,
  normalizeNat64Prefix,
} from './vless-core.js';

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

const runtime = createProxyRuntime(connect);

export const vlessOverWSHandler = runtime.vlessOverWSHandler;
export const probeRegionEgress = runtime.probeRegionEgress;
export const runConnectionDiagnostics = runtime.runConnectionDiagnostics;
