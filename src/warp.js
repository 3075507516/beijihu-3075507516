// Creates a real Cloudflare WARP WireGuard profile by registering a fresh
// client public key with Cloudflare's WARP registration API.
import qrcode from 'qrcode-generator';

export const WARP_ENDPOINTS = [
  'engage.cloudflareclient.com:2408',
  '162.159.192.1:2408',
  '162.159.193.10:2408',
  '188.114.96.1:2408',
  '188.114.97.1:2408',
];

function toB64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromB64(value) {
  const normalized = String(value).replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function generateKeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const privateKey = toB64(pkcs8.slice(-32));
  const publicKey = toB64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
  return { privateKey, publicKey };
}

async function registerWarp(publicKey) {
  const response = await fetch('https://api.cloudflareclient.com/v0a2158/reg', {
    method: 'POST',
    headers: {
      'CF-Client-Version': 'a-6.11-2223',
      'User-Agent': 'okhttp/3.12.1',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      key: publicKey,
      install_id: '',
      fcm_token: '',
      tos: new Date().toISOString(),
      model: 'PC',
      serial_number: '',
      locale: 'en_US',
    }),
  });
  if (!response.ok) {
    const detail = (await response.text()).slice(0, 240);
    throw new Error(`WARP 注册失败：HTTP ${response.status}${detail ? ` (${detail})` : ''}`);
  }
  return response.json();
}

function assignedAddress(value, prefix) {
  if (typeof value !== 'string' || !value.trim()) return '';
  return `${value.trim().split('/')[0]}/${prefix}`;
}

function reservedFromClientId(clientId) {
  if (typeof clientId !== 'string' || !clientId) {
    throw new Error('WARP 注册响应缺少 client_id，无法生成有效的 WARP 标识字节');
  }
  const bytes = fromB64(clientId);
  if (bytes.length < 3) throw new Error('WARP 注册响应中的 client_id 格式无效');
  return Array.from(bytes.slice(0, 3));
}

function buildConf({ privateKey, v4, v6, peerPublicKey, endpoint }) {
  return `[Interface]\nPrivateKey = ${privateKey}\nAddress = ${v4}, ${v6}\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1280\n\n[Peer]\nPublicKey = ${peerPublicKey}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = ${endpoint}\nPersistentKeepalive = 25\n`;
}

function buildSingbox({ privateKey, v4, v6, peerPublicKey, endpoint, reserved, name }) {
  const separator = endpoint.lastIndexOf(':');
  const server = endpoint.slice(0, separator);
  const serverPort = Number(endpoint.slice(separator + 1));
  return JSON.stringify(
    {
      log: { level: 'warn' },
      endpoints: [
        {
          type: 'wireguard',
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
              allowed_ips: ['0.0.0.0/0', '::/0'],
              persistent_keepalive_interval: 25,
              reserved,
            },
          ],
        },
      ],
      route: { final: name, auto_detect_interface: true },
    },
    null,
    2,
  );
}

function buildShareLink({ privateKey, v4, v6, peerPublicKey, endpoint, reserved, name }) {
  const separator = endpoint.lastIndexOf(':');
  const server = endpoint.slice(0, separator);
  const port = endpoint.slice(separator + 1);
  const params = new URLSearchParams({
    address: `${v4},${v6}`,
    publickey: peerPublicKey,
    reserved: reserved.join(','),
    mtu: '1280',
  });
  return `wireguard://${encodeURIComponent(privateKey)}@${server}:${port}/?${params.toString()}#${encodeURIComponent(name)}`;
}

function buildQrSvg(conf) {
  const qr = qrcode(0, 'M');
  qr.addData(conf, 'Byte');
  qr.make();
  return qr.createSvgTag({ cellSize: 4, margin: 4, scalable: true });
}

/** Register a new WARP device and return complete, importable client profiles. */
export async function generateWarpNode(options = {}) {
  const endpoint = WARP_ENDPOINTS.includes(options.endpoint) ? options.endpoint : WARP_ENDPOINTS[0];
  const name = options.name || '北极狐-Cloudflare-WARP';
  const { privateKey, publicKey } = await generateKeyPair();
  const registration = await registerWarp(publicKey);
  const config = registration?.config;
  const iface = config?.interface;
  const addresses = iface?.addresses;
  const v4 = assignedAddress(addresses?.v4, 32);
  const v6 = assignedAddress(addresses?.v6, 128);
  const peerPublicKey = config?.peers?.[0]?.public_key;

  if (!v4 || !v6 || typeof peerPublicKey !== 'string') {
    throw new Error('WARP 注册响应缺少有效地址或 peer 公钥；未生成不完整配置');
  }
  if (fromB64(peerPublicKey).length !== 32) {
    throw new Error('WARP 注册响应中的 peer 公钥长度无效');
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
    endpoints: WARP_ENDPOINTS,
  };
}
