# 北极狐 · 多协议抗探测代理与节点控制面板

支持运行在 **Cloudflare Workers / Pages**、**Docker / Docker Compose (+ Caddy)**、**Render / Railway / Fly.io** 以及 **Vercel（面板 & 订阅网关）** 上的全功能代理服务与控制台。参考 `cmliu/edgetunnel` 多级故障转移与 CDN 穿透核心，默认内置 **VLESS / Trojan / Shadowsocks 三协议同端口自动识别、10 个 Cloudflare 优选 IP、10 个内置可选 `PROXYIP`、12 国以上独立落地 IP 切换** 与 **抗主动探测伪装**。

## 必配项与 KV / UUID 说明（部署前必看）

1. **必须要配置（缺一不可，否则返回 HTTP 503）**：
   - **`UUID`（Secret / 环境变量）**：标准 36 位 UUIDv4，用于 VLESS 握手与 `/sub/<UUID>` 订阅鉴权（同时作为 Trojan/SS 默认派生密码）。
   - **`PASSWORD`（Secret / 环境变量）**：控制台登录密码（首次部署必须配置）。
2. **是否需要绑定 KV？KV 与 UUID 有什么区别？**：
   - `UUID` 是**鉴权密钥（必填）**；`KV` 是**持久化存储（非强制必选）**。
   - 不绑定 KV 依然可以使用代理隧道、10 个优选 IP 节点、Shadowsocks / Trojan / VLESS 订阅和环境变量配置的落地 IP；
   - **绑定 `KV`（或 Docker 自动挂载 `/data/kv.json`）后**，可在控制台永久保存**在线修改密码、大陆优选/`PROXYIP` 设置以及各国独立落地 IP**。
3. **是否需要自定义域名？**：
   - **海外直连**：可选；**中国大陆使用**：**强烈建议配置自有域名**（`*.workers.dev` 与 `*.pages.dev` 在大陆存在 DNS 污染与 TLS SNI 阻断）。

详细图文教程（含 **如何获取 `PROXYIP`**、**VLESS 如何更换国家落地 IP** 与 **Docker / Vercel / CF 多平台完整步骤**）请看：[完整部署与使用指南](docs/DEPLOY.md)。

## 快速开始

### 1. Cloudflare Workers / Pages

```bash
npm ci
npx wrangler login
npx wrangler secret put UUID
npx wrangler secret put PASSWORD
npm run deploy             # 部署到 Cloudflare Workers
# 或 npm run package:pages # 生成 Cloudflare Pages 直传压缩包 beijihu-pages.zip
```

### 2. Docker / Docker Compose（推荐独立 VPS / 容器平台）

```bash
# 编辑 .env 设置 UUID、PASSWORD（纯 VPS 直连可设 PREFERRED_IPS=direct）
docker compose up -d --build
# 或使用自带 Caddy 自动 HTTPS：
docker compose -f docker-compose.caddy.yml up -d --build
```

### 3. Vercel（控制台与订阅分发 + 出站探测）

仓库已包含 `vercel.json` 与 `api/index.js`，导入 Vercel 并设置 `UUID`、`PASSWORD`（以及可选的隧道 `DOMAIN`）即可使用完整控制面板、`/sub/<UUID>` 订阅服务与 ProxyIP/出口测速。*(注：Vercel Serverless 不支持客户端长期驻留 WebSocket 代理隧道，数据面流量请配合 Cloudflare Workers/Pages 或 Docker 实例域名使用。)*

### 4. 本地开发与测试

```bash
# 新建 .dev.vars 填入 UUID 和 PASSWORD
npm run dev      # 本地预览 (0.0.0.0:3000)
npm start        # 启动 Node.js 独立服务端 (server.mjs)
npm test         # 运行单元测试
npm run lint     # 代码检查
```

## 核心功能亮点

- **VLESS / Trojan / Shadowsocks 三协议同端口内核**：WebSocket + TLS 1.3 (`ALPN: http/1.1`) 同端口自动识别 VLESS（含 0-RTT Early Data）、Trojan（支持 `?ed=2560` Early Data 与 SHA-224）与 **Shadowsocks (`aes-128-gcm` + `v2ray-plugin`, `mux=0`)**，并在 TCP 握手后 4.5s 无首包自动触发多级故障转移。
- **TCP 真连接全链路修复**：严格校验 `HTTP 200/204` 与 TLS 1.2/1.3 Cloudflare 边缘握手双探针；`PROXYIP=ip:443` 在测试 `:80` 连通性时自动回退 `:80`，避免端口失配导致的“假通/-1ms”。
- **WireGuard over HTTPS/TLS 1.3 + WebSocket（TCP 443 防 UDP 封锁）**：可将全部 WireGuard 流量封装进 TLS 1.3 + WebSocket 隧道（外观完全等同普通 443 网页访问），彻底规避运营商对原生 WireGuard UDP `2408`/`51820` 端口的阻断与 QoS 限速；Docker/Node 版内置完整 UDP-over-WSS 中继，可直接套 Cloudflare 橙云 CDN 隐藏源站 IP。
- **WireGuard 多国落地 IP 池与 DNS 策略路由开关**：一键开启后可将 `wg-us.conf`（美国 VPS）、`wg-jp.conf`（日本 VPS）、`wg-hk.conf`（香港 VPS）、`warp.conf`（CF 自动调度）与 `direct`（国内/局域网/CDN 运维直连）自动编排进单份 `sing-box` 策略路由配置，既支持 CF CDN 隐藏本机 IP，也支持自建 VPS 固定纯净落地 IP。
- **默认 10 个 Cloudflare 优选 IP + 10 个可用 `PROXYIP`**：开箱生成 12 国多协议订阅，在控制台一键批量实测 10 个可用 `PROXYIP` 并应用，附带详细手把手自获取教程与 `NAT64=true` 自动兜底。
- **多平台开箱部署**：原生兼容 Cloudflare Workers、Cloudflare Pages、Docker / Docker Compose (+ Caddy)、Render、Railway、Fly.io 与 Vercel。

## 文档

- [完整部署、TCP 真连接、WireGuard over WSS 多国落地池与多平台指南](docs/DEPLOY.md)
