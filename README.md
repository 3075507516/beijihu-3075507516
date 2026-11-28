# 北极狐 · 多协议抗探测代理与多客户端节点控制面板

支持在 **Cloudflare Workers / Pages**、**Docker / Docker Compose (+ Caddy)**、**Render / Railway / Fly.io** 与 **Vercel（面板 & 订阅网关）** 上部署的全功能代理与节点管理系统。内置 **VLESS / Shadowsocks 同端口双协议真连接内核**、**10 个默认 Cloudflare 优选 IP + 一键「随机优选」（电信/联通/移动按需下发）**、**ECH 加密开关**、**10 个内置可选 `PROXYIP`**、**12 国独立落地 IP 切换**，以及 **WireGuard / WARP 注册与四款安卓客户端（`sing-box` / `Karing` / `NekoBox` / `v2rayNG`）独立 JSON 生成与下载**。

---

## 部署前必读：必配项、KV / 数据库与自定义域名

1. **必须要配置的环境变量 / Secret（缺一不可，未配返回 HTTP 503）**
   - **`UUID`**：标准 36 位 UUIDv4（如 `86c50e3a-5b87-49dd-bd20-03c7f2735e40`），用于 VLESS 鉴权、订阅 `/sub/<UUID>` 验证与默认 Shadowsocks 密码派生。
   - **`PASSWORD`**：管理控制台登录密码（首次登录必配；建议高强度密码）。
2. **是否必须绑定 KV / D1 数据库？与 UUID 是什么关系？**
   - **`UUID` 是鉴权密钥（必填）**；**`KV` / `D1` 是持久化存储（推荐但非强制）**。
   - 不绑定 KV/D1 时：代理隧道、10 个优选 IP / 随机优选、订阅导出、环境变量落地（`EXIT_US` 等）、`WARP_AVOID_REGIONS`、`ENABLE_ECH`、`RANDOM_PREFERRED` 与内置 10 个 `PROXYIP` 均完全可用。
   - 绑定 **`KV`**（或在 Docker 下挂载 **`/data`** 持久化卷）或 **`D1 数据库 (DB)`** 后，面板顶部状态指示灯会实时亮 **绿灯并显示读写延迟**，可在网页控制台永久保存与跨设备双向同步：
     - 在线填写/切换 **12 国落地 IP**（用于 VLESS / Shadowsocks 与 **WireGuard / WARP 多国落地**）；
     - 在线切换 **ECH 开关**、**一键随机优选**、自定义 `DOMAIN` / `WS_PATH` / `PREFERRED_IPS` / `PROXYIP`、**腾讯云/阿里云 CDN 域名**、**WARP 避开国家列表**；
     - **WireGuard / 安卓四端 JSON 历史记录**的云端跨设备同步（不绑定 KV/D1 时仍保存在浏览器 `localStorage`，生成新节点不再覆盖旧历史记录）。
3. **是否需要绑定自定义域名？**
   - **中国大陆使用强烈建议（几乎必须）配置自定义域名**：默认的 `*.workers.dev`、`*.pages.dev` 在大陆普遍存在 DNS 污染与 SNI 阻断，绑定个人域名配合优选 IP / 随机优选 / ECH / 腾讯云或阿里云 CDN 即可稳定真连接。

---

## 核心功能亮点

- **VLESS + Shadowsocks 真连接优化与标准 URI 结构**
  - 已移除 Trojan 节点生成，专注 **VLESS (WS + TLS 1.3)** 与 **Shadowsocks (AEAD `aes-128-gcm` + `v2ray-plugin`)**。
  - VLESS 链接参数全面对齐主流客户端稳定结构（`path`、`security=tls`、`encryption=none`、`insecure=0`、`host`、`type=ws`、`allowInsecure=0`、`sni`、`fp=chrome`、`alpn=http/1.1`），支持在控制台自定义 `WS_PATH`（如 `/vless`）及关闭 Early Data (`?ed=2560`)。
  - **ECH 开关 (`ENABLE_ECH`) & 一键「随机优选」(`RANDOM_PREFERRED`)**：开启「随机优选」后，订阅接口 `/sub/<UUID>` 会根据请求端网络（中国电信 / 中国联通 / 中国移动 / 全球）自动随机分配对应官方优选 IP；保存切换后面板即时提示 **「历史节点已过有效期，请在对应软件刷新订阅」**。
  - **多 CDN 支持（Cloudflare / 腾讯云 CDN·EdgeOne / 阿里云 CDN·ESA）** 与 **Pages `_routes.json` / `Sec-WebSocket-Protocol` 修复** + 快速 ProxyIP 故障转移。
- **全局时区切换、路由防冲突与 SSL/TLS 自动适配（全球任意时区真连接）**
  - **协议时间戳与全球时区 (`TIMEZONE`)**：VLESS 与 Shadowsocks AEAD 本身不校验时间戳窗口，全球各时区均可直接真连接；面板新增 **全局时区切换器** 与 **「按地区自动匹配时区」**，同步校准诊断面板端云时差、历史记录时间及 ZIP 导出时间戳。
  - **Worker 路由隔离**：修复 `ADMIN_PATH` 与 `WS_PATH` 前缀模糊匹配拦截冲突，并在诊断页提供路由冲突实时检测。
  - **SSL/TLS 模式匹配 (`TLS_MODE`)**：自动解析 `CF-Visitor` / `X-Forwarded-Proto` 与请求协议，适配 Cloudflare `Full (Strict)` / `Flexible` 与无证书 HTTP 端口（解决 525/526 与重定向循环）。
- **WireGuard / WARP 平台差异与 VPS 有效落地**：
  - **Cloudflare Workers / Pages 与不适配平台（如 Vercel）**：受限于平台禁止非 DNS 出站 UDP，WireGuard 节点指定落地 IP **仅为实验性选项，不一定有效**（选国时安卓 JSON 自动改为经由 `VLESS WSS 443` 切换国家出口）。
  - **独立 VPS / Docker (`server.mjs`)**：内置 `nodeUdpConnect` 与 IPv4 优先 UDP Relay，**在 VPS 上实现 WireGuard 指定落地 IP 真实有效**（含具体操作步骤）。

---

## 快速开始（多平台部署：CF / VPS / 独角鲸等小鸡）

### 1. Cloudflare Workers / Pages（推荐）

```bash
npm ci
npx wrangler login
npx wrangler secret put UUID
npx wrangler secret put PASSWORD
npm run deploy
```

- **Cloudflare Pages**：构建命令 `npm run build`，输出目录 `public`（含 `_worker.js` 与 `_routes.json`），或运行 `npm run package:pages` 生成 `beijihu-pages.zip` 手动上传。
- 在 Settings → Bindings 按需绑定 `KV`（变量名必须为 `KV`）或 `DB`（D1）。

### 2. 独立 VPS / Docker / 独角鲸等小型服务器

```bash
# Docker (+ Caddy 自动 HTTPS)
docker compose -f docker-compose.caddy.yml up -d --build

# 或在 VPS / 独角鲸平台直接用 Node.js 20+ 启动：
npm ci --omit=dev
PORT=8787 HOST=0.0.0.0 DATA_DIR=./data DEPLOY_PLATFORM=docker PREFERRED_IPS=direct npm start
```

- 独角鲸平台等小型容器服务器 **5 步保姆级部署流程**、Nginx 反代模板与 VPS WireGuard 落地详细步骤请见 **[`docs/DEPLOY.md`](docs/DEPLOY.md)**。

### 3. 本地开发与验证

```bash
npm run dev            # 本地预览 (http://127.0.0.1:3000)
npm start              # 启动 Node.js 服务 (server.mjs)
npm test               # 运行全部单元测试
npm run lint           # ESLint 检查
npm run package:pages  # 构建并打包 Cloudflare Pages ZIP
```

- 完整使用说明与全平台部署指南请参阅 **[`docs/DEPLOY.md`](docs/DEPLOY.md)**。
