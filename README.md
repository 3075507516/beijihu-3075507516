# 北极狐 · 多协议抗探测代理与节点控制面板

支持在 **Cloudflare Workers / Pages**、**Docker / Docker Compose (+ Caddy)**、**Render / Railway / Fly.io** 与 **Vercel（面板 & 订阅网关）** 上部署的全功能代理与节点管理系统。内置 **VLESS / Trojan / Shadowsocks 同端口三协议真连接内核**、**10 个默认 Cloudflare 优选 IP**、**10 个内置可选 `PROXYIP`**、**12 国独立落地 IP 切换**，以及 **WireGuard / WARP 配置生成与安卓 `sing-box` 一键下载**。

---

## 部署前必读：必配项、KV / 数据库与自定义域名

1. **必须要配置的环境变量 / Secret（缺一不可，未配返回 HTTP 503）**
   - **`UUID`**：标准 36 位 UUIDv4（如 `86c50e3a-5b87-49dd-bd20-03c7f2735e40`），用于 VLESS 鉴权、订阅 `/sub/<UUID>` 验证与默认 Trojan/SS 密码派生。
   - **`PASSWORD`**：管理控制台登录密码（首次登录必配；建议高强度密码）。
2. **是否必须绑定 KV / D1 数据库？与 UUID 是什么关系？**
   - **`UUID` 是鉴权密钥（必填）**；**`KV` / `D1` 是持久化存储（推荐但非强制）**。
   - 不绑定 KV/D1 时，三协议代理隧道、10 个优选 IP 节点生成、多协议订阅导出、环境变量落地（`EXIT_US` 等）与内置 10 个 `PROXYIP` 均完全可用。
   - 绑定 **`KV`**（或在 Docker 下挂载 **`/data`** 持久化卷）或 **`D1 数据库 (DB)`** 后，面板顶部状态指示灯会实时亮 **绿灯并显示读写延迟**，可在网页控制台永久保存与跨端同步：**在线修改密码**、**自定义域名与 `PREFERRED_IPS` / `PROXYIP`**、**腾讯云/阿里云 CDN 域名**、**各国独立落地 IP**、**WARP 避开国家列表** 以及 **WireGuard / 新版 `sing-box` 历史记录**。
   - *不绑定 KV/D1 时*：WireGuard 历史记录仍可保存在浏览器本地缓存中，WARP 避开国家代码与多 CDN 也可通过环境变量（`WARP_AVOID_REGIONS`、`CDN_MODE`、`TENCENT_CDN_DOMAIN`、`ALIYUN_CDN_DOMAIN`）直接生效。
3. **是否需要绑定自定义域名？**
   - **海外直连**：可选。
   - **中国大陆使用**：**强烈建议（几乎必须）配置自定义域名**。默认的 `*.workers.dev`、`*.pages.dev` 在大陆普遍存在 DNS 污染与 SNI 阻断，绑好个人域名后配合 10 个优选 IP（或腾讯云/阿里云 CDN 加速域名）即可稳定真连接。

---

## 核心功能亮点

- **三协议同端口真实连接（VLESS + Trojan + Shadowsocks）+ 多 CDN（Cloudflare / 腾讯云 / 阿里云）**
  - WebSocket + TLS 1.3（`ALPN: http/1.1`）同端口自动识别：**VLESS**、**Trojan** 与 **Shadowsocks**（AEAD `aes-128-gcm` + `v2ray-plugin`, `mux=0`，修复首包盐值分片与 chunk 边界问题）。
  - **支持腾讯云 CDN/EdgeOne 与阿里云 CDN/ESA 真连接节点生成**：自动为国内 CDN 节点移除会触发 WAF 拦截的 `?ed=2560` / `max_early_data` 头，保留对应 CDN `SNI / Host` 与 `alpn=http/1.1`，支持 `/sub/<UUID>?cdn=all|tencent|aliyun|cloudflare` 独立订阅或全聚合订阅。
  - **Pages `_worker.js` 专项修复**：构建自动生成 `public/_routes.json` 接管全路径升级请求，并在 `101 Switching Protocols` 时过滤大体积 Early Data `Sec-WebSocket-Protocol` 回显，解决 Cloudflare Pages 部署后无响应/断流。
  - **多级 CDN 穿透与快切换**：内置 60s 缓存 DoH 展开域名 `PROXYIP` 多 IP、访问 Cloudflare IP 失败后自动记忆优先走 `PROXYIP`、header-only 首包等待容错，以及 `NAT64=true` 兜底。
- **开箱即用：10 优选 IP + 10 内置 `PROXYIP` + 12 国落地 IP**
  - 默认生成 12 国订阅（美国、日本、新加坡、香港、英国、埃及、德国、韩国、台湾、荷兰、加拿大、澳大利亚），自动轮询 **10 个 Cloudflare 优选 IP**。
  - 面板内置 **10 个常见可用 `PROXYIP`** 支持一键并发实测 HTTP 204 并勾选保存，附完整自建与获取教程。
  - 国家落地 IP 支持在线填写 `socks5://` / `http://` / `ip:port` / `nat64:`，支持 `严格锁区 (STRICT_REGION)` 与实时真实出口 IP + ASN 归属检测。
- **WireGuard / WARP 导出、历史保存删除同步与智能避区（`.conf` / `.zip` / 安卓 `sing-box .json`）**
  - **「⚡ 注册 / 生成 WARP 节点」** 位于 WireGuard 标准配置文件框正下方，生成即自动留存历史快照；支持 **历史列表载入、单独导出 `.conf` / `sing-box`、单条删除、清空** 与 **「🔄 立即云端同步」**（本地 `localStorage` ↔ 服务器 `D1` / `KV` 双向合并）。
  - **WARP 默认智能调度「避开指定国家落地 IP」**：支持添加/保存两位国家代码（如 `CN,HK,RU`），自动避开对应国家落地代理及专线 `PROXYIP`。
  - **标准 `.conf` / `.zip` 与安卓适用新版 `sing-box 1.12–1.14+` JSON**：全面采用 Typed DNS（`type: https` + `type: local`）、`route.default_domain_resolver`、`hijack-dns`、`domain_resolver`、无冲突 Android TUN 与 `reserved` 字节。
- **KV / 数据库实时状态灯 & 抗主动探测伪装**
  - 控制台顶部实时显示 KV / D1 连接健康与延迟；支持 `ADMIN_PATH`、`HIDE_SUB`、`WS_PATH`、`FAKE_WEBSITE` 反代伪装与本地博客/文档/Nginx 伪装页。

---

## WireGuard vs. VLESS 快速选型对比

| 维度 | WireGuard (原生 `.conf`/`.zip` / WARP) | VLESS + WS + TLS 1.3 (含 Trojan / SS) |
|---|---|---|
| **吞吐与 CPU 开销** | 极高（UDP + ChaCha20 内核态低占用） | 高（TCP 443 + TLS 1.3 + WS，4K/百兆轻松） |
| **握手延迟与漫游** | 极快，手机切网无缝漫游 | `?ed=2560` 支持 0-RTT 首包，切网重连 TLS |
| **手机续航** | 无连接开销最省电 | 需维持 WS 心跳，略高于 WG |
| **大陆抗封锁能力** | 原生 UDP 易被限速或阻断 | **极强**（Cloudflare CDN HTTPS 伪装 + 10 优选 IP） |
| **12 国独立落地** | 需借道本面板导出的 `sing-box` WSS 切换组 | **原生支持 12 国**独立 SOCKS5/HTTP/PROXYIP 出站 |
| **使用建议** | 海外低延迟、省电直连；大陆请下载 **`sing-box JSON`** | **中国大陆主力穿墙、解锁流媒体/GPT 与换区 IP 首选** |

---

## 快速开始（多平台部署）

### 1. Cloudflare Workers / Pages（推荐）

```bash
npm ci
npx wrangler login
npx wrangler secret put UUID       # 输入生成的 36 位 UUIDv4
npx wrangler secret put PASSWORD   # 输入高强度登录密码
npm run deploy                     # 发布到 Cloudflare Workers
```

若部署 **Cloudflare Pages**：
- Git 关联构建命令填 `npm run build`，输出目录填 `public`（含 `_worker.js` 与 `_routes.json`）；
- 或本地运行 `npm run package:pages` 生成 `beijihu-pages.zip` 直接上传到 Pages。
- 在控制台 Settings → Bindings 中按需绑定 `KV`（变量名必须为 `KV`）或 `DB`（D1）。

### 2. Docker / Docker Compose（独立 VPS / 容器平台，自带 Caddy HTTPS）

```bash
# 1. 复制 .env.example 为 .env 并填入 UUID、PASSWORD（纯 VPS 直连可设 PREFERRED_IPS=direct）
docker compose up -d --build
# 或使用 Caddy 全自动申请 TLS 证书（先修改 Caddyfile 中的域名）：
docker compose -f docker-compose.caddy.yml up -d --build
```

> Docker/Node 版由本机 `server.mjs` 直接出站，无 Cloudflare CDN 同网段自连限制，且完整支持 WireGuard **UDP-over-WSS TCP 443** 隧道。

### 3. Render / Railway / Fly.io / Vercel

- **Render / Railway / Fly.io**：仓库已内置 `render.yaml`、`railway.json`、`fly.toml`、`Dockerfile`，设置 `UUID` 与 `PASSWORD` 即可启动容器服务。
- **Vercel**：内置 `vercel.json` 与 `api/index.js`，设置 `UUID`、`PASSWORD`（以及隧道 `DOMAIN`）即可作为云端管理面板、`/sub/<UUID>` 订阅分发与真连接测速中心。*(注：Vercel Serverless 不承载入站长期 WebSocket 隧道，数据转发请指向 Cloudflare Workers/Pages 或 Docker 实例域名。)*

### 4. 本地开发与验证命令

```bash
# 在项目根目录新建 .dev.vars 并配置 UUID="..." 与 PASSWORD="..."
npm run dev            # 本地预览 (http://127.0.0.1:3000)
npm start              # 直接启动 Node.js 服务 (server.mjs)
npm test               # 运行全部单元测试
npm run lint           # ESLint 代码规范检查
npm run package:pages  # 生成 Pages 构建产物及 beijihu-pages.zip
```

---

## 详细教程与文档

- **[完整部署、PROXYIP 获取、VLESS 换区落地、安卓 WireGuard 导入与 WireGuard vs. VLESS 对比指南](docs/DEPLOY.md)**
