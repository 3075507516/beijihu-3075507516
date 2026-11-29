# 北极狐 (Beijihu) · 多协议抗探测代理与节点控制面板

简单易用的多协议代理面板与节点订阅系统，原生支持 **VLESS + WebSocket + TLS 1.3 (含 ECH)**、**Shadowsocks (AEAD + v2ray-plugin)**、**Cloudflare WARP 注册**，以及在 **独立 VPS / Docker 上一键注册自建 WireGuard 节点（含 WSS 443 UDP Relay 穿透）**。

---

## 一、快速看懂：哪些平台支持产生有效 TCP 节点与 WireGuard？

| 部署平台 | 产生有效 TCP 真连接节点 | WireGuard / 国家落地说明 | 推荐启动方式 |
|---|---|---|---|
| **Cloudflare Workers / Pages** | ✅ **完全支持**（推荐） | WARP 切区走 VLESS WSS；原生 WG 选国家为实验性（CF 禁普通 UDP） | `npm run deploy` / 上传 `beijihu-pages.zip` |
| **独立 VPS / Docker (+ Caddy/Nginx)** | ✅ **完全支持**（无需找 PROXYIP） | ✅ **支持一键注册 VPS WireGuard 节点 + 原生 UDP Relay 真实落地** | `docker compose -f docker-compose.caddy.yml up -d --build` |
| **cloady.io / ClawCloud / Zeabur / Koyeb / 1Panel** | ✅ **完全支持**（自动直连 `direct`） | 支持 TCP/WSS 节点；容器已放开 `/data` 权限，支持直接粘贴镜像名启动 | 粘贴镜像名 `ghcr.io/<用户名>/<仓库名>:latest` |
| **Render / Railway / Fly.io** | ✅ **完全支持**（自动直连 `direct`） | 内置 `render.yaml` / `railway.json` / `fly.toml`，一键导入即运行 | Git 导入自动识别 |
| **独角鲸平台等小型服务器** | ✅ **完全支持**（自动匹配端口/TLS） | 直接运行 Node 20/22，自动绑定 `PORT` 与 `0.0.0.0` | `npm install --omit=dev && npm start` |
| **Vercel Serverless** | ❌ **不支持入站 TCP/WS 隧道** | 仅适合作为面板 UI、`/sub/<UUID>` 订阅网关与网络诊断中心 | Git 导入自动部署 |

> **关键真连接修复（已内置）：** 在非 Cloudflare 平台（如 `cloady.io`、Docker、VPS、Render、Railway、独角鲸）部署时，只要未绑定 CF 代理且未填 `PREFERRED_IPS`，节点与订阅会**自动切换为 `direct` 直连本机域名/IP**，不会再误用 Cloudflare Anycast IP 导致连接失败！

---

## 二、Docker 一键构建与粘贴镜像名称部署教程（解决 `cloady.io` 等平台拉取失败）

很多容器平台（如 **`cloady.io`、`ClawCloud`、`Zeabur`、`Koyeb`、`Sealos`、`1Panel`**）只需要输入一个 Docker 镜像名就能运行。过去拉取失败通常只有两个原因：**① 仓库没有自动构建并推送镜像到 GHCR；② GitHub Packages 默认是私有的，或容器以非 root 用户启动无 `/data` 写入权限。** 本仓库已全部修复！

### 第 1 步：运行 GitHub Docker 工作流生成你的镜像名

1. 将本仓库 **Fork** 或推送到你自己的 GitHub 账号下。
2. 打开你 GitHub 仓库顶部的 **Actions** 选项卡。
3. 在左侧工作流列表中点击 **「Build and Publish Docker Image」**。
4. 点击右侧的 **Run workflow** 按钮运行一次（以后每次往 `main`/`master` 推送代码或打 `v*` 标签也会自动触发，同时构建 `linux/amd64` + `linux/arm64` 双架构镜像）。

> 💡 提示：如果你想同时推送到 **Docker Hub**（`docker.io/用户名/仓库名`），只需在仓库 **Settings → Secrets and variables → Actions** 中新增 Secrets `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`（如仅使用免费的 GitHub Container Registry `ghcr.io`，**无需任何额外配置**）。

### 第 2 步：⚠️ 最关键一步——把镜像改为 Public（公开），否则 `cloady.io` 拉取必败！

1. 工作流跑完绿勾后，回到你的 GitHub 仓库主页右侧，点击 **Packages** 里的镜像包（或在个人主页 Packages 中查找）。
2. 进入右上角/右侧 **Package settings** → 滑到底部 **Danger Zone** → **Change visibility** → 改为 **Public**。
3. 你的可粘贴 Docker 镜像名称为（**注意全部小写**）：
   ```text
   ghcr.io/你的github用户名/你的仓库名:latest
   ```

### 第 3 步：直接粘贴镜像名部署到 `cloady.io` / ClawCloud / Zeabur / VPS

在 `cloady.io` / `ClawCloud` / `Zeabur` / `1Panel` 新建容器应用：

1. **Docker 镜像地址（Image）**：直接粘贴 `ghcr.io/你的github用户名/你的仓库名:latest`
2. **容器端口（Port）**：`8787`（协议选 HTTP / WebSocket）
3. **环境变量（Environment Variables）**：
   - `UUID`：填入 36 位标准 UUIDv4（如在登录页生成或执行 `node -e "console.log(crypto.randomUUID())"`）
   - `PASSWORD`：填入你的面板登录密码（**必填，切勿使用弱密码**）
   - `PREFERRED_IPS`：`direct`（直连本容器域名；如前方套了 Cloudflare 橙云则留空）
   - `TLS_MODE`：`auto`（平台自动分配 HTTPS 域名时自动生成 `:443` TLS 节点；纯 HTTP 端口自动切为免 TLS 节点）
   - `WS_PATH`：`/vless`（可选，搭配 `DISABLE_EARLY_DATA=true` 兼容性最好）
   - `DATA_DIR`：`/data`（Dockerfile 已设为 `0777` 权限，兼容任何非 root 容器运行账号）

---

## 三、常用部署方式速览

### 方式 1：Cloudflare Workers / Pages（全球免费边缘）

```bash
npm install --no-audit --no-fund
npx wrangler login
npx wrangler secret put UUID
npx wrangler secret put PASSWORD
npm run deploy
```

- **Cloudflare Pages**：构建命令 `npm run build`，输出目录 `public`（内置 `_worker.js` 与 `_routes.json`）；也可运行 `npm run package:pages` 生成 `beijihu-pages.zip` 手动上传。
- **中国大陆提示**：默认的 `*.workers.dev` / `*.pages.dev` 在大陆易受 DNS/SNI 阻断，请绑定个人域名并按需绑定 `KV` 或 `DB` (D1) 用于在线保存落地配置与 WARP 历史记录。

### 方式 2：独立 VPS / Docker Compose（推荐 · 全功能 + WireGuard 一键注册）

```bash
# 带 Caddy 自动申请 HTTPS 证书（先在 .env 填入 DOMAIN=你的域名、UUID、PASSWORD）
docker compose -f docker-compose.caddy.yml up -d --build
```

- 部署在支持原生 UDP 的 VPS / Docker 上时，打开面板 **「🛡️ WireGuard / WARP 隧道」** 底部的新增专区 **「🖥️ VPS / Docker 一键注册自建 WireGuard 节点」**：
  - 点击 **「⚡ 一键注册 VPS WireGuard 节点」** 自动生成客户端 X25519 密钥、PresharedKey、`.conf` / `.zip` / 二维码 / 四端 JSON（`sing-box`、`Karing`、`NekoBox`、`v2rayNG`，可选经由 `VLESS WSS 443` 封装通过本机 UDP Relay 穿墙），同时一键输出可直接复制到 VPS 执行的 `/etc/wireguard/wg0.conf` 与增量 `wg set` 命令！

### 方式 3：独角鲸平台等小型服务器（纯 Node.js 20/22）

1. 导入代码（运行环境选 Node.js 20 或 22）。
2. 设置环境变量：`UUID`、`PASSWORD`、`HOST=0.0.0.0`、`PREFERRED_IPS=direct`、`DEPLOY_PLATFORM=docker`、`DATA_DIR=./data`；无 HTTPS 证书时设 `TLS_MODE=auto` 或 `none`，有 HTTPS 域名设 `TLS_MODE=tls`。
3. 构建命令：`npm install --omit=dev`；启动命令：`npm start`（自动读取平台注入的 `PORT`）。

---

## 四、常用检查与维护命令

```bash
npm install         # 安装依赖
npm run dev         # 本地预览面板 (http://127.0.0.1:3000)
npm start           # 启动独立 Node.js 服务 (server.mjs)
npm test            # 运行全部单元测试
npm run lint        # 代码规范检查 (ESLint)
npm run build       # 构建 Cloudflare Workers / Pages 产物
```

- 完整平台教程、环境变量全表、PROXYIP 获取、12 国落地设置与 SSL/TLS 排查请查看：**[`docs/DEPLOY.md`](docs/DEPLOY.md)**。
