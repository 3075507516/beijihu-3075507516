# 北极狐：最新部署、PROXYIP 教程、多国落地切换与多平台使用指南

本文适用于当前最新版本，完整涵盖 **VLESS / Shadowsocks (AEAD + v2ray-plugin) + WebSocket + TLS 1.3 / ECH（默认 10 优选 IP + 一键随机优选）**、**10 个内置可选 `PROXYIP` 与自获取教程**、**12 国独立落地 IP 更换指南**、**安卓 `sing-box` / `Karing` / `NekoBox` / `v2rayNG` 独立 JSON 导出**，以及 **Cloudflare Workers / Pages、Docker / Caddy、Vercel、Render、Railway、Fly.io** 多平台部署方案。

---

## 一、先看核心结论：哪些必须配置？是否要绑定 KV 和 UUID？

### 1. 必须要配置的项目（缺一不可，未配会返回 HTTP 503）

| 配置项 | 类型 | 是否必须 | 说明 |
|---|---|---|---|
| **`UUID`** | 加密变量 (Secret) | **必须配置** | 标准 36 位 UUIDv4（例如 `86c50e3a-5b87-49dd-bd20-03c7f2735e40`）。用于 VLESS 客户端握手鉴权、默认 Shadowsocks 派生密码与订阅路径 `/sub/<UUID>` 验证。**本仓库无内置兜底 UUID，未配置或格式错误会直接返回 503。** |
| **`PASSWORD`** | 加密变量 (Secret) | **必须配置** | 管理控制台登录密码。请设置高强度唯一密码（不要使用 `admin` 等弱密码）。**即使后续绑定了 KV、D1 或本地磁盘存储，在存储尚未写入密码前也必须配置 `PASSWORD`，否则无法首次登录。** |

> 快捷生成 UUID：`node -e "console.log(crypto.randomUUID())"`，或在部署后打开登录页点击「重新生成」并复制。

---

### 2. 单独说明：是否需要绑定 KV / 数据库？与 UUID 是什么关系？

- **`UUID` 是身份鉴权密钥（Secret 环境变量）**：**必须配置**，用于代理客户端与订阅路径验证。
- **`KV` / `D1 数据库 (DB)` 是持久化存储（推荐但非强制）**：
  - **不绑定 KV / D1 时**：代理转发、10 个优选 IP、环境变量预设（`EXIT_US` 等、`WARP_REGION`、`WARP_AVOID_REGIONS`、`ENABLE_ECH`、`RANDOM_PREFERRED`）、以及浏览器本地 WireGuard 历史缓存均可直接使用。
  - **需要绑定 `KV` 或 `D1 数据库`（Docker 挂载 `/data` 卷）的场景**：
    1. 在网页控制台 **「🌍 国家落地 IP 切换」** 在线保存/修改 12 国出口（供 VLESS / Shadowsocks 与 **WireGuard / 四款安卓客户端多国落地**共同调用）；
    2. 在网页控制台永久保存 **ECH 开关**、**一键随机优选**、自定义 `DOMAIN` / `WS_PATH` / `PREFERRED_IPS` / `PROXYIP` 与腾讯云/阿里云 CDN；
    3. 在网页控制台跨设备同步与永久保存 **WireGuard / 多客户端 JSON 历史记录** 与 **WARP 避开国家列表**；
    4. 在线修改面板登录密码。

> 存储读取优先级：**D1 数据库 (`DB`) → KV / 磁盘 KV (`KV`) → 环境变量 (`PASSWORD` / `EXIT_*` / `PROXYIP`)**。

---

## 二、多平台部署与方式支持一览

本版本已把 `cloudflare:sockets` 从公共逻辑解耦，统一支持以下平台与部署方式：

| 平台 / 方式 | 产生有效 TCP 节点 | WireGuard / 落地 IP 支持 | 持久化方案 | 核心说明 |
|---|---|---|---|---|
| **Cloudflare Workers + Wrangler** | ✅ **完全支持**（推荐） | ⚠️ **实验性**（平台禁普通 UDP；切区 JSON 走 VLESS WSS） | KV / D1 | 免费全球 CDN 边缘节点，适合配合自定义域名 + 10 个优选 IP 使用 |
| **Cloudflare Pages (`_worker.js`)** | ✅ **完全支持**（推荐） | ⚠️ **实验性**（同上） | KV / D1 | `npm run build` 输出 `public/_worker.js`，或 `npm run package:pages` 生成直传压缩包 |
| **独立 VPS / Docker (+ Caddy / Nginx)** | ✅ **完全支持**（自动直连） | ✅ **完全支持 + 一键注册 VPS WireGuard 节点 + 原生 UDP Relay** | `/data/kv.json` 卷 | 原生 Node 20/22 (`server.mjs`)，无 CF 同网段限制、无需 `PROXYIP` |
| **cloady.io / ClawCloud / Zeabur / Koyeb** | ✅ **完全支持**（自动直连 `direct`） | 支持 WSS；若宿主开放 UDP 则可一键注册 VPS WG | `/data/kv.json` (`0777`) | 跑完 GitHub Actions 工作流设为 Public 后直接粘贴镜像名 `ghcr.io/<owner>/<repo>:latest` 启动 |
| **独角鲸平台等小型服务器 / 容器** | ✅ **完全支持**（自动直连 `direct`） | 支持 WSS（UDP 视供应商网络政策） | `./data/kv.json` | 零 Docker 编排跑 `npm start`，自动适配平台分配 `PORT` 与 `TLS_MODE` |
| **Render / Railway / Fly.io** | ✅ **完全支持**（自动直连 `direct`） | 支持 WSS（UDP 视供应商网络政策） | 本地文件 / 挂载盘 | 仓库已内置 `render.yaml`、`railway.json`、`fly.toml`，一键导入即可运行 |
| **Vercel (`vercel.json` + `api/index.js`)** | ❌ Serverless 不支持入站长连接 WS/TCP | ❌ **不适配**（无长连接 WS 与 UDP） | 环境变量 | 仅作为控制台、`/sub/<UUID>` 订阅网关与出站测速端；数据转发需配 Workers 或 VPS |

---

## 三、各平台详细部署教程

### 方式 1：Cloudflare Workers（推荐）

```bash
npm install --no-audit --no-fund
npx wrangler login
npx wrangler secret put UUID       # 粘贴 36 位 UUIDv4
npx wrangler secret put PASSWORD   # 粘贴高强度登录密码
npm run deploy
```

本地测试可先创建 `.dev.vars`：

```dotenv
UUID="粘贴你生成的标准UUIDv4"
PASSWORD="替换为你的高强度密码"
```

然后执行 `npm run dev`（默认监听 `0.0.0.0:3000`）。

### 方式 2：Cloudflare Pages

- **Git 集成自动构建**：
  - Build command：`npm run build`
  - Build output directory：`public`
  - 构建会自动生成 `public/_worker.js`、`public/_routes.json`（`{"version":1,"include":["/*"],"exclude":[]}`），确保 Pages 边缘把全部路径与 WebSocket `Upgrade` 交给 `_worker.js` 处理，并通过 `ctx.waitUntil` 保持多跳代理与故障转移异步协程不被边缘隔离过早回收。
  - 在 Pages **Settings → Environment variables / Secrets** 中添加 `UUID` 与 `PASSWORD`（建议同时在 **Bindings** 中绑定 `KV` 或 `D1`，面板顶部状态灯会亮绿灯显示延迟）。
- **Direct Upload 手动上传**：
  - 本地运行 `npm run package:pages` 生成 `beijihu-pages.zip`（含 `_worker.js`、`_routes.json` 与 `index.html`），上传到 Cloudflare Pages 即可。
- **Cloudflare Pages 真连接必读排查（避免 `-1ms` / 测速超时）**：
  1. **绑定自定义域名（最关键）**：默认 `*.pages.dev` 域名在中国大陆普遍被 TLS SNI 阻断，即使配了优选 IP 也会在握手阶段被重置。请在 Pages **Custom domains** 绑定你自己的 Cloudflare 域名，并在面板「🇨🇳 大陆可用与真连接」填入 `DOMAIN` 后保存；同时在域名 Cloudflare 控制台将 **SSL/TLS 设为 `Full` 或 `Full (Strict)`**。
  2. **套 CF 站点真连接自动绕行**：新版核心已内置 **6 组多区域 `PROXYIP` 容灾池 + 单实例健康记忆缓存 + CF IPv4/IPv6 与快速 DoH 识别**，遇到 `cp.cloudflare.com`、`chatgpt.com` 等套 CF 目标会自动优先走健康的 `PROXYIP` 穿透；若默认公共池拥堵，可在面板实测并填入自选 `PROXYIP`。
  3. **禁用 Early Data 兼容严格网关**：若个别客户端（或公司/校园网关）拦截超大 `Sec-WebSocket-Protocol` 头，在面板勾选 **「关闭 Early Data (?ed=2560)」** 并重新导入订阅。

### 方式 3：Docker / `cloady.io` / ClawCloud / Zeabur（支持 GitHub 工作流 + 一键粘贴镜像名 / Compose）

#### A. 运行 GitHub Actions 工作流发布镜像（解决 `cloady.io` 拉取与命名卷报错）

本仓库已内置多架构 Docker 构建工作流（`.github/workflows/docker-publish.yml`），自动构建 `linux/amd64` + `linux/arm64` 镜像（关闭 `provenance`/`sbom` 清单提升兼容性）并修复了以下常见报错：
- **已修复 `docker-compose.yml：services.beijihu.volumes.0：卷必须挂载已声明的命名卷，格式为 volume:/path` 与名称冲突**：`docker-compose.yml` 与纯镜像模板 `docker-compose.image.yml` 均已改用已声明的命名卷 `beijihu_data:/data`（`driver: local`），并移除硬编码 `container_name` 与 `image:` 中的变量占位符，彻底兼容 `cloady.io` 等 Compose 校验器；
- **已修复工作流分支标签缺失与 Token 报错**：`.github/workflows/docker-publish.yml` 在任意分支点击 `Run workflow` 均会自动生成 `:latest` 标签，支持可选单架构加速编译，并在未填 `DOCKERHUB_TOKEN` 时自动跳过 Docker Hub 登录避免报错；
- **已修复非 root 容器写入 `/data` 与 PaaS `HOST` 冲突**：`Dockerfile` 精简运行时层并对 `/data` 和 `/app/data` 授权 `0777`；`server.mjs` 自动识别容器注入的无效 `HOST`（回落 `0.0.0.0`）、处理 `x-forwarded-proto: wss`、若挂载卷只读则平滑降级到可写目录，并支持 `SIGTERM` 优雅退出。

**具体操作步骤：**
1. Fork 或推送本仓库到你的 GitHub；进入仓库顶部 **Actions** → 左侧点击 **「Build and Publish Docker Image」** → 右上角点击 **Run workflow**（`main`/`master` 推送也会自动触发）。如因同步方式缺失工作流文件，可直接在面板「📘 使用指南」展开 **「Docker 工作流与纯镜像 Compose 一键生成器」** 复制模板到 `.github/workflows/docker-publish.yml`；如遇 `permission_denied: write_package`，请在仓库 **Settings → Actions → General → Workflow permissions** 勾选 **Read and write permissions**。
2. **拉取 Docker 部署是否需要公开（Public）？**
   - **强烈建议设为 `Public`（公开）**：GitHub Packages 新包默认私有。`cloady.io` 等平台默认免登录拉取镜像，私有包会报权限错误/拉取失败。由于镜像内**不含 `UUID`、`PASSWORD` 等任何敏感信息**（均由运行时环境变量传入），设为 Public 完全安全：在仓库右侧点击 **Packages** → 点进镜像 → **Package settings** → **Change visibility** → 改为 **Public**。
   - **若坚持保留 `Private`（私有）**：必须在 `cloady.io` 的私有镜像凭证设置中添加 `ghcr.io`、你的 GitHub 小写用户名，以及具备 `read:packages` 权限的 PAT Token。
3. **粘贴镜像名或 Compose YAML 部署到 `cloady.io` / ClawCloud / Zeabur / Koyeb / 1Panel**：
   - **粘贴镜像名**：直接从工作流 **Summary** 复制镜像地址 `ghcr.io/你的github用户名/你的仓库名:latest`（**全部小写**）；
   - **粘贴 Compose YAML**：使用工作流 **Summary** 自动生成的纯镜像 YAML 或仓库内的 `docker-compose.image.yml`；若用平台直接连接 Git 仓库构建，使用根目录 `docker-compose.yml` 即可；
   - 容器端口填 `8787`（健康检查路径 `/healthz`）；
   - 必填环境变量：`UUID`、`PASSWORD`；
   - 推荐环境变量：`PREFERRED_IPS=direct`、`DEPLOY_PLATFORM=docker`、`TLS_MODE=auto`、`DATA_DIR=/data`；
   - *如同时想发布到 Docker Hub*：在仓库 Settings → Secrets **同时**添加 `DOCKERHUB_USERNAME` 与 `DOCKERHUB_TOKEN` 即可。

#### B. Docker Compose 本地/独立 VPS 部署（含 Caddy 自动 HTTPS）

Docker 版运行 `server.mjs`，直接由你的 VPS 网卡发起 TCP/UDP 出站，**不存在 Cloudflare 同网段自连限制**。

1. 准备 `.env` 文件（可参考 `.env.example`）：
   ```dotenv
   UUID=86c50e3a-5b87-49dd-bd20-03c7f2735e40
   PASSWORD=请替换为高强度密码
   DOMAIN=vpn.yourdomain.com
   PREFERRED_IPS=direct
   TLS_MODE=tls
   ```
2. **基础容器启动（反代已在前置 Nginx/宝塔/1Panel 时）**：
   ```bash
   docker compose up -d --build
   # 监听 8787 端口，KV 持久化自动保存在 docker volume `beijihu_data:/data`
   ```
3. **自带 Caddy 全自动 HTTPS 证书启动（全新裸机推荐，直接读取 `.env` 中的 `DOMAIN`）**：
   ```bash
   docker compose -f docker-compose.caddy.yml up -d --build
   ```

### 方式 4：Vercel 部署（管理面板 + 订阅中心 + 出站测速）

仓库已提供 `vercel.json` 与 `api/index.js`：
1. 在 Vercel 导入本仓库（或安装 CLI 运行 `vercel --prod`）。
2. 在 Vercel **Project Settings → Environment Variables** 中添加必填变量 `UUID` 与 `PASSWORD`。
3. 如需让 Vercel 生成的订阅直接指向你的实际代理隧道域名（例如你在 Cloudflare Workers 或 Docker 部署的隧道），可在环境变量或面板设置 `DOMAIN=你的隧道域名.example.com`。
4. **架构说明**：Vercel Serverless Functions 运行在按请求触发的短生命周期模型上，不支持客户端保持长连接 `101 Switching Protocols` WebSocket 代理隧道。因此 Vercel 非常适合作为**免折腾的在线面板、多协议订阅分发网关与真连接探测端**；实际的 WebSocket 数据转发请使用同一份代码的 **Cloudflare Workers / Pages 或 Docker** 实例。

### 方式 5：Render / Railway / Fly.io 一键容器部署

- **Render**：连接 Git 仓库后自动识别 `render.yaml`，在 Render 面板填入 `UUID` 与 `PASSWORD` 即可启动（自带持久化磁盘挂载在 `/data`）。
- **Railway**：自动识别 `railway.json` 与 `Dockerfile`，设置环境变量 `UUID`、`PASSWORD`、`DATA_DIR=/data` 与 `PREFERRED_IPS=direct`（或绑定 CF CDN）。
- **Fly.io**：
  ```bash
  fly launch --copy-config
  fly volumes create beijihu_data --size 1
  fly secrets set UUID="你的UUID" PASSWORD="你的密码" PREFERRED_IPS="direct"
  fly deploy
  ```

### 方式 6：独立 VPS 部署详细指南（裸机 Node.js + Nginx / Caddy + PM2 / systemd）

如果你有一台独立 Linux VPS（Ubuntu / Debian / AlmaLinux 等），直接部署本项目不仅**没有 Cloudflare CDN 同网段限制（无需到处找 PROXYIP）**，还能**真实启用 WireGuard 原生 UDP Relay 与指定国家落地 IP**。

#### 方案 A：独立 VPS 直接运行 Node.js（PM2 / systemd 守护 + Nginx 反向代理）

1. **安装 Node.js 20/22 与拉取代码**
   ```bash
   curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
   sudo apt-get install -y nodejs git nginx
   git clone https://github.com/757926525/beijihu.git /opt/beijihu
   cd /opt/beijihu
   npm install --omit=dev --no-audit --no-fund
   ```
2. **创建环境变量与本地持久化目录**
   ```bash
   mkdir -p /opt/beijihu/data
   UUID_GEN=$(node -e "console.log(crypto.randomUUID())")
   cat > /opt/beijihu/.env <<EOF
   UUID=${UUID_GEN}
   PASSWORD=请替换为高强度管理密码
   DOMAIN=vps.yourdomain.com
   PREFERRED_IPS=direct
   TLS_MODE=tls
   TIMEZONE=Asia/Shanghai
   DEPLOY_PLATFORM=docker
   DATA_DIR=/opt/beijihu/data
   HOST=127.0.0.1
   PORT=8787
   WS_PATH=/vless
   DISABLE_EARLY_DATA=true
   EOF
   ```
   > 重要提示：如果要通过 **Nginx/Caddy 提供 HTTPS 443**，请把 `.env` 里的 `HOST` 设为 `127.0.0.1`、`TLS_MODE=tls` 并把域名 `A` 记录解析到你的 VPS IP；若**不使用域名/证书**，把 `HOST=0.0.0.0`、`TLS_MODE=none`、`DOMAIN=` 留空，直接用 `http://VPS_IP:8787` 访问。
3. **使用 `systemd` 后台常驻启动（自带开机自启）**
   ```bash
   sudo tee /etc/systemd/system/beijihu.service >/dev/null <<'EOF'
   [Unit]
   Description=Beijihu Proxy & Panel
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   WorkingDirectory=/opt/beijihu
   EnvironmentFile=/opt/beijihu/.env
   ExecStart=/usr/bin/node /opt/beijihu/server.mjs
   Restart=always
   RestartSec=3

   [Install]
   WantedBy=multi-user.target
   EOF

   sudo systemctl daemon-reload
   sudo systemctl enable --now beijihu
   sudo systemctl status beijihu
   ```
4. **配置 Nginx 反向代理 HTTPS + WebSocket（关键：必须转发 `Upgrade` 与 `X-Forwarded-Proto`）**
   ```nginx
   server {
       listen 443 ssl http2;
       server_name vps.yourdomain.com;

       ssl_certificate     /etc/letsencrypt/live/vps.yourdomain.com/fullchain.pem;
       ssl_certificate_key /etc/letsencrypt/live/vps.yourdomain.com/privkey.pem;
       ssl_protocols       TLSv1.2 TLSv1.3;

       location / {
           proxy_pass http://127.0.0.1:8787;
           proxy_http_version 1.1;
           proxy_set_header Upgrade $http_upgrade;
           proxy_set_header Connection "upgrade";
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
           proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
           proxy_set_header X-Forwarded-Proto https;
           proxy_read_timeout 300s;
       }
   }
   ```
   重载 Nginx：`sudo nginx -t && sudo systemctl reload nginx`（或改用上面的 `docker-compose.caddy.yml` 全自动申请证书）。

---

### 方式 7：独角鲸平台等小型服务器 / 容器平台部署详细操作流程

**「独角鲸平台」**及同类轻量级应用托管/共享端口/NAT 小鸡平台，通常有以下特点：**自动分配一个公网 HTTP/HTTPS 访问地址或随机映射端口（注入 `PORT` 环境变量）、容器内存较小（256MB–1GB）、没有独立 root/systemd 权限、无法直接独占宿主机的 `443` 端口**。按照下面 **5 个明确步骤** 即可 100% 跑通：

1. **第 1 步：创建 Node.js 应用并上传代码**
   - 在独角鲸平台控制台新建应用，运行环境选择 **Node.js 20 或 Node.js 22**（推荐使用官方 LTS 22）。
   - 通过 Git 导入仓库，或上传仓库压缩包（确保根目录包含 `package.json`、`server.mjs` 和 `src/`）。
2. **第 2 步：在平台「环境变量」面板填入以下配置（逐行复制）**
   - **`UUID`**：必填，用面板登录页或 `node -e "console.log(crypto.randomUUID())"` 生成的标准 36 位 UUIDv4。
   - **`PASSWORD`**：必填，设置你的面板登录密码。
   - **`HOST`**：填 `0.0.0.0`（必须监听全网卡，平台网关才能把外部请求转发进来）。
   - **`PORT`**：**通常留空由平台自动注入**（`server.mjs` 已优先读取 `process.env.PORT`）；如果独角鲸要求手动写死容器内部端口（如 `3000` 或 `8080`），则按平台提示填写相同端口号。
   - **`DEPLOY_PLATFORM`**：填 `docker`（告诉内核这是 Node 直连服务器而非 Cloudflare Workers，关闭 CF 专属绕路）。
   - **`PREFERRED_IPS`**：填 `direct`（直连平台分配给你的域名或 IP:端口，不要使用 Cloudflare Anycast 优选 IP）。
   - **`TLS_MODE`（关键，按你的访问方式二选一）**：
     - 如果独角鲸平台为你**自动提供了 `https://xxx` 域名或你绑定了自己的 HTTPS 域名**：填 `TLS_MODE=tls`，并把 `DOMAIN` 设为该域名（端口自动生成 `:443` TLS 节点）。
     - 如果独角鲸平台**只分配了无证书的 `http://IP:映射端口`（NAT 端口）**：填 `TLS_MODE=auto` 或 `TLS_MODE=none`，且 `DOMAIN` 留空！程序会自动识别 HTTP 端口并生成 `security=none` 的可用 WS 节点（避免客户端误连 `:443` 卡死）。
   - **`WS_PATH` & `DISABLE_EARLY_DATA`**：建议设 `WS_PATH=/vless` 与 `DISABLE_EARLY_DATA=true`（防止部分小平台网关拦截带 `?ed=2560` 的超大握手头）。
   - **`DATA_DIR`**：填 `./data`（相对路径即可在无 root 权限下把设置和 WARP 历史保存进磁盘）。
   - **`TIMEZONE`**：可填 `Asia/Shanghai` 或留空（自动匹配地区时区）。
3. **第 3 步：设置构建与启动命令**
   - **安装命令（Build）**：`npm install --omit=dev --no-audit --no-fund`
   - **启动命令（Start）**：`npm start`（等价于 `node server.mjs`）。
4. **第 4 步：放行网关与核对平台端口**
   - 在独角鲸平台检查是否有「WebSocket 开关」或「端口协议类型」选项，确保选为 **HTTP/WebSocket**（若开启了 HTTPS 网关但回源走 HTTP，确认服务端和前端不要开启强制 HTTPS 跳转，保持 `TLS_MODE=tls` 即可）。
5. **第 5 步：登录后 30 秒验证真连接**
   - 打开平台分配的网址，用 `PASSWORD` 登录面板；
   - 点击 **「🇨🇳 大陆优选与 PROXYIP」→「🩺 一键执行真连接诊断」**：
     - 确认 **阶段 1 (gstatic 204)** 显示绿字 ✅、**阶段 4 (SSL/TLS 模式)** 无红色/黄色报错、**阶段 5 (路由检测)** 无冲突；
   - 切回 **「🌐 全部节点」** 点击任意节点的 **「本机测试」**，看到 `VLESS 真连接 204 正常` 即可导出导入客户端。

---

## 四、默认 10 个 VLESS 优选 IP 与 Shadowsocks 节点说明

### 1. VLESS 默认 10 个优选 IP 节点
- 从本版本开始，即使你完全不填 `PREFERRED_IPS`，面板与 `/sub/<UUID>` 也会自动用 **10 个内置 Cloudflare Anycast 优选 IPv4**（覆盖 `104.16.x`、`104.17.x`、`104.18.x`、`104.21.x`、`104.24.x`、`172.64.x`、`172.67.x`、`162.159.x`、`188.114.x`、`198.41.x`）轮询分配给 12 个热门国家节点。
- 你也可以在控制台 **「🇨🇳 大陆可用与真连接」** 点击：
  - **「✨ 填入 10 个默认优选 IP」**：把这 10 个默认地址填入输入框，方便微调或删减。
  - **「🔗 设为直连原域名 (direct)」**：如果你部署在 **Docker / VPS（未套 Cloudflare CDN）**，点击该按钮可把所有节点入口直接指向你的服务器域名。

### 2. Shadowsocks 节点（已替换原 SOCKS 节点）
- 原先的本地桥接 SOCKS 页面已全面升级为 **原生 Shadowsocks (`aes-128-gcm` + `v2ray-plugin` WebSocket + TLS 1.3)**。
- 服务器会在同一端口自动识别 **VLESS** 与 **Shadowsocks AEAD**，复用完全相同的多级故障转移、`PROXYIP` CDN 穿透、NAT64 与国家落地出口引擎。
- 默认 Shadowsocks 连接密码与 `UUID` 保持一致（并兼容旧环境变量 `TROJAN_PASSWORD`）；如需独立密码，可配置环境变量 `SS_PASSWORD`。
- 支持导出标准 SIP002 `ss://` 链接、订阅 `?type=ss` / `?type=all`、**Clash Meta (Mihomo)** YAML 与 **sing-box** 完整配置（含本地 `127.0.0.1:2080` HTTP 与 `127.0.0.1:1080` SOCKS5 入口）。

---

## 五、详细易懂教程：什么是 `PROXYIP`？如何获取并解决 CDN 穿透？

### 1. 为什么经常“节点有延迟、gstatic 通，但 ChatGPT / CF 网站无真连接”？
- Cloudflare Workers / Pages 出站直连其他套了 Cloudflare CDN 的网站（例如 `cp.cloudflare.com`、ChatGPT、Discord 部分接口等）时，会因回环防滥用策略被拦截并直接断开。
- `PROXYIP` 的作用就是当直连被 CF 拦下时，让 Worker 自动改道把加密流量经由一台“能正常访问 Cloudflare 的外部中转机（通常是开启 443/80 端口反代的独立服务器或社区公开节点）”转接出去，从而彻底打通真连接。

### 2. 面板开箱即用：10 个内置可选 `PROXYIP`
- 如果你没有提前配置 `PROXYIP` 环境变量，程序已默认启用社区双主线（`proxyip.cmliussss.net,proxyip.fxxk.dedyn.io`）。
- 在控制台 **「🇨🇳 大陆可用与真连接」** 页中，面板直接内置了 **10 个常见可用的 `PROXYIP`**（涵盖综合主线、美/新/日/港/韩专线以及阿里云/甲骨文/DO 专线）：
  1. 勾选你想使用的 1~3 个（建议选最稳定且不超时的一两个，逗号自动拼接实现故障转移）；
  2. 点击 **「⚡ 一键批量实测内置 10 个 PROXYIP」** 查看每个节点是否返回 **`HTTP 204 通过`** 及延迟毫秒数；
  3. 点击 **「✅ 应用选中到 PROXYIP」** → **「💾 保存大陆设置」** 即可立即生效。

### 3. 如何自己获取或自建专属 `PROXYIP`？（三种最易懂方法）

1. **方法 A：使用社区免费域名 / 搜索引擎（最快，零成本）**
   - 直接选用面板内置的 10 个 `proxyip.*.fxxk.dedyn.io` / `proxyip.cmliussss.net`，或使用 **FOFA / Quake / Hunter** 搜索公开开启 443 TLS 端口且归属常见海外机房（Oracle / AWS / DigitalOcean / Linode / Vultr / 阿里云国际等、非 Cloudflare ASN 13335）的服务器 IP（格式 `ip:443` 或仅写 `ip`）。
   - 拿到候选 IP 后，**务必粘贴到面板「🧪 验证该 PROXYIP」输入框点击测试**，只要提示 `PROXYIP 验证通过 (HTTP 204)` 就说明它能真正穿透 Cloudflare CDN，可以放心使用。
   - *小提示：输入域名或 IP 时可省略 `:443`，内核会在测试 HTTP (`:80`) 和访问 HTTPS (`:443`) 时自动匹配对应端口。*

2. **方法 B：用自己的海外小鸡 1 分钟自建独享 `PROXYIP`（最稳、不会被别人挤爆）**
   - 只要你有一台非 Cloudflare 的海外 VPS（甚至 1 核 512M 即可），用 Nginx `stream` 模块或 Caddy/Haproxy 把 443/80 端口 TCP 透传到目标（SNI 反代 / 泛反代）即可：
     ```nginx
     stream {
         resolver 1.1.1.1 valid=60s;
         server {
             listen 443;
             ssl_preread on;
             proxy_pass $ssl_preread_server_name:443;
         }
     }
     ```
   - 部署后在面板 `PROXYIP` 填入 `你的VPS_IP:443`（不加端口则同时适配 80/443），独享不掉线且抗风控最好。

3. **方法 C：零配置自动开启 `NAT64=true` 兜底**
   - 当公开 `PROXYIP` 偶尔全挂时，在面板或环境变量设置 `NAT64=true`（支持默认前缀 `2602:fc59:b0:64::`）。Worker 会把目标网站 IPv4 自动转换成 NAT64 IPv6 网关地址直接出站，往往也能绕过 CF 同网段拦截。

---

## 六、VLESS / Shadowsocks 节点如何更换国家落地 IP？

所有节点默认通过部署节点直接出站；当你需要让某个 VLESS 节点固定显示为 **美国 / 日本 / 新加坡 / 香港 / 英国 / 埃及** 等国家住宅或纯净 IP（解决 TikTok、GPT、流媒体或银行风控检测）时，按以下任意一种方式即可完成切换：

1. **方式 1：直接在代理客户端切换对应国家节点（最简单）**
   - 订阅链接 `/sub/<UUID>` 默认输出 **12 个国家/地区** 的节点，每个节点的 WebSocket `path` 都采用 `/region=US?ed=2560`、`/region=JP?ed=2560` 等路径片段（放在 `?ed=2560` 之前，同时兼容新版 `url.Parse` 与传统 `Split("?ed=")` 客户端）。
   - 在 v2rayN / Shadowrocket / Clash Meta / Nekobox 里**切换到对应国家名称的节点**，服务端就会自动读取该国绑定的落地出口；若需要临时只拉某个国家的订阅，还可以使用 `/sub/<UUID>?region=JP,SG`。

2. **方式 2：在控制台为各国绑定独立“落地 IP”（推荐永久方案）**
   - 登录网页面板 → 进入 **「🌍 国家落地 IP 切换」** 页签；
   - 找到目标国家卡片（如 `🇺🇸 美国`、`🇯🇵 日本`、`🇸🇬 新加坡`、`🇭🇰 香港`、`🇬🇧 英国`、`🇪🇬 埃及` 等），在输入框填入你购买或自建的干净落地代理：
     - 标准格式：`socks5://用户名:密码@落地IP:端口` 或 `http://用户名:密码@落地IP:端口`
     - 纯反代格式：`落地PROXYIP:端口` 或 `nat64:true`
     - 可填多个实现备选（逗号分隔）：`socks5://user:pass@1.2.3.4:1080, 5.6.7.8:443`
   - 点击 **「💾 保存落地配置」**（绑定 `KV` / `D1` 或使用 Docker `/data` 卷后可在面板顶部状态灯确认绿灯已连接；**无需重新生成或再次导入订阅链接，已有订阅里的对应国家节点会自动切换新落地 IP**）。
   - 如希望绝对锁死国家（防止某国落地故障时回退到 Cloudflare 默认 IP 导致暴露地区），请将环境变量 `STRICT_REGION=true` 与 `LANDING_FIRST=true` 打开。

3. **方式 3：通过环境变量永久指定（无 KV 时推荐）**
   - 在 Cloudflare / Docker / Render / Railway 环境变量里直接添加：
     - `EXIT_US`、`EXIT_JP`、`EXIT_SG`、`EXIT_HK`、`EXIT_GB`、`EXIT_EG`、`EXIT_DE`、`EXIT_KR`、`EXIT_TW`、`EXIT_NL`、`EXIT_CA`、`EXIT_AU`
     - 或使用统一的 `EXIT_PROXIES`（支持 JSON 或换行 `US=socks5://...`）。

4. **方式 4：手动临时修改单条节点链接里的路径参数**
   - 如果你当前只复制了一条 VLESS 链接到客户端，想快速换另一个已经配置好落地 IP 的国家，只需编辑该节点传输设置里的 **WebSocket 路径 (path)**，把 `/region=US?ed=2560` 改为 `/region=JP?ed=2560` 或 `/region=EG/strict=1?ed=2560` 并重连即可。

5. **核验落地 IP 是否切换成功**：
   - 在控制台 **「🌍 国家落地 IP 切换」** 点击各国卡片上的 **「检测出口 IP」**（或顶部「🔍 一键检测核心 6 国出口 IP」），面板会真实走该国出站链路测出当前出口 IP、国家、ASN 与是否为机房 IP。

---

## 六之二、TCP 真连接与 Cloudflare Pages VLESS 修复清单

1. **Cloudflare Pages `_routes.json` 与 RFC 6455 `Sec-WebSocket-Protocol` 修复**：
   - 构建脚本 `npm run build` / `npm run package:pages` 自动输出 `_routes.json` (`{"version":1,"include":["/*"],"exclude":[]}`)，保证所有 WebSocket 升级与订阅路由不被静态资源层截断。
   - 服务端在返回 `101 Switching Protocols` 时，检测到 `Sec-WebSocket-Protocol` 为客户端 base64url Early Data 首包时不再原样回显大头（仅对 `<=32` 字节的有效子协议如 `vless` 回显），彻底消除 Pages 与部分核心在 101 握手阶段的断流问题。
2. **Shadowsocks 分片随机盐值防误判 & 多密码遍历**：
   - 修复了 Shadowsocks AEAD 随机 16 字节盐值首字节恰好落在十六进制字符范围且分片 `< 57` 字节时误触发 Trojan 校验失败的问题，并遍历所有候选凭据避免误拒。
3. **Cloudflare IPv4 快速切线 + DoH 多 IP `PROXYIP` 展开**：
   - Cloudflare 环境下目标地址为 Cloudflare IPv4 且存在 `PROXYIP` / 上游代理时自动优先切线中继；域名形式 `PROXYIP` 通过 60s 缓存 DoH 展开最多 4 个 A 记录，多候选下启用 3s 拨号 / 2.2s 首包快速切换。
4. **`/region=CC?ed=2560` 双解析器兼容**：
   - 国家参数置于 `?ed=2560` 前的路径段，兼顾现代 `url.Parse` 与传统按 `?ed=` 拆分的客户端。
5. **全链路协议时间戳、全局时区、路由拦截与 SSL/TLS 匹配排查（综合真连接修复）**：
   - **协议时间戳校验**：本项目的 **VLESS** 与 **Shadowsocks (AEAD `aes-128-gcm`)** 协议本身**不校验客户端与服务端之间的时区或时间戳窗口**（不像旧版 VMess MD5 要求 ±30~120 秒），全球任意时区节点均可直接建立 TCP 真连接。但以下两处仍受系统时钟与时区影响：① **TLS 1.3 证书有效期与 Cloudflare WARP API 注册 (`tos`)**（要求设备本地时间误差 `< 60 秒`）；② **跨境业务/风控站检测出口 IP 与时区一致性**。可在控制台 **「🇨🇳 大陆优选」** 或 **「⚙️ 设置」** 切换 **全局时区 (`TIMEZONE`)** 或点击 **「🔄 按地区自动匹配时区」**，同时在「一键执行真连接诊断」的 **阶段 3** 实时检查端云时钟偏差。
   - **Worker 路由拦截冲突修复**：
     - 修复 `ADMIN_PATH` 使用模糊前缀匹配导致 `/admin-other` 等非管理路径被误拦截的问题，改为精准段边界匹配（`path === adminBase || path.startsWith(adminBase + '/')`）；
     - 修复 `WS_PATH` 末尾带 `/` 或存在同前缀路径时的 WebSocket 拦截冲突，严格按规范化前缀匹配 Upgrade 请求；
     - 诊断面板 **阶段 5** 自动检测 `ADMIN_PATH`、`WS_PATH` 与 `/sub`、`/api`、`/login` 之间的冲突。
   - **SSL/TLS 加密模式不匹配解决指南（解决 525 / 526 / 重定向循环 / 客户端 -1ms）**：
     | 部署场景 | Cloudflare SSL/TLS 模式 | 面板 `TLS_MODE` 设置 | 说明 |
     |---|---|---|---|
     | **CF Workers / Pages** | Full / Full (Strict) | `auto` 或 `tls` | 由 Cloudflare 边缘直接终结 TLS 1.3，客户端走 `443` TLS |
     | **CF 反代 VPS (Caddy/Nginx HTTPS)** | **务必设为 Full 或 Full (Strict)** | `auto` 或 `tls` | 切勿选 `Flexible`（Flexible 会让 CF 用 HTTP 回源，若源站跳转 HTTPS 将导致无限重定向循环） |
     | **CF 反代 VPS (源站仅跑 HTTP 80/8787)** | `Flexible`（仅临时测试用） | `flexible` 或 `tls` | 客户端连 CF 仍走 `443` TLS；生产环境仍建议源站上证书后切 `Full (Strict)` |
     | **独立 VPS / 独角鲸平台直连 HTTP 端口（无域名证书）** | 不经过 CF | `auto` 或 `none` | `auto` 在无 `DOMAIN` 且 HTTP 访问时自动输出 `security=none` + 实际 HTTP 端口，不误连 `443` |
   - **Node.js TCP 真连接内核优化（VPS / Docker / 独角鲸）**：
     - `nodeConnect` 默认启用 `TCP_NODELAY`、TCP KeepAlive 15s 与 Happy Eyeballs (`autoSelectFamily: true`, 300ms 快速切换)，解决只有 IPv4 的小鸡因 DNS 先解析出 IPv6 而假死超时的问题；
     - `createResilientTcpBridge` 针对跨境地区 SOCKS5/HTTP 落地代理将拨号超时放宽至 4s、首包超时放宽至 3.5–4.5s，避免高延迟住宅代理握手尚未完成就被误杀。

---

## 六之三、WireGuard 使用指南（含 CF 实验性限制说明与 VPS 真实落地操作）

原生 WireGuard 使用 UDP `2408` / `51820` 端口，特征明显且在受限网络或运营商高峰期极易被直接封锁或限速。面板在 **「🛡️ WireGuard / WARP 隧道」** 同时提供 **标准 `.conf` 文件下载**、**`.zip` 压缩包下载** 与 **四款安卓客户端（`sing-box` / `Karing` / `NekoBox` / `v2rayNG`）独立 JSON**，方便桌面和安卓手机用户零门槛导入。

### ⚠️ 重要平台差异声明（必读）

1. **部署在 Cloudflare (Workers / Pages) 与不适配平台（如 Vercel）时：**
   - **在这些平台上，WireGuard 节点指定国家落地 IP 仅为实验性选项，不一定有效！**
   - 原因：Cloudflare Workers/Pages 运行时禁止向外部发起非 DNS (53 端口) 的出站 UDP 数据报，而 Vercel Serverless 不支持长连接 WebSocket 与 UDP 中继。因此导出的原生 WireGuard `.conf` 无法经由你的服务器改变出口，仍使用 Cloudflare WARP 就近出口 IP；在面板中选中特定国家并导出安卓 JSON 时，客户端实际切换为走 **`VLESS + WS + TLS 1.3`** 通道连接该国落地出口，而非原生 WireGuard 封装链路。
2. **部署在独立 VPS / Docker (`server.mjs`) 上实现 WireGuard 指定落地 IP 真实有效（具体操作步骤）：**
   - 独立 Node.js VPS 运行环境 (`server.mjs`) 内置完整原生 UDP Relay (`nodeUdpConnect`)，且 DNS 查找优先选用 IPv4（避免无 IPv6 的小鸡报 `ENETUNREACH`），因此在 **VPS 部署下 WireGuard 节点指定落地 IP 真实有效**！按以下 5 步操作即可：
     1. **部署到独立 VPS**：使用上方「方式 3 (Docker+Caddy)」或「方式 6 (裸机 Node.js + Nginx)」在你的海外 VPS 启动服务（不要使用无 UDP 权限的 CF Workers/Vercel）。
     2. **放行防火墙与反代 WebSocket**：确保 VPS 安全组已放行入口端口（如 `443/tcp`），Nginx/Caddy 正确转发 WebSocket `Upgrade`。
     3. **绑定目标国家支持 UDP 的出口代理**：登录面板进入 **「🌍 国家落地 IP 切换」**，为你需要的国家（如日本 `JP`、美国 `US`）填入 **支持 UDP 转发的 SOCKS5 节点**（`socks5://用户名:密码@落地IP:端口`）或直接利用当前 VPS 所在国原生出站（不填则默认由 VPS 本机网卡出站）。
     4. **生成与切区**：进入 **「🛡️ WireGuard / WARP 隧道」**，勾选 **「全部流量走 HTTPS/TLS 1.3 + WebSocket (TCP 443) 隧道」**，在 **「🌍 WARP 节点落地国家/地区选择」** 选中目标国家（可勾选「严格锁区」），点击 **「⚡ 注册 / 生成 WARP 节点」**。
     5. **导入客户端并验证**：下载对应软件的独立 JSON（**sing-box / Karing / NekoBox / v2rayNG**）导入手机或电脑；当选「🌐 WARP 默认智能调度」时，WireGuard UDP 数据报会通过 `北极狐-WSS-TLS13-443` 进入 VPS `nodeUdpConnect` 隧道隐藏源站并完成握手；当选具体国家时，可直接在切换控制中选中目标国出口或链式 `落地-<国家>-出口` 完成国家落地核验。
3. **VPS / Docker 一键注册自建 WireGuard 节点（面板底部新增专区）：**
   - 当部署在 Docker、独立 VPS 或支持原生 UDP 的容器平台时，「🛡️ WireGuard / WARP 隧道」底部自动开放 **「🖥️ VPS / Docker 一键注册自建 WireGuard 节点」**。
   - 点击 **「⚡ 一键注册 VPS WireGuard 节点」** 自动生成客户端 X25519 密钥对、32 字节 `PresharedKey` 与独立内网地址（`10.66.66.x/32`），输出 `.conf` / `.zip` / 二维码 / 四端 JSON（支持封装走 `VLESS WSS 443` + `UDP Relay` 隐藏 51820 UDP 端口），同时自动生成可直接复制到 VPS 宿主机执行的完整 `/etc/wireguard/wg0.conf` 与增量 `wg set` 命令。

### 1. WireGuard / WARP 两种客户端导入方式（安卓手机图文步骤）

1. **方式 A：官方 WireGuard 客户端导入（`.conf` / `.zip` / 扫码）**
   - 在控制台点击 **「⚡ 注册 / 生成 WARP 节点」** 后，可点击 **「⬇️ 下载 .conf 文件」** 或 **「📦 下载 .zip 压缩包」**。
   - **安卓界面规范适配**：官方 WireGuard for Android 强制要求隧道配置文件名后缀前的名称不超过 15 个 ASCII 字符且不能包含中文/空格，因此导出的 `.conf` 与 `.zip` 内文件均已规范命名为 `bjh-warp.conf`（或带国家后缀 `bjh-warp-jp.conf`）。
   - 打开安卓版官方 **WireGuard App** → 点击右下角 **`+`** → 选择 **「从文件或压缩包导入」** → 选中下载的 `.conf` 或 `.zip` 即可一键启用。
   - *注意事项*：官方客户端直连 UDP 2408，不包含 WARP `reserved` 三字节识别码，也不走 WSS 443 隧道，适合海外直连或无 UDP 干扰的网络环境。

2. **方式 B：安卓手机 `sing-box for Android (SFA)` 文件导入（推荐 · 抗封锁 + 多国落地）**
   - 如需在大陆使用或切换多国落地，可先在 **「🌍 WARP 节点落地国家/地区选择」** 挑选目标国家（可复用 **「🌍 国家落地 IP 切换」** 绑定的出口，免重新注册），也可把 **Endpoint** 切换为优选 Cloudflare Anycast IP（如 `162.159.192.1:2408` 免 DNS 解析），并保持勾选 **「全部 WireGuard 流量走 HTTPS/TLS 1.3 + WebSocket (TCP 443) 隧道」**。
   - 点击 **「⬇️ 下载 sing-box 配置 (.json)」** 保存 `beijihu-warp-singbox[-xx].json` 到手机。
   - 打开安卓端 **sing-box (SFA 1.12 / 1.13 / 1.14+)** → 切到 **Profiles** → 点击 **New → Type: Local → Import File** 选择刚下载的 `.json` 文件，回到 Dashboard 启动 VPN 即可。
   - **新版 `sing-box` 1.12–1.14+ 架构修复细节**：
     - 全面迁移到新版 Typed DNS（`type: "https"` + `type: "local"`），彻底移除已在 1.12 弃用、1.14 删除的旧版 `address` 字段、`outbound: ["any"]` DNS 规则、以及会引发 `detour to an empty direct outbound makes no sense` 报错的 `direct` detour；
     - 补全 `route.default_domain_resolver: "direct-dns"` 与 WireGuard/VLESS 的 `domain_resolver: "direct-dns"`，防止多 DNS 服务器与域名解析启动死锁；
     - 客户端 `config.json` 同步移除在 `1.13.0` 删除的 `dns-out`，统一使用 `sniff` + `hijack-dns`；
     - 保留无冲突 Android TUN（省略 `interface_name`、`address` + `stack: "mixed"`、`auto_route: true`）及 WARP `reserved` 字节。
   - **平台传输差异**：
     - 在 **Docker / Node VPS (`server.mjs`)** 部署时内置完整 `nodeUdpConnect`，WireGuard UDP 流量会直接通过 TCP 443 `VLESS + WS + TLS 1.3` `detour` 封装穿透并隐藏源站 IP；
     - 在 **Cloudflare Workers / Pages** 部署时，因边缘运行时禁止出站非 DNS UDP 套接字，导出的 `sing-box` 会自动省略会触发断连的 `wgEndpoint.detour`，改为顶层 **「切换控制」选择组**（在「原生 WARP」与「TCP 443 VLESS WSS 多国落地」之间切换，选中特定国家时默认走 TCP 443 WSS 隧道）。

### 2. WireGuard vs. VLESS 性能与抗封锁详细对比

| 对比维度 | WireGuard (原生 UDP / WARP) | VLESS + WebSocket + TLS 1.3 (含 Shadowsocks) |
|---|---|---|
| **协议加密与开销** | 内核态 UDP + ChaCha20-Poly1305，头部轻量，几乎零协议冗余 | TCP 443 + TLS 1.3 + WebSocket 帧封装，与普通浏览器访问完全同构 |
| **峰值吞吐与 CPU 占用** | **极高**：千兆带宽跑满轻松，低功耗设备/路由器 CPU 占用最小 | **高**：百兆至数百兆日常及 4K/8K 视频无压力，TLS 握手与分帧开销略高于原生 WG |
| **连接延迟与网络切换** | **极快**：无状态 0-RTT/1-RTT 握手，手机 Wi-Fi ↔ 4G/5G 漫游不断线 | 配合 `?ed=2560` Early Data 同样支持首包 0-RTT，跨网切换需重建 TLS 会话 |
| **手机电池续航** | 空闲时完全静默或低频 Keepalive，**极省电** | 需维持 WebSocket 长连接与心跳，后台耗电略高于原生 WireGuard |
| **抗 GFW / 运营商阻断** | **较弱**：固定 UDP 握手特征容易被 QoS 限速、丢包或直接封堵 | **极强**：流量全程走 Cloudflare CDN + 10 优选 IP，伪装成正常 HTTPS 网页 |
| **CDN 优选与 12 国落地** | 原生节点仅受 Cloudflare WARP 就近调度；需通过本面板 sing-box 切换控制走 WSS | **全平台开箱支持**：直连 10 个优选 IP、10 个内置 PROXYIP 与 12 国独立住宅落地 |
| **适用场景建议** | 海外低延迟办公、游戏联机、长时间挂机省电；大陆推荐导入 **sing-box JSON** 搭配 WSS 443 | **中国大陆主力穿墙、ChatGPT/TikTok 解锁、严格固定国家 IP 出站的首选协议** |

---

## 七、多 CDN 真连接接入（Cloudflare / 腾讯云 CDN & EdgeOne / 阿里云 CDN & ESA）与自定义域名

### 1. 是否需要配置自定义域名？（中国大陆重点提示）
- **海外直连环境**：可选。
- **中国大陆使用**：**强烈建议（几乎必须）配置自定义域名**。
  - 原因：Cloudflare 分配的 `*.workers.dev`、`*.pages.dev` 在中国大陆普遍存在 DNS 污染与 TLS SNI 阻断，会直接表现为 `-1ms` 或无真连接。
  - 配置方法：将个人域名接入 Cloudflare、腾讯云 CDN/EdgeOne 或阿里云 CDN/ESA 回源到本服务后，在面板「🇨🇳 大陆可用与真连接」填写对应域名并保存，即可稳定真连接。

### 2. 腾讯云 CDN / EdgeOne 与阿里云 CDN / ESA 真连接配置方法
1. **在腾讯云 / 阿里云控制台创建 CDN 或全站加速 / EdgeOne / ESA 站点**：
   - **源站设置**：指向你的部署域名（Cloudflare Worker/Pages 自定义域名或 Docker/VPS 域名），回源协议选择 **HTTPS (443)** 并透传 `Host` 请求头；
   - **开启 WebSocket 支持**：在腾讯云 CDN / EdgeOne / 阿里云 CDN / ESA 控制台确认打开 **WebSocket 协议代理**，并建议开启 **TLS 1.3** 与 `HTTP/1.1` 回源兼容。
2. **在北极狐面板配置多 CDN 节点生成**：
   - 打开 **「🇨🇳 大陆可用与真连接」→「☁️ 多 CDN 真连接接入」**：
     - **节点生成 CDN 模式 (`CDN_MODE`)**：可选 `cloudflare`（仅 CF）、`tencent`（仅腾讯云）、`aliyun`（仅阿里云）或 **`all`（三 CDN 同时生成，可在节点页筛选与订阅 `?cdn=tencent|aliyun|all`）**；
     - **腾讯云 CDN 加速域名 (`TENCENT_CDN_DOMAIN`)** 与可选 **腾讯云优选节点 IP (`TENCENT_CDN_IPS`)**；
     - **阿里云 CDN / ESA 加速域名 (`ALIYUN_CDN_DOMAIN`)** 与可选 **阿里云优选节点 IP (`ALIYUN_CDN_IPS`)**。
3. **关键兼容性说明（为什么腾讯云/阿里云节点自动去掉 `?ed=2560`？）**：
   - Cloudflare 支持在 WebSocket 握手头 `Sec-WebSocket-Protocol` 携带 Early Data（`?ed=2560`），但**腾讯云 CDN / EdgeOne 与阿里云 CDN / ESA 的安全防护策略通常会把超大 base64 `Sec-WebSocket-Protocol` 判为畸形请求并直接阻断握手**。
   - 本项目在为 **腾讯云 CDN** 与 **阿里云 CDN** 生成 **VLESS / Shadowsocks** 链接及 `sing-box` / `Karing` / `NekoBox` / `v2rayNG` / `Clash` 配置时，会**自动移除 `?ed=2560` 与 `max_early_data` / `early_data_header_name`**，同时完整保留 `WebSocket + TLS 1.3 + alpn=http/1.1` 与各自对应的 `SNI / Host`，确保国内 CDN 节点 100% 握手成功建立有效真连接。

---

## 八、完整环境变量参考

| 变量名 | 是否必填 | 默认值 | 用途说明 |
|---|---|---|---|
| **`UUID`** | **必填 (Secret)** | 无 | VLESS 鉴权 & 订阅路径验证（标准 UUIDv4），缺失返回 503 |
| **`PASSWORD`** | **必填 (Secret)** | 无 | 管理面板登录密码（首次登录必配），缺失返回 503 |
| `KV` (Binding / `KV_FILE`) | 选填 (推荐) | 无 / Docker `/data/kv.json` | 持久化保存修改密码、大陆设置与各国落地 IP |
| `DOMAIN` | 选填 (大陆必设) | 当前请求域名 | TLS SNI 与 WS Host（强烈建议填已绑定的自有域名） |
| `PREFERRED_IPS` | 选填 | 内置 10 个 CF 优选 IP | 优选接入入口，格式 `IP:端口#备注`（逗号/换行分隔）；填 `direct` 时直连原域名 |
| `PROXYIP` | 选填 | 内置 6 组多区容灾池 | 全局兜底 ProxyIP（支持多节点逗号分隔、`ip:port`、`[ipv6]:port`；自动记忆健康节点；填 `none` 禁用） |
| `SS_PASSWORD` | 选填 | 同 `UUID` | Shadowsocks (`aes-128-gcm` + `v2ray-plugin`) 连接密码 |
| `ENABLE_FRAGMENT` | 选填 | `false` | 设为 `true` 时生成的 TLS 链接自动附带 `fragment=10-20,10-20,tlshello` |
| `INCLUDE_NOTLS` | 选填 | `false` | 设为 `true` 时在订阅中额外附带 80 端口明文 WS 备用节点 |
| `ADMIN_PATH` | 选填 (强烈建议) | 空 | 隐藏后台路径前缀（如 `/my-admin-9x2k`），启用后根路径完全伪装 |
| `HIDE_SUB` | 选填 | `false` | 配合 `ADMIN_PATH` 使用，设为 `true` 后订阅入口隐藏到 `${ADMIN_PATH}/sub/<UUID>` |
| `WS_PATH` | 选填 (建议) | `/?ed=2560` | 自定义 WebSocket 校验路径 |
| `FAKE_WEBSITE` | 选填 | 空 | 对非代理/未授权请求执行透明反代的目标网站 URL |
| `CAMOUFLAGE_MODE` | 选填 | `blog` | 未设置 `FAKE_WEBSITE` 时的本地伪装形态：`blog` / `docs` / `nginx` |
| `SOCKS5` / `UPSTREAM_PROXY` | 选填 | 空 | 全局上游 SOCKS5 或 HTTP CONNECT 代理 |
| `SOCKS5_RELAY` | 选填 | `false` | 设为 `true` 时全局流量优先走上游代理 |
| `LANDING_FIRST` | 选填 | `false` | 设为 `true` 时优先走国家落地代理再尝试直连 |
| `STRICT_REGION` | 选填 | `false` | 设为 `true` 时严格锁区，禁止跨国回退 |
| `NAT64` | 选填 | 空 | 设为 `true` 启用默认 NAT64 IPv6 兜底或填自定义前缀 |
| `DOH_URL` | 选填 | Cloudflare/Google DoH | 自定义 UDP DNS 解析用 DoH 地址 |
| `EXIT_US` / `EXIT_JP` / `EXIT_SG` / `EXIT_HK` / `EXIT_GB` / `EXIT_EG` 等 | 选填 | 空 | 按国家指定独立落地出口（支持 `socks5://`、`http://`、`ip:port`、`nat64:`） |
| `EXIT_PROXIES` | 选填 | 空 | 统一配置多国落地出口（JSON 或 `CC=值` 多行格式） |
| `WARP_AVOID_REGIONS` | 选填 | 空 | WARP 默认智能调度要避开的两位国家代码列表（逗号分隔，如 `CN,HK,RU`） |
| `CDN_MODE` | 选填 | `cloudflare` | 节点生成 CDN 模式：`cloudflare` / `tencent` / `aliyun` / `all` |
| `TENCENT_CDN_DOMAIN` / `TENCENT_CDN_IPS` | 选填 | 空 | 腾讯云 CDN / EdgeOne 加速域名与优选入口 IP（生成时自动禁用 `ed=2560` 防 WAF 拦截） |
| `ALIYUN_CDN_DOMAIN` / `ALIYUN_CDN_IPS` | 选填 | 空 | 阿里云 CDN / ESA 加速域名与优选入口 IP（生成时自动禁用 `ed=2560` 防 WAF 拦截） |
| `TIMEZONE` / `TZ` | 选填 | 自动匹配/UTC | 全局默认时区（如 `Asia/Shanghai`、`America/New_York`），控制时间展示、ZIP 时间戳与地区校验一致性 |
| `TLS_MODE` | 选填 | `auto` | SSL/TLS 模式：`auto`（自动识别 HTTPS/HTTP 端口）/ `tls`（Full/Strict 443）/ `flexible` / `none`（纯 HTTP 明文 WS） |
| `PORT` / `HOST` / `DATA_DIR` / `DEPLOY_PLATFORM` | 选填 (VPS/Docker/独角鲸) | `8787` / `0.0.0.0` / `/data` | Node.js / Docker / 独角鲸 / Render / Railway 运行参数 |
| `VPS_WG_PORT` / `VPS_WG_ENDPOINT` / `VPS_WG_PUBLIC_KEY` | 选填 (VPS/Docker) | `51820` | 一键注册 VPS WireGuard 节点使用的默认 UDP 端口、连接域名与已有 `wg0` 服务端公钥 |

---

## 九、常用运维命令

```bash
npm install                # 安装依赖
npm run dev                # 本地开发预览 (0.0.0.0:3000)
npm start                  # 启动独立 Node.js 服务 (server.mjs，Docker/VPS 使用)
npm run build              # 构建 Cloudflare _worker.js 与 dist/worker.js
npm run package:pages      # 打包 Cloudflare Pages ZIP (beijihu-pages.zip)
npm test                   # 运行全部单元测试
npm run lint               # ESLint 检查
npm run deploy             # 发布到 Cloudflare Workers
```
