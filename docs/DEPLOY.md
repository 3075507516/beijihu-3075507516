# 🦊 北极狐 · 多平台部署与配置详细指南

> 卷首语：**北极欢迎你**
> 本指南详细涵盖：Cloudflare Pages / Workers、VPS 服务器、以及各大主流 PaaS 容器平台（Zeabur、Render、Railway、Fly.io、Koyeb、Hugging Face 等）的部署与环境变量配置。

---

## 目录
1. [环境变量详细配置说明](#一-环境变量详细配置说明)
2. [Cloudflare Pages 部署](#二-cloudflare-pages-部署)
   - [方式 A：Pages 文件上传部署压缩包（无需 Git/本地构建）](#方式-a-pages-文件上传部署压缩包无需-git本地构建)
   - [方式 B：GitHub 仓库关联自动构建部署（推荐）](#方式-b-github-仓库关联自动构建部署推荐)
3. [Cloudflare Workers 部署](#三-cloudflare-workers-部署)
4. [VPS 自建节点服务器部署](#四-vps-自建节点服务器部署)
   - [Docker Compose + Caddy 自动化 SSL 部署](#1-docker-compose--caddy-自动化-ssl-部署推荐)
   - [纯 Docker 极简部署](#2-纯-docker-极简部署)
5. [主流 PaaS 平台部署](#五-主流-paas-平台部署)
   - [Zeabur 部署](#1-zeabur-部署国内访问友好一键部署)
   - [Render 部署](#2-render-部署)
   - [Railway 部署](#3-railway-部署)
   - [Fly.io 部署](#4-flyio-部署)
   - [Koyeb 部署](#5-koyeb-部署)
   - [Hugging Face Spaces 部署](#6-hugging-face-spaces-部署)
6. [提高抗平台侦测与主动探测配置](#六-提高抗平台侦测与主动探测配置)
7. [常见问题与排错](#七-常见问题与排错)

---

## 一、环境变量详细配置说明

部署到任何平台，核心逻辑均为：**变量 = UUID + 绑定域名**。

### 1. 核心必填变量

| 变量名 | 必填 | 默认值 | 详细说明与建议 |
|---|---|:---:|---|
| `UUID` | ✅ | `86c50e3a-...` | 核心用户凭据（VLESS 鉴权唯一 ID）。**严禁使用默认值**，可在登录页点「生成 UUID」或本地运行 `uuidgen` 生成标准的 36 位 UUIDv4。 |
| `PASSWORD` | ✅ | `admin` | 操作面板登录密码。**必须修改**。若后续绑定了 D1 或 KV，密码将由数据库托管并支持在面板在线修改。 |

### 2. 网络与域名优化变量

| 变量名 | 必填 | 默认值 | 详细说明与建议 |
|---|---|:---:|---|
| `DOMAIN` | 否 | 自动检测 | 节点连接时客户端使用的 SNI 与 Host。默认自动提取访问域名（如 `xxx.pages.dev`）。若你在 CF 绑定了自定义域名（如 `vpn.mydomain.com`），建议在此填入自定义域名。 |
| `PREFERRED_IPS` | 否 | 内置优选池 | 自定义优选 IP 或优选域名列表。支持逗号或换行分隔，可加 `#备注`。<br>示例：`104.16.0.0#官方Anycast, icook.hk#香港优选, 162.159.192.1#WARP` |
| `PROXYIP` | 否 | 空 | 落地反代 IP。当 Cloudflare 边缘无法直接连接某些目标网站时，通过此 IP 进行中转回退（针对封锁特别严重的场景）。 |
| `TUIC_PASSWORD` | 否 | 同 UUID | TUIC 协议密码。若不填则默认与 UUID 相同。 |

### 3. 抗探测与安全伪装变量

| 变量名 | 必填 | 默认值 | 详细说明与建议 |
|---|---|:---:|---|
| `ADMIN_PATH` | 否 | 空（根目录） | **隐藏面板路径**。例如设置为 `/mysecret`，则登录面板仅能通过 `https://域名/mysecret` 访问，根路径不暴露任何控制台特征。 |
| `FAKE_WEBSITE` | 否 | 内置博客/404 | **透明反代伪装站点**。填入正常公开网站（如 `https://example.com` 或 `https://www.bing.com`），所有未授权访问、普通爬虫、探针探测都会被无缝反代到该网站。 |
| `WS_PATH` | 否 | `/?ed=2560` | **自定义 WebSocket 路径**。仅该路径会响应代理流量，其余路径一律执行伪装阻断。 |

---

## 二、Cloudflare Pages 部署

### 方式 A：Pages 文件上传部署压缩包（无需 Git/本地构建）

#### 1. 获取部署压缩包
- **途径一（免环境，推荐）**：直接从本仓库的 [Releases 发行版页面] 下载 `beijihu-pages.zip`。
- **途径二（本地打包）**：在本地运行：
  ```bash
  npm install
  npm run package:pages
  ```
  执行完毕后会在根目录生成 `beijihu-pages.zip`（内含编译好的 `_worker.js`）。

#### 2. 上传到 Cloudflare
1. 登录 [Cloudflare 控制台](https://dash.cloudflare.com/)。
2. 进入 **Compute (Workers & Pages)** → **Create** → 切换到 **Pages** 选项卡。
3. 选择 **Upload assets**（上传资产）。
4. 输入项目名称（如 `beijihu-vpn`）。
5. 直接将 `beijihu-pages.zip` 文件拖入上传区（或解压后上传整个包含 `_worker.js` 的文件夹）。
6. 点击 **Deploy site**。
7. 部署完成后，进入项目 **Settings** → **Environment variables**：
   - 添加 `UUID` = 你的 UUID
   - 添加 `PASSWORD` = 你的高强度密码
   - （可选）添加 `ADMIN_PATH`、`FAKE_WEBSITE`、`PREFERRED_IPS` 等。
8. 访问 `https://<项目名>.pages.dev` 即可开始使用。

---

### 方式 B：GitHub 仓库关联自动构建部署（推荐）

1. 将本仓库 Fork 或导入到你的个人 GitHub 账号。
2. 登录 Cloudflare 控制台 → **Workers & Pages** → **Create** → **Pages** → **Connect to Git**。
3. 选择刚刚 Fork 的仓库并授权。
4. 在构建配置（Build settings）中设置：
   - **Framework preset**：`None`
   - **Build command**：`npm run build`
   - **Build output directory**：`/`（直接填根目录 `/` 即可）
5. 在 **Environment variables** 中配置好 `UUID` 与 `PASSWORD`。
6. 点击 **Save and Deploy**。之后代码如有更新，推送到 GitHub 将会自动触发构建与部署。

---

## 三、Cloudflare Workers 部署

### 1. 网页控制台直接粘贴（最快）
1. 在本地或仓库中找到构建产物 `dist/worker.js`，复制代码全文。
2. Cloudflare 控制台 → **Workers & Pages** → **Create** → **Workers**。
3. 输入名称后点击 Deploy。
4. 进入 Worker 详情页 → 点击右上角 **Quick Edit**（快速编辑）→ 清空原代码，粘贴刚刚复制的内容 → **Save and Deploy**。
5. 在 **Settings** → **Variables** 添加 `UUID` 与 `PASSWORD` 环境变量。

### 2. Wrangler CLI 部署
```bash
npm install
npx wrangler login
# 修改 wrangler.toml 中的变量配置
npx wrangler deploy
```

---

## 四、VPS 自建节点服务器部署

容器内置官方 `workerd` 运行时，完美支持出站 TCP（`cloudflare:sockets`）与 WebSocket。

### 1. Docker Compose + Caddy 自动化 SSL 部署（推荐）

本项目已提供开箱即用的 `docker-compose.caddy.yml` 与 `Caddyfile`。

1. **解析域名**：在 Cloudflare 或你的域名服务商处，添加一条 A 记录将域名（如 `vpn.example.com`）解析到你的 VPS 机器 IP（**注意：此时 Cloudflare 小黄云代理请先关闭，保持 DNS only，以便 Caddy 申请证书**）。
2. **克隆代码并进入目录**：
   ```bash
   git clone https://github.com/your-username/baijihu-cf-vpn.git
   cd baijihu-cf-vpn
   ```
3. **修改配置文件**：
   - 修改 `Caddyfile`：将首行的 `vpn.example.com` 改为你自己的域名。
   - 修改 `docker-compose.caddy.yml`：设置你的 `UUID`、`PASSWORD` 以及 `DOMAIN`（你的域名）。
4. **启动服务**：
   ```bash
   docker compose -f docker-compose.caddy.yml up -d --build
   ```
5. Caddy 会自动为你申请 Let's Encrypt 证书并建立反代。直接通过 `https://你的域名` 访问即可！

---

### 2. 纯 Docker 极简部署

若你已有自己的 Nginx / Caddy / 宝塔面板环境，可直接启动节点容器：

```bash
docker build -t beijihu .
docker run -d --name beijihu -p 8787:8787 \
  -e UUID="你的UUID" \
  -e PASSWORD="你的密码" \
  -e DOMAIN="你的域名" \
  beijihu
```

**Nginx 反代配置示例**：
```nginx
server {
    listen 443 ssl http2;
    server_name vpn.example.com;

    ssl_certificate /path/to/fullchain.pem;
    ssl_certificate_key /path/to/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 86400s;
    }
}
```

---

## 五、主流 PaaS 平台部署

由于本项目 Docker 镜像自带完整的 `workerd` 运行时，任何支持 Docker 容器的 PaaS 均可稳定运行。

### 1. Zeabur 部署（国内访问友好，一键部署）
1. 注册并登录 [Zeabur](https://zeabur.com/)。
2. 创建一个新项目，点击 **Deploy Service** → **Git** → 选择本仓库。
3. Zeabur 会自动识别 Dockerfile 并完成构建。
4. 在 **Variables** 设置：
   - `UUID`：你的 UUID
   - `PASSWORD`：你的登录密码
   - `PORT`：`8787`
5. 在 **Networking** 中为该服务生成一个免费域名或绑定你的自定义域名。
6. 将生成的域名填写到 `DOMAIN` 环境变量中。

---

### 2. Render 部署
1. 登录 [Render](https://render.com/)，点击 **New +** → **Web Service**。
2. 连接到本仓库（或直接通过根目录的 `render.yaml` 自动化创建 Blueprint）。
3. 关键配置：
   - **Environment**：`Docker`
   - **Plan**：`Free`
4. 在 **Environment Variables** 添加：
   - `UUID` = 你的 UUID
   - `PASSWORD` = 你的面板密码
   - `PORT` = `8787`
5. 点击 **Create Web Service** 部署完成后，在 Render 分配的域名（如 `https://xxx.onrender.com`）后即可访问。

---

### 3. Railway 部署
1. 登录 [Railway](https://railway.app/)，点击 **New Project** → **Deploy from GitHub repo**。
2. 选择本仓库，Railway 将自动以 Docker 方式构建。
3. 进入服务设置 → **Variables**，添加：
   - `UUID`
   - `PASSWORD`
   - `PORT` = `8787`
4. 在 **Settings** → **Networking** 点击 **Generate Domain** 生成公网访问地址。

---

### 4. Fly.io 部署
1. 本地安装 Fly CLI 并登录：`fly auth login`。
2. 在项目根目录运行：
   ```bash
   fly launch --no-deploy
   ```
3. 设置环境变量：
   ```bash
   fly secrets set UUID="你的UUID" PASSWORD="你的密码"
   ```
4. 部署服务：
   ```bash
   fly deploy
   ```

---

### 5. Koyeb 部署
1. 登录 [Koyeb](https://www.koyeb.com/)，新建应用。
2. 部署方式选择 **GitHub**，选择本仓库。
3. Builder 选择 **Dockerfile**，暴露端口设置为 `8787`。
4. 添加环境变量 `UUID` 与 `PASSWORD`，确认创建即可。

---

### 6. Hugging Face Spaces 部署
1. 登录 [Hugging Face](https://huggingface.co/)，新建 Space。
2. SDK 选择 **Docker**（Blank 模板）。
3. 将本仓库内容推送至该 Space 仓库中。
4. 在 Space 设置中的 **Repository secrets** 添加 `UUID` 与 `PASSWORD` 即可。

---

## 六、提高抗平台侦测与主动探测配置

为了防止公网扫描器或防火墙主动探测识别代理节点，强烈建议开启以下三项组合防御：

### 1. 隐藏管理面板（ADMIN_PATH）
- **环境变量**：`ADMIN_PATH=/north_fox_secret`
- **效果**：只有访问 `https://你的域名/north_fox_secret` 才会显示登录面板；直接访问根目录不会泄漏任何北极狐控制台特征。

### 2. 真实透明反代伪装（FAKE_WEBSITE）
- **环境变量**：`FAKE_WEBSITE=https://blog.cloudflare.com`（或任何普通合法站点）
- **效果**：所有未经授权的扫描器、探针、以及普通浏览器直接打开首页时，会自动呈现伪装网站内容，HTTP 响应标头与内容完全一致，彻底混淆主动探测。

### 3. 收敛 WebSocket 路径（WS_PATH）
- **环境变量**：`WS_PATH=/api/v1/tunnel`
- **效果**：仅此路径接受 VLESS WebSocket 握手请求，其他路径全部回落到伪装站点。

---

## 七、常见问题与排错

### 1. 节点导入后无法连通？
- **检查域名解析**：确认绑定的域名在 Cloudflare 处于代理开启状态（橙色小云朵），若使用优选 IP，请保证客户端的 SNI 与 Host 严格为你的部署域名。
- **更换优选 IP/域名**：默认内置的 `104.16.0.0` 为官方 Anycast 节点，若遇到当地运营商 QoS 限制，可在面板中选择带有「⭐最佳推荐」或「电信/联通/移动优选」的节点测试。
- **TLS 端口**：确保客户端连接的是 Cloudflare 开放的 HTTPS 端口（如 443、8443、2053、2083、2087、2096）。

### 2. 部署后提示 500 错误？
- 检查部署平台日志，确认 `UUID` 是否为合法的 36 位 UUID 格式（包含 4 个连字符）。

### 3. TUIC 节点为何在 Cloudflare Pages/Workers 上超时？
- **技术原理**：TUIC 基于 UDP (QUIC)。Cloudflare Workers/Pages 边缘目前**仅支持 TCP 与 WebSocket 入站，不支持 QUIC 入站**。
- 若需要原生使用 UDP / QUIC 协议：
  - 方案 A：在面板中使用 **WireGuard (WARP)** 节点（调用 Cloudflare 官方 WireGuard UDP 服务，真实可用）；
  - 方案 B：使用 Docker 方式部署在自己的 VPS 上。

---

## 常见排错：部署成功却没有网页 / 访问 404 / 访问显示伪装博客

若您在 Cloudflare Pages、Workers 或 VPS/PaaS 部署成功后，浏览器打开发现「没有网页」或「不是后台页面」，请依序排查以下 4 个原因：

### 1. 启用了 `ADMIN_PATH`（隐藏后台防探测）
* **现象**：访问根域名 `https://your-domain.pages.dev/` 显示的是精美的科技博客页面，或标准 Nginx 404 页面，而不是登录面板。
* **原因**：本项目内置防探测与主动扫描防护机制。如果您在环境变量中配置了 `ADMIN_PATH`（例如 `ADMIN_PATH=/myadmin`），根路径会自动转入安全伪装模式。
* **解决办法**：
  * 请访问带有后台路径的完整地址：`https://your-domain.pages.dev/myadmin`。
  * 若您希望直接在根目录打开管理后台，请前往平台控制台的「环境变量」设置，**删除 `ADMIN_PATH` 环境变量**，然后重新部署即可。

### 2. Cloudflare Pages 上传压缩包缺少静态文件
* **现象**：Pages 部署成功提示 Success，但访问根域名直接提示 Cloudflare 平台的 404。
* **原因**：Cloudflare Pages Direct Upload 要求上传的 zip 中包含有效的静态入口文件（或 `_worker.js` 与静态文件同级）。如果仅包含独立 worker 文件，部分旧版本 Pages 会因找不到静态资源而回退到 404。
* **解决办法**：
  * 使用本项目最新提供的打包命令：
    ```bash
    npm run package:pages
    ```
  * 生成的 `beijihu-pages.zip` 同时包含 `_worker.js` 与 `index.html` 静态入口，上传后 Cloudflare Pages 会即刻无缝识别 Functions，直接正常加载网页。

### 3. VPS 反向代理 WebSocket 与 HOST 头部丢失
* **现象**：VPS Docker 容器显示 running，但浏览器打开空白或 502 Bad Gateway。
* **原因**：Nginx/Caddy 未正确向容器转发 `Host` 头部和 `Upgrade` / `Connection` 头部。
* **解决办法**：
  * 建议直接使用本项目自带的 `docker-compose.caddy.yml`，Caddy 会全自动申请 TLS 证书并正确处理双向协议转发：
    ```bash
    DOMAIN=yourdomain.com docker compose -f docker-compose.caddy.yml up -d
    ```

### 4. 首次登录默认密码
* 默认初始登录密码为：`admin`。
* 您可通过环境变量 `PASSWORD` 覆盖默认密码，或在控制台绑定 D1/KV 后在线修改。
