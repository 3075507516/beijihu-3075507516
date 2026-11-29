# 北极狐 · 多协议抗探测代理与 WireGuard / WARP 节点控制面板

全平台 **VLESS / Shadowsocks + WebSocket + TLS 1.3 / ECH** 与 **WireGuard / WARP + 安卓四端独立 JSON** 控制面板，开箱支持 **真连接 (`204` 实测与稳定穿透)**、**10 个 Cloudflare 优选 IP + 一键随机优选**、**10 个内置 `PROXYIP`**、**12 国独立落地 IP 切换**，以及 **Docker / VPS 一键注册自有 WireGuard 节点**。

---

## 一、支持真连接 TCP 节点的运行平台对照

> 并不是所有托管平台都支持入站 WebSocket 长连接隧道；请按下方表格选择部署平台：

| 平台 / 部署方式 | TCP 真连接节点 (VLESS / SS) | VPS WireGuard 一键注册 | 持久化方案 | 核心特点与适配说明 |
|---|---|---|---|---|
| **Cloudflare Workers / Pages** | ✅ 完整支持 | ⚠️ 仅可导入外部 VPS 公钥 | `KV` / `D1` | 免费全球边缘节点；默认 10 优选 IP + 随机优选 + ECH；搭配自定义域名与内置 `PROXYIP` 大陆稳连 |
| **Docker / VPS / cloady.io / ClawCloud / Zeabur / Railway / Render / Fly.io** | ✅ **全能原生支持** | ✅ **完整支持** | 挂载 `/data` 卷 | 原生 Node.js (`nodeConnect`)，**无需 `PROXYIP` 即可直连 ChatGPT 与全部网站**；非 CF 域名自动直连当前容器入口，支持 UDP-over-WSS 与 `wg0.conf` 一键初始化 |
| **Vercel Serverless** | ❌ 不支持入站长连接 WS | ❌ 不支持 | 环境变量 | 作为免费 **控制台面板 + `/sub/<UUID>` 订阅中心 + 探测端**，在面板填好你的 Workers / Docker 隧道域名即可统一下发节点 |

---

## 二、为什么之前 `cloady.io` 等平台无法拉取 Docker 镜像？以及 Docker 工作流一键部署方法

### 为什么之前无法直接拉取部署？
1. 仓库缺少自动构建镜像的 **GitHub Actions Docker 工作流**，没有现成可拉取的镜像地址；
2. 部分免费容器平台（如 **cloady.io / ClawCloud / Zeabur** 等）不支持 Buildx 附加的 OCI attestation manifest，导致提示无法识别清单或拉取失败；
3. 容器启动初期尚未设置 `UUID` / `PASSWORD` 或容器内 `/data` 权限不足时，旧版缺少 `/healthz` 健康探针会导致健康检查重启循环。

本仓库已全面修复以上问题（新增 `.github/workflows/docker-image.yml`，关闭 `provenance` 兼容旧版拉取、支持 `linux/amd64` + `linux/arm64` 双架构、增加免鉴权 `/healthz` 与非 root `/data` 目录权限）。

### 3 步通过 GitHub Actions 一键获取镜像名并部署到 `cloady.io` / PaaS

1. **Fork 本仓库到你的 GitHub 账号**（点击右上角 `Fork`）。
2. **手动或自动运行 Docker 构建工作流**：
   - 打开你 Fork 后仓库的 **`Actions`** 标签页；
   - 在左侧找到并点击 **`Build & Push Docker Image (GHCR + Optional Docker Hub)`**；
   - 点击右侧 **`Run workflow`**（无需填写 Secrets 即可自动使用 `GITHUB_TOKEN` 构建推送到 GitHub Container Registry；如需同时推送到 Docker Hub，可在仓库 Secrets 添加 `DOCKERHUB_USERNAME` 与 `DOCKERHUB_TOKEN`）。
3. **设为公开镜像并直接粘贴部署**：
   - 工作流跑完后，进入该次运行页面底部 **Summary**，即可直接复制生成好的镜像地址：
     ```text
     ghcr.io/<你的github小写用户名>/<你的仓库名>:latest
     ```
   - **关键一步（首次发布必看）**：若 `cloady.io` 等免密平台提示拉取失败 / Unauthorized，请回到 GitHub 仓库主页右侧 **`Packages`** → 点开刚生成的包 → **`Package settings`** → 拉到最底 **`Change visibility`** → 改为 **`Public`**，即可免账号密码直接拉取！
   - 在 **cloady.io / ClawCloud / Zeabur / Railway / 1Panel** 创建镜像应用时填入：
     - **镜像名称 (Image)**：`ghcr.io/<你的github小写用户名>/<你的仓库名>:latest`
     - **容器端口 (Port)**：`8787`
     - **健康检查路径 (Health Check)**：`/healthz`
     - **持久化卷 (可选)**：挂载到 `/data`
     - **必填环境变量**：`UUID`（36 位标准 UUIDv4）与 `PASSWORD`（控制台密码）

> 支持一键工作流/直接拉取或源码构建的平台：**GitHub Actions (`ghcr.io`)、Docker Hub、cloady.io、ClawCloud Run、Zeabur、Railway、Render、Fly.io、1Panel、Dokploy、Coolify、Linux VPS (`docker compose`)**。

---

## 三、WireGuard：VPS 一键注册 vs Cloudflare WARP

在 **「🛡️ WireGuard / WARP 隧道」** 页签现已提供两套互不冲突的注册能力（共享 4 端 JSON 分区预览、历史记录追加保存与云端同步）：

1. **🖥️ VPS / Docker WireGuard 一键注册**：
   - 部署在 **Docker / VPS / cloady.io** 等支持原生 `nodeUdpConnect` 的环境时，面板自动探测并生成服务端 X25519 公私钥与 `/etc/wireguard/wg0.conf` 安装命令，一键为手机/电脑分配 `.2`、`.3`… 客户端，同时生成 **标准 `.conf` / `.zip` / 扫码** 与 **sing-box / Karing / NekoBox / v2rayNG** 四端独立 JSON（可选套一层 TCP 443 VLESS WSS 隧道穿透封锁）。
   - 部署在 Cloudflare Workers / Pages / Vercel 时，面板会诚实提示不支持自动托管内核服务端，但仍可填入外部自建 VPS 的公钥与 `Endpoint` 生成客户端配置。
2. **🛡️ Cloudflare WARP WireGuard 注册**：
   - 免费向 Cloudflare 申请 WARP 凭证，支持选定 **12 国落地出口**（修复 `8.8.8.8` DoH 与分流直连后真正生效）、**避开指定国家列表 (`CN,HK,RU` 等)** 与导出四款安卓 JSON。

---

## 四、快速命令参考

### 1. Cloudflare Workers / Pages 部署

```bash
npm install
npx wrangler login
npx wrangler secret put UUID
npx wrangler secret put PASSWORD
npm run deploy
```

- **Cloudflare Pages Git 构建**：Build command 填 `npm run build`，输出目录填 `public`（内置 `_worker.js` 与 `_routes.json`）。
- **Cloudflare Pages 直传压缩包**：运行 `npm run package:pages` 自动生成纯 Node 构建的 `beijihu-pages.zip` 上传即可（GitHub Actions 打 `v*` 标签也会自动发布 Release ZIP）。

### 2. 本地 Docker / Caddy 一键部署

```bash
cp .env.example .env   # 修改 UUID 与 PASSWORD
docker compose up -d --build
# 或使用 Caddy 自动 HTTPS：
docker compose -f docker-compose.caddy.yml up -d --build
```

### 3. 本地开发、测试与检查

```bash
npm install            # 安装依赖（本仓库使用 bun.lock，请用 npm install 而非 npm ci）
npm run dev            # 本地预览 (http://127.0.0.1:3000)
npm start              # 启动独立 Node.js 服务 (http://0.0.0.0:8787)
npm test               # 运行全部单元测试
npm run lint           # ESLint 代码检查
npm run package:pages  # 打包 Cloudflare Pages ZIP
```

> 详细参数、PROXYIP 获取、12 国落地切换、多 CDN（Cloudflare / 腾讯云 / 阿里云）配置与部署排错请参阅 **[`docs/DEPLOY.md`](docs/DEPLOY.md)**。
