# 🦊 北极狐 Cloudflare 替代面板 (VLESS/TUIC)
> 卷首语：**北极欢迎你**

基于 **Cloudflare**（及同类边缘平台 / VPS）搭建的代理面板与节点生成系统：中国大陆可借**优选IP/域名**访问谷歌等外网。集成**登录面板**、**一键生成多协议订阅与二维码**、**多客户端配置导出 (sing-box/Clash)**、**节点连通/延迟真实测试**、**自定义节点模板**与**深度抗探测伪装**。

- **VLESS（主力，⭐最佳推荐）**：VLESS + WebSocket + TLS，在 Cloudflare Workers/Pages 及 Docker 上**真正可用**。
- **TUIC v5（辅助）**：生成标准 TUIC 链接，兼容 sing-box 等多协议客户端。
  > ⚠️ TUIC 基于 QUIC/UDP，Cloudflare Workers/Pages 边缘不支持 QUIC 入站；TUIC 节点需配合自建 VPS（见 Docker 部署）。订阅中提供 TUIC 链接是为了客户端多协议兼容。
- **WireGuard (WARP，调用 CF 的 UDP)**：面板一键注册 Cloudflare WARP（官方 WireGuard UDP 服务）账号，生成**真实可用**的 `.conf` / sing-box / `wireguard://` 节点与二维码。
- **多客户端支持**：面板一键导出 **sing-box Outbound JSON** 与 **Clash.Meta (Mihomo) Proxies YAML**。
- **深度抗探测 / 防主动探测**：支持隐藏面板私密路径、全透明反代伪装真实网站、收敛 WebSocket 隧道路径、节点指纹随机化。

---

## ✨ 功能亮点

- **登录界面**：标题「北极狐」、卷首「北极欢迎你」，支持**一键生成 UUID** 与密码登录。
- **安全存储**：**D1 → KV → 环境变量** 优先级，支持在面板在线修改管理员密码。
- **核心逻辑**：**变量 = UUID + 绑定域名**；设置 UUID 后**自动生成 VLESS + TUIC 订阅、多种类节点与二维码**。
- **最佳推荐与连通率优化**：
  - 内置精选 Cloudflare 官方 Anycast IP（如 `104.16.0.0`）、WARP 高速优选以及三大运营商（电信/联通/移动）专属节点；
  - 智能匹配 443 / 8443 / 2053 等安全 TLS 端口；
  - 面板智能筛选：支持「全部节点 / ⭐仅看最佳推荐 / VLESS / TUIC」分类。
- **Pages 部署极速上线**：提供开箱即用打包工具，直接获取 `beijihu-pages.zip` 拖拽上传部署。
- **全平台支持**：Cloudflare Pages / Workers、VPS（Docker Compose + Caddy 自动 SSL）、Zeabur、Render、Railway、Fly.io 等。

---

## 🚀 部署指南与变量配置

### 1. 变量（环境变量）详细说明

| 变量 | 必填 | 说明 |
|---|:---:|---|
| `UUID` | ✅ | 节点用户 ID（核心鉴权凭据）。登录页可一键生成标准 36 位 UUIDv4 |
| `PASSWORD` | ✅ | 面板登录密码（使用 D1/KV 时支持面板在线修改） |
| `DOMAIN` | 否 | 绑定域名，留空自动提取访问域名（`*.pages.dev`/`*.workers.dev`/自定义域名） |
| `PROXYIP` | 否 | 落地反代 IP，直连受阻时用于回退兜底 |
| `PREFERRED_IPS` | 否 | 自定义优选 IP/域名池，逗号或换行分隔，可写 `104.16.0.0#优选Anycast` |
| `TUIC_PASSWORD` | 否 | TUIC 密码，留空默认与 UUID 相同 |
| `ADMIN_PATH` | 否 | **隐藏面板路径**（如 `/secret-fox`），根路径不再暴露面板，极大提升隐蔽性 |
| `FAKE_WEBSITE` | 否 | **透明伪装站点**（如 `https://example.com`），未授权/探测访问透明反代到该正常网站 |
| `WS_PATH` | 否 | 仅该路径接受 VLESS WebSocket 请求，其他路径走伪装（抗探测） |

---

### 2. 部署方式

#### 方式一：Cloudflare Pages 上传压缩包部署（无需 Git / 无需命令行）

1. **获取部署压缩包**：
   - 方式 A：从本仓库 [Releases] 页面直接下载 `beijihu-pages.zip`。
   - 方式 B：本地运行 `npm run package:pages`，即可在根目录生成 `beijihu-pages.zip`。
2. 登录 Cloudflare 控制台 → **Compute (Workers & Pages) → Create → Pages → Upload assets**。
3. 输入项目名称，拖入 `beijihu-pages.zip` 文件并点击 Deploy。
4. 在项目 **Settings → Environment variables** 填入 `UUID` 与 `PASSWORD` 即可。

#### 方式二：Cloudflare Pages（Git 关联部署，推荐）

1. Fork 本仓库到你的 GitHub。
2. Cloudflare 控制台 → **Workers & Pages → Create → Pages → Connect to Git**，选择 Fork 的仓库。
3. 构建配置：
   - Framework preset: `None`
   - Build command: `npm run build`
   - Build output directory: `/`（根目录）
4. 在 **Environment variables** 添加 `UUID`、`PASSWORD`。
5. 部署完成后访问 `https://<your-project>.pages.dev` 登录。

#### 方式三：VPS 自建服务器部署（Docker Compose + Caddy 自动 SSL）

1. 在 DNS 服务商处将你的域名解析到 VPS 的 IP 地址。
2. 服务器克隆本仓库并进入：
   ```bash
   git clone https://github.com/your-username/baijihu-cf-vpn.git && cd baijihu-cf-vpn
   ```
3. 修改 `Caddyfile` 为你的实际域名，并在 `docker-compose.caddy.yml` 中设置你的 `UUID`、`PASSWORD` 与 `DOMAIN`。
4. 启动容器：
   ```bash
   docker compose -f docker-compose.caddy.yml up -d --build
   ```
5. Caddy 会自动为你签发 HTTPS 证书并反代，直接通过浏览器访问你的域名即可。

#### 方式四：主流 PaaS 容器平台部署（Zeabur / Render / Railway / Fly.io）
- 本项目 Docker 镜像自带 `workerd` 完整运行时。
- **Zeabur**：新建项目 → 导入 GitHub 仓库 → 自动识别 Dockerfile → 配置 `UUID`, `PASSWORD`, `PORT=8787` 即可。
- **Render**：新建 Web Service → 选择 Docker 环境（或使用项目内置的 `render.yaml` 自动化创建）→ 配置环境变量即可。
- 详细图文指引请参考 [docs/DEPLOY.md](docs/DEPLOY.md)。

---

## 🔑 使用与订阅格式

1. 打开部署后的站点，登录页支持**一键生成 UUID**。
2. 填入密码登录北极狐管理面板：
   - 复制 **VLESS / TUIC / 全部** 订阅链接。
   - 查看自带「⭐最佳推荐」标记的优选节点，并支持**一键测速**与**二维码扫码**。
   - 在「多客户端配置」标签复制 **sing-box Outbound** 与 **Clash.Meta** 节点配置。
   - 在「WireGuard (WARP)」标签一键注册 WARP 账号并导出 `.conf` 节点。

### 订阅链接格式

```text
https://<你的域名>/sub/<UUID>?type=vless      # 10 个精选 VLESS 节点（主力推荐）
https://<你的域名>/sub/<UUID>?type=tuic       # 10 个 TUIC 节点（辅助）
https://<你的域名>/sub/<UUID>?type=all        # VLESS + TUIC 全部节点
&count=20                                     # 自定义生成节点数量（1–50）
```

---

## 🛡️ 提高抗平台侦测与主动探测能力

针对公网探针扫描、主动探测代理特征以及平台阻断，北极狐提供多层协同防御机制：

1. **恶意扫描探针精准拦截**：内置针对 `sqlmap`、`nikto`、`shodan`、`censys`、`masscan` 等知名扫描器的特征识别，自动返回 403 阻断。
2. **隐藏面板入口（`ADMIN_PATH`）**：将面板设置在私密路径（如 `ADMIN_PATH=/north_fox`），根路径彻底隐藏。
3. **透明真实站点反代（`FAKE_WEBSITE`）**：探测者直接访问你的域名时，完全展示真实目标网站（如某知名技术博客或新闻网站），HTTP 标头与状态码一致，无法嗅探代理特征。
4. **路径收敛（`WS_PATH`）**：仅特定的 WebSocket 路径响应 VLESS 流量，其余未知路径一律 fallback 至伪装站点。
5. **节点指纹随机化（`fp=randomized`）**：模拟真实浏览器客户端 TLS ClientHello 指纹，防止被流量分析。

---

## 免责声明

本项目仅供学习与研究网络通信技术之用。请遵守所在地区法律法规，切勿用于非法用途。
