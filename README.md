# 北极狐 · VLESS WebSocket 面板

一个运行在 Cloudflare Workers 上的 VLESS over WebSocket 面板。支持 UUID/密码登录、VLESS 节点链接与订阅、sing-box/Mihomo 配置生成、从当前浏览器发起真实隧道测试、明暗主题、用户提供的狐狸头像，以及 Cloudflare WARP WireGuard 配置与二维码生成。面板还可生成 sing-box 本机 HTTP/SOCKS5 代理配置。

> **大陆可用性说明**：代码不能保证 `workers.dev`、`pages.dev` 或任意 Cloudflare IP 在中国大陆每个地区、运营商都可达。默认节点现使用实际部署域名，不再用未经验证的 Anycast IP/第三方站点冒充可用节点。请在目标设备及实际运营商网络测试；备案、线路和平台可用性须符合当地规定。

## 重要运行时边界

本项目的代理核心使用 Cloudflare 专有的 `cloudflare:sockets` TCP Socket API。正式支持完整 VLESS 服务的平台是 **Cloudflare Workers**；Cloudflare Pages 可使用随仓库提供的 Advanced Mode `_worker.js` 包测试。

腾讯云 EdgeOne Pages 与阿里云 ESA Pages 支持 Git 拉取或静态项目部署，但它们采用不同的函数入口/运行时。本仓库当前尚无两者的 Socket/函数适配器。部署到这些 Pages 平台即使构建成功，也不代表 VLESS 隧道和控制台 API 能运行。请先阅读[详细部署与兼容性指南](docs/DEPLOY.md)，不要把 Cloudflare ZIP 当作跨云通用包。

## 快速开始：Cloudflare Workers

```bash
git clone https://github.com/3075507516/baihujiedianmoban.git
cd baihujiedianmoban
npm ci
npx wrangler login
```

在根目录新建 `.dev.vars`（仅本机使用，不要提交）：

```dotenv
UUID="用面板生成的标准 UUIDv4 替换"
PASSWORD="换成唯一强密码"
```

本地试运行：

```bash
npm run dev
```

首次发布：

```bash
npm run deploy
```

发布后进入 Cloudflare Dashboard → **Workers & Pages → 选择 Worker → Settings → Variables and Secrets**，将 `UUID` 和 `PASSWORD` 以 **Secret** 类型分别保存并部署新版本。也可以用 `npx wrangler secret put UUID` 与 `npx wrangler secret put PASSWORD`。本项目没有默认密码或默认 UUID；缺失配置时返回 503。

## Pages 上传包

生成 Cloudflare Pages 上传 ZIP：

```bash
npm ci
npm run package:pages
```

生成物为根目录 `beijihu-pages.zip`。控制台路径：**Workers & Pages → Create → Pages → Upload assets**。ZIP 中含 `_worker.js` 和首页入口，**只面向 Cloudflare Pages**。仓库维护者发布 `v*` 标签后，GitHub Release 自动附带可下载的 ZIP。

## 功能与限制

- **节点与本机代理**：当前远端 Worker 隧道只实现 VLESS over WebSocket；sing-box 与 Mihomo 导出也只包含 VLESS。面板另可生成 sing-box 配置，在用户设备的 `127.0.0.1:2080` 提供 HTTP 代理，在 `127.0.0.1:1080` 提供 SOCKS5 代理；它们由本机 sing-box 监听，不是可从公网直接连接的 Worker 服务。项目不会伪造远端 HTTP/SOCKS 节点。
- **默认地址**：使用当前访问域名和 TLS 443。只有经过目标网络实测且能路由回本 Worker 的地址，才应添加到 `PREFERRED_IPS`。
- **本机隧道测试**：从当前浏览器实际连接 VLESS WebSocket 并请求 `example.com`。它测当前访问域名，不会证明每个备用地址/所有运营商都通。
- **WireGuard/WARP**：面板向 Cloudflare WARP 注册接口申请客户端配置，显示 `.conf`、分享链接、二维码及新版 sing-box WireGuard endpoint JSON。标准 `.conf`/二维码不能携带 Cloudflare 专用 reserved 字节；新版 sing-box JSON 会保留该字段。它是独立的 WARP 客户端配置，不是本 Worker 的 WireGuard 入站；WireGuard 依赖 UDP，配置生成不等于真实握手成功。
- **主题与 UUID**：登录页和控制台可切换日间/夜间主题。登录页与“设置”页都可生成、复制 UUID；生成的值需手动保存为平台 Secret `UUID`。
- **安全**：请设置强 `PASSWORD`。可选 `ADMIN_PATH` 仅用于减少管理入口暴露，不替代认证或访问控制。切勿把凭据提交到 Git。

## 常用命令

```bash
npm ci
npm run dev
npm run build
npm run package:pages
npm test
npm run lint
npm run deploy
npx wrangler tail
```

## 文档

- [完整部署、使用、网络排错与平台兼容性指南](docs/DEPLOY.md)
- [环境变量与 Wrangler CLI/仪表板配置](docs/DEPLOY.md#cloudflare-workerswrangler-cli-推荐部署)
- [大陆网络排查](docs/DEPLOY.md#中国大陆不可用原因与可操作的排查顺序)
- [腾讯云 EdgeOne Pages](docs/DEPLOY.md#腾讯云-edgeone-pagesgit-拉取与上传说明)
- [阿里云 ESA Pages](docs/DEPLOY.md#阿里云-esa-pagesgithub-拉取部署)

## 免责声明

本项目仅供学习和研究用途。请自行遵守所在地区法律法规、服务平台使用条款及网络管理要求，并对域名、线路、凭据和数据安全负责。
