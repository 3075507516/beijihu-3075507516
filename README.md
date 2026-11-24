# 北极狐 · Cloudflare Workers 抗探测多国落地与 SOCKS5 面板

一个运行在 Cloudflare Workers / Pages 上的增强型 VLESS over WebSocket 与 SOCKS5 节点管理面板。参考 `cmliu/edgetunnel` 故障转移核心，支持 **12 国以上多节点订阅、按国家独立落地 IP、真实出口 IP/ASN 纯净度检测、多端口 SOCKS5 节点生成（`socks5://` / `tg://socks` / Clash / sing-box）以及抗主动探测伪装部署**。

## 必配项与 KV / UUID 说明（部署前必看）

1. **必须要配置（缺一不可，否则返回 HTTP 503）**：
   - **`UUID`（Secret）**：标准 36 位 UUIDv4，用于 VLESS 握手与订阅链接 `/sub/<UUID>` 鉴权。
   - **`PASSWORD`（Secret）**：控制台登录密码（首次部署必须配置）。
   - 本仓库不内置默认弱密码或公开 UUID，缺任一项都会返回 503 提示。
2. **是否需要绑定 KV？KV 与 UUID 有什么区别？**：
   - `UUID` 是**加密环境变量（Secret）**，必须设置；`KV` 是**存储命名空间绑定（Binding）**，**不是强制必选**。
   - **不绑定 KV** 即可正常使用 VLESS 隧道、12 国节点订阅、SOCKS5 节点生成和环境变量配置的所有功能。
   - **建议绑定 KV（变量名必须为 `KV`）**：只有绑定了 `KV`（或 `D1` 数据库 `DB`），才能在网页面板中**在线修改密码**、**保存大陆优选与真连接设置**以及**持久化保存各国落地 IP**（否则仅保存在当前内存会话中，重启会恢复为环境变量配置）。
3. **是否需要配置自定义域名？**：
   - **海外使用：可选**；**中国大陆使用：强烈建议（几乎必须）配置**。因为默认 `*.workers.dev` 与 `*.pages.dev` 在中国大陆存在 DNS 污染和 TLS SNI 阻断，直接导致节点“-1ms / 无真连接”。绑定自有域名后配合控制台 **「🇨🇳 大陆可用与真连接」** 页签配置 `PREFERRED_IPS`、`PROXYIP`/`NAT64` 与 TLS Fragment 即可稳定直连。

详细图文步骤与 `wrangler.toml` 绑定示例请查看：[完整部署、必配项、大陆可用与自定义域名指南](docs/DEPLOY.md)。

## 快速开始（Cloudflare Workers）

```bash
npm ci
npx wrangler login
```

本地调试（新建 `.dev.vars`，已忽略提交）：

```dotenv
UUID="用面板或 crypto.randomUUID() 生成的 UUIDv4"
PASSWORD="替换为强密码"
```

```bash
npm run dev      # 启动本地开发调试 (0.0.0.0:3000)
npm test         # 运行全部单元测试
npm run lint     # 代码检查
```

部署线上：

```bash
npx wrangler secret put UUID
npx wrangler secret put PASSWORD
npm run deploy
```

## 核心功能亮点

- **≥10 节点多国家 VLESS 订阅**：默认生成 **12 个热门国家/地区节点**（美国 US、日本 JP、新加坡 SG、香港 HK、英国 GB、埃及 EG、德国 DE、韩国 KR、台湾 TW、荷兰 NL、加拿大 CA、澳大利亚 AU），支持 10–50 节点数量切换与按国别筛选，上游代理账密保留在服务端不外泄。
- **真实可用的 SOCKS5 节点生成**：
  - 一键生成 **13 个分国家 SOCKS5 节点**（`127.0.0.1:1080` 自动优选 + `1081–1092` 固定分国端口）与多端口 `sing-box` 完整 `config.json`（含远程 DoH 防 DNS 泄露），可直接导出 `socks5://`、`tg://socks`、Clash Meta YAML、sing-box Outbounds 与 `/sub/<UUID>?type=socks` 订阅；
  - 若服务端配置了远端 `SOCKS5` / `EXIT_*` 落地出口，面板内同步列出并可单独管理。
- **多国独立落地 IP & 防 IP 检测**：支持为每个国家单独配置 `socks5://` / `http://` / `proxyip:port` / `nat64:`，支持 `LANDING_FIRST` 与 `STRICT_REGION`（严格锁区防 IP 漂移），并提供真实链路出口 IP / ASN / 机房风险一键核验。
- **cmliu/edgetunnel 级高可用隧道**：`hasIncomingData === false` 64KB 早期载荷重放重试、5 秒拨号与代理握手超时控制、多 `PROXYIP` 轮询、SOCKS5/HTTP CONNECT 隧道、NAT64 与双 DoH UDP DNS。
- **抗主动探测部署**：支持 `ADMIN_PATH` 隐藏后台、`HIDE_SUB` 隐藏订阅入口、`WS_PATH` 校验隧道路径、多页面伪装站点 / `FAKE_WEBSITE` 透明反代（重写重定向头）、扫描器 UA 与敏感路径（`/.env`、`/wp-login.php` 等）拦截、常量时间鉴权与登录防暴破限流。

## 文档

- [完整部署、必配项、KV/UUID 单独说明与排错指南](docs/DEPLOY.md)
