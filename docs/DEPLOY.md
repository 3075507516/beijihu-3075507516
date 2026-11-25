# 北极狐：最新部署、PROXYIP 教程、多国落地切换与多平台使用指南

本文适用于当前最新版本，完整涵盖 **VLESS / Trojan / Shadowsocks (AEAD + v2ray-plugin) + WebSocket + TLS 1.3 三协议（默认 10 个优选 IP 节点）**、**10 个内置可选 `PROXYIP` 与自获取教程**、**VLESS 国家落地 IP 更换指南**、以及 **Cloudflare Workers / Pages、Docker / Caddy、Vercel、Render、Railway、Fly.io** 多平台部署方案。

---

## 一、先看核心结论：哪些必须配置？是否要绑定 KV 和 UUID？

### 1. 必须要配置的项目（缺一不可，未配会返回 HTTP 503）

| 配置项 | 类型 | 是否必须 | 说明 |
|---|---|---|---|
| **`UUID`** | 加密变量 (Secret) | **必须配置** | 标准 36 位 UUIDv4（例如 `86c50e3a-5b87-49dd-bd20-03c7f2735e40`）。用于 VLESS 客户端握手鉴权、默认 Trojan/SS 派生密码与订阅路径 `/sub/<UUID>` 验证。**本仓库无内置兜底 UUID，未配置或格式错误会直接返回 503。** |
| **`PASSWORD`** | 加密变量 (Secret) | **必须配置** | 管理控制台登录密码。请设置高强度唯一密码（不要使用 `admin` 等弱密码）。**即使后续绑定了 KV、D1 或本地磁盘存储，在存储尚未写入密码前也必须配置 `PASSWORD`，否则无法首次登录。** |

> 快捷生成 UUID：`node -e "console.log(crypto.randomUUID())"`，或在部署后打开登录页点击「重新生成」并复制。

---

### 2. 单独说明：是否需要绑定 KV？KV 和 UUID 是什么关系？

很多人容易把 **`UUID`** 和 **`KV`** 混淆，两者作用完全不同，**不能互相替代**：

- **`UUID` 是身份鉴权密钥（Secret 环境变量）**：
  - **必须配置**。就像你的门锁密码，用于验证哪些代理客户端和订阅链接被允许连接。
  - 在 Cloudflare 只需添加为环境变量/Secret；在 Docker/Render/Railway/Vercel 只需写入环境变量，无需建库。

- **`KV` 是持久化键值存储（Cloudflare KV Binding / Docker `/data/kv.json`）**：
  - **不是强制必选**！不绑定 KV，三协议代理隧道、默认 10 个优选 IP 节点生成、订阅导出（VLESS / Trojan / Shadowsocks）、环境变量落地配置（`EXIT_US` 等）、内置 10 个 `PROXYIP` 穿透、出口 IP 检测和抗探测伪装都可以正常使用。
  - **但在以下场景强烈建议启用持久化（Cloudflare 绑定 `KV` / Docker 挂载 `/data` 卷）**：
    1. 在网页控制台 **「🌍 落地 IP 与防检测」** 中**在线填写或切换美国、日本、新加坡、香港、英国、埃及等各国落地 IP 并永久保存**。
    2. 在网页控制台 **「🇨🇳 大陆可用与真连接」** 中保存自定义 `DOMAIN`、`PREFERRED_IPS` 和一键选中的 `PROXYIP`。
    3. 在网页控制台 **「⚙️ 设置」** 中**在线修改面板登录密码**。

#### 如何绑定 Cloudflare KV（二选一）

- **方式 A：Cloudflare 控制台图形化绑定（最简单）**
  1. 进入 Cloudflare Dashboard → **Storage & Databases → KV**，点击 **Create a namespace**（例如 `baijihu-kv`）。
  2. 进入你的 Worker / Pages → **Settings → Bindings → Add → KV Namespace**。
  3. **Variable name（绑定变量名）必须严格填写为 `KV`**（全大写），Namespace 选择刚创建的 `baijihu-kv`，保存并部署。

- **方式 B：`wrangler.toml` 绑定**
  1. 运行 `npx wrangler kv namespace create KV` 获取输出的 `id`。
  2. 打开仓库根目录 `wrangler.toml`，取消注释并填入你的 `id`：
     ```toml
     [[kv_namespaces]]
     binding = "KV"
     id = "替换为你的KV_NAMESPACE_ID"
     ```
  3. 执行 `npm run deploy` 发布生效。

> 存储读取优先级：**D1 数据库 (`DB`) → KV / 磁盘 KV (`KV`) → 环境变量 (`PASSWORD` / `EXIT_*` / `PROXYIP`)**。

---

## 二、多平台部署与方式支持一览

本版本已把 `cloudflare:sockets` 从公共逻辑解耦，统一支持以下平台与部署方式：

| 平台 / 方式 | 代理隧道 (WS) | 面板 & `/sub` 订阅 Hub | 持久化方案 | 核心说明 |
|---|---|---|---|---|
| **Cloudflare Workers + Wrangler** | ✅ 完整支持（推荐） | ✅ 完整支持 | KV / D1 | 免费全球 CDN 边缘节点，适合配合自定义域名 + 10 个优选 IP 使用 |
| **Cloudflare Pages (`_worker.js`)** | ✅ 完整支持（推荐） | ✅ 完整支持 | KV / D1 | `npm run build` 输出 `public/_worker.js`，或 `npm run package:pages` 生成直传压缩包 |
| **Docker / Docker Compose (+ Caddy)** | ✅ 完整支持（推荐） | ✅ 完整支持 | `/data/kv.json` 卷 | 原生 Node 22 (`server.mjs`)，无 CF CDN 限制、无需 `PROXYIP` 即可直连所有站点 |
| **Render / Railway / Fly.io** | ✅ 完整支持 | ✅ 完整支持 | 本地文件 / 挂载盘 | 仓库已内置 `render.yaml`、`railway.json`、`fly.toml`，一键导入即可运行 |
| **Vercel (`vercel.json` + `api/index.js`)** | ❌ Serverless 不支持入站长连接 WS | ✅ 完整支持 | 环境变量 | 完整提供管理面板、`/sub/<UUID>` 订阅分发、WARP 注册与真连接/ProxyIP 出站测速；数据面流量请配合 Cloudflare Workers 或 Docker 实例域名使用 |

---

## 三、各平台详细部署教程

### 方式 1：Cloudflare Workers（推荐）

```bash
npm ci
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
  - 在 Pages **Settings → Environment variables / Secrets** 中添加 `UUID` 与 `PASSWORD`（建议同时在 **Bindings** 中绑定 `KV`）。
- **Direct Upload 手动上传**：
  - 本地运行 `npm run package:pages` 生成 `beijihu-pages.zip`，上传到 Cloudflare Pages 即可。

### 方式 3：Docker / Docker Compose 部署（含 Caddy 自动 HTTPS）

Docker 版运行 `server.mjs`，直接由你的 VPS 网卡发起 TCP 出站，**不存在 Cloudflare 同网段自连限制**。

1. 准备 `.env` 文件（可参考 `.env.example`）：
   ```dotenv
   UUID=86c50e3a-5b87-49dd-bd20-03c7f2735e40
   PASSWORD=请替换为高强度密码
   PREFERRED_IPS=direct
   # 若为纯 VPS 直连不经过 Cloudflare CDN，建议设 PREFERRED_IPS=direct 直接连接你的域名；
   # 若套了 Cloudflare CDN（橙云），删掉这一行即可自动使用内置 10 个 Cloudflare 优选 IP。
   ```
2. **基础容器启动（反代已在前置 Nginx/宝塔/1Panel 时）**：
   ```bash
   docker compose up -d --build
   # 监听 8787 端口，KV 持久化自动保存在 docker volume `beijihu_data:/data`
   ```
3. **自带 Caddy 全自动 HTTPS 证书启动（全新裸机推荐）**：
   修改 `Caddyfile` 中的域名为你已解析到本机的域名，然后执行：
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

---

## 四、默认 10 个 VLESS 优选 IP 与 Shadowsocks 节点说明

### 1. VLESS 默认 10 个优选 IP 节点
- 从本版本开始，即使你完全不填 `PREFERRED_IPS`，面板与 `/sub/<UUID>` 也会自动用 **10 个内置 Cloudflare Anycast 优选 IPv4**（覆盖 `104.16.x`、`104.17.x`、`104.18.x`、`104.21.x`、`104.24.x`、`172.64.x`、`172.67.x`、`162.159.x`、`188.114.x`、`198.41.x`）轮询分配给 12 个热门国家节点。
- 你也可以在控制台 **「🇨🇳 大陆可用与真连接」** 点击：
  - **「✨ 填入 10 个默认优选 IP」**：把这 10 个默认地址填入输入框，方便微调或删减。
  - **「🔗 设为直连原域名 (direct)」**：如果你部署在 **Docker / VPS（未套 Cloudflare CDN）**，点击该按钮可把所有节点入口直接指向你的服务器域名。

### 2. Shadowsocks 节点（已替换原 SOCKS 节点）
- 原先的本地桥接 SOCKS 页面已全面升级为 **原生 Shadowsocks (`aes-128-gcm` + `v2ray-plugin` WebSocket + TLS 1.3)**。
- 服务器会在同一端口自动识别 **VLESS**、**Trojan** 与 **Shadowsocks AEAD**，复用完全相同的多级故障转移、`PROXYIP` CDN 穿透、NAT64 与国家落地出口引擎。
- 默认 Shadowsocks 连接密码与 `TROJAN_PASSWORD` / `UUID` 保持一致；如需独立密码，可配置环境变量 `SS_PASSWORD`。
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

## 六、VLESS / Trojan / Shadowsocks 节点如何更换国家落地 IP？

所有节点默认通过部署节点直接出站；当你需要让某个 VLESS 节点固定显示为 **美国 / 日本 / 新加坡 / 香港 / 英国 / 埃及** 等国家住宅或纯净 IP（解决 TikTok、GPT、流媒体或银行风控检测）时，按以下任意一种方式即可完成切换：

1. **方式 1：直接在代理客户端切换对应国家节点（最简单）**
   - 订阅链接 `/sub/<UUID>` 默认输出 **12 个国家/地区** 的节点，每个节点的 WebSocket `path` 中都已经自带 `?region=US`、`?region=JP`、`?region=EG` 等参数。
   - 在 v2rayN / Shadowrocket / Clash Meta / Nekobox 里**切换到对应国家名称的节点**，服务端就会自动读取该国绑定的落地出口；若需要临时只拉某个国家的订阅，还可以使用 `/sub/<UUID>?region=JP,SG`。

2. **方式 2：在控制台为各国绑定独立“落地 IP”（推荐永久方案）**
   - 登录网页面板 → 进入 **「🌍 落地 IP 与防检测」** 页签；
   - 找到目标国家卡片（如 `🇺🇸 美国`、`🇯🇵 日本`、`🇸🇬 新加坡`、`🇭🇰 香港`、`🇬🇧 英国`、`🇪🇬 埃及` 等），在输入框填入你购买或自建的干净落地代理：
     - 标准格式：`socks5://用户名:密码@落地IP:端口` 或 `http://用户名:密码@落地IP:端口`
     - 纯反代格式：`落地PROXYIP:端口` 或 `nat64:true`
     - 可填多个实现备选（逗号分隔）：`socks5://user:pass@1.2.3.4:1080, 5.6.7.8:443`
   - 点击 **「保存所有落地配置」**（如已绑定 KV 或使用 Docker `/data` 卷，配置将永久保存；**无需重新生成或再次导入订阅链接，已有订阅里的对应国家节点会自动切换新落地 IP**）。
   - 如希望绝对锁死国家（防止某国落地故障时回退到 Cloudflare 默认 IP 导致暴露地区），请将环境变量 `STRICT_REGION=true` 与 `LANDING_FIRST=true` 打开。

3. **方式 3：通过环境变量永久指定（无 KV 时推荐）**
   - 在 Cloudflare / Docker / Render / Railway 环境变量里直接添加：
     - `EXIT_US`、`EXIT_JP`、`EXIT_SG`、`EXIT_HK`、`EXIT_GB`、`EXIT_EG`、`EXIT_DE`、`EXIT_KR`、`EXIT_TW`、`EXIT_NL`、`EXIT_CA`、`EXIT_AU`
     - 或使用统一的 `EXIT_PROXIES`（支持 JSON 或换行 `US=socks5://...`）。

4. **方式 4：手动临时修改单条节点链接里的 `?region=` 参数**
   - 如果你当前只复制了一条 VLESS 链接到客户端，想快速换另一个已经配置好落地 IP 的国家，只需编辑该节点传输设置里的 **WebSocket 路径 (path)**，把其中的 `region=US` 改为 `region=JP` 或 `region=EG`（加 `&strict=1` 可强制锁区）并重连即可。

5. **核验落地 IP 是否切换成功**：
   - 在控制台 **「🌍 落地 IP 与防检测」** 点击各国卡片上的 **「检测出口 IP」**（或顶部「🔍 一键检测核心 6 国出口 IP」），面板会真实走该国出站链路测出当前出口 IP、国家、ASN 与是否为机房 IP。

---

## 六之二、TCP 真连接修复清单（为什么本版能彻底解决假通/-1ms）

1. **三协议 0-RTT Early Data 全兼容**：`decodeEarlyData` 同步放行 VLESS (`>=24B`)、Trojan (`56位hex + CRLF`) 与 Shadowsocks AEAD（`>=57B`，含盐值首字节为 `0x00` 时的分片等待保护），并强制在 `v2ray-plugin` 中附加 `mux=0`，避免 SMUX 多路复用破坏 SS 流。
2. **首包 4.5 秒卡死自动故障转移**：代理内核建立 TCP 连接后，若 4500ms 内未收到对端首包（常见于半开黑洞连接），会自动断开并切换下一个 `PROXYIP` / `NAT64` 候选；收到首包后即解除限时，保障长连接下载与流媒体不中断。
3. **443 / 80 端口自动回退与双模式真连接核验**：
   - 当 `PROXYIP` 强制写了 `:443`，客户端请求 `http://.../generate_204`（端口 `80`）时，内核会自动追加同主机的 `:80` 回退尝试；
   - 真连接探测先测 HTTP `200/204`，若中转机仅反代 443 TLS 端口（常见于大量可用社区 `PROXYIP`），会自动切换发送标准 TLS ClientHello (`SNI=cp.cloudflare.com`) 并校验 ServerHello + 证书有效性，不再把可用节点误判为失败，也不再放行 `HTTP 403/502` 假绿灯。

---

## 六之三、WireGuard over HTTPS/TLS 1.3 + WebSocket（TCP 443 防 UDP 封锁）与多国落地池

原生 WireGuard 使用 UDP `2408` / `51820` 端口，特征明显且在受限网络或运营商高峰期极易被直接封锁或限速。

### 1. WireGuard 全流量套壳 HTTPS/TLS 1.3 + WebSocket (TCP 443)
- 在面板 **「🛡️ WARP 与多国落地池」** 打开开关 **`🔒 WireGuard 全流量走 HTTPS/TLS 1.3 + WebSocket 隧道 (TCP 443)`**（默认开启）。
- 导出 **sing-box 完整配置** 时，生成的 `warp` 与各国 WireGuard 出站都会绑定前置 `detour: "wss-tls-tunnel"`（基于当前节点同款的 `VLESS + WebSocket + TLS 1.3 TCP 443` 隧道），所有 WireGuard UDP 载荷全部封装进标准 443 HTTPS/WSS 会话中传输。
- **隐藏源站 IP vs 真实 UDP 中继说明**：
  - **Docker / Node (`server.mjs`) 部署（推荐搭配 Cloudflare CDN 橙云）**：Node 运行时内置 `nodeUdpConnect` 完整 UDP-over-WSS 中继，客户端走 **Cloudflare CDN TCP 443** 隐藏你的 VPS 本机 IP，服务端解包后转发标准 WireGuard UDP；
  - **纯 Cloudflare Workers / Pages 部署**：CF Workers 的 `cloudflare:sockets` 不支持向公网任意端口（如 `2408`/`51820`）发送原生 UDP；此时若自建 VPS 仅需把 `wstunnel` / `server.mjs` 部署在 VPS 上，前端域名托管在 Cloudflare 开启橙云（Proxy），即可同样隐藏 VPS 本机 IP 并在 443 端口穿透 UDP。

### 2. 多国 WireGuard 落地 IP 池开关（`wg-us.conf` / `wg-jp.conf` / `wg-hk.conf` / `warp.conf` / `direct`）

> **核心思路**：不要把 WARP 导出的节点当成固定国家出口，而是把多个自建 VPS 的 WireGuard 节点做成不同出口池，再用 **DNS + 策略路由** 把指定域名送进对应节点：
> - `wg-us.conf` → 美国 VPS，固定落地美国原生/住宅 IP
> - `wg-jp.conf` → 日本 VPS，固定落地日本 IP
> - `wg-hk.conf` → 香港 VPS，固定落地香港 IP
> - `warp.conf` → Cloudflare WARP，出口由 Cloudflare 智能调度
> - `direct` → 国内域名、本地局域网与 CDN 运维流量直连

#### 面板使用步骤：
1. 打开开关 **「🌐 开启 WireGuard 多国落地 IP 池与策略路由」**；
2. 分别粘贴美国、日本、香港（可选新加坡、英国）自建 VPS 的标准 `.conf` 配置（支持自动识别 `PrivateKey` / `Address` / `PublicKey` / `Endpoint` / `MTU` / `Reserved`，或直接从已有 `wg-us.conf` 解析导入）；
3. 根据需要微调 **🇺🇸/🇯🇵/🇭🇰 国家分流域名**、**⚡ WARP 调度域名**、**🏠 直连域名** 以及 **未命中默认出口池**；
4. 点击 **「💾 保存并生成多国路由配置」**，即可一键复制或下载：
   - **完整 `sing-box` 策略路由 JSON**：内置每个国家的专属 DoH DNS 分流规则、`route.rules` 域名分流、WireGuard 出站池与 `wss-tls-tunnel`（TCP 443 WSS 隧道）；
   - **标准 `.conf` 独立文件**（`wg-us.conf`、`wg-jp.conf`、`wg-hk.conf`、`warp.conf`）；
   - **原生 `wstunnel` 一键启动命令**（`wss://你的域名:443` 映射本地 UDP，便于 Linux / macOS / 路由器原版 WireGuard 直接使用）。

---

## 七、是否需要配置自定义域名？（中国大陆重点提示）

- **海外直连环境**：可选。
- **中国大陆使用**：**强烈建议（几乎必须）配置自定义域名**。
  - 原因：Cloudflare 分配的 `*.workers.dev`、`*.pages.dev` 在中国大陆普遍存在 DNS 污染与 TLS SNI 阻断，会直接表现为 `-1ms` 或无真连接。
  - 配置方法：将托管在 Cloudflare 的个人域名绑定到 Worker/Pages（或指向你的 Docker 服务器），在环境变量或控制台「🇨🇳 大陆可用与真连接」填写 `DOMAIN=你的域名`，再配合默认的 **10 个优选 IP**、**10 个内置 `PROXYIP`** 与 **TLS Fragment 分片 (`10-20,10-20,tlshello`)**，即可稳定真连接。

---

## 八、完整环境变量参考

| 变量名 | 是否必填 | 默认值 | 用途说明 |
|---|---|---|---|
| **`UUID`** | **必填 (Secret)** | 无 | VLESS 鉴权 & 订阅路径验证（标准 UUIDv4），缺失返回 503 |
| **`PASSWORD`** | **必填 (Secret)** | 无 | 管理面板登录密码（首次登录必配），缺失返回 503 |
| `KV` (Binding / `KV_FILE`) | 选填 (推荐) | 无 / Docker `/data/kv.json` | 持久化保存修改密码、大陆设置与各国落地 IP |
| `DOMAIN` | 选填 (大陆必设) | 当前请求域名 | TLS SNI 与 WS Host（强烈建议填已绑定的自有域名） |
| `PREFERRED_IPS` | 选填 | 内置 10 个 CF 优选 IP | 优选接入入口，格式 `IP:端口#备注`（逗号/换行分隔）；填 `direct` 时直连原域名 |
| `PROXYIP` | 选填 | 内置社区双主线 | 全局兜底 ProxyIP（支持多节点逗号分隔、`ip:port`、`[ipv6]:port`；填 `none` 禁用） |
| `TROJAN_PASSWORD` | 选填 | 同 `UUID` | Trojan over WS+TLS 专用连接密码 |
| `SS_PASSWORD` | 选填 | 同 `TROJAN_PASSWORD` / `UUID` | Shadowsocks (`aes-128-gcm` + `v2ray-plugin`) 连接密码 |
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
| `PORT` / `HOST` / `DATA_DIR` / `DEPLOY_PLATFORM` | 选填 (Docker/Node) | `8787` / `0.0.0.0` / `/data` | Node.js / Docker / Render / Railway 运行参数 |

---

## 九、常用运维命令

```bash
npm ci                     # 安装依赖
npm run dev                # 本地开发预览 (0.0.0.0:3000)
npm start                  # 启动独立 Node.js 服务 (server.mjs，Docker/VPS 使用)
npm run build              # 构建 Cloudflare _worker.js 与 dist/worker.js
npm run package:pages      # 打包 Cloudflare Pages ZIP (beijihu-pages.zip)
npm test                   # 运行全部单元测试
npm run lint               # ESLint 检查
npm run deploy             # 发布到 Cloudflare Workers
```
