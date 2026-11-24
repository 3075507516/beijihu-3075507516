# 北极狐：最新部署、必配项、KV/UUID 说明与使用指南

本文适用于当前最新版本，完整涵盖 **VLESS 12 国订阅、多国落地 IP 与防检测、SOCKS5 节点生成、以及抗主动探测伪装部署**。

---

## 一、先看核心结论：哪些必须配置？是否要绑定 KV 和 UUID？

### 1. 必须要配置的项目（缺一不可，未配会返回 HTTP 503）

| 配置项 | 类型 | 是否必须 | 说明 |
|---|---|---|---|
| **`UUID`** | 加密变量 (Secret) | **必须配置** | 标准 36 位 UUIDv4（例如 `86c50e3a-5b87-49dd-bd20-03c7f2735e40`）。用于 VLESS 客户端握手鉴权与订阅链接 `/sub/<UUID>` 验证。**本仓库无内置兜底 UUID，未配置或格式错误会直接返回 503。** |
| **`PASSWORD`** | 加密变量 (Secret) | **必须配置** | 管理控制台登录密码。请设置高强度唯一密码（不要使用 `admin` 等弱密码）。**即使后续绑定了 KV 或 D1，在存储中尚未写入密码前也必须配置 `PASSWORD`，否则无法首次登录。** |

> 快捷生成 UUID：`node -e "console.log(crypto.randomUUID())"`，或在部署后打开登录页点击「重新生成」并复制。

---

### 2. 单独说明：是否需要绑定 KV？KV 和 UUID 是什么关系？

很多人容易把 **`UUID`** 和 **`KV`** 混淆，两者作用完全不同，**不能互相替代**：

- **`UUID` 是身份鉴权密钥（Secret 环境变量）**：
  - **必须配置**。就像你的门锁密码，用于验证哪些 VLESS 客户端和订阅链接被允许连接。
  - 只需在 Cloudflare 控制台 **Variables and Secrets** 添加（或用 `wrangler secret put UUID`），不需要创建任何数据库或 KV 命名空间。

- **`KV` 是 Cloudflare 键值持久化存储（Binding 绑定）**：
  - **不是强制必选**！不绑定 KV，核心代理隧道、12 国节点生成、订阅导出（VLESS & SOCKS5）、落地环境变量配置（`EXIT_US` 等）、出口 IP 检测和抗探测伪装都可以正常使用。
  - **但在以下两种场景强烈建议绑定 KV（或 D1 数据库）**：
    1. 你希望在网页控制台 **「🌍 落地 IP 与防检测」** 中**在线填写/修改美国、日本、新加坡、香港、英国、埃及等各国落地 IP 并永久保存**（未绑定 KV/D1 时，页面保存仅存在于当前 Worker 实例内存中，Worker 冷启动或跨节点调度后会重置，只能改用环境变量 `EXIT_US` 等持久化）。
    2. 你希望在网页控制台 **「⚙️ 设置」** 中**在线修改面板登录密码**（未绑定 KV/D1 时会提示“当前未绑定 D1/KV，无法在线修改”，只能到 Cloudflare 环境变量里改 `PASSWORD`）。

#### 如何绑定 KV（二选一即可）

- **方式 A：Cloudflare 控制台图形化绑定（最简单）**
  1. 进入 Cloudflare Dashboard → **Storage & Databases → KV**，点击 **Create a namespace**，名称随意（例如 `baijihu-kv`）。
  2. 进入你的 Worker → **Settings → Bindings → Add → KV Namespace**。
  3. **Variable name（绑定变量名）必须严格填写为 `KV`**（全大写！否则程序读取不到），Namespace 选择刚创建的 `baijihu-kv`，保存并部署。

- **方式 B：`wrangler.toml` 绑定**
  1. 运行 `npx wrangler kv namespace create KV` 获取输出的 `id`。
  2. 打开仓库根目录 `wrangler.toml`，取消注释并填入你的 `id`：
     ```toml
     [[kv_namespaces]]
     binding = "KV"
     id = "替换为你的KV_NAMESPACE_ID"
     ```
  3. 执行 `npm run deploy` 发布即可生效。

> 存储读取优先级：**D1 数据库 (`DB`) → KV 命名空间 (`KV`) → 环境变量 (`PASSWORD` / `EXIT_*`)**。面板修改后的密码或落地配置会覆盖同名环境变量。

---

## 二、平台支持范围

本项目数据面使用 Cloudflare Workers 专有的 `cloudflare:sockets` TCP Socket API：

| 平台 / 方式 | 完整功能支持 | 说明 |
|---|---|---|
| **Cloudflare Workers + Wrangler CLI** | ✅ 完整支持（推荐） | 原生支持 `cloudflare:sockets`、Resilient Failover、多国落地 IP、WebSocket Early Data 与 KV 绑定 |
| **Cloudflare Pages（Direct Upload / Git）** | ✅ 可用 | 使用构建生成的 `_worker.js`（Advanced Mode）；同样支持环境变量与 KV Binding |
| **Cloudflare Workers 单文件粘贴** | ⚠️ 可用但不推荐 | 需先运行 `npm run build` 复制 `dist/worker.js`，手动配置 `UUID`/`PASSWORD` 与兼容日期 |
| 腾讯云 EdgeOne Pages / 阿里云 ESA Pages | ❌ 暂不支持完整隧道 | 两者不提供 `cloudflare:sockets` API 与 Cloudflare `fetch` 约定，仅适合验证静态文件构建 |

---

## 三、Cloudflare Workers 推荐部署步骤

### 1. 准备与本地试运行

要求 Node.js 20+（推荐 22 LTS）：

```bash
npm ci
npx wrangler login
```

在项目根目录创建 `.dev.vars`（已加入 `.gitignore`，切勿提交）：

```dotenv
UUID="粘贴你生成的标准UUIDv4"
PASSWORD="替换为你的高强度密码"
```

本地调试（默认运行在 `0.0.0.0:3000`）：

```bash
npm run dev
```

### 2. 设置必填 Secrets 并部署到线上

建议先配置好必填 Secrets 再发布：

```bash
npx wrangler secret put UUID
# 粘贴你的 UUID 回车
npx wrangler secret put PASSWORD
# 粘贴你的登录密码 回车

npm run deploy
```

（可选）如果你在 Cloudflare 控制台操作：
进入 **Workers & Pages → 选择 Worker → Settings → Variables and Secrets → Add**，分别添加类型均为 **Secret** 的 `UUID` 与 `PASSWORD`，然后点击 **Deploy** 发布新版本。

> 若未配置 `UUID` 或 `PASSWORD`，访问站点会收到 HTTP `503 配置错误`。

### 3. 是否需要配置自定义域名？（重要说明）

**结论：海外环境直连可选；中国大陆使用强烈建议（几乎必须）配置自定义域名。**

1. **为什么 `*.workers.dev` 和 `*.pages.dev` 在中国大陆不可靠？**
   - Cloudflare 分配的默认域名 `*.workers.dev`、`*.pages.dev` 在中国大陆长期存在 DNS 污染与 TLS SNI 阻断，直接连接大概率出现 `-1ms`、超时或“有延迟无网速（无真连接）”。
2. **自定义域名的双重作用**：
   - 将自己托管在 Cloudflare 的域名（如 `edge.yourdomain.com`）绑定到 Worker（**Workers & Pages → Settings → Domains & Routes → Add**）并在环境变量或面板「🇨🇳 大陆可用与真连接」填写 `DOMAIN=edge.yourdomain.com` 后，既可以绕过 `workers.dev` 默认封锁，也能作为配合 `PREFERRED_IPS`（优选 Cloudflare IP）使用的真实 TLS SNI 与 HTTP `Host` 请求头。
3. **没有独立域名时的临时替代方案**：
   - 若暂时没有自定义域名，但手头有已绑定 Workers 的第三方/自有域名或可访问入口，可仅在节点接入上配合 **优选 IP (`PREFERRED_IPS`) + TLS Fragment 分片 (`ENABLE_FRAGMENT`)** 或 **80 端口明文 WS 回退 (`INCLUDE_NOTLS`)** 测试；但要获得长期稳定的中国大陆可用性，**仍强烈建议绑定一个独立域名**。

---

## 四、重点：解决“节点没有真连接”与实现中国大陆可用

很多用户导入订阅后能看到 Ping 延迟，但点击「真连接测试 (HTTP 204)」失败或显示 `-1ms` / `无法打开网页`。本版本从协议内核到面板诊断全面解决了这一问题，打开控制台 **「🇨🇳 大陆可用与真连接」** 页签按以下 3 步排查即可：

### 第一步：区分“本地连不上 Cloudflare”还是“Worker 出站不通”

点击面板中的 **「⚡ 开始 2 阶段真连接诊断」**：
1. **阶段 1（`www.gstatic.com/generate_204`）失败**：
   - 说明 Worker 侧直连出现问题（极少数网络限制），或在客户端侧根本没连上 Worker 入口（DNS 污染 / `workers.dev` 被墙 / 客户端 TLS SNI 被阻断）。
   - **解决办法**：配置自定义域名 `DOMAIN`、填入适合本地运营商的 `PREFERRED_IPS`（优选 IP），并勾选开启 **TLS Fragment 分片 (`10-20,10-20,tlshello`)**。若部分严苛网络仍阻断 443 TLS 握手，可临时开启 **80 端口明文 WS 备用节点 (`INCLUDE_NOTLS`)**。
2. **阶段 1 通过，但阶段 2（`cp.cloudflare.com/generate_204`）失败**：
   - **这是 Cloudflare Workers 节点“没有真连接”最常见的原因！**
   - Cloudflare Workers 默认禁止通过直连 Socket 访问同属 Cloudflare CDN 的网站（如 `cp.cloudflare.com`、ChatGPT、各类套 CF 的网站及部分真连接测速接口），导致连接建立后直接被切断并返回 0 字节。
   - **解决办法**：在 **「🇨🇳 大陆可用与真连接」** 页中填入有效的 **`PROXYIP`（支持 `ip:port` 多个逗号分隔）** 或开启 **`NAT64=true`**，先点击 **「🧪 验证该 PROXYIP」** 确认返回 HTTP 204 成功，再保存并开启重试即可解决！

### 第二步：核对客户端（v2rayN / Clash / Shadowrocket / Nekobox）常见配置坑

- **真连接原理修复**：本版已在 VLESS 内核层修复了 **多条 UDP DNS 查询重复发送 VLESS 响应头导致 DNS 断流** 与 **客户端分帧发送首包时的 `WritableStream` 锁竞争冲突**，确保 v2rayN / Mihomo / sing-box 的 HTTP 204 真连接测速与浏览器 DNS 解析不再中途卡死。
- **v2rayN / Nekoray 用户提示**：如果开启了 **TLS Fragment**，请确认客户端核心使用 **Xray-core 1.8.1+** 或 **sing-box 1.9+**（旧版 v2ray-core 不识别 `fragment` 参数会导致导入报错或无法建连，此时在面板关闭 TLS Fragment 即可）。
- **本机系统时间**：TLS 握手要求本机系统时间与标准 UTC 时间误差不超过 90 秒，请开启系统自动对时。

---

## 五、SOCKS5 节点生成与使用说明

Cloudflare Workers 边缘网络只接受 HTTP/HTTPS/WebSocket 入站请求，不能直接把 Worker 的公网 443 端口当作原始 TCP SOCKS5 端口来连。为确保生成的每一个 SOCKS5 节点**真实可用、不造假**，本面板提供两种真实模式：

### 1. 多国本地/局域网桥接 SOCKS5 节点（零额外成本，开箱即用）
- 打开控制台 **「🔌 SOCKS 节点」** 页，面板会自动生成 **13 个真实可用的 SOCKS5 节点**：
  - `127.0.0.1:1080`：`⚡ 自动优选`（在 12 国 VLESS 节点间自动测速选优）
  - `127.0.0.1:1081` ~ `1092`：分别固定对应 **🇺🇸美国 (1081)、🇯🇵日本 (1082)、🇸🇬新加坡 (1083)、🇭🇰香港 (1084)、🇬🇧英国 (1085)、🇪🇬埃及 (1086)**、德国、韩国、台湾、荷兰、加拿大、澳大利亚 12 个热门国家！
- 可在页面顶部自定义：
  - **监听地址**：本机用填 `127.0.0.1`；局域网共享可填 `0.0.0.0`（**若开 `0.0.0.0` 请务必同时填写用户名和密码！**）
  - **起始端口**：默认 `1080`
  - **SOCKS5 用户名 / 密码**：可选，填写后会同步写入所有 `socks5://` 链接、`tg://socks` 链接与 `sing-box` 入站鉴权。
- 点击 **「⬇️ 下载 config.json」**（或复制完整配置），本机运行：
  ```bash
  sing-box run -c beijihu-singbox-socks5-config.json
  ```
  启动后即可把 `socks5://127.0.0.1:1081`（美国）、`1086`（埃及）等直接填入 **Telegram、指纹浏览器（AdsPower/BitBrowser 等）、curl 或 Python 脚本**，也可复制页面的 `tg://socks` 链接在 Telegram 中一键启用，或直接导入 **Clash Meta / sing-box** SOCKS5 节点配置。

### 2. 远端已配置 SOCKS5 落地节点
- 如果你在环境变量或「🌍 落地 IP 与防检测」中配置了真实的远端 `socks5://user:pass@ip:port`（例如 `SOCKS5` 或 `EXIT_US`/`EXIT_EG`），已登录的控制台「🔌 SOCKS 节点」中会自动将其一并列出（标记为「远端落地 SOCKS5」）。
- 为保护你的上游落地服务器密码安全，公开订阅 `/sub/<UUID>?type=socks` **默认仅输出本地桥接 SOCKS5 节点**；仅当你明确需要且设置环境变量 `ALLOW_REMOTE_SOCKS_SUB=true` 时，才可通过 `?type=socks&remote=1` 在订阅中附带远端 SOCKS5 出口。

---

## 六、多国落地 IP、解决 IP 检测与防侦测配置

### 1. 解决 IP 检测 / 纯净度 / DNS 泄露问题
- Cloudflare Workers 默认直连出口属于 Cloudflare 机房 IP（AS13335），部分流媒体、银行或严格站点会拦截。
- 进入面板 **「🌍 落地 IP 与防检测」**，可为 **美国 (US)、日本 (JP)、新加坡 (SG)、香港 (HK)、英国 (GB)、埃及 (EG)** 等 12 国分别填入干净的住宅/ISP `socks5://user:pass@ip:port`、`http://user:pass@ip:port` 或 `proxyip:port`（也可通过环境变量 `EXIT_US`、`EXIT_JP`、`EXIT_SG`、`EXIT_HK`、`EXIT_GB`、`EXIT_EG` 或 `EXIT_PROXIES` 批量配置）。
- 建议开启 `LANDING_FIRST=true`（优先走国家落地 IP 出站）与 `STRICT_REGION=true`（严格锁区，防止目标地区节点不通时回退到其他国家 IP）。
- 页面支持点击 **「检测出口 IP」** 或 **「🔍 一键检测核心 6 国出口 IP」**，通过真实链路测量出口 IP、国家归属、ISP/ASN 与机房风险标识。
- 导出的 `sing-box` 本地桥接配置内置远程 DoH (`https://1.1.1.1/dns-query`) + `dns-out` 路由规则，从客户端侧杜绝本地 DNS 泄露。

### 2. 完美抗主动探测部署建议（推荐生产开启）
建议在生产环境配置以下抗侦测变量：
- `ADMIN_PATH=/console-你的随机串`：隐藏登录页与管理面板（访问根路径 `/` 将返回伪装网站，探测不到登录表单）。
- `HIDE_SUB=true`：隐藏根路径 `/sub/...`，仅允许通过 `${ADMIN_PATH}/sub/<UUID>` 拉取订阅。
- `WS_PATH=/api/v1/stream-随机串`：限制仅匹配该 WebSocket 路径的握手进入 VLESS 核心，其余 WS 请求统一返回伪装响应。
- `FAKE_WEBSITE=https://你的目标合规网站`（或使用默认内置 `CAMOUFLAGE_MODE=blog` / `docs` / `nginx`）：对所有未授权访问、错误/无效 UUID、扫描器 UA（Nuclei/Shodan/Censys/sqlmap 等）及敏感路径探针（`/.env`、`/.git`、`/wp-login.php`）返回伪装站或 Nginx 404，并自动剥离敏感头、重写上游 `Location` 重定向。

---

## 七、完整环境变量参考

| 变量名 | 是否必填 | 默认值 | 用途说明 |
|---|---|---|---|
| **`UUID`** | **必填 (Secret)** | 无 | VLESS 鉴权 & 订阅路径验证（标准 UUIDv4），缺失返回 503 |
| **`PASSWORD`** | **必填 (Secret)** | 无 | 管理面板登录密码（首次登录必配），缺失返回 503 |
| `KV` (Binding) | 选填 (推荐) | 无 | KV 命名空间绑定（变量名必须为 `KV`），用于在线改密、保存各国落地 IP 与大陆连接设置 |
| `DOMAIN` | 选填 (大陆必设) | 当前域名 | VLESS TLS SNI 与 Host（强烈建议填已绑定的自有域名） |
| `PREFERRED_IPS` | 选填 | 空 | 经目标网络实测可用的优选接入入口，格式 `IP或域名:端口#备注`（逗号/换行分隔） |
| `ENABLE_FRAGMENT` | 选填 | `false` | 设为 `true` 时生成的 VLESS TLS 链接自动附带 `fragment=10-20,10-20,tlshello`（抗 SNI 干扰） |
| `INCLUDE_NOTLS` | 选填 | `false` | 设为 `true` 时在订阅中额外附带 80 端口明文 WS 备用节点 |
| `ADMIN_PATH` | 选填 (强烈建议) | 空 | 隐藏后台路径前缀（如 `/my-admin-9x2k`），启用后根路径完全伪装 |
| `HIDE_SUB` | 选填 | `false` | 配合 `ADMIN_PATH` 使用，设为 `true` 后订阅入口隐藏到 `${ADMIN_PATH}/sub/<UUID>` |
| `WS_PATH` | 选填 (建议) | `/?ed=2560` | 自定义 WebSocket 校验路径 |
| `FAKE_WEBSITE` | 选填 | 空 | 对非代理/未授权请求执行透明反代的目标网站 URL |
| `CAMOUFLAGE_MODE` | 选填 | `blog` | 未设置 `FAKE_WEBSITE` 时的本地伪装形态：`blog` / `docs` / `nginx` |
| `PROXYIP` | 选填 | 空 | 全局兜底 ProxyIP（支持多节点逗号分隔、`ip:port`、`[ipv6]:port`） |
| `SOCKS5` / `UPSTREAM_PROXY` | 选填 | 空 | 全局上游 SOCKS5 或 HTTP CONNECT 代理 |
| `SOCKS5_RELAY` | 选填 | `false` | 设为 `true` 时全局流量优先走上游代理 |
| `LANDING_FIRST` | 选填 | `false` | 设为 `true` 时优先走落地代理再尝试直连 |
| `STRICT_REGION` | 选填 | `false` | 设为 `true` 时严格锁区，禁止跨国回退 |
| `NAT64` | 选填 | 空 | 设为 `true` 启用默认 NAT64 IPv6 兜底或填自定义前缀 |
| `DOH_URL` | 选填 | Cloudflare/Google DoH | 自定义 UDP DNS 解析用 DoH 地址 |
| `EXIT_US` / `EXIT_JP` / `EXIT_SG` / `EXIT_HK` / `EXIT_GB` / `EXIT_EG` 等 | 选填 | 空 | 按国家指定独立落地出口（支持 `socks5://`、`http://`、`ip:port`、`nat64:`） |
| `EXIT_PROXIES` | 选填 | 空 | 统一配置多国落地出口（JSON 或 `CC=值` 多行格式） |
| `ALLOW_REMOTE_SOCKS_SUB` | 选填 | `false` | 是否允许 `/sub/<UUID>?type=socks&remote=1` 附带远端 SOCKS5 落地出口 |

---

## 八、常用运维命令与故障排查

```bash
npm ci                     # 安装依赖
npm run dev                # 本地开发服务器 (0.0.0.0:3000)
npm run build              # 构建 _worker.js 与 dist/worker.js
npm run package:pages      # 打包 Cloudflare Pages ZIP (beijihu-pages.zip)
npm test                   # 运行全部单元测试
npm run lint               # ESLint 检查
npm run deploy             # 发布到 Cloudflare Workers
npx wrangler tail          # 查看线上实时运行日志
```

- **打开网站提示 `503 配置错误`**：检查是否已在 Worker 当前生产版本的 **Variables and Secrets** 中设置了标准 36 位 `UUID` 和 `PASSWORD`（注意变量名全大写），设置后需重新发布生效。
- **在线保存各国落地 IP 后重启消失**：说明尚未绑定 KV（或 D1）；请按第二节步骤绑定变量名为 `KV` 的 KV Namespace 后重新部署。
- **登录页面点击“本机测试”或客户端超时**：先用控制台「⚡ 从本机测试隧道」确认浏览器到 Worker 的 WebSocket 链路是否可达；若 WebSocket 通但目标网站不通，检查落地 SOCKS5/`PROXYIP` 是否有效，或在「🌍 落地 IP 与防检测」点击「检测出口 IP」排查。
