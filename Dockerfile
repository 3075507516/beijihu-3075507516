# 北极狐 · Docker 轻量生产镜像
# 直接运行原生 Node.js server.mjs（无需安装重型 wrangler/workerd 运行时），
# 原生支持 VLESS / Shadowsocks over WebSocket、UDP-over-WSS、VPS WireGuard 一键注册及 /data 持久化存储。
FROM node:22-bookworm-slim

LABEL org.opencontainers.image.title="beijihu-cf-vpn" \
      org.opencontainers.image.description="北极狐 · 多协议抗探测代理与 WireGuard/WARP 控制面板"

WORKDIR /app

# 安装 CA 根证书与 wireguard-tools（支持容器/宿主机 wg CLI 与 TLS 探测）
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates wireguard-tools iproute2 && \
    rm -rf /var/lib/apt/lists/*

# 仅安装生产依赖（体积更小、构建更快）
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force

COPY . .

# 1777 允许非 root PaaS UID（如 cloady.io / ClawCloud）安全写入 /data/kv.json
RUN mkdir -p /data && chmod 1777 /data

ENV NODE_ENV="production" \
    DEPLOY_PLATFORM="docker" \
    DATA_DIR="/data" \
    HOST="0.0.0.0" \
    PORT="8787"

EXPOSE 8787

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||8787)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

CMD ["node", "server.mjs"]
