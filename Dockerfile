# 北极狐 · Docker 轻量生产镜像
# 直接运行原生 Node.js server.mjs（无需安装重型 wrangler/workerd 运行时），
# 原生支持 VLESS / Shadowsocks over WebSocket、多国落地 IP、VPS WireGuard 注册及 /data 持久化。
FROM node:22-bookworm-slim

WORKDIR /app

# 仅安装生产依赖（带重试与缓存清理，兼容 amd64/arm64 架构与非 BuildKit 环境）
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund --fetch-retries=5 --cache /tmp/.npm \
  && rm -rf /tmp/.npm

# 仅复制 Node 运行时所需文件，减小镜像体积
COPY server.mjs ./
COPY src ./src

# 确保 /data 与备用 /app/data 对非 root 容器可写
RUN mkdir -p /data /app/data && chmod -R 0777 /data /app/data

ENV NODE_ENV="production" \
    DEPLOY_PLATFORM="docker" \
    DATA_DIR="/data" \
    HOST="0.0.0.0" \
    PORT="8787"

EXPOSE 8787

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || 8787) + '/healthz').then((r) => process.exit(r.status === 200 ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "server.mjs"]
