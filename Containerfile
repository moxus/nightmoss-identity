FROM docker.io/library/node:24-bookworm-slim AS build
WORKDIR /src
RUN corepack enable
COPY . .
RUN pnpm install --frozen-lockfile && pnpm build \
 && pnpm --filter @nightmoss-identity/server deploy --prod --legacy /out

FROM docker.io/library/node:24-bookworm-slim
ENV NODE_ENV=production \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning \
    IDENTITY_DATA_DIR=/data \
    IDENTITY_CONFIG_FILE=/config/identity.json \
    IDENTITY_HTTP_HOST=0.0.0.0 \
    IDENTITY_HTTP_PORT=8080
WORKDIR /app
COPY --from=build /out /app
RUN mkdir -p /data /config && echo '{}' > /config/identity.json \
 && chown -R node:node /data \
 && printf '#!/bin/sh\nexec node /app/dist/admin.js "$@"\n' > /usr/local/bin/idctl \
 && chmod +x /usr/local/bin/idctl
USER node
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:8080/health/ready').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "/app/dist/main.js"]
