# syntax=docker/dockerfile:1

FROM node:20-bookworm-slim AS build
WORKDIR /app
ENV PNPM_HOME=/pnpm
ENV PATH=$PNPM_HOME:$PATH
RUN corepack enable \
    && apt-get update \
    && apt-get install -y --no-install-recommends python3 make g++ ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ENV NODEJS_ORG_MIRROR=https://npmmirror.com/mirrors/node \
    npm_config_disturl=https://npmmirror.com/mirrors/node \
    npm_config_build_from_source=true

# 先只复制清单，源码变化不会让 pnpm install / 原生模块编译缓存失效
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc tsconfig.base.json ./
COPY apps/api/package.json apps/api/package.json
COPY apps/web/package.json apps/web/package.json
COPY sandbox-runner/package.json sandbox-runner/package.json
COPY packages/core/package.json packages/core/package.json
COPY packages/llm/package.json packages/llm/package.json
COPY packages/shared/package.json packages/shared/package.json
COPY packages/sandbox-client/package.json packages/sandbox-client/package.json
RUN corepack pnpm install --frozen-lockfile

COPY . .
RUN VITE_BASE=/skillsecurity/ corepack pnpm build

FROM node:20-bookworm-slim AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    WEB_DIST=/app/apps/web/dist

# Git 摄入需要真实 git 二进制；slim 镜像默认没有。
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/apps/api/node_modules ./apps/api/node_modules
COPY --from=build /app/sandbox-runner/node_modules ./sandbox-runner/node_modules
COPY --from=build /app/apps/api/dist ./apps/api/dist
COPY --from=build /app/apps/web/dist ./apps/web/dist
COPY --from=build /app/sandbox-runner/dist ./sandbox-runner/dist
COPY --from=build /app/package.json ./package.json

RUN mkdir -p /app/data /tmp/skillsecurity-run \
    && chown -R node:node /app/data /tmp/skillsecurity-run
USER node
EXPOSE 8787
CMD ["node", "apps/api/dist/index.js"]
