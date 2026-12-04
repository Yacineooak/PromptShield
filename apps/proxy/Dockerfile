# syntax=docker/dockerfile:1.7
# PromptShield proxy - multi-stage, non-root, read-only-friendly image.

FROM node:24-alpine AS base
ENV PNPM_HOME=/pnpm PATH=/pnpm:$PATH CI=true
RUN corepack enable && corepack prepare pnpm@10.18.2 --activate

FROM base AS build
WORKDIR /repo
COPY . .
# No dependency lifecycle scripts are needed (esbuild ships platform binaries);
# skipping them also avoids unrelated workspace tooling (e.g. onnxruntime) downloads.
RUN pnpm install --frozen-lockfile --ignore-scripts --filter "@promptshield-js/proxy..."
RUN pnpm --filter "@promptshield-js/proxy..." run build
RUN pnpm --filter @promptshield-js/proxy deploy --prod --legacy /out \
 && cp -r infrastructure/postgres/migrations /out/migrations

FROM node:24-alpine AS runtime
ENV NODE_ENV=production \
    PROMPTSHIELD_MIGRATIONS_DIR=/app/migrations
WORKDIR /app
COPY --from=build --chown=node:node /out ./
USER node
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
CMD ["node", "dist/main.js"]
