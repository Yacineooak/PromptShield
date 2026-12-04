# syntax=docker/dockerfile:1.7
# PromptShield dashboard: Next.js standalone server, non-root, read-only-friendly.

FROM node:24-alpine AS base
ENV PNPM_HOME=/pnpm PATH=/pnpm:$PATH CI=true NEXT_TELEMETRY_DISABLED=1
RUN corepack enable && corepack prepare pnpm@10.18.2 --activate

FROM base AS build
WORKDIR /repo
COPY . .
RUN pnpm install --frozen-lockfile --ignore-scripts --filter "@promptshield-js/dashboard..."
# Workspace dependencies (core, replay) first, then the Next.js standalone build.
RUN pnpm --filter "@promptshield-js/dashboard^..." run build
RUN pnpm --filter @promptshield-js/dashboard run build

FROM node:24-alpine AS runtime
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    PROMPTSHIELD_BENCHMARK_RESULTS_DIR=/app/data/benchmark-results \
    PROMPTSHIELD_REPLAY_SCENARIOS_DIR=/app/data/replay-scenarios
WORKDIR /app
COPY --from=build --chown=node:node /repo/apps/dashboard/.next/standalone ./
COPY --from=build --chown=node:node /repo/apps/dashboard/.next/static ./apps/dashboard/.next/static
# Read-only data shown by the Benchmarks and Attack replay pages.
COPY --from=build --chown=node:node /repo/benchmark/results ./data/benchmark-results
COPY --from=build --chown=node:node /repo/packages/replay/scenarios ./data/replay-scenarios
USER node
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=15s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/api/health >/dev/null || exit 1
CMD ["node", "apps/dashboard/server.js"]
