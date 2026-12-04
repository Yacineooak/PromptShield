import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const r = (p: string): string => fileURLToPath(new URL(p, import.meta.url));

/**
 * Workspace packages resolve to their TypeScript sources so tests never run
 * against stale builds. Order matters: exact matches before prefixes.
 */
const alias = [
  { find: /^@promptshield-js\/core$/, replacement: r("./packages/core/src/index.ts") },
  {
    find: /^@promptshield-js\/openai-compatible$/,
    replacement: r("./packages/providers/openai-compatible/src/index.ts"),
  },
  {
    find: /^@promptshield-js\/embeddings$/,
    replacement: r("./packages/providers/embeddings/src/index.ts"),
  },
  { find: /^@promptshield-js\/express$/, replacement: r("./packages/express/src/index.ts") },
  { find: /^@promptshield-js\/fastify$/, replacement: r("./packages/fastify/src/index.ts") },
  { find: /^@promptshield-js\/nestjs$/, replacement: r("./packages/nestjs/src/index.ts") },
  { find: /^@promptshield-js\/replay$/, replacement: r("./packages/replay/src/index.ts") },
  { find: /^promptshield-js$/, replacement: r("./packages/promptshield/src/index.ts") },
  { find: /^promptshield-js\/(.+)$/, replacement: r("./packages/promptshield/src/$1.ts") },
];

export default defineConfig({
  resolve: { alias },
  test: {
    environment: "node",
    testTimeout: 30_000,
    hookTimeout: 30_000,
    projects: [
      {
        extends: true,
        test: {
          name: "unit",
          include: [
            "packages/**/test/**/*.test.ts",
            "apps/proxy/test/**/*.test.ts",
            "benchmark/test/**/*.test.ts",
          ],
          exclude: ["**/node_modules/**", "**/dist/**", "**/*.services.test.ts"],
        },
      },
      {
        extends: true,
        test: {
          name: "integration",
          include: ["test/integration/**/*.test.ts"],
          exclude: ["**/*.services.test.ts"],
        },
      },
      {
        extends: true,
        test: {
          name: "adversarial",
          include: ["test/adversarial/**/*.test.ts"],
        },
      },
      {
        extends: true,
        test: {
          name: "services",
          // Real Redis / PostgreSQL. Skipped (and reported as skipped) when unreachable.
          include: ["**/*.services.test.ts"],
          exclude: ["**/node_modules/**", "**/dist/**"],
          fileParallelism: false,
        },
      },
    ],
  },
});
