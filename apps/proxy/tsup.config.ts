import { defineConfig } from "tsup";

// Workspace packages are bundled so the image needs no workspace links;
// third-party runtime deps stay external (installed by `pnpm deploy`).
export default defineConfig({
  entry: ["src/main.ts", "src/keygen.ts", "src/migrate.ts"],
  format: ["esm"],
  platform: "node",
  target: "node22",
  sourcemap: true,
  clean: true,
  noExternal: [/^@promptshield-js\//],
  external: ["ioredis", "pg", "undici", "zod"],
  banner: { js: "#!/usr/bin/env node" },
});
