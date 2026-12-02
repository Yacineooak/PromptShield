import { defineConfig } from "tsup";

export default defineConfig([
  {
    entry: ["src/index.ts"],
    format: ["esm", "cjs"],
    dts: true,
    sourcemap: true,
    clean: true,
    target: "node22",
  },
  {
    // CLI: ESM only (top-level await); the library stays dual-format.
    entry: ["src/bin.ts"],
    format: ["esm"],
    sourcemap: true,
    target: "node22",
    banner: {},
  },
]);
