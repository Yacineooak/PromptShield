import { defineConfig } from "tsup";

// All constructor parameters use explicit @Inject tokens, so no
// emitDecoratorMetadata (unsupported by esbuild) is required.
export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"],
  dts: true,
  sourcemap: true,
  clean: true,
  target: "node22",
  external: ["@nestjs/common", "@nestjs/core", "rxjs", "reflect-metadata"],
});
