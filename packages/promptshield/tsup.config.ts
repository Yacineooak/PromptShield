import { defineConfig } from "tsup";

export default defineConfig({
  entry: [
    "src/index.ts",
    "src/express.ts",
    "src/fastify.ts",
    "src/nestjs.ts",
    "src/openai.ts",
    "src/embeddings.ts",
  ],
  format: ["esm", "cjs"],
  dts: true,
  sourcemap: true,
  clean: true,
  target: "node22",
  // Re-export the scoped packages; never bundle them or framework peers.
  external: [
    /^@promptshield-js\//,
    "express",
    "fastify",
    /^@nestjs\//,
    "rxjs",
    "reflect-metadata",
    "@huggingface/transformers",
  ],
});
