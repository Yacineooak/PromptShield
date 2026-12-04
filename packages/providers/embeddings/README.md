# @promptshield-js/embeddings

Local neural embeddings for PromptShield's semantic layer:
`TransformersEmbeddingProvider` runs `Xenova/all-MiniLM-L6-v2` (quantised,
about 23 MB) in-process with [transformers.js](https://github.com/huggingface/transformers.js).
No text leaves the machine.

```sh
npm install @promptshield-js/embeddings @huggingface/transformers
```

```ts
import { PromptShield } from "@promptshield-js/core";
import { TransformersEmbeddingProvider } from "@promptshield-js/embeddings";

const shield = new PromptShield(
  { mode: "balanced" },
  { embeddingProvider: new TransformersEmbeddingProvider({ cacheDir: "./.model-cache" }) },
);
await shield.warmup(); // downloads the model on first use, then loads it from cacheDir
```

The provider ships a calibration profile (threshold and margin) chosen on the
benchmark's dev split; see the [benchmark report](../../../benchmark/results/benchmark-report.md)
for how it compares with the default offline lexical model.

`@huggingface/transformers` is an optional peer dependency so that the core
package stays dependency-light. MIT licence.
