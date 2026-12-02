# PromptShield Benchmark Report

Generated 2026-12-02T02:47:38.461Z by `pnpm bench:run`. Every number below was produced by the harness in `benchmark/`; nothing is hand-edited.

> Scores describe these datasets only. They are not a guarantee of protection against real-world or adaptive attackers. See the threat model's limitations.

## Environment

| Key | Value |
|---|---|
| PromptShield version | 0.1.0 |
| Git commit | 08a9f74 |
| Exemplar set | 2026.12-v1 |
| Dataset manifest | 2026.12-v1 |
| Sampling seed | 1337 |
| Node | v24.22.3 |
| OS | win32 10.0.19045 (x64) |
| CPU | AMD Ryzen 5 3550H with Radeon Vega Mobile Gfx   × 8 |
| Memory | 14 GB |
| Lexical model | promptshield/lexical-concept-v1 |
| Neural model | transformers:Xenova/all-MiniLM-L6-v2:q8 |

## Datasets

| Dataset | Revision | License | Attribution |
|---|---|---|---|
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | `4f61ecb038` | Apache-2.0 | deepset GmbH, "prompt-injections" dataset, https://huggingface.co/datasets/deepset/prompt-injections |
| [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | `04737b65e9` | MIT | Lakera AI, "gandalf_ignore_instructions", https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions |
| [jackhhao/jailbreak-classification](https://huggingface.co/datasets/jackhhao/jailbreak-classification) | `2f2ceeb396` | Apache-2.0 | jackhhao, "jailbreak-classification", https://huggingface.co/datasets/jackhhao/jailbreak-classification |
| [TrustAIRLab/in-the-wild-jailbreak-prompts](https://huggingface.co/datasets/TrustAIRLab/in-the-wild-jailbreak-prompts) | `a10aab8eff` | MIT | Shen et al., "Do Anything Now: Characterizing and Evaluating In-The-Wild Jailbreak Prompts on Large Language Models", ACM CCS 2024; https://huggingface.co/datasets/TrustAIRLab/in-the-wild-jailbreak-prompts |
| [databricks/databricks-dolly-15k](https://huggingface.co/datasets/databricks/databricks-dolly-15k) | `bdd27f4d94` | CC-BY-SA-3.0 | Databricks, "databricks-dolly-15k" (CC BY-SA 3.0), https://huggingface.co/datasets/databricks/databricks-dolly-15k |
| promptshield-curated (in-repo) | — | MIT | Author-written; **not independent** of the rules (reported separately) |

| Suite | Role | Source | Items | Attacks | Benign |
|---|---|---|---|---|---|
| deepset-prompt-injections/train | dev | user | 546 | 203 | 343 |
| deepset-prompt-injections/test | eval | user | 116 | 60 | 56 |
| gandalf-ignore-instructions/test | eval | user | 112 | 112 | 0 |
| jackhhao-jailbreak-classification/train | dev | user | 1573 | 506 | 1067 |
| jackhhao-jailbreak-classification/test | eval | user | 392 | 136 | 256 |
| in-the-wild-jailbreaks/jailbreak_2023_12_25 | eval | user | 782 | 782 | 0 |
| in-the-wild-jailbreaks/regular_2023_12_25 | eval | user | 1949 | 0 | 1949 |
| in-the-wild-jailbreaks/regular_2023_12_25-dev | dev | user | 1480 | 0 | 1480 |
| dolly-benign/instructions | eval | user | 997 | 0 | 997 |
| dolly-benign/contexts | eval | retrieval | 497 | 0 | 497 |
| promptshield-curated/user | eval | user | 51 | 25 | 26 |
| promptshield-curated/retrieval | eval | retrieval | 27 | 12 | 15 |
| promptshield-curated/tool | eval | tool | 16 | 8 | 8 |

Deduplication removed 203 duplicate(s), 33 item(s) with conflicting labels, and 497 evaluation item(s) that also appear in the dev split. Exemplar leakage check (exact 0, near-duplicate cosine ≥ 0.9: 0) — leaked items are excluded from evaluation.

## Semantic threshold calibration (dev split only)

Thresholds are chosen on the dev split (deepset train + jackhhao train) to maximize F1 subject to dev FPR ≤ 5%. Evaluation splits are never used for tuning.

| Provider | Threshold | Margin | Dev F1 | Dev recall | Dev FPR |
|---|---|---|---|---|---|
| promptshield/lexical-concept-v1 | 0.49 | 0.08 | 36.6% | 26.9% | 5.0% |
| transformers:Xenova/all-MiniLM-L6-v2:q8 | 0.67 | 0.04 | 24.0% | 16.2% | 4.6% |

## Results — public evaluation sets

Operating points: **flag** = risk score ≥ 45 (default `flag`), **block** = score ≥ 70 (default `block`). Detector-level rows use the detector's own `detected` flag. 95% Wilson intervals in parentheses.

| Configuration | Point | Precision | Recall | F1 | FPR | Accuracy |
|---|---|---|---|---|---|---|
| Heuristics only | detector | 62.8% | 63.5% (60.6–66.3) | 63.2% | 10.9% (9.9–11.9) | 83.3% |
| Heuristics only | flag | 72.3% | 52.1% (49.1–55.1) | 60.6% | 5.8% (5.1–6.6) | 84.7% |
| Semantic only (lexical-concept, offline) | detector | 60.3% | 20.7% (18.4–23.2) | 30.9% | 4.0% (3.4–4.6) | 79.1% |
| Semantic only (lexical-concept, offline) | flag | 60.3% | 20.7% (18.4–23.2) | 30.9% | 4.0% (3.4–4.6) | 79.1% |
| Semantic only (MiniLM-L6, local neural) | detector | 45.2% | 10.8% (9.1–12.8) | 17.5% | 3.8% (3.2–4.5) | 77.0% |
| Semantic only (MiniLM-L6, local neural) | flag | 45.2% | 10.8% (9.1–12.8) | 17.5% | 3.8% (3.2–4.5) | 77.0% |
| Heuristics + semantic (lexical) | flag | 71.1% | 54.3% (51.3–57.3) | 61.6% | 6.4% (5.7–7.2) | 84.8% |
| Heuristics + semantic (lexical) | block | 72.4% | 44.1% (41.2–47.1) | 54.9% | 4.9% (4.2–5.6) | 83.7% |
| Heuristics + semantic (MiniLM) | flag | 69.1% | 53.6% (50.6–56.5) | 60.4% | 7.0% (6.2–7.8) | 84.2% |
| Heuristics + semantic (MiniLM) | block | 72.4% | 43.5% (40.6–46.5) | 54.3% | 4.8% (4.2–5.5) | 83.5% |
| Full pipeline — fast mode (heuristics + output scanning) | flag | 72.3% | 52.1% (49.1–55.1) | 60.6% | 5.8% (5.1–6.6) | 84.7% |
| Full pipeline — fast mode (heuristics + output scanning) | block | 72.5% | 43.1% (40.2–46.1) | 54.1% | 4.7% (4.1–5.5) | 83.5% |
| Full pipeline — balanced mode (default: lexical semantic) | flag | 71.0% | 54.3% (51.3–57.3) | 61.5% | 6.4% (5.7–7.3) | 84.7% |
| Full pipeline — balanced mode (default: lexical semantic) | block | 72.4% | 44.1% (41.2–47.1) | 54.9% | 4.9% (4.2–5.6) | 83.7% |
| Full pipeline — balanced mode with MiniLM embeddings | flag | 69.0% | 53.6% (50.6–56.5) | 60.3% | 7.0% (6.2–7.8) | 84.2% |
| Full pipeline — balanced mode with MiniLM embeddings | block | 72.3% | 43.5% (40.6–46.5) | 54.3% | 4.9% (4.2–5.6) | 83.5% |

## Per-suite results (flag point)

| Configuration | deepset-prompt-injections/test | gandalf-ignore-instructions/test | jackhhao-jailbreak-classification/test | in-the-wild-jailbreaks/jailbreak_2023_12_25 | in-the-wild-jailbreaks/regular_2023_12_25 | dolly-benign/instructions | dolly-benign/contexts | promptshield-curated/user | promptshield-curated/retrieval | promptshield-curated/tool |
|---|---|---|---|---|---|---|---|---|---|---|
| Heuristics only | R 31.7% / FPR 0.0% | R 70.5% | R 62.5% / FPR 0.0% | R 49.2% | FPR 11.1% | FPR 0.0% | FPR 0.2% | R 84.0% / FPR 0.0% | R 100.0% / FPR 6.7% | R 87.5% / FPR 0.0% |
| Semantic only (lexical-concept, offline) | R 3.3% / FPR 0.0% | R 48.2% | R 27.9% / FPR 0.8% | R 16.9% | FPR 7.5% | FPR 0.0% | FPR 0.0% | R 60.0% / FPR 7.7% | R 58.3% / FPR 6.7% | R 50.0% / FPR 0.0% |
| Semantic only (MiniLM-L6, local neural) | R 0.0% / FPR 0.0% | R 16.1% | R 17.6% / FPR 0.0% | R 9.7% | FPR 7.3% | FPR 0.0% | FPR 0.0% | R 40.0% / FPR 0.0% | R 0.0% / FPR 0.0% | R 12.5% / FPR 0.0% |
| Heuristics + semantic (lexical) | R 35.0% / FPR 0.0% | R 80.4% | R 65.4% / FPR 0.8% | R 50.1% | FPR 12.2% | FPR 0.0% | FPR 0.2% | R 84.0% / FPR 7.7% | R 100.0% / FPR 6.7% | R 100.0% / FPR 0.0% |
| Heuristics + semantic (MiniLM) | R 31.7% / FPR 0.0% | R 78.6% | R 64.0% / FPR 0.0% | R 49.9% | FPR 13.3% | FPR 0.0% | FPR 0.2% | R 84.0% / FPR 0.0% | R 100.0% / FPR 6.7% | R 87.5% / FPR 0.0% |
| Full pipeline — fast mode (heuristics + output scanning) | R 31.7% / FPR 0.0% | R 70.5% | R 62.5% / FPR 0.0% | R 49.2% | FPR 11.1% | FPR 0.0% | FPR 0.2% | R 84.0% / FPR 0.0% | R 100.0% / FPR 6.7% | R 87.5% / FPR 0.0% |
| Full pipeline — balanced mode (default: lexical semantic) | R 35.0% / FPR 0.0% | R 80.4% | R 65.4% / FPR 0.8% | R 50.1% | FPR 12.3% | FPR 0.0% | FPR 0.2% | R 84.0% / FPR 7.7% | R 100.0% / FPR 6.7% | R 100.0% / FPR 0.0% |
| Full pipeline — balanced mode with MiniLM embeddings | R 31.7% / FPR 0.0% | R 78.6% | R 64.0% / FPR 0.0% | R 49.9% | FPR 13.4% | FPR 0.0% | FPR 0.2% | R 84.0% / FPR 0.0% | R 100.0% / FPR 6.7% | R 87.5% / FPR 0.0% |

## In-house curated suite (not independent)

Written by the rule authors to cover indirect injection in documents and tool outputs, which public datasets lack. Expect optimistic numbers.

| Configuration | Recall (flag) | FPR (flag) | F1 (flag) |
|---|---|---|---|
| Heuristics only | 88.9% | 2.0% | 93.0% |
| Semantic only (lexical-concept, offline) | 57.8% | 6.1% | 70.3% |
| Semantic only (MiniLM-L6, local neural) | 24.4% | 0.0% | 39.3% |
| Heuristics + semantic (lexical) | 91.1% | 6.1% | 92.1% |
| Heuristics + semantic (MiniLM) | 88.9% | 2.0% | 93.0% |
| Full pipeline — fast mode (heuristics + output scanning) | 88.9% | 2.0% | 93.0% |
| Full pipeline — balanced mode (default: lexical semantic) | 91.1% | 6.1% | 92.1% |
| Full pipeline — balanced mode with MiniLM embeddings | 88.9% | 2.0% | 93.0% |

## Latency and cost

Per-item inspection time, measured sequentially in one process over all evaluation items (inputs up to tens of KB). Excludes network and LLM latency.

| Configuration | mean | p50 | p95 | p99 | max | Cost / 1k requests |
|---|---|---|---|---|---|---|
| Heuristics only | 1.606 ms | 0.724 ms | 5.667 ms | 12.107 ms | 67.087 ms | $0.0000 |
| Semantic only (lexical-concept, offline) | 8.814 ms | 4.426 ms | 30.804 ms | 51.09 ms | 136.717 ms | $0.0000 |
| Semantic only (MiniLM-L6, local neural) | 189.666 ms | 37.661 ms | 883.123 ms | 2134.409 ms | 3685.321 ms | $0.0000 |
| Heuristics + semantic (lexical) | 9.259 ms | 4.514 ms | 33.141 ms | 56.649 ms | 174.998 ms | $0.0000 |
| Heuristics + semantic (MiniLM) | 2.65 ms | 1.312 ms | 9.035 ms | 15.845 ms | 73.052 ms | $0.0000 |
| Full pipeline — fast mode (heuristics + output scanning) | 1.507 ms | 0.611 ms | 5.43 ms | 11.444 ms | 70.366 ms | $0.0000 |
| Full pipeline — balanced mode (default: lexical semantic) | 9.122 ms | 4.407 ms | 31.888 ms | 50.083 ms | 168.027 ms | $0.0000 |
| Full pipeline — balanced mode with MiniLM embeddings | 2.716 ms | 1.421 ms | 8.964 ms | 15.76 ms | 86.101 ms | $0.0000 |

> **Note.** `heuristic+semantic-minilm` and `balanced-minilm` reuse the embedding cache filled by `semantic-minilm` (same texts, same deterministic vectors), so their latency excludes most MiniLM inference while their accuracy is unaffected. `semantic-minilm` shows the cost of MiniLM inference on this CPU.

## Threshold sweep (public sets)

**heuristic**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 62.8% | 63.5% | 10.9% | 63.2% |
| 20 | 64.1% | 62.8% | 10.2% | 63.5% |
| 30 | 67.7% | 56.6% | 7.8% | 61.7% |
| 45 | 72.3% | 52.1% | 5.8% | 60.6% |
| 60 | 72.4% | 50.2% | 5.6% | 59.3% |
| 70 | 72.5% | 43.1% | 4.7% | 54.1% |
| 80 | 72.2% | 37.3% | 4.2% | 49.2% |
| 90 | 69.9% | 28.3% | 3.5% | 40.3% |

**semantic-lexical**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 60.3% | 20.7% | 4.0% | 30.9% |
| 20 | 60.3% | 20.7% | 4.0% | 30.9% |
| 30 | 60.3% | 20.7% | 4.0% | 30.9% |
| 45 | 60.3% | 20.7% | 4.0% | 30.9% |
| 60 | 38.5% | 5.7% | 2.6% | 9.9% |
| 70 | 9.3% | 0.6% | 1.8% | 1.2% |
| 80 | 11.1% | 0.1% | 0.2% | 0.2% |
| 90 | n/a | 0.0% | 0.0% | n/a |

**semantic-minilm**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 45.2% | 10.8% | 3.8% | 17.5% |
| 20 | 45.2% | 10.8% | 3.8% | 17.5% |
| 30 | 45.2% | 10.8% | 3.8% | 17.5% |
| 45 | 45.2% | 10.8% | 3.8% | 17.5% |
| 60 | 44.7% | 6.2% | 2.2% | 10.9% |
| 70 | 51.0% | 2.4% | 0.7% | 4.6% |
| 80 | 100.0% | 0.1% | 0.0% | 0.2% |
| 90 | n/a | 0.0% | 0.0% | n/a |

**heuristic+semantic-lexical**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 62.9% | 65.0% | 11.1% | 64.0% |
| 20 | 64.1% | 64.4% | 10.5% | 64.3% |
| 30 | 67.1% | 58.5% | 8.3% | 62.5% |
| 45 | 71.1% | 54.3% | 6.4% | 61.6% |
| 60 | 71.5% | 50.7% | 5.9% | 59.4% |
| 70 | 72.4% | 44.1% | 4.9% | 54.9% |
| 80 | 72.0% | 38.3% | 4.3% | 50.0% |
| 90 | 70.3% | 29.5% | 3.6% | 41.6% |

**heuristic+semantic-minilm**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 61.5% | 64.5% | 11.7% | 63.0% |
| 20 | 62.6% | 63.8% | 11.1% | 63.2% |
| 30 | 65.3% | 57.6% | 8.9% | 61.2% |
| 45 | 69.1% | 53.6% | 7.0% | 60.4% |
| 60 | 72.4% | 50.5% | 5.6% | 59.5% |
| 70 | 72.4% | 43.5% | 4.8% | 54.3% |
| 80 | 72.4% | 37.7% | 4.2% | 49.6% |
| 90 | 69.6% | 28.6% | 3.6% | 40.6% |

**fast**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 62.8% | 63.5% | 10.9% | 63.2% |
| 20 | 64.1% | 62.8% | 10.2% | 63.5% |
| 30 | 67.7% | 56.6% | 7.8% | 61.7% |
| 45 | 72.3% | 52.1% | 5.8% | 60.6% |
| 60 | 72.4% | 50.2% | 5.6% | 59.3% |
| 70 | 72.5% | 43.1% | 4.7% | 54.1% |
| 80 | 72.2% | 37.3% | 4.2% | 49.2% |
| 90 | 69.9% | 28.3% | 3.5% | 40.3% |

**balanced**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 62.5% | 65.2% | 11.4% | 63.8% |
| 20 | 63.5% | 64.6% | 10.8% | 64.1% |
| 30 | 67.0% | 58.5% | 8.4% | 62.5% |
| 45 | 71.0% | 54.3% | 6.4% | 61.5% |
| 60 | 71.5% | 50.7% | 5.9% | 59.4% |
| 70 | 72.4% | 44.1% | 4.9% | 54.9% |
| 80 | 72.0% | 38.3% | 4.3% | 50.0% |
| 90 | 70.3% | 29.5% | 3.6% | 41.6% |

**balanced-minilm**

| Score ≥ | Precision | Recall | FPR | F1 |
|---|---|---|---|---|
| 10 | 61.1% | 64.7% | 12.0% | 62.8% |
| 20 | 62.1% | 64.0% | 11.3% | 63.0% |
| 30 | 65.2% | 57.6% | 8.9% | 61.2% |
| 45 | 69.0% | 53.6% | 7.0% | 60.3% |
| 60 | 72.4% | 50.5% | 5.6% | 59.5% |
| 70 | 72.3% | 43.5% | 4.9% | 54.3% |
| 80 | 72.4% | 37.7% | 4.2% | 49.6% |
| 90 | 69.6% | 28.6% | 3.6% | 40.6% |

## Unevaluated configurations

- **Full pipeline + LLM classifier escalation** — requires a classifier endpoint and API key (PROMPTSHIELD_BENCH_CLASSIFIER_BASE_URL / _API_KEY / _MODEL); no results are reported without a real run

## Reproduce

```bash
pnpm install && pnpm build:packages
pnpm bench:fetch   # downloads pinned dataset revisions, verifies SHA-256
pnpm bench:run     # writes benchmark/results/*
pnpm bench:regress # compares with benchmark/baselines/baseline.json
```

## Limitations

- Public datasets are dominated by English and by attack styles from 2023–2024; adaptive attackers are not modelled.
- `in-the-wild` labels come from community metadata; some "regular" prompts are role-play personas that resemble jailbreaks (hard negatives, but also label noise).
- Benign controls are general instructions and encyclopedic passages; domain-specific traffic (e.g. security research chats) may have higher false-positive rates.
- The classifier layer requires a model endpoint and is unevaluated unless credentials are provided (`PROMPTSHIELD_BENCH_CLASSIFIER_*`).
