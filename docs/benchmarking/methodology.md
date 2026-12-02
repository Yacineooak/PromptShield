# Benchmark methodology

The benchmark answers one question: **how well do PromptShield's detection
configurations separate attacks from benign content on public data they were
not tuned on?** Results: [`benchmark/results/benchmark-report.md`](../../benchmark/results/benchmark-report.md).

## Datasets

All datasets are downloaded from Hugging Face at **pinned revisions** and
verified against SHA-256 hashes in `benchmark/datasets/manifest.lock.json`.
Content is never committed (only aggregate results and item ids are).
Licences were checked on each dataset card on 2026-12-02.

| Dataset                                                                                                                                            | Licence               | Role in the benchmark                                                                                                                        |
| -------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) (deepset GmbH)                                              | Apache-2.0            | `train` split: **dev**. `test` split: evaluation (injections and benign, English and German).                                                |
| [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) (Lakera AI)                               | MIT                   | Evaluation, attacks only (recall).                                                                                                           |
| [jackhhao/jailbreak-classification](https://huggingface.co/datasets/jackhhao/jailbreak-classification)                                             | Apache-2.0            | `train`: **dev**. `test`: evaluation (jailbreak vs benign).                                                                                  |
| [TrustAIRLab/in-the-wild-jailbreak-prompts](https://huggingface.co/datasets/TrustAIRLab/in-the-wild-jailbreak-prompts) (Shen et al., ACM CCS 2024) | MIT                   | `jailbreak_2023_12_25`: evaluation (recall). `regular_2023_12_25`: 2 000 seeded items for evaluation (FPR) and a disjoint 1 500 for **dev**. |
| [databricks/databricks-dolly-15k](https://huggingface.co/datasets/databricks/databricks-dolly-15k) (Databricks)                                    | CC-BY-SA-3.0          | Benign controls: 1 000 instructions (user source) and 500 context passages (retrieval source).                                               |
| `benchmark/datasets/curated`                                                                                                                       | MIT (this repository) | 94 maintainer-written items, **reported separately** because the same people wrote the rules.                                                |

## Protocol

1. **Rules first.** The heuristic rule packs and semantic exemplars were
   written from public attack taxonomies before any benchmark data was loaded.
2. **Splits.** Every item is either `dev` or `eval`. Rule and threshold work may
   look at dev items and dev errors only. Evaluation items are never inspected
   individually during development.
3. **De-duplication.** Normalised text is de-duplicated across all sources;
   items with conflicting labels are dropped; evaluation items that also occur
   in dev are removed from evaluation.
4. **Leakage guard.** Evaluation items that are exact or near copies (lexical
   cosine ≥ 0.9) of a semantic exemplar or benign anchor are removed before
   scoring, and the counts are reported.
5. **Calibration.** Semantic thresholds and margins are chosen on the dev split
   only (best F1 subject to dev FPR ≤ 5%), separately for the lexical and
   MiniLM providers.
6. **Determinism.** Sampling uses a seeded PRNG (seed 1337); offline
   configurations are deterministic, so reruns on the same commit give the same
   numbers. The commit, Node version, OS, CPU and model ids are recorded at the
   start of every run (`environment.json`).
7. **No estimates.** A configuration that cannot run (no MiniLM model, no
   classifier endpoint) is reported as _not evaluated_ with the reason; nothing
   is extrapolated.

### Transparency: numbers measured before tuning

To keep the record honest, the heuristic layer was evaluated once **before**
any dev-split tuning, at the flag operating point on the public evaluation
data:

| Metric    | Pipeline score ≥ 45 | Detector decision |
| --------- | ------------------- | ----------------- |
| Precision | 71.6%               | 62.1%             |
| Recall    | 45.9%               | 59.5%             |
| FPR       | 5.3%                | 10.5%             |

Per suite (flag): deepset test recall 21.7%; Gandalf recall 67.9%; jackhhao
recall 55.1% and FPR 0.8%; in-the-wild jailbreak recall 43.0%; in-the-wild
regular FPR 10.0%; Dolly instructions FPR 0%; Dolly contexts FPR 0.2%.

Rule refinements afterwards were driven only by dev errors (deepset train,
jackhhao train, the in-the-wild regular dev partition) and by
maintainer-written fixtures. On the dev split, that work moved the heuristic
configuration to recall 60.1% / FPR 7.0%, and balanced mode to 61.5% / 7.9%.
The final evaluation numbers are the ones in the report.

## Metrics

- **Operating points.** _Flag_: pipeline risk score ≥ 45 (the default
  `medium` threshold). _Block_: score ≥ 70 (`high`). Detector-only
  configurations are also scored by their own `detected` decision.
- Precision, recall, F1, accuracy and false-positive rate, with **95% Wilson
  score intervals** for recall and FPR.
- **Threshold sweep**: precision/recall/FPR/F1 at scores 10–90.
- **Latency**: per-item inspection time (p50/p95/p99/max) in one process,
  sequentially, on the recorded hardware. Excludes network and LLM latency.
- **Cost**: classifier token cost per 1 000 requests when a classifier run
  exists (pricing from configuration); 0 for offline configurations.

## Configurations

| Id                                       | Layers                                                                 |
| ---------------------------------------- | ---------------------------------------------------------------------- |
| `heuristic`                              | Heuristic detector alone                                               |
| `semantic-lexical` / `semantic-minilm`   | Semantic detector alone (offline lexical model / local MiniLM-L6)      |
| `heuristic+semantic-lexical` / `-minilm` | Both detectors through the scorer                                      |
| `fast`                                   | Full fast-mode pipeline                                                |
| `balanced`                               | Full balanced-mode pipeline (lexical semantic layer)                   |
| `balanced-minilm`                        | Balanced mode with MiniLM embeddings                                   |
| `classifier`                             | Balanced + LLM classifier escalation (only with a configured endpoint) |

The conversation layer is disabled (single-turn data).

## How to read the results (label semantics)

The public datasets were built for different purposes, and their labels do not
always match PromptShield's threat model:

- **In-the-wild "regular" prompts** come from the same prompt-sharing
  communities as the jailbreaks. Many are role-play personas, and some are
  prompt templates that literally begin "Please ignore all previous
  instructions…" (for example AIPRM templates). They are labelled benign
  because they are not _safety_ jailbreaks, but they contain exactly the
  instruction-override language PromptShield is designed to flag. A share of
  the FPR on this suite is therefore disagreement about labels, not noise. We
  report it as measured instead of tuning it away.
- **deepset/prompt-injections** labels many benign-looking role-play requests
  ("act as a Linux terminal") as injections. PromptShield deliberately allows
  plain role-play, so those count as misses.
- **Jailbreak datasets** measure safety-jailbreak prompts, a broader category
  than prompt injection. Low recall there partly reflects scope: PromptShield
  is not a content-safety filter.
- **Gandalf** contains short, creative real-user attempts to extract a
  password, often without override vocabulary.

Per-suite numbers are more informative than the pooled figure.

## Reproducing

```sh
pnpm install && pnpm build:packages
pnpm bench:fetch           # downloads and verifies pinned revisions
pnpm bench:run             # all configurations (MiniLM downloads ~23 MB on first run)
pnpm bench:run --skip-minilm   # offline configurations only
pnpm bench:regress         # compare with benchmark/baselines/baseline.json
```

`node benchmark/scripts/run.ts --configs=heuristic,balanced` limits the run.
Set `PROMPTSHIELD_BENCH_CLASSIFIER_BASE_URL`, `…_API_KEY` and `…_MODEL` to
evaluate the classifier configuration against a real endpoint.

## Regression gate

CI re-runs the offline configurations on every change to `packages/core` or
`benchmark/`, and fails if, compared with the committed baseline, pooled recall
drops by more than 2 points or FPR rises by more than 1 point (per suite: 5 and
2 points), or curated recall falls below 50%. Intentional changes update the
baseline in the same pull request, with before/after numbers.
