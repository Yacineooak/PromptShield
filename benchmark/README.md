# PromptShield benchmark

Reproducible evaluation of PromptShield's detection configurations on licensed
public datasets at pinned revisions.

- Methodology, datasets, licences and label caveats: [docs/benchmarking/methodology.md](../docs/benchmarking/methodology.md)
- Latest results: [results/benchmark-report.md](results/benchmark-report.md) (machine-readable JSON alongside)
- Regression baseline used by CI: [baselines/baseline.json](baselines/baseline.json)

```sh
pnpm bench:fetch     # download + verify datasets (SHA-256 lock)
pnpm bench:run       # evaluate every configuration
pnpm bench:regress   # compare with the committed baseline
```

| Path                          | Contents                                                                |
| ----------------------------- | ----------------------------------------------------------------------- |
| `datasets/manifest.json`      | Dataset ids, pinned revisions, licences, attribution, split roles       |
| `datasets/manifest.lock.json` | SHA-256 of every downloaded file                                        |
| `datasets/curated/`           | Maintainer-written items (reported separately)                          |
| `loaders/`                    | CSV/JSONL/Parquet loading, seeded sampling, de-duplication              |
| `evaluators/`                 | Configurations, runner, calibration, metrics (Wilson intervals), report |
| `scripts/`                    | `fetch`, `run`, `regress`, `dev-errors` (dev-split error analysis only) |
| `results/`                    | Committed results of the latest full run                                |

Dataset content is never committed: `datasets/.cache/` is gitignored.
