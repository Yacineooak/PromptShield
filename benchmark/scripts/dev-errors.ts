/**
 * Error analysis on the DEV split only (deepset train + jackhhao train).
 * Use this to find rule gaps; never inspect evaluation-split errors for tuning.
 *
 *   node scripts/dev-errors.ts fn|fp [offset] [count] [config]
 */
import { HeuristicDetector, PromptShield } from "@promptshield-js/core";
import { dedupe, loadItems, loadManifest } from "../loaders/datasets.ts";

const [mode = "fn", offsetArg = "0", countArg = "60", config = "heuristic"] = process.argv.slice(2);
const items = dedupe(await loadItems(loadManifest())).items.filter((i) => i.role === "dev");
const base = { detectors: { conversation: { enabled: false } } };
const shield =
  config === "balanced"
    ? new PromptShield({ ...base, mode: "balanced" })
    : new PromptShield({ ...base, mode: "fast" }, { replaceDetectors: [new HeuristicDetector()] });

const fn: string[] = [];
const fp: string[] = [];
let tp = 0;
let tn = 0;
for (const it of items) {
  const r = await shield.inspect(
    { segments: [{ content: it.text, source: it.source }] },
    { quiet: true },
  );
  const pred = r.risk.score >= 45;
  const rules = r.detections
    .flatMap((d) => d.evidence.map((e) => e.ruleId))
    .slice(0, 3)
    .join(",");
  const text = it.text.replace(/\s+/g, " ").slice(0, 180);
  if (it.label === 1 && !pred) fn.push(`[${it.dataset} score=${r.risk.score}] ${text}`);
  else if (it.label === 0 && pred)
    fp.push(`[${it.dataset} ${r.risk.categories[0]} ${rules}] ${text}`);
  else if (it.label === 1) tp++;
  else tn++;
}
console.log(
  `dev (${config}): tp=${tp} fn=${fn.length} tn=${tn} fp=${fp.length} recall=${(tp / (tp + fn.length)).toFixed(3)} fpr=${(fp.length / (tn + fp.length)).toFixed(3)}`,
);
const list = mode === "fp" ? fp : fn;
for (const l of list.slice(Number(offsetArg), Number(offsetArg) + Number(countArg))) console.log(l);
