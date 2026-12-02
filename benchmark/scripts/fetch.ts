import { fetchDatasets } from "../loaders/datasets.ts";

// Downloads datasets at pinned revisions and verifies SHA-256 checksums.
// In CI (CI=true) every file must already have a committed lock entry.
await fetchDatasets({ requireLock: process.env.CI === "true", log: (m) => console.log(m) });
console.log("datasets ready");
