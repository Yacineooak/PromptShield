import type { Metadata } from "next";
import { AttackLibrary } from "@promptshield-js/replay";
import { PageHeader } from "@/components/ui";
import { listScenarioFiles } from "./actions";
import { ReplayLab } from "./replay-lab";

export const metadata: Metadata = { title: "Attack replay" };
export const dynamic = "force-dynamic";

export default async function ReplayPage() {
  const library = AttackLibrary.builtin();
  const scenarios = await listScenarioFiles();
  return (
    <>
      <PageHeader
        title="Attack replay & regression lab"
        description={`Replay ${library.size} sanitized fixtures (${library.list({ expected: "attack" }).length} attacks, ${library.list({ expected: "benign" }).length} benign hard negatives) against detection configurations, compare layers, and investigate misses. The library was written by the maintainers and is a regression tool, not an unbiased evaluation; see Benchmarks for held-out results.`}
      />
      <ReplayLab families={library.families()} scenarios={scenarios} />
    </>
  );
}
