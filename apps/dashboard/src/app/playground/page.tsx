import type { Metadata } from "next";
import { PageHeader } from "@/components/ui";
import { proxyConfigured } from "@/lib/admin-api";
import { PlaygroundForm } from "./playground-form";

export const metadata: Metadata = { title: "Playground" };
export const dynamic = "force-dynamic";

export default function PlaygroundPage() {
  return (
    <>
      <PageHeader
        title="Playground"
        description="Run content through the detection pipeline and see exactly why it was allowed, flagged, redacted or blocked. Untrusted context (retrieved documents, tool output) is inspected on its own channel."
      />
      <PlaygroundForm proxyAvailable={proxyConfigured()} />
    </>
  );
}
