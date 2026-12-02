import "server-only";
import { headers } from "next/headers";
import { authMode, isAuthorized } from "./auth";

/**
 * Server Functions are POSTs to the page route; the proxy matcher covers them
 * today, but each action re-checks so a routing change can never expose one.
 */
export async function assertAuthorized(): Promise<void> {
  const mode = authMode();
  const h = await headers();
  if (mode.kind === "misconfigured" || !isAuthorized(h.get("authorization"), mode)) {
    throw new Error("Unauthorized");
  }
}
