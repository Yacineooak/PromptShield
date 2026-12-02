import { NextResponse, type NextRequest } from "next/server";
import { authMode, isAuthorized } from "./lib/auth";

/** Gate every page and Server Function behind dashboard auth (re-checked inside each action too). */
export function proxy(request: NextRequest): NextResponse {
  const mode = authMode();
  if (mode.kind === "misconfigured") {
    return new NextResponse(mode.reason, {
      status: 503,
      headers: { "content-type": "text/plain; charset=utf-8" },
    });
  }
  if (isAuthorized(request.headers.get("authorization"), mode)) return NextResponse.next();
  return new NextResponse("Authentication required", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="PromptShield dashboard", charset="UTF-8"',
      "content-type": "text/plain; charset=utf-8",
    },
  });
}

export const config = {
  // Static build assets and the container health probe are public; everything else is gated.
  matcher: ["/((?!_next/static|_next/image|favicon.ico|api/health).*)"],
};
