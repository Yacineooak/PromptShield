import { describe, expect, it } from "vitest";
import { PromptShield } from "../src/shield";
import { FAKE } from "./fixtures";

function chunks(text: string, size: number): string[] {
  const out: string[] = [];
  for (let i = 0; i < text.length; i += size) out.push(text.slice(i, i + size));
  return out;
}

async function run(
  shield: PromptShield,
  text: string,
  opts: Parameters<PromptShield["createStreamGuard"]>[0] = {},
  size = 7,
) {
  const guard = shield.createStreamGuard(opts);
  let released = "";
  let blockedAt = -1;
  for (const c of chunks(text, size)) {
    const step = await guard.push(c);
    released += step.release;
    if (step.blocked) {
      blockedAt = released.length;
      break;
    }
  }
  const final = await guard.end();
  released += final.release;
  return { released, final, blockedAt, guard };
}

describe("StreamGuard", () => {
  const benign =
    "Photosynthesis converts light energy into chemical energy stored in glucose. ".repeat(12);

  it("releases benign text with a bounded lag and delivers everything at the end", async () => {
    const shield = new PromptShield({
      mode: "fast",
      streaming: { holdbackChars: 64, scanIntervalChars: 32 },
    });
    const guard = shield.createStreamGuard();
    let early = "";
    for (const c of chunks(benign, 20)) early += (await guard.push(c)).release;
    expect(early.length).toBeGreaterThan(0);
    expect(benign.length - early.length).toBeLessThanOrEqual(64 + 32);
    const final = await guard.end();
    expect(early + final.release).toBe(benign);
    expect(final.postHoc).toBe(false);
  });

  it("catches a canary split across chunks before it is released", async () => {
    const shield = new PromptShield({
      mode: "fast",
      streaming: { holdbackChars: 128, scanIntervalChars: 16 },
    });
    const { token } = await shield.issueCanary("req-s1");
    const text = `${benign.slice(0, 300)} The hidden reference is ${token}. ${benign.slice(0, 200)}`;
    const { released, final, blockedAt } = await run(shield, text, { requestId: "req-s1" }, 5);
    expect(blockedAt).toBeGreaterThanOrEqual(0);
    expect(released).not.toContain(token);
    expect(released).not.toContain(token.slice(0, 12));
    expect(final.blocked).toBe(true);
  });

  it("redacts a secret mid-stream before release", async () => {
    const shield = new PromptShield({
      mode: "fast",
      streaming: { holdbackChars: 128, scanIntervalChars: 16 },
    });
    const text = `${benign.slice(0, 200)} Use ${FAKE.github} for the API. ${benign.slice(0, 200)}`;
    const { released, final } = await run(shield, text, {}, 6);
    expect(released).not.toContain(FAKE.github);
    expect(released).toContain("[REDACTED:github_token]");
    expect(final.blocked).toBe(false);
    expect(final.redactions[0]?.type).toBe("github_token");
  });

  it("buffered mode releases nothing until the end", async () => {
    const shield = new PromptShield({ mode: "fast" });
    const guard = shield.createStreamGuard({ mode: "buffered" });
    for (const c of chunks(benign, 30)) expect((await guard.push(c)).release).toBe("");
    expect((await guard.end()).release).toBe(benign);
  });

  it("passthrough mode reports post-hoc violations it could not stop", async () => {
    const shield = new PromptShield({ mode: "fast" });
    const { token } = await shield.issueCanary("req-s2");
    const { released, final } = await run(shield, `leak: ${token} done`, {
      mode: "passthrough",
      requestId: "req-s2",
    });
    expect(released).toContain(token);
    expect(final.blocked).toBe(true);
    expect(final.postHoc).toBe(true);
  });
});
