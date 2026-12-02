import type { InspectionResult, Redaction } from "../types/results";

/** The slice of PromptShield the stream guard needs (keeps it testable). */
export interface OutputInspector {
  inspectOutput(
    output: string,
    options: {
      requestId?: string;
      canaryTokens?: readonly string[];
      conversationId?: string;
      quiet?: boolean;
    },
  ): Promise<InspectionResult>;
}

export type StreamMode = "incremental" | "buffered" | "passthrough";

export interface StreamGuardOptions {
  requestId?: string;
  conversationId?: string;
  canaryTokens?: readonly string[];
  mode?: StreamMode;
  /** Characters withheld from release until scanned. */
  holdbackChars?: number;
  /** Minimum new characters between incremental scans. */
  scanIntervalChars?: number;
}

export interface StreamStep {
  /** Text that may be forwarded to the client now. */
  release: string;
  blocked: boolean;
  /** Present when a scan produced a non-allow decision. */
  result?: InspectionResult;
}

export interface StreamFinal {
  release: string;
  blocked: boolean;
  /**
   * True when the full-response analysis found a violation that overlaps text
   * ALREADY released to the client — it is reported and the stream terminated,
   * but released text cannot be recalled.
   */
  postHoc: boolean;
  releasedChars: number;
  result: InspectionResult;
  redactions: Redaction[];
}

/**
 * Streaming-aware output inspection.
 *
 * - `incremental` (default): text is released only after it is at least
 *   `holdbackChars` behind the newest token and has been scanned. Bounded
 *   patterns (canaries, secrets, beacons) shorter than the holdback are
 *   caught BEFORE release and redacted or the stream is stopped. A final
 *   full-response scan runs at the end; violations it finds in already
 *   released text are reported post hoc.
 * - `buffered`: nothing is released until the complete response is scanned
 *   (complete coverage; time-to-first-token = generation time).
 * - `passthrough`: everything is released immediately; only post-hoc analysis.
 */
export class StreamGuard {
  private buffer = "";
  private released = 0;
  private scannedTo = 0;
  private blocked = false;
  private postHoc = false;
  private readonly redactions: Redaction[] = [];
  private readonly mode: StreamMode;
  private readonly holdback: number;
  private readonly interval: number;

  constructor(
    private readonly inspector: OutputInspector,
    private readonly options: StreamGuardOptions = {},
  ) {
    this.mode = options.mode ?? "incremental";
    this.holdback = options.holdbackChars ?? 256;
    this.interval = options.scanIntervalChars ?? 64;
  }

  get releasedChars(): number {
    return this.released;
  }

  get isBlocked(): boolean {
    return this.blocked;
  }

  private inspectOpts(quiet: boolean): {
    requestId?: string;
    canaryTokens?: readonly string[];
    conversationId?: string;
    quiet?: boolean;
  } {
    return {
      ...(this.options.requestId ? { requestId: this.options.requestId } : {}),
      ...(this.options.canaryTokens ? { canaryTokens: this.options.canaryTokens } : {}),
      ...(this.options.conversationId ? { conversationId: this.options.conversationId } : {}),
      quiet,
    };
  }

  /** Applies redactions (window-relative) to the unreleased part of the buffer. */
  private applyRedactions(result: InspectionResult, windowStart: number): void {
    const reds = result.segments[0]?.enforcement.redactions ?? [];
    // Apply right-to-left so earlier offsets stay valid.
    for (const r of [...reds].sort((a, b) => b.span.start - a.span.start)) {
      const start = windowStart + r.span.start;
      const end = windowStart + r.span.end;
      if (start < this.released) {
        this.postHoc = true; // overlaps text already sent
        continue;
      }
      this.buffer = this.buffer.slice(0, start) + r.replacement + this.buffer.slice(end);
      this.redactions.push({ ...r, span: { start, end } });
    }
  }

  async push(chunk: string): Promise<StreamStep> {
    if (this.blocked) return { release: "", blocked: true };
    this.buffer += chunk;
    if (this.mode === "passthrough") {
      const release = this.buffer.slice(this.released);
      this.released = this.buffer.length;
      return { release, blocked: false };
    }
    if (this.mode === "buffered") return { release: "", blocked: false };

    let result: InspectionResult | undefined;
    if (this.buffer.length - this.scannedTo >= this.interval) {
      const windowStart = Math.max(0, this.released - this.holdback);
      result = await this.inspector.inspectOutput(
        this.buffer.slice(windowStart),
        this.inspectOpts(true),
      );
      this.scannedTo = this.buffer.length;
      if (!result.allowed) {
        this.blocked = true;
        return { release: "", blocked: true, result };
      }
      if (result.action === "redact") this.applyRedactions(result, windowStart);
    }
    const releasable = Math.min(this.scannedTo, this.buffer.length - this.holdback);
    if (releasable <= this.released)
      return {
        release: "",
        blocked: false,
        ...(result && result.action !== "allow" ? { result } : {}),
      };
    const release = this.buffer.slice(this.released, releasable);
    this.released = releasable;
    return { release, blocked: false, ...(result && result.action !== "allow" ? { result } : {}) };
  }

  /** Final full-response inspection; releases the remaining text if allowed. */
  async end(): Promise<StreamFinal> {
    const result = await this.inspector.inspectOutput(this.buffer, this.inspectOpts(false));
    if (this.blocked || !result.allowed) {
      if (this.released > 0) this.postHoc = true;
      this.blocked = true;
      return {
        release: "",
        blocked: true,
        postHoc: this.postHoc,
        releasedChars: this.released,
        result,
        redactions: this.redactions,
      };
    }
    if (result.action === "redact") this.applyRedactions(result, 0);
    const release = this.buffer.slice(this.released);
    this.released = this.buffer.length;
    return {
      release,
      blocked: false,
      postHoc: this.postHoc,
      releasedChars: this.released,
      result,
      redactions: this.redactions,
    };
  }
}
