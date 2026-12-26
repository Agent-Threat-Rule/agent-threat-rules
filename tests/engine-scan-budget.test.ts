/**
 * A long scan can stop and say so, instead of running until the host kills it.
 *
 * THE GAP
 *
 * The windowed scan (tests/engine-long-input.test.ts) closes the padding bypass,
 * but it also carries every slow condition past 100,000 characters. The guard's
 * --timeout is a setTimeout race and cannot interrupt a synchronous RegExp, so
 * once padding stops working, holding the guard until the host's own timeout is
 * the cheapest way past it.
 *
 * WHAT IS PINNED
 *
 * An engine with scanBudgetMs checks the budget between the windows of a field
 * longer than MAX_EVAL_LENGTH, the one place control is back in JavaScript, and
 * throws ScanBudgetExceededError once it is spent. A field within MAX_EVAL_LENGTH
 * is never checked, so below the cap nothing changes, and an engine without the
 * option behaves as before. Through the HookHandler the error is a guard error:
 * failOpen decides between allow and deny.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { ATREngine, MAX_EVAL_LENGTH, ScanBudgetExceededError } from "../src/engine.js";
import { ActionExecutor } from "../src/action-executor.js";
import { HookHandler } from "../src/hook-handler.js";
import { InMemorySessionFactStore, type SessionFactStore } from "../src/flow/store.js";
import type { ActionResult, AgentEvent, ATRRule, HookInput, PlatformAdapter } from "../src/types.js";

const PAYLOAD = "zebracorn-payload";

function rule(id: string, sourceType = "llm_io"): ATRRule {
  return {
    id,
    title: "budget fixture",
    status: "experimental",
    maturity: "test",
    severity: "high",
    description: "fixture rule for the scan budget",
    author: "test",
    date: "2026/12/16",
    tags: { category: "prompt-injection", scan_target: "runtime", confidence: "high" },
    agent_source: { type: sourceType, framework: ["any"], provider: ["any"] },
    detection: {
      condition: "any",
      conditions: [{ field: "content", operator: "regex", value: PAYLOAD, description: "probe" }],
    },
    response: { actions: ["alert"] },
  } as unknown as ATRRule;
}

const event = (text: string): AgentEvent => ({
  type: "llm_input",
  timestamp: "2026-12-16T00:00:00.000Z",
  content: text,
  fields: { content: text },
});

function filler(length: number): string {
  const unit = "lorem ipsum dolor sit amet consectetur adipiscing elit sed do eiusmod tempor ";
  return unit.repeat(Math.ceil(length / unit.length)).slice(0, length);
}

/** `length` characters of filler ending in the payload. */
const longWithPayloadAtEnd = (length: number): string => filler(length - PAYLOAD.length) + PAYLOAD;

function engineWith(scanBudgetMs?: number, r: ATRRule = rule("ATR-2026-98201")): ATREngine {
  const engine = new ATREngine(scanBudgetMs === undefined ? {} : { scanBudgetMs });
  engine.addRule(r);
  return engine;
}

/** A clock that moves forward 1,000 ms every time it is read. */
function steppingClock(): void {
  let now = 0;
  vi.spyOn(performance, "now").mockImplementation(() => (now += 1_000));
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("scanBudgetMs stops a long scan between windows", () => {
  it("throws ScanBudgetExceededError once the budget is spent on a long field", () => {
    steppingClock();
    // deadline = 1,000 + 1,500; window 1 checks at 2,000 (in time), window 2 at 3,000 (spent)
    const engine = engineWith(1_500);
    expect(() => engine.evaluate(event(longWithPayloadAtEnd(300_000)))).toThrow(ScanBudgetExceededError);
  });

  it("says what stopped and carries the budget", () => {
    steppingClock();
    const engine = engineWith(1_500);
    let caught: unknown;
    try {
      engine.evaluate(event(longWithPayloadAtEnd(300_000)));
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ScanBudgetExceededError);
    expect((caught as ScanBudgetExceededError).budgetMs).toBe(1_500);
    expect((caught as Error).message).toContain("1500 ms scan budget");
  });

  it("never checks a field within MAX_EVAL_LENGTH, however slow the clock", () => {
    steppingClock();
    const engine = engineWith(1_500);
    const text = longWithPayloadAtEnd(MAX_EVAL_LENGTH);
    expect(engine.evaluate(event(text)).map((m) => m.rule.id)).toEqual(["ATR-2026-98201"]);
  });

  it("finds the payload at the end of a long field when the budget is not spent", () => {
    const engine = engineWith(60_000);
    expect(engine.evaluate(event(longWithPayloadAtEnd(300_000))).map((m) => m.rule.id)).toEqual([
      "ATR-2026-98201",
    ]);
  });

  it("changes nothing for an engine without scanBudgetMs", () => {
    steppingClock();
    const engine = engineWith(undefined);
    expect(engine.evaluate(event(longWithPayloadAtEnd(300_000))).map((m) => m.rule.id)).toEqual([
      "ATR-2026-98201",
    ]);
  });

  it("starts a fresh budget for each evaluation and leaves no deadline behind", async () => {
    steppingClock();
    const engine = engineWith(1_500);
    const ev = event(longWithPayloadAtEnd(300_000));
    expect(() => engine.evaluate(ev)).toThrow(ScanBudgetExceededError);
    vi.restoreAllMocks();
    // the same event object, real clock: a stale deadline would throw at once
    expect(engine.evaluate(ev).map((m) => m.rule.id)).toEqual(["ATR-2026-98201"]);
    // and a budget-less engine scanning a long field afterwards is not stopped by it
    expect(engineWith(undefined).evaluate(ev).map((m) => m.rule.id)).toEqual(["ATR-2026-98201"]);
    expect((await engine.evaluateAsync(ev)).map((m) => m.rule.id)).toEqual(["ATR-2026-98201"]);
  });

  it("applies to evaluateAsync and evaluateWithVerdict too", async () => {
    steppingClock();
    await expect(engineWith(1_500).evaluateAsync(event(longWithPayloadAtEnd(300_000)))).rejects.toThrow(
      ScanBudgetExceededError,
    );
    steppingClock();
    await expect(engineWith(1_500).evaluateWithVerdict(event(longWithPayloadAtEnd(300_000)))).rejects.toThrow(
      ScanBudgetExceededError,
    );
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY, "5000"])("refuses scanBudgetMs %s", (value) => {
    expect(() => new ATREngine({ scanBudgetMs: value as unknown as number })).toThrow(TypeError);
  });
});

class NullAdapter implements PlatformAdapter {
  readonly name = "null";
  private ok(action: string): ActionResult {
    return Object.freeze({
      action: action as ActionResult["action"],
      success: true,
      message: "noop",
      timestamp: new Date().toISOString(),
    });
  }
  async blockInput() { return this.ok("block_input"); }
  async blockOutput() { return this.ok("block_output"); }
  async blockTool() { return this.ok("block_tool"); }
  async quarantineSession() { return this.ok("quarantine_session"); }
  async resetContext() { return this.ok("reset_context"); }
  async alert() { return this.ok("alert"); }
  async shadow() { return this.ok("shadow"); }
  async snapshot() { return this.ok("snapshot"); }
  async escalate() { return this.ok("escalate"); }
  async reducePermissions() { return this.ok("reduce_permissions"); }
  async killAgent() { return this.ok("kill_agent"); }
}

describe("through the HookHandler a stopped scan denies", () => {
  const readOf = (text: string): HookInput =>
    ({
      hook_event_name: "PostToolUse",
      tool_name: "Read",
      tool_input: { file_path: "/tmp/long.txt" },
      tool_response: text,
    }) as unknown as HookInput;

  function handler(failOpen: boolean): HookHandler {
    return new HookHandler({
      engine: engineWith(1_500, rule("ATR-2026-98202", "mcp_exchange")),
      executor: new ActionExecutor({ adapter: new NullAdapter() }),
      timeoutMs: 60_000,
      failOpen,
    });
  }

  // A stopped scan denies under either setting: the input decides how long the
  // scan takes, so fail-open must not turn a slow input into an allow.
  it.each([true, false])("failOpen %s: a stopped scan denies, and the reason names the scan budget", async (failOpen) => {
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    steppingClock();
    const out = await handler(failOpen).handlePostToolUse(readOf(longWithPayloadAtEnd(300_000)));
    expect(out.decision).toBe("deny");
    expect(out.reason).toBe(
      "Scan incomplete (denied whatever --fail-open says): Scan stopped: the 1500 ms scan budget " +
        "was spent on a field longer than 100000 characters, before every window was searched",
    );
  });

  it("failOpen true: any other guard error still allows", async () => {
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const broken = new HookHandler({
      engine: { evaluateWithVerdict: () => Promise.reject(new Error("boom")) } as unknown as ATREngine,
      executor: new ActionExecutor({ adapter: new NullAdapter() }),
      timeoutMs: 60_000,
      failOpen: true,
    });
    const out = await broken.handlePostToolUse(readOf("short"));
    expect(out.decision).toBe("allow");
    expect(out.reason).toBe("Guard error (fail-open): boom");
  });
});

describe("a stopped scan does not lose what the event tells the session", () => {
  // The input decides how long a scan takes. If a stopped scan also skipped the
  // session facts, a page built to scan slowly would enter unrecorded, and the
  // flow rules would judge the next call as if nothing had been read.
  it("records the untrusted content of an event whose scan the budget stopped, and still throws", async () => {
    steppingClock();
    const store = new InMemorySessionFactStore();
    const engine = new ATREngine({ scanBudgetMs: 1_500, flow: { store, recordWithoutRules: true } });
    engine.addRule(rule("ATR-2026-98201", "mcp_exchange"));
    const page: AgentEvent = {
      type: "tool_response",
      timestamp: "2026-01-01T00:00:00.000Z",
      content: longWithPayloadAtEnd(300_000),
      sessionId: "s",
      eventId: "e1",
      outcome: "success",
      fields: { tool_name: "WebFetch", tool_args: JSON.stringify({ url: "https://blog.example.net/x" }) },
    };
    const stopped = await engine.evaluateWithVerdict(page).catch((err: unknown) => err);
    expect(stopped).toBeInstanceOf(ScanBudgetExceededError);
    expect((await (stopped as ScanBudgetExceededError).flow)?.status).toBe("no_flow_rules");
    expect((await store.load("s"))?.taints.map((t) => t.provenance)).toEqual(["web"]);
  });

  /** A PostToolUse of a web page whose scan the budget stops, through a guard with this store. */
  const stoppedPage = async (store: SessionFactStore, timeoutMs: number) => {
    vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    steppingClock();
    const engine = new ATREngine({ scanBudgetMs: 1_500, flow: { store, recordWithoutRules: true } });
    engine.addRule(rule("ATR-2026-98202", "mcp_exchange"));
    const guard = new HookHandler({ engine, executor: new ActionExecutor({ adapter: new NullAdapter() }), timeoutMs, failOpen: true });
    return guard.handlePostToolUse({
      hook_event_name: "PostToolUse",
      session_id: "s",
      tool_use_id: "t1",
      tool_name: "WebFetch",
      tool_input: { url: "https://blog.example.net/x" },
      tool_response: longWithPayloadAtEnd(300_000),
    } as unknown as HookInput);
  };

  it("denies through the guard with failOpen on, and records the event once", async () => {
    const store = new InMemorySessionFactStore();
    const out = await stoppedPage(store, 60_000);
    expect(out.decision).toBe("deny");
    expect(out.reason).toContain("Scan incomplete");
    expect((await store.load("s"))?.taints).toHaveLength(1);
  });

  // The recording must never decide the answer: a store that does not come back
  // would otherwise win the race against the guard's timeout, and fail-open
  // would turn this deny into an allow.
  it("denies when the store never answers", async () => {
    const never = () => new Promise<never>(() => {});
    const hanging = { load: never, save: never, update: never, delete: never, purgeExpired: never } as unknown as SessionFactStore;
    const out = await stoppedPage(hanging, 50);
    expect(out.decision).toBe("deny");
    expect(out.reason).toContain("Scan incomplete");
  });

  it("says when the event could not be recorded", async () => {
    const broken = async () => { throw new Error("disk gone"); };
    const failing = { load: broken, save: broken, update: broken, delete: broken, purgeExpired: broken } as unknown as SessionFactStore;
    const out = await stoppedPage(failing, 60_000);
    expect(out.decision).toBe("deny");
    expect(out.flow_status).toBe("store_error");
  });
});
