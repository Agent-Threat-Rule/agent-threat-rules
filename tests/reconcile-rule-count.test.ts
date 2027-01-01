/**
 * Tests for scripts/reconcile-rule-count.mjs — the effective-rule-count
 * computation and the surgical stats edit that publishes it.
 *
 * WHY "EFFECTIVE" EXISTS
 *   `total` counts rule FILES. src/engine.ts skips `status: draft` and
 *   `status: deprecated` in both evaluation paths, so those files fire in no
 *   lane, ever, and counting them as detection coverage overstates it. The two
 *   numbers are now computed together and both published, because the honest
 *   answer to "how many rules does ATR have" needs both.
 *
 * The surgical-edit tests run against the REAL stats.json / data/stats.json
 * contents (read-only, never written): a formatting-preserving regex edit is
 * only trustworthy against the file it will actually run on.
 */

import { describe, it, expect } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
// @ts-expect-error -- stdlib-only .mjs script, deliberately untyped (it runs in
// CI without npm install, so it must not depend on the TypeScript toolchain).
import {
  parseRuleMeta,
  isEffective,
  computeCounts,
  setBlockNumber,
  setBlockObject,
  setTopLevelString,
  setReleaseVersion,
  resolveReleaseDate,
  verifyWritten,
} from "../scripts/reconcile-rule-count.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function rule(id: string, status: string, maturity: string): string {
  return `id: ${id}\ntitle: fixture\nstatus: ${status}\nmaturity: ${maturity}\n`;
}

describe("parseRuleMeta", () => {
  it("reads unquoted status and maturity", () => {
    expect(parseRuleMeta(rule("ATR-2026-00001", "experimental", "test"))).toEqual({
      status: "experimental",
      maturity: "test",
    });
  });

  it("reads quoted values (both spellings exist in the corpus)", () => {
    const text = 'id: ATR-2026-00001\nstatus: "draft"\nmaturity: "stable"\n';
    expect(parseRuleMeta(text)).toEqual({ status: "draft", maturity: "stable" });
  });

  it("returns null for a file that is not a rule", () => {
    expect(parseRuleMeta("title: just some yaml\n")).toBeNull();
  });

  it("normalizes an unknown maturity to experimental, never to stable", () => {
    expect(parseRuleMeta(rule("ATR-2026-00001", "experimental", "needs-human-poc"))).toEqual({
      status: "experimental",
      maturity: "experimental",
    });
  });
});

describe("isEffective", () => {
  it("excludes draft — the engine never evaluates it", () => {
    expect(isEffective({ status: "draft", maturity: "stable" })).toBe(false);
  });

  it("excludes deprecated status", () => {
    expect(isEffective({ status: "deprecated", maturity: "stable" })).toBe(false);
  });

  it("excludes a deprecated maturity, which fires in no lane", () => {
    expect(isEffective({ status: "experimental", maturity: "deprecated" })).toBe(false);
  });

  it("includes a live rule at any firing maturity", () => {
    expect(isEffective({ status: "experimental", maturity: "test" })).toBe(true);
    expect(isEffective({ status: "stable", maturity: "stable" })).toBe(true);
  });
});

describe("computeCounts", () => {
  it("separates file count from effective count and reports lane ceilings", () => {
    const root = mkdtempSync(join(tmpdir(), "atr-counts-"));
    mkdirSync(join(root, "prompt-injection"), { recursive: true });
    const put = (name: string, text: string) =>
      writeFileSync(join(root, "prompt-injection", name), text, "utf-8");

    put("a.yaml", rule("ATR-2026-00001", "stable", "stable"));
    put("b.yaml", rule("ATR-2026-00002", "experimental", "test"));
    put("c.yaml", rule("ATR-2026-00003", "draft", "stable"));
    put("d.yaml", rule("ATR-2026-00004", "deprecated", "test"));
    put("e.yaml", rule("ATR-2026-00005", "experimental", "experimental"));
    put("not-a-rule.yaml", "title: no id here\n");

    const counts = computeCounts(root);
    rmSync(root, { recursive: true, force: true });

    expect(counts.total).toBe(5);
    expect(counts.effective).toBe(3);
    expect(counts.inert).toBe(2);
    expect(counts.byStatus).toEqual({ stable: 1, experimental: 2, draft: 1, deprecated: 1 });
    // The draft rule claims maturity: stable but can never reach the enforce lane.
    expect(counts.lanes).toEqual({ enforce: 1, alert: 2, hunt: 3 });
  });

  it("total always equals effective + inert", () => {
    const counts = computeCounts(join(REPO_ROOT, "rules"));
    expect(counts.effective + counts.inert).toBe(counts.total);
    expect(counts.effective).toBeLessThanOrEqual(counts.total);
  });

  // byCategory froze on 2026-07-02 and summed to 675 under total: 825 for
  // almost three months, because nothing asserted the sum. These do.
  it("keys byCategory by directory and always sums to total", () => {
    const counts = computeCounts(join(REPO_ROOT, "rules"));
    const sum = Object.values(counts.byCategory).reduce((a: number, b) => a + (b as number), 0);
    expect(sum).toBe(counts.total);
    expect(Object.keys(counts.byCategory).length).toBe(counts.categories);
    expect(Object.keys(counts.byCategory)).toEqual([...Object.keys(counts.byCategory)].sort());
  });

  it("reports an empty category directory as 0 instead of dropping it", () => {
    const root = mkdtempSync(join(tmpdir(), "atr-cats-"));
    mkdirSync(join(root, "prompt-injection"), { recursive: true });
    mkdirSync(join(root, "data-poisoning"), { recursive: true });
    writeFileSync(
      join(root, "prompt-injection", "a.yaml"),
      rule("ATR-2026-00001", "experimental", "test"),
      "utf-8",
    );

    const counts = computeCounts(root);
    rmSync(root, { recursive: true, force: true });

    expect(counts.byCategory).toEqual({ "data-poisoning": 0, "prompt-injection": 1 });
    expect(counts.categories).toBe(2);
  });

  it("gives a rule outside any category directory a visible bucket, not silent loss", () => {
    const root = mkdtempSync(join(tmpdir(), "atr-stray-"));
    mkdirSync(join(root, "prompt-injection"), { recursive: true });
    writeFileSync(join(root, "stray.yaml"), rule("ATR-2026-00009", "experimental", "test"), "utf-8");

    const counts = computeCounts(root);
    rmSync(root, { recursive: true, force: true });

    expect(counts.byCategory).toEqual({ "prompt-injection": 0, uncategorized: 1 });
    const sum = Object.values(counts.byCategory).reduce((a: number, b) => a + (b as number), 0);
    expect(sum).toBe(counts.total);
  });
});

describe("setBlockNumber", () => {
  const doc = ['{', '  "rules": {', '    "total": 10,', '    "categories": 3', "  }", "}"].join("\n");

  it("replaces an existing field and keeps the file parseable", () => {
    const out = setBlockNumber(doc, "rules", "total", 42);
    expect(out.changed).toBe(true);
    expect(out.before).toBe(10);
    expect(JSON.parse(out.text).rules.total).toBe(42);
  });

  it("inserts a missing field after total", () => {
    const out = setBlockNumber(doc, "rules", "effective", 8);
    expect(out.changed).toBe(true);
    expect(out.before).toBeNull();
    const parsed = JSON.parse(out.text);
    expect(parsed.rules.effective).toBe(8);
    expect(parsed.rules.categories).toBe(3);
  });

  it("reports no change when the value already matches", () => {
    const out = setBlockNumber(doc, "rules", "total", 10);
    expect(out.changed).toBe(false);
    expect(out.text).toBe(doc);
  });

  it("returns null for an absent block instead of silently doing nothing", () => {
    expect(setBlockNumber(doc, "noSuchBlock", "total", 1)).toBeNull();
  });

  it("does not touch a same-named field in a different block", () => {
    const two = ['{', '  "a": { "total": 1 },', '  "b": { "total": 2 }', "}"].join("\n");
    const out = setBlockNumber(two, "b", "total", 99);
    const parsed = JSON.parse(out.text);
    expect(parsed.a.total).toBe(1);
    expect(parsed.b.total).toBe(99);
  });

  it("is idempotent", () => {
    const once = setBlockNumber(doc, "rules", "effective", 8).text;
    const twice = setBlockNumber(once, "rules", "effective", 8);
    expect(twice.changed).toBe(false);
    expect(twice.text).toBe(once);
  });
});

describe("setBlockObject", () => {
  const doc = [
    "{",
    '  "rules": {',
    '    "total": 10,',
    '    "byCategory": {',
    '      "a": 4,',
    '      "b": 6',
    "    }",
    "  }",
    "}",
  ].join("\n");

  it("replaces the object and keeps the file parseable", () => {
    const out = setBlockObject(doc, "rules", "byCategory", { a: 1, c: 9 });
    expect(out.changed).toBe(true);
    expect(out.before).toEqual({ a: 4, b: 6 });
    expect(JSON.parse(out.text).rules.byCategory).toEqual({ a: 1, c: 9 });
  });

  it("re-renders at the file's own indentation", () => {
    const out = setBlockObject(doc, "rules", "byCategory", { a: 1, c: 9 });
    expect(out.text).toContain('\n    "byCategory": {\n      "a": 1,\n      "c": 9\n    }');
  });

  it("reports no change when the object already matches", () => {
    const out = setBlockObject(doc, "rules", "byCategory", { a: 4, b: 6 });
    expect(out.changed).toBe(false);
    expect(out.text).toBe(doc);
  });

  it("is idempotent", () => {
    const once = setBlockObject(doc, "rules", "byCategory", { a: 1, c: 9 }).text;
    const twice = setBlockObject(once, "rules", "byCategory", { a: 1, c: 9 });
    expect(twice.changed).toBe(false);
    expect(twice.text).toBe(once);
  });

  it("returns null for an absent block or field instead of silently doing nothing", () => {
    expect(setBlockObject(doc, "noSuchBlock", "byCategory", {})).toBeNull();
    expect(setBlockObject(doc, "rules", "noSuchField", {})).toBeNull();
  });
});

describe("setTopLevelString", () => {
  const doc = ['{', '  "version": "3.5.0",', '  "benchmarks": [', '    { "atr_version": "1.0.0" }', "  ]", "}"].join(
    "\n",
  );

  it("sets the top-level field", () => {
    const out = setTopLevelString(doc, "version", "4.1.0");
    expect(out.changed).toBe(true);
    expect(out.before).toBe("3.5.0");
    expect(JSON.parse(out.text).version).toBe("4.1.0");
  });

  it("does not hit a nested key that merely ends in the same word", () => {
    const out = setTopLevelString(doc, "version", "4.1.0");
    expect(JSON.parse(out.text).benchmarks[0].atr_version).toBe("1.0.0");
  });

  it("reports no change when already correct, and null when absent", () => {
    expect(setTopLevelString(doc, "version", "3.5.0").changed).toBe(false);
    expect(setTopLevelString(doc, "noSuchField", "x")).toBeNull();
  });
});

describe("verifyWritten (the invariant that was missing)", () => {
  it("passes against the committed stats files", () => {
    expect(verifyWritten(computeCounts(join(REPO_ROOT, "rules")))).toEqual([]);
  });

  it("flags a total that no longer matches disk", () => {
    const counts = computeCounts(join(REPO_ROOT, "rules"));
    const problems = verifyWritten({ ...counts, total: counts.total + 1 });
    expect(problems.join(" ")).toMatch(/rules\.total/);
  });

  // The branches below are the reason this function exists, so they are driven
  // against fabricated caches rather than the real (healthy) files — otherwise
  // the invariant's failing path never runs and we are only asserting that a
  // correct repo is correct.
  const fake = (rules: Record<string, unknown>, version = "9.9.9") => (rel: string) => {
    if (rel === "package.json") return { version };
    if (rel === "stats.json") return { version, ruleCount: { total: 3 } };
    return { version, rules };
  };
  const counts3 = {
    total: 3,
    byCategory: { alpha: 2, beta: 1 },
    categories: 2,
  } as ReturnType<typeof computeCounts>;

  it("passes on a consistent fabricated cache (control)", () => {
    const read = fake({ total: 3, categories: 2, byCategory: { alpha: 2, beta: 1 } });
    expect(verifyWritten(counts3, read)).toEqual([]);
  });

  it("catches byCategory no longer summing to total — the 675-vs-825 regression", () => {
    const read = fake({ total: 3, categories: 2, byCategory: { alpha: 1, beta: 1 } });
    const problems = verifyWritten(counts3, read);
    expect(problems.join(" ")).toMatch(/byCategory sums to 2 but rules\.total=3/);
  });

  it("catches a categories count that disagrees with the number of keys", () => {
    const read = fake({ total: 3, categories: 9, byCategory: { alpha: 2, beta: 1 } });
    const problems = verifyWritten(counts3, read);
    expect(problems.join(" ")).toMatch(/categories=9 but byCategory has 2 keys/);
  });

  it("catches a cache version that has drifted from package.json", () => {
    const read = (rel: string) =>
      rel === "package.json"
        ? { version: "4.1.0" }
        : rel === "stats.json"
          ? { version: "4.1.0", ruleCount: { total: 3 } }
          : { version: "3.5.0", rules: { total: 3, categories: 2, byCategory: { alpha: 2, beta: 1 } } };
    const problems = verifyWritten(counts3, read);
    expect(problems.join(" ")).toMatch(/version=3\.5\.0 but package\.json is 4\.1\.0/);
  });

  // The root stats.json carried "version": "4.1.5" from 2026-10-07 until
  // 2026-12-22 while the package went to 4.3.1, because nothing owned the
  // field: the file's own comment said to bump it by hand. sync-stats.ts copies
  // it into README's "Working Draft at version" line and CITATION.cff, so both
  // sat seven releases behind.
  it("catches a root stats.json version that has drifted from package.json — the 4.1.5-at-4.3.1 regression", () => {
    const read = (rel: string) =>
      rel === "package.json"
        ? { version: "4.3.1" }
        : rel === "stats.json"
          ? { version: "4.1.5", ruleCount: { total: 3 } }
          : { version: "4.3.1", rules: { total: 3, categories: 2, byCategory: { alpha: 2, beta: 1 } } };
    const problems: string[] = verifyWritten(counts3, read);
    const rootProblem = problems.find((p) => p.startsWith("stats.json version="));
    expect(rootProblem).toMatch(/^stats\.json version=4\.1\.5 but package\.json is 4\.3\.1/);
    // The message has to name the fix, not only the fault.
    expect(rootProblem).toMatch(/node scripts\/reconcile-rule-count\.mjs/);
  });
});

describe("setReleaseVersion (root stats.json: version and the date it was released)", () => {
  const doc = [
    "{",
    '  "version": "4.1.5",',
    '  "lastUpdated": "2026-10-07",',
    '  "benchmarks": { "garak": { "atr_version": "4.1.5" } }',
    "}",
    "",
  ].join("\n");

  it("moves the version and stamps the release date with it", () => {
    const out = setReleaseVersion(doc, "4.3.1", "2026-11-09");
    expect(out.changed).toBe(true);
    expect(out.before).toBe("4.1.5");
    const parsed = JSON.parse(out.text);
    expect(parsed.version).toBe("4.3.1");
    expect(parsed.lastUpdated).toBe("2026-11-09");
    // A measurement stays pinned to the version it was taken on.
    expect(parsed.benchmarks.garak.atr_version).toBe("4.1.5");
  });

  it("leaves the date alone when the version has not moved", () => {
    const out = setReleaseVersion(doc, "4.1.5", "2026-12-22");
    expect(out.changed).toBe(false);
    expect(out.text).toBe(doc);
  });

  it("returns null when either field is missing instead of silently doing nothing", () => {
    expect(setReleaseVersion('{\n  "lastUpdated": "2026-10-07"\n}\n', "4.3.1", "2026-11-09")).toBeNull();
    expect(setReleaseVersion('{\n  "version": "4.1.5"\n}\n', "4.3.1", "2026-11-09")).toBeNull();
  });
});

describe("resolveReleaseDate", () => {
  const now = new Date("2026-12-22T10:00:00Z");

  it("defaults to today in UTC", () => {
    expect(resolveReleaseDate({}, now)).toBe("2026-12-22");
    expect(resolveReleaseDate({ ATR_RELEASE_DATE: "" }, now)).toBe("2026-12-22");
  });

  it("takes ATR_RELEASE_DATE when a past release is being recorded late", () => {
    expect(resolveReleaseDate({ ATR_RELEASE_DATE: "2026-11-09" }, now)).toBe("2026-11-09");
  });

  it("rejects a value that is not a calendar date", () => {
    expect(() => resolveReleaseDate({ ATR_RELEASE_DATE: "Nov 9" }, now)).toThrow(/YYYY-MM-DD/);
    expect(() => resolveReleaseDate({ ATR_RELEASE_DATE: "2026-13-40" }, now)).toThrow(/YYYY-MM-DD/);
    // Date.parse rolls these over instead of rejecting them.
    expect(() => resolveReleaseDate({ ATR_RELEASE_DATE: "2026-02-30" }, now)).toThrow(/YYYY-MM-DD/);
    expect(() => resolveReleaseDate({ ATR_RELEASE_DATE: "2026-04-31" }, now)).toThrow(/YYYY-MM-DD/);
  });
});

describe("surgical edit against the real stats files (read-only)", () => {
  const cases = [
    { path: "stats.json", block: "ruleCount" },
    { path: "data/stats.json", block: "rules" },
  ];

  for (const { path, block } of cases) {
    it(`inserts effective into ${path} without corrupting it`, () => {
      const original = readFileSync(join(REPO_ROOT, path), "utf-8");
      const out = setBlockNumber(original, block, "effective", 672);
      expect(out).not.toBeNull();
      const parsed = JSON.parse(out.text);
      const before = JSON.parse(original);
      expect(parsed[block].effective).toBe(672);
      // Everything else survives byte-for-byte in meaning.
      expect({ ...parsed[block], effective: undefined }).toEqual({
        ...before[block],
        effective: undefined,
      });
      expect(Object.keys(parsed)).toEqual(Object.keys(before));
    });
  }
});
