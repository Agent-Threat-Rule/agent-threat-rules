/**
 * README's "Category | Rules" table was hand-written. On 2026-12-22 it summed
 * to 683 while the rule tree held 850 files, and showed Prompt Injection at 223
 * against 259 on disk. These tests cover the function that now derives it from
 * data/stats.json `rules.byCategory`.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { syncCategoryTable } from "../scripts/lib/readme-category-table.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const README = [
  "## 7. Coverage",
  "",
  "| Framework | Coverage |",
  "|---|---|",
  "| Something | 683 tagged rules |",
  "",
  "| Category | Rules | What it catches |",
  "|---|---:|---|",
  "| Prompt Injection | 223 | Instruction override |",
  "| Model Security | 3 | Behavior extraction |",
  "| **Total** | **683** |  |",
  "",
  "Text after the table with 223 in it.",
  "",
].join("\n");

const COUNTS = { "prompt-injection": 259, "model-security": 5 };

describe("syncCategoryTable", () => {
  it("rewrites each category count and the total from the counts given", () => {
    const out = syncCategoryTable(README, COUNTS);
    expect(out).toContain("| Prompt Injection | 259 | Instruction override |");
    expect(out).toContain("| Model Security | 5 | Behavior extraction |");
    expect(out).toContain("| **Total** | **264** |  |");
  });

  it("touches nothing outside the table", () => {
    const out = syncCategoryTable(README, COUNTS);
    expect(out).toContain("| Something | 683 tagged rules |");
    expect(out).toContain("Text after the table with 223 in it.");
  });

  it("is idempotent", () => {
    const once = syncCategoryTable(README, COUNTS);
    expect(syncCategoryTable(once, COUNTS)).toBe(once);
  });

  it("throws when the table is gone, so the numbers cannot freeze unnoticed", () => {
    expect(() => syncCategoryTable("# no table here\n", COUNTS)).toThrow(/Category \| Rules/);
  });

  it("throws when a category directory has no row", () => {
    expect(() => syncCategoryTable(README, { ...COUNTS, "data-poisoning": 9 })).toThrow(
      /data-poisoning.*add a row/i,
    );
  });

  it("throws when a row names a category that no longer exists", () => {
    expect(() => syncCategoryTable(README, { "prompt-injection": 259 })).toThrow(/Model Security/);
  });

  it("throws when the Total row is gone", () => {
    const noTotal = README.replace("| **Total** | **683** |  |\n", "");
    expect(() => syncCategoryTable(noTotal, COUNTS)).toThrow(/\*\*Total\*\*/);
  });

  it("throws when a count cell is not a number, and names the row", () => {
    const tbd = README.replace("| Model Security | 3 |", "| Model Security | TBD |");
    expect(() => syncCategoryTable(tbd, COUNTS)).toThrow(/"Model Security" is not a number/);
  });
});

// The fixtures above cannot tell us the real README still has a table this
// function understands. Without this, a PR that renames a row or adds a rule
// directory passes its own tests and then breaks reconcile-stats.yml on main.
describe("the committed README.md and data/stats.json", () => {
  const readme = readFileSync(join(REPO_ROOT, "README.md"), "utf8");
  const byCategory = (
    JSON.parse(readFileSync(join(REPO_ROOT, "data", "stats.json"), "utf8")) as {
      rules: { byCategory: Record<string, number> };
    }
  ).rules.byCategory;

  it("has a row for every rule directory, so the sync cannot throw on main", () => {
    expect(() => syncCategoryTable(readme, byCategory)).not.toThrow();
  });

  it("already carries the counts the rule tree gives (fix: npm run sync:stats)", () => {
    expect(syncCategoryTable(readme, byCategory)).toBe(readme);
  });
});
