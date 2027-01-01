/**
 * CITATION.cff's abstract names the last release beside the rule count. The
 * sentence is rewritten by scripts/sync-stats.ts on every rules merge and in
 * the release bump, so a wording change that the pattern no longer matches has
 * to fail here, in the PR, not later on main.
 */
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { syncReleaseSentence } from "../scripts/lib/citation-release.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("syncReleaseSentence", () => {
  it("moves the release named in the sentence", () => {
    const out = syncReleaseSentence("On the main branch after release v4.1.5\n  it provides 842 rules", "4.3.1");
    expect(out).toBe("On the main branch after release v4.3.1\n  it provides 842 rules");
  });

  it("matches across a line wrap, keeping the wrap", () => {
    const out = syncReleaseSentence("branch after\n  release v4.1.5 it provides", "4.3.1");
    expect(out).toBe("branch after\n  release v4.3.1 it provides");
  });

  it("replaces a pre-release version whole", () => {
    expect(syncReleaseSentence("after release v5.0.0-alpha.1 it", "5.0.0")).toBe("after release v5.0.0 it");
  });

  it("is idempotent", () => {
    const once = syncReleaseSentence("after release v4.1.5 it", "4.3.1");
    expect(syncReleaseSentence(once, "4.3.1")).toBe(once);
  });

  it("throws on the old wording instead of leaving a stale version in place", () => {
    expect(() => syncReleaseSentence("At v4.1.5 it provides 842 rules", "4.3.1")).toThrow(/after release v<version>/);
  });
});

describe("the committed CITATION.cff", () => {
  const citation = readFileSync(join(REPO_ROOT, "CITATION.cff"), "utf8");
  const version = (JSON.parse(readFileSync(join(REPO_ROOT, "package.json"), "utf8")) as { version: string }).version;

  it("still contains the sentence the sync rewrites", () => {
    expect(() => syncReleaseSentence(citation, version)).not.toThrow();
  });

  it("names the package.json version there and in `version:` (fix: npm run reconcile-stats && npm run sync:stats)", () => {
    expect(syncReleaseSentence(citation, version)).toBe(citation);
    expect(citation).toMatch(new RegExp(`^version: "${version.replace(/\./g, "\\.")}"$`, "m"));
  });
});
