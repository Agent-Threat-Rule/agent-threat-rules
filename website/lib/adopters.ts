/**
 * Parse ADOPTERS.md from the repo root and return typed entries grouped by
 * tier. ADOPTERS.md is the single source of truth for the website's
 * /ecosystem page — never inline adopter data anywhere else, always
 * import this loader. `adoptionKind` below says what each entry is (a merged
 * pull request, a tool in its author's repository, a listing); pages group
 * and count by that, not by tier.
 *
 * The parser is deliberately permissive: malformed entries are skipped
 * with a console warning rather than crashing the build. This means a
 * casual contributor who fat-fingers a field still gets their PR merged
 * (after review) without breaking the static build.
 *
 * @module lib/adopters
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

/** Source location for the canonical adopters file (one level up from `website/`). */
const ADOPTERS_PATH = join(process.cwd(), "..", "ADOPTERS.md");

/** Adopter tier — matches the section headings in ADOPTERS.md. */
export type AdopterTier = "S" | "1" | "2" | "3" | "4";

/** Integration shape categories — matches the `Type:` field schema in ADOPTERS.md. */
export type IntegrationType =
  | "engine"
  | "rule-import"
  | "category-subset"
  | "adapter"
  | "reference"
  | "sidecar-proxy"
  | "other";

/** One adopter entry parsed from a `### Project Name` block. */
export interface Adopter {
  /** Project display name (the `### ...` heading text). */
  name: string;
  /** Owning organisation as declared by the adopter. May be "Independent". */
  org: string;
  /** Integration type from the fixed enum. Unknown values normalised to "other". */
  type: IntegrationType;
  /** One-sentence integration description. */
  integration: string;
  /** Evidence URL — merged PR, public docs, blog post, etc. */
  evidence: string;
  /** ISO date of public adoption (YYYY-MM-DD). */
  since: string;
  /** Adoption status. */
  status: "shipped" | "in-review" | "planning";
  /** Optional categories the project consumes. */
  categories?: string[];
  /** Which tier section this entry was found under. */
  tier: AdopterTier;
}

/** Result of parsing ADOPTERS.md — adopters grouped by tier, in declaration order. */
export interface AdoptersData {
  tierS: Adopter[];
  tier1: Adopter[];
  tier2: Adopter[];
  tier3: Adopter[];
  tier4: Adopter[];
  /** Total parsed entries across all tiers. */
  count: number;
}

/** Headings in ADOPTERS.md that introduce a tier section. */
const TIER_HEADINGS: Array<{ heading: string; tier: AdopterTier }> = [
  { heading: "Tier S", tier: "S" },
  { heading: "Tier 1", tier: "1" },
  { heading: "Tier 2", tier: "2" },
  { heading: "Tier 3", tier: "3" },
  { heading: "Tier 4", tier: "4" },
];

/**
 * Normalise an integration type string from ADOPTERS.md to the
 * `IntegrationType` enum. Anything unrecognised collapses to `"other"`
 * so the website renders without crashing.
 */
function normaliseType(raw: string): IntegrationType {
  const t = raw.trim().toLowerCase();
  if (
    t === "engine" ||
    t === "rule-import" ||
    t === "category-subset" ||
    t === "adapter" ||
    t === "reference" ||
    t === "sidecar-proxy"
  ) {
    return t;
  }
  return "other";
}

/**
 * Normalise a status string to the allowed set. Unrecognised values
 * collapse to `"shipped"` since that is the most common case and a
 * harmless default for display purposes.
 */
function normaliseStatus(raw: string): "shipped" | "in-review" | "planning" {
  const s = raw.trim().toLowerCase();
  if (s === "in-review" || s === "planning") return s;
  return "shipped";
}

/**
 * Extract the value following a bold field marker in a markdown bullet
 * list. Handles both:
 *   - **Org**: value
 *   - - **Org**: value
 *   - **Org**: value (with trailing detail)
 * Returns undefined when the field is absent.
 */
function extractField(block: string, fieldName: string): string | undefined {
  const re = new RegExp(`\\*\\*${fieldName}\\*\\*\\s*:\\s*([^\\n]+)`, "i");
  const m = block.match(re);
  return m ? m[1].trim() : undefined;
}

/**
 * Parse a single `### Heading` adopter block into an `Adopter`, or return
 * null if required fields are missing.
 */
function parseEntry(block: string, tier: AdopterTier): Adopter | null {
  const nameMatch = block.match(/^###\s+(.+?)\s*$/m);
  if (!nameMatch) return null;
  const name = nameMatch[1].trim();

  const org = extractField(block, "Org") ?? "Independent";
  const typeRaw = extractField(block, "Type") ?? "other";
  const integration = extractField(block, "Integration");
  const evidence = extractField(block, "Evidence");
  const since = extractField(block, "Since") ?? "";
  const statusRaw = extractField(block, "Status") ?? "shipped";
  const categoriesRaw = extractField(block, "Categories");

  if (!integration || !evidence) {
    // Required fields missing — skip rather than render a broken card.
    // The parser is permissive on purpose: see file header.
    if (typeof process !== "undefined" && process.env.NODE_ENV !== "production") {
      // eslint-disable-next-line no-console
      console.warn(`[adopters] skipping entry "${name}" — missing Integration or Evidence`);
    }
    return null;
  }

  // Evidence values may be wrapped in angle brackets `<url>`, the markdown
  // autolink form, a `[label](url)` pair, or carry trailing prose ("<url>
  // (and predecessor PoC #79)") or multiple autolinks ("<url> and <url>").
  // Normalise to the FIRST canonical URL so links and derived logos never
  // receive a malformed value.
  let evidenceUrl = evidence;
  const angleMatch = evidence.match(/<(https?:\/\/[^>\s]+)>/);
  const linkMatch = evidence.match(/^\[.*?\]\((.+?)\)/);
  const bareMatch = evidence.match(/https?:\/\/[^\s>)]+/);
  if (angleMatch) evidenceUrl = angleMatch[1];
  else if (linkMatch) evidenceUrl = linkMatch[1];
  else if (bareMatch) evidenceUrl = bareMatch[0];

  const categories = categoriesRaw
    ? categoriesRaw
        .replace(/[`*]/g, "")
        .split(",")
        .map((c) => c.trim())
        .filter(Boolean)
    : undefined;

  return {
    name,
    org,
    type: normaliseType(typeRaw),
    integration,
    evidence: evidenceUrl,
    since,
    status: normaliseStatus(statusRaw),
    categories,
    tier,
  };
}

/**
 * Split a tier section (between `## Tier X — ...` and the next `## ` or
 * EOF) into individual `### Heading` blocks.
 */
function splitEntries(section: string): string[] {
  // Split the tier section on lines that begin a `### Heading`. The
  // pattern is line-anchored and uses `[\s\S]` instead of the `/s` flag
  // because the project targets ES2017 (which lacks dotAll support).
  const blocks: string[] = [];
  const lines = section.split("\n");
  let current: string[] = [];
  for (const line of lines) {
    if (/^###\s+/.test(line)) {
      if (current.length > 0) {
        blocks.push(current.join("\n"));
      }
      current = [line];
    } else if (current.length > 0) {
      current.push(line);
    }
  }
  if (current.length > 0) {
    blocks.push(current.join("\n"));
  }
  return blocks;
}

/**
 * Load and parse ADOPTERS.md. Called once per static-build by the
 * /ecosystem page. Returns empty arrays if the file is missing — the
 * page renders an empty-state message rather than failing the build.
 */
export function loadAdopters(): AdoptersData {
  let raw: string;
  try {
    raw = readFileSync(ADOPTERS_PATH, "utf-8");
  } catch {
    return { tierS: [], tier1: [], tier2: [], tier3: [], tier4: [], count: 0 };
  }

  const byTier: Record<AdopterTier, Adopter[]> = {
    S: [],
    "1": [],
    "2": [],
    "3": [],
    "4": [],
  };

  // ES2017 lacks the `/s` regex flag, so we extract each tier section
  // by walking line-by-line. The body of a tier starts at its `## Tier X`
  // heading and runs until the next top-level `## ` heading or EOF.
  const lines = raw.split("\n");
  let currentTier: AdopterTier | null = null;
  let currentSection: string[] = [];
  const sections: Array<{ tier: AdopterTier; body: string }> = [];
  for (const line of lines) {
    const topLevel = /^## (.+?)$/.exec(line);
    if (topLevel) {
      // Flush the previous tier (if any) before starting a new section.
      if (currentTier !== null) {
        sections.push({ tier: currentTier, body: currentSection.join("\n") });
      }
      const heading = topLevel[1];
      const match = TIER_HEADINGS.find((t) => heading.startsWith(t.heading));
      currentTier = match ? match.tier : null;
      currentSection = [];
      continue;
    }
    if (currentTier !== null) currentSection.push(line);
  }
  if (currentTier !== null) {
    sections.push({ tier: currentTier, body: currentSection.join("\n") });
  }

  for (const { tier, body } of sections) {
    const blocks = splitEntries(body);
    for (const block of blocks) {
      const entry = parseEntry(block, tier);
      if (entry) byTier[tier].push(entry);
    }
  }

  const count =
    byTier.S.length +
    byTier["1"].length +
    byTier["2"].length +
    byTier["3"].length +
    byTier["4"].length;

  return {
    tierS: byTier.S,
    tier1: byTier["1"],
    tier2: byTier["2"],
    tier3: byTier["3"],
    tier4: byTier["4"],
    count,
  };
}

/**
 * What an ADOPTERS.md entry is, read from the entry's own fields. The
 * website groups and counts entries by this, never by a list of names.
 *
 * - "merged": a pull request carrying ATR rules, patterns, mappings or
 *   integration code, merged into the other project's repository.
 * - "independent": a tool its author publishes in their own repository. The
 *   evidence is a file there, and no pull request is involved.
 * - "listed": the project's README, docs, integration catalogue or
 *   awesome-list names ATR, or carries an ATR crosswalk document.
 * - "in-review" / "planning": the entry's Status field.
 * - "commercial": a Tier 4 entry.
 */
export type AdoptionKind =
  | "merged"
  | "independent"
  | "listed"
  | "in-review"
  | "planning"
  | "commercial";

/** Evidence that is a GitHub pull request, as opposed to a file in a repository. */
const PULL_REQUEST_URL = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/pull\/\d+/;

/**
 * Wording in an Integration sentence that says the project lists or documents
 * ATR: "lists", "listed", "cross-listing", "documented in", "external
 * reference". Tier 3 is listings by ADOPTERS.md's own definition; this catches
 * the same shape in tiers S, 1 and 2.
 */
const LISTING_SENTENCE = /\blist(?:s|ed|ing)?\b|documented in|external reference/i;

/** ADOPTERS.md states this in the entries whose PR the project's own maintainer wrote. */
const NOT_OPENED_BY_ATR = /ATR did not open this PR/i;

/**
 * Classify one entry. The order of the checks is the rule:
 * 1. Tier 4 is commercial.
 * 2. Status in-review or planning wins over everything below.
 * 3. Tier 3 is a listing, whether the evidence is a pull request or the file
 *    that carries the listing (a list its own maintainer edited directly).
 * 4. Evidence that is not a pull request is a tool in its author's own repository.
 * 5. An Integration sentence that says the project lists or documents ATR is
 *    a listing.
 * 6. What is left is a merged pull request carrying rules, patterns, mappings or code.
 */
export function adoptionKind(a: Adopter): AdoptionKind {
  if (a.tier === "4") return "commercial";
  if (a.status === "in-review" || a.status === "planning") return a.status;
  if (a.tier === "3") return "listed";
  if (!PULL_REQUEST_URL.test(a.evidence)) return "independent";
  if (LISTING_SENTENCE.test(a.integration)) return "listed";
  return "merged";
}

/**
 * Who opened the evidence pull request. ADOPTERS.md says "ATR did not open
 * this PR" on the entries the project's own maintainer wrote; every other
 * evidence PR was opened by the ATR maintainer (each PR author checked with
 * `gh pr view` on 2026-11-30). Returns null when the evidence is not a PR.
 */
export function prOpenedBy(a: Adopter): "atr" | "project" | null {
  if (!PULL_REQUEST_URL.test(a.evidence)) return null;
  return NOT_OPENED_BY_ATR.test(a.integration) ? "project" : "atr";
}

/** Individual maintainers listed in ADOPTERS.md; lists of organisations leave them out. */
const INDIVIDUAL_ADOPTERS = new Set(["Independent", "Ajay Nyayapathi"]);

function shortOrgName(org: string): string {
  return org.replace(/\s*\(.*\)\s*$/, "").replace(/^CNCF \/ /, "");
}

function allEntries(adopters: AdoptersData): Adopter[] {
  return [...adopters.tierS, ...adopters.tier1, ...adopters.tier2, ...adopters.tier3, ...adopters.tier4];
}

/** One open-source project that merged a pull request from ATR. */
export interface MergedProject {
  /** Organisation behind the project, without the parenthetical in ADOPTERS.md. */
  org: string;
  /** Entry heading in ADOPTERS.md. */
  name: string;
  /** `owner/repo` of the repository that merged the PR, from the evidence link. */
  repo: string;
  evidence: string;
}

/**
 * Open-source projects whose maintainers merged a pull request that ATR sent
 * and that carries ATR rules, patterns, mappings or code: entries of kind
 * "merged" whose PR the ATR maintainer opened, in the order ADOPTERS.md
 * declares them. Listings, README mentions and docs pages are not here. The
 * home page, the lab page and /integrate all count from this one function.
 */
export function mergedProjects(adopters: AdoptersData): MergedProject[] {
  const projects: MergedProject[] = [];
  for (const a of allEntries(adopters)) {
    if (adoptionKind(a) !== "merged" || prOpenedBy(a) !== "atr") continue;
    const org = shortOrgName(a.org);
    const m = PULL_REQUEST_URL.exec(a.evidence);
    if (!m || INDIVIDUAL_ADOPTERS.has(org)) continue;
    projects.push({ org, name: a.name, repo: `${m[1]}/${m[2]}`, evidence: a.evidence });
  }
  return projects;
}

/** The same projects grouped under their organisation, each organisation once. */
export function mergedProjectsByOrg(adopters: AdoptersData): Array<{ org: string; projects: MergedProject[] }> {
  const groups = new Map<string, MergedProject[]>();
  for (const p of mergedProjects(adopters)) {
    groups.set(p.org, [...(groups.get(p.org) ?? []), p]);
  }
  return [...groups].map(([org, projects]) => ({ org, projects }));
}

/**
 * Organisations with at least one project in `mergedProjects`, each named
 * once, in the order ADOPTERS.md declares them.
 */
export function mergedOrganisations(adopters: AdoptersData): string[] {
  return mergedProjectsByOrg(adopters).map((g) => g.org);
}

/** Entry counts by kind, so every page that quotes a number uses one definition. */
export function adoptionCounts(adopters: AdoptersData): {
  mergedProjects: number;
  independent: number;
  listed: number;
  inReview: number;
} {
  const kinds = allEntries(adopters).map(adoptionKind);
  const count = (k: AdoptionKind) => kinds.filter((x) => x === k).length;
  return {
    mergedProjects: mergedProjects(adopters).length,
    independent: count("independent"),
    listed: count("listed"),
    inReview: count("in-review"),
  };
}

/**
 * Verification stamp produced by scripts/verify-adopters.mjs (run weekly in
 * CI and on every ADOPTERS.md change): every evidence link re-checked
 * against GitHub — shipped must be MERGED, in-review must be OPEN. The
 * website surfaces the date and the per-entry result so "adopter" is a
 * checked claim, not a remembered one.
 */
export interface AdoptersVerification {
  /** YYYY-MM-DD the evidence links were last re-verified. */
  verifiedAt: string;
  /** Entries checked / entries that matched their declared status. */
  total: number;
  ok: number;
  /** Per-adopter result keyed by entry name; true = evidence matches claim. */
  okByName: Record<string, boolean>;
}

/**
 * Load data/adopters-verification.json. Returns null when the file is
 * missing or unparsable — the page then simply omits the stamp rather
 * than failing the build or (worse) showing a fabricated date.
 */
export function loadAdoptersVerification(): AdoptersVerification | null {
  try {
    const raw = JSON.parse(
      readFileSync(
        join(process.cwd(), "..", "data", "adopters-verification.json"),
        "utf-8",
      ),
    ) as {
      verified_at?: string;
      total?: number;
      ok?: number;
      results?: Array<{ name: string; ok: boolean }>;
    };
    if (!raw.verified_at || !Array.isArray(raw.results)) return null;
    const okByName: Record<string, boolean> = {};
    for (const r of raw.results) okByName[r.name] = r.ok;
    return {
      verifiedAt: raw.verified_at,
      total: raw.total ?? raw.results.length,
      ok: raw.ok ?? raw.results.filter((r) => r.ok).length,
      okByName,
    };
  } catch {
    return null;
  }
}

/**
 * Derive a display logo for an adopter from its evidence URL: the GitHub
 * organisation avatar of the repo the evidence lives in. Zero-maintenance
 * and honest — it is the org whose repository merged (or is reviewing) the
 * integration. Returns undefined for non-GitHub evidence so callers can
 * render a text-only fallback.
 */
export function adopterLogoUrl(
  adopter: Adopter,
  size = 128,
): string | undefined {
  const match = adopter.evidence.match(/^https:\/\/github\.com\/([^/]+)\//);
  if (!match) return undefined;
  return `https://github.com/${match[1]}.png?size=${size}`;
}

/** Kinds the /ecosystem page shows as sections, in display order. */
export const LISTED_KINDS = ["merged", "independent", "listed"] as const;
export type ListedKind = (typeof LISTED_KINDS)[number] | "commercial";

/** Section heading for a kind of entry. EN and ZH variants. */
export function kindLabel(kind: ListedKind, locale: "en" | "zh"): string {
  const labels: Record<ListedKind, { en: string; zh: string }> = {
    merged: {
      en: "Merged into the project's own repository",
      zh: "對方收進自己專案的",
    },
    independent: {
      en: "Tools others built on ATR",
      zh: "別人拿 ATR 做出來的工具",
    },
    listed: {
      en: "Listed in the project's docs, catalogue or list",
      zh: "寫進對方文件或清單的",
    },
    commercial: {
      en: "Commercial products built on ATR",
      zh: "用 ATR 做的商業產品",
    },
  };
  return labels[kind][locale];
}

/** One-line description of what each kind means, for the section sub-head. */
export function kindDescription(kind: ListedKind, locale: "en" | "zh"): string {
  const descriptions: Record<ListedKind, { en: string; zh: string }> = {
    merged: {
      en: "The ATR maintainer sent a rule pack, detection patterns, a framework mapping or integration code to each of these open-source projects as a pull request. The project's own maintainers reviewed it and merged it. Each card links to that pull request.",
      zh: "規則包、偵測 pattern、框架對應、整合程式都有。ATR 維護者送 pull request 過去，對方專案的維護者看過才合併。每張卡片都連到那個 PR。",
    },
    independent: {
      en: "These tools live in their authors' own repositories, with no pull request from ATR involved. They read ATR rules and ship them as a rule pack, convert them to another format, or compile them into their own engine.",
      zh: "這些是別人自己動手做、放在自己 repo 裡的工具。有的直接帶一份 ATR 規則包，有的把 ATR 規則轉成別的格式，有的編進自己的引擎。",
    },
    listed: {
      en: "These projects name ATR in their own README, docs, integration catalogue or awesome-list, or carry an ATR crosswalk document. Where a pull request is involved, the card says who opened it.",
      zh: "這些專案在自己的 README、文件、整合目錄或 awesome-list 裡提到 ATR，有的還收了一份 ATR 對應文件。有 PR 的，卡片上標了是誰開的。",
    },
    commercial: {
      en: "Vendors offering commercial support, hosted engines, or enterprise SLAs around ATR.",
      zh: "替 ATR 提供商業支援、代管引擎或企業 SLA 的廠商。",
    },
  };
  return descriptions[kind][locale];
}
