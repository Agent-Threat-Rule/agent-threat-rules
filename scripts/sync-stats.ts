#!/usr/bin/env tsx
/**
 * Reads stats.json and rewrites every user-facing surface that depends on it.
 * Runs in CI on every rules-merge release, and locally via `npm run sync:stats`.
 *
 * Fails loud (non-zero exit) if any derived file cannot be updated, so CI
 * blocks the release rather than shipping inconsistent numbers.
 */

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

import { syncGarakSentence } from './lib/citation-garak.js';
import { syncCategoryTable } from './lib/readme-category-table.js';
import { syncReleaseSentence } from './lib/citation-release.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, '..');

interface Stats {
  version: string;
  lastUpdated: string;
  ruleCount: { total: number; effective?: number; stable: number; experimental: number; draft: number };
  spec: { version: string; status: string; doi: string };
  benchmarks: {
    garak: { recall: number; enforceLaneRecall?: number; samples: number; atr_version?: string };
    skill: { recall: number; precision: number; samples: number };
    pint: { recall: number; precision: number; samples: number };
    hackaprompt: { recall: number; enforceLaneRecall: number; precision: null; samples: number };
    benign: { fpRate: number; samples: number };
  };
  ecosystem: { skillsScanned: number; confirmedMalware: number };
  distribution: { npm: { downloads30d: number | null }; githubStars: number | null };
  coverage: {
    owaspAgentic: { display: string };
    safeMcp: { covered: number; total: number; display: string; basis: string };
  };
  license: string;
}

function loadStats(): Stats {
  const raw = readFileSync(join(REPO_ROOT, 'stats.json'), 'utf8');
  return JSON.parse(raw) as Stats;
}

/**
 * Per-category rule counts live in data/stats.json (rules.byCategory), which
 * scripts/reconcile-rule-count.mjs derives from the rule directories. The root
 * stats.json does not carry them, so README's category table reads them here.
 */
function loadByCategory(): Readonly<Record<string, number>> {
  const raw = readFileSync(join(REPO_ROOT, 'data', 'stats.json'), 'utf8');
  const byCategory = (JSON.parse(raw) as { rules?: { byCategory?: Record<string, number> } }).rules?.byCategory;
  if (byCategory === undefined || Object.keys(byCategory).length === 0) {
    throw new Error(
      'data/stats.json has no rules.byCategory. Fix: node scripts/reconcile-rule-count.mjs, then re-run sync-stats.',
    );
  }
  return byCategory;
}

interface SyncResult { file: string; changed: boolean; ops: string[]; }

function syncFile(rel: string, transform: (text: string) => string): SyncResult {
  const path = join(REPO_ROOT, rel);
  if (!existsSync(path)) return { file: rel, changed: false, ops: ['skip: not found'] };
  const before = readFileSync(path, 'utf8');
  const after = transform(before);
  const changed = before !== after;
  if (changed) writeFileSync(path, after);
  return { file: rel, changed, ops: changed ? ['written'] : ['unchanged'] };
}

function replaceBadge(text: string, name: string, value: string): string {
  const re = new RegExp(`(\\[!\\[${escapeReg(name)}\\]\\(https:\\/\\/img\\.shields\\.io\\/badge\\/)[^)]+(\\))`);
  return text.replace(re, (_m, p1, p2) => `${p1}${name.replace(/ /g, '_')}-${value}${p2}`);
}

function escapeReg(s: string): string { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

function syncReadme(s: Stats, byCategory: Readonly<Record<string, number>>): SyncResult {
  return syncFile('README.md', (text) => {
    let out = text;
    out = out.replace(
      /(\[!\[Rules\]\(https:\/\/img\.shields\.io\/badge\/rules-)\d+(-blue)/,
      `$1${s.ruleCount.total}$2`,
    );
    out = out.replace(
      /(\[!\[Garak Recall\]\(https:\/\/img\.shields\.io\/badge\/garak_recall-)[\d.]+%25(-brightgreen)/,
      `$1${s.benchmarks.garak.recall}%25$2`,
    );
    out = out.replace(
      /(\[!\[SKILL\.md Recall\]\(https:\/\/img\.shields\.io\/badge\/SKILL\.md_recall-)[\d.]+%25(-brightgreen)/,
      `$1${s.benchmarks.skill.recall}%25$2`,
    );
    out = out.replace(
      /(\[!\[Wild Scan\]\(https:\/\/img\.shields\.io\/badge\/wild_scan-)[\d,]+_skills(-blue)/,
      `$1${s.ecosystem.skillsScanned.toLocaleString('en-US').replace(/,/g, '%2C')}_skills$2`,
    );
    out = out.replace(
      /(\[!\[npm\]\(https:\/\/img\.shields\.io\/npm\/v\/agent-threat-rules[^\)]*\)\]\([^)]+\))/,
      `$1`,
    );
    // "Status of This Document" names the version the site's Working Draft
    // banner also shows (website/lib/spec-meta.ts reads package.json). Unsynced,
    // it sat at 3.0.0-alpha.1 through the whole 4.x line.
    out = out.replace(
      /(published as a \*\*Working Draft\*\* at version `)[^`]+(`)/,
      `$1${s.version}$2`,
    );
    // The "Category | Rules" table was typed by hand and summed to 683 with 850
    // rule files on disk. It is derived now; a table that cannot be found, or a
    // category without a row, throws instead of leaving old numbers in place.
    out = syncCategoryTable(out, byCategory);
    return out;
  });
}

function syncCitation(s: Stats): SyncResult {
  return syncFile('CITATION.cff', (text) => {
    let out = text;
    out = out.replace(/^version: ".*"$/m, `version: "${s.version}"`);
    out = out.replace(/^date-released: ".*"$/m, `date-released: "${s.lastUpdated}"`);
    // effective, not total: `total` counts rule FILES, and src/engine.ts skips
    // status: draft | deprecated before the lane gate, so those rules fire in no
    // lane at all. Citing the file count overstates what the engine runs.
    // `\s+`, not a space: the abstract is a folded YAML block, and once the
    // sentence wrapped between "10" and "threat" this stopped matching and the
    // count froze (825 at v4.1.0 while the corpus moved on).
    out = out.replace(/\b\d{2,4} rules across \d+(\s+)threat\b/, (_m, ws: string) => `${s.ruleCount.effective ?? s.ruleCount.total} rules across 10${ws}threat`);
    // The release named beside the count; throws when the sentence is gone
    // (see scripts/lib/citation-release.ts for why it reads "after release").
    out = syncReleaseSentence(out, s.version);
    // The garak sentence is generated whole: the hunt and enforce lanes, the
    // version they were measured on, and the closed-book caveat. Patching the
    // numbers inside wrapped prose is how it froze before: the version regex
    // stopped matching, and the abstract cited ATR 3.5.12 (and once "91.5% ...
    // ATR 3.5.0") long after the measurement moved. A missing sentence throws.
    out = syncGarakSentence(out, s.benchmarks.garak, s.version);
    out = out.replace(/on a \d+-sample benign corpus/, `on a ${s.benchmarks.benign.samples}-sample benign corpus`);
    return out;
  });
}

/**
 * The npm package description is deliberately NOT synced.
 *
 * It used to be rebuilt here from `ruleCount.total` and `benchmarks.garak.recall`,
 * which looks like freshness and is the opposite. A description only reaches the
 * world when a version is published; between publishes npm keeps serving whatever
 * the last publish carried, so the numbers on the registry page were pinned to an
 * arbitrary past release while this file kept "correcting" them locally. The
 * registry listing spent months advertising 751 rules and 97.2% garak recall
 * against a corpus that had grown to 780 and a figure honestly re-measured down
 * to 91.5%.
 *
 * #411 removed the numbers from the description for that reason. This function
 * existed to put them back on the next run — which is why it is now a no-op
 * rather than deleted: an empty implementation with this comment is harder to
 * reintroduce by accident than an absent one.
 *
 * Numbers belong where they can be regenerated on read: the README badges,
 * stats.json, and the site. Not in a string frozen at publish time.
 */
function syncPackageJson(_s: Stats): SyncResult {
  return { file: 'package.json', changed: false, ops: ['skip: description is intentionally number-free, see #411'] };
}

function syncQuickStart(s: Stats): SyncResult {
  return syncFile('docs/quick-start.md', (text) => {
    // `\s+`: the sample output is column-aligned ("Rules loaded:    71"), so a
    // single-space pattern never matched and the number froze at 71.
    return text.replace(/Rules loaded:(\s+)\d+/, (_m, ws: string) => `Rules loaded:${ws}${s.ruleCount.total}`);
  });
}

// Crosswalk mapping docs hardcode the live corpus rule count in their header.
// Keep that single number synced with the live total so audit-mappings.ts never
// flags them stale. We replace ONLY the first "<N> rules" occurrence (the header
// corpus count); body coverage counts ("12 rules across ...", "462-rule corpus")
// and version strings are left untouched. The legacy v1.0.0 OWASP-MAPPING.md is
// intentionally excluded — its 108-rule body is a frozen snapshot, not the live corpus.
// OWASP-AST10-MAPPING.md is excluded too: scripts/generate-ast-crosswalk.py writes
// it, and its first "N rules" is a per-control count, not the corpus total.
const CROSSWALK_DOCS = [
  'SAFE-MCP-MAPPING.md', 'FIVE-EYES-MAPPING.md', 'NSA-MCP-MAPPING.md',
  'ETSI-TS-104223-MAPPING.md', 'FINOS-AI-GOVERNANCE-MAPPING.md', 'MCP-38-MAPPING.md',
  'MITRE-ATLAS-MAPPING.md', 'OWASP-AGENTIC-MAPPING.md', 'OWASP-AGENTIC-MATURITY-MAPPING.md',
  'OWASP-AISVS-MAPPING.md', 'OWASP-AIVSS-MAPPING.md',
] as const;

function syncCrosswalkDocs(s: Stats): SyncResult[] {
  return CROSSWALK_DOCS.map((name) =>
    syncFile(`docs/${name}`, (text) => text.replace(/\b\d{2,4}(\s+rules)/, `${s.ruleCount.total}$1`)),
  );
}

const main = (): void => {
  const stats = loadStats();
  const results: SyncResult[] = [
    syncReadme(stats, loadByCategory()),
    syncCitation(stats),
    syncPackageJson(stats),
    syncQuickStart(stats),
    ...syncCrosswalkDocs(stats),
  ];
  const filesystemRuleCount = countRuleFiles();
  if (filesystemRuleCount !== stats.ruleCount.total) {
    console.error(
      `[sync-stats] FATAL: stats.json says ${stats.ruleCount.total} rules; filesystem has ${filesystemRuleCount} *.yaml files in rules/.`,
    );
    process.exit(2);
  }
  const failed = results.filter((r) => r.ops.includes('skip: not found') && !r.file.startsWith('docs/'));
  if (failed.length > 0) {
    console.error('[sync-stats] FATAL: required surfaces missing:', failed.map((r) => r.file));
    process.exit(3);
  }
  for (const r of results) console.log(`[sync-stats] ${r.changed ? 'updated' : 'noop'}  ${r.file}`);
  console.log(`[sync-stats] OK · version=${stats.version} · rules=${stats.ruleCount.total}`);
};

function countRuleFiles(): number {
  const out = execSync('find rules -name "*.yaml" -type f -exec grep -l "^id: ATR-" {} \\; | wc -l', { cwd: REPO_ROOT })
    .toString()
    .trim();
  return Number.parseInt(out, 10);
}

main();
