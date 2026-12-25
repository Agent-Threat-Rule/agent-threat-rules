#!/usr/bin/env node
/* Wording check for the site's source. It fails when a page states something
 * the project has decided not to state, and each message names the fix.
 *
 *   node scripts/check-wording.mjs
 *
 * Scans app/, components/ and lib/. website/retired/ is not built and is not
 * scanned. Pages that only exist behind a 301 in public/_redirects are listed
 * in REDIRECTED and skipped. A single allowed line goes in EXCEPTIONS with a
 * reason and an expiry date; after that date the exception stops working. */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const SCAN = ["app", "components", "lib"];

/** Source kept for pages that public/_redirects sends elsewhere. */
const REDIRECTED = [
  "app/[locale]/wall/",
  "app/[locale]/partner-sync/",
  "app/[locale]/community/membership/",
  "app/[locale]/implementers/",
  "app/[locale]/sovereign-ai-defense/",
  "app/[locale]/compliance/nist-ai-rmf/",
];

const RULES = [
  {
    id: "lab-name",
    test: (line) => /ATR Lab/.test(line),
    fix: 'Write the lab\'s full name, "Rho Security Lab": import LAB_NAME from lib/rho-lab.ts.',
  },
  {
    id: "is-a-standard",
    // Any "open standard" or 開放標準 that is not the destination of "toward", "way to", 邁向 or 成為.
    test: (line) => [...line.matchAll(/open[- ](detection[- ])?(rule[- ])?standard|開放的?(偵測)?標準/gi)].some((m) => {
      const before = line.slice(Math.max(0, m.index - 24), m.index);
      return !/(toward|towards|way to)( an| the)? $/i.test(before) && !/(邁向|成為)$/.test(before);
    }),
    fix: 'ATR is on its way to an open standard: write "toward an open standard" / "邁向開放標準", or say "open rules".',
  },
  {
    id: "zh-compliance",
    // 合規, but not inside 符合規格, 整合規則, 組合規則 and the like.
    test: (line) => /(?<![符整組結聯適場配綜])合規(?![格範則劃定])/.test(line),
    fix: "Do not write 合規. Say what the page does: 法規與框架對照, 對照法規, 是否符合法規.",
  },
  {
    id: "zh-claims",
    test: (line) => /證明安全|公正第三方|風險係數/.test(line),
    fix: "Do not write 證明安全, 公正第三方 or 風險係數. Describe what is kept on record and who checked it.",
  },
  {
    id: "withdrawn-figures",
    test: (line) => /99\.7\s?%|97\.1\s?%|96,096|751 confirmed/.test(line),
    fix: "This figure was withdrawn. Read the current value from data/stats.json through lib/stats.ts.",
  },
];

/** One allowed line each: file, rule id, a string the line contains, why, and until when. */
const EXCEPTIONS = [
  {
    file: "app/[locale]/privacy/page.tsx",
    rule: "lab-name",
    contains: "ATR Lab",
    reason: "Legal text about review applications already sent from the old page; the maintainer decides the new wording.",
    expires: "2027-01-31",
  },
  {
    file: "app/[locale]/research/page.tsx",
    rule: "is-a-standard",
    contains: "DOI: 10.5281/zenodo.19178002",
    reason: "Title of the published paper, quoted as published (matches CITATION.cff).",
    expires: "2027-12-31",
  },
  {
    file: "components/spec/CitationBlock.tsx",
    rule: "is-a-standard",
    contains: "Open Detection Standard for AI Agent Threats",
    reason: "Title in CITATION.cff, quoted as published.",
    expires: "2027-12-31",
  },
];

function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return walk(path);
    return /\.(ts|tsx)$/.test(name) ? [path] : [];
  });
}

function excepted(file, ruleId, line, today) {
  return EXCEPTIONS.some(
    (e) => e.file === file && e.rule === ruleId && line.includes(e.contains) && today <= e.expires,
  );
}

const today = new Date().toISOString().slice(0, 10);
const findings = [];
for (const dir of SCAN) {
  for (const path of walk(join(ROOT, dir))) {
    const file = relative(ROOT, path);
    if (REDIRECTED.some((prefix) => file.startsWith(prefix))) continue;
    const lines = readFileSync(path, "utf8").split("\n");
    lines.forEach((line, index) => {
      // A comment line explains code; it is not page text.
      if (/^\s*(\/\/|\/?\*)/.test(line)) return;
      for (const rule of RULES) {
        if (rule.test(line) && !excepted(file, rule.id, line, today)) {
          findings.push({ file, line: index + 1, rule, text: line.trim().slice(0, 140) });
        }
      }
    });
  }
}

if (findings.length > 0) {
  for (const f of findings) {
    console.error(`${f.file}:${f.line} [${f.rule.id}] ${f.text}\n  fix: ${f.rule.fix}`);
  }
  console.error(`\n${findings.length} wording problem(s).`);
  process.exit(1);
}
console.log("Wording check passed.");
