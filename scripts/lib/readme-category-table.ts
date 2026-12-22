/**
 * README's "Category | Rules | What it catches" table, derived.
 *
 * The counts in it were typed by hand and nothing rewrote them. On 2026-12-22
 * the table summed to 683 against 850 rule files on disk. The source is
 * data/stats.json `rules.byCategory`, which scripts/reconcile-rule-count.mjs
 * computes from the rule directories, so the table adds up to the same total
 * the badge shows.
 *
 * Every mismatch between the table and the categories throws. A silent skip is
 * how the numbers froze: a pattern that stops matching looks like "nothing to
 * update".
 */

const HEADER_RE = /^\|\s*Category\s*\|\s*Rules\s*\|\s*What it catches\s*\|\s*$/;
const ROW_RE = /^\|\s*([^|]+?)\s*\|\s*(\*\*)?\d[\d,]*(\*\*)?\s*\|(.*)$/;
const ANY_ROW_RE = /^\|\s*([^|]+?)\s*\|/;
const TOTAL_LABEL = '**Total**';

/** "Prompt Injection" -> "prompt-injection", the directory name under rules/. */
function toCategoryKey(displayName: string): string {
  return displayName.trim().toLowerCase().replace(/\s+/g, '-');
}

function renderRow(label: string, count: number, rest: string, bold: boolean): string {
  const shown = bold ? `**${count}**` : String(count);
  return `| ${label} | ${shown} |${rest}`;
}

export function syncCategoryTable(readme: string, byCategory: Readonly<Record<string, number>>): string {
  const lines = readme.split('\n');
  const headerAt = lines.findIndex((line) => HEADER_RE.test(line));
  if (headerAt === -1) {
    throw new Error(
      'README.md: the "| Category | Rules | What it catches |" table was not found. ' +
        'Restore that header row, or update scripts/lib/readme-category-table.ts to the new layout.',
    );
  }

  const total = Object.values(byCategory).reduce((sum, n) => sum + n, 0);
  const seen = new Set<string>();
  const out = [...lines];
  let totalSeen = false;

  // Rows start after the header and its |---| separator and run to the first
  // line that is not a table row.
  for (let i = headerAt + 2; i < lines.length && lines[i].startsWith('|'); i += 1) {
    const match = ROW_RE.exec(lines[i]);
    if (match === null) {
      const label = ANY_ROW_RE.exec(lines[i])?.[1] ?? lines[i];
      throw new Error(
        `README.md category table: the "Rules" cell of row "${label}" is not a number. ` +
          'Put any number there (0 is fine); the count is filled in on the next sync.',
      );
    }
    const [, label, , , rest] = match;
    if (label === TOTAL_LABEL) {
      totalSeen = true;
      out[i] = renderRow(label, total, rest, true);
      continue;
    }
    const key = toCategoryKey(label);
    if (!(key in byCategory)) {
      throw new Error(
        `README.md category table: row "${label}" has no rules/${key}/ directory in data/stats.json ` +
          'rules.byCategory. Remove the row, or rename it to match the directory.',
      );
    }
    seen.add(key);
    out[i] = renderRow(label, byCategory[key], rest, false);
  }

  const missing = Object.keys(byCategory).filter((key) => !seen.has(key));
  if (missing.length > 0) {
    throw new Error(
      `README.md category table: no row for ${missing.join(', ')}. ` +
        'Add a row for each (| Display Name | 0 | what it catches |); the count is filled in on the next sync.',
    );
  }

  if (!totalSeen) {
    throw new Error(
      `README.md category table: no "| ${TOTAL_LABEL} | **N** |" row. Add it back as the last row; ` +
        'the sum is filled in on the next sync.',
    );
  }

  return out.join('\n');
}
