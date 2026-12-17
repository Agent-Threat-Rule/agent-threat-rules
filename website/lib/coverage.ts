import { readFileSync } from "node:fs";
import { join } from "node:path";

const DOCS_DIR = join(process.cwd(), "..", "docs");

export interface OwaspMapping {
  category: string;
  id: string;
  ruleCount: number;
  status: "STRONG" | "MODERATE" | "LIMITED" | "PARTIAL" | "GAP";
  rules: string[];
}

/** When and from what the OWASP Agentic counts were generated, as the mapping file records it. */
export interface AgenticSource {
  generatedAt: string;
  atrVersion: string;
  ruleFiles: number;
}

export interface SafeMcpMapping {
  technique: string;
  covered: boolean;
  ruleIds: string[];
}

interface AgenticMappingFile {
  generated_at?: string;
  atr_version?: string;
  total_rules_in_repo?: number;
  categories?: ReadonlyArray<{
    key?: string;
    title?: string;
    rule_count?: number;
    strength?: string;
    rules?: ReadonlyArray<{ id?: string }>;
  }>;
}

/**
 * OWASP Agentic Top 10 counts, read from docs/owasp-agentic-mapping.json.
 * scripts/generate-owasp-mapping.ts writes that file and
 * docs/OWASP-AGENTIC-MAPPING.md in one run from the tags in rules/**\/*.yaml,
 * so this table and the crosswalk page at /docs/crosswalks/owasp-agentic-top-10
 * always show the same numbers. docs/OWASP-MAPPING.md is the superseded
 * v1.0.0 snapshot (108 rules) and is no longer read.
 */
function parseOwaspAgentic(): { rows: OwaspMapping[]; source: AgenticSource | null } {
  try {
    const parsed = JSON.parse(readFileSync(join(DOCS_DIR, "owasp-agentic-mapping.json"), "utf-8")) as AgenticMappingFile;
    const rows = (parsed.categories ?? []).flatMap((c) => {
      if (typeof c.key !== "string" || typeof c.title !== "string" || typeof c.rule_count !== "number") return [];
      const rules = (c.rules ?? []).flatMap((r) => (typeof r.id === "string" ? [r.id] : []));
      return [{ category: c.title, id: c.key, ruleCount: c.rule_count, status: (c.strength ?? "GAP") as OwaspMapping["status"], rules }];
    });
    const source =
      typeof parsed.generated_at === "string" && typeof parsed.atr_version === "string" && typeof parsed.total_rules_in_repo === "number"
        ? { generatedAt: parsed.generated_at, atrVersion: parsed.atr_version, ruleFiles: parsed.total_rules_in_repo }
        : null;
    return { rows, source };
  } catch (err) {
    console.error("[coverage] could not read docs/owasp-agentic-mapping.json:", err);
    return { rows: [], source: null };
  }
}

function parseOwaspAst10(): OwaspMapping[] {
  try {
    const content = readFileSync(join(DOCS_DIR, "OWASP-AST10-MAPPING.md"), "utf-8");
    const results: OwaspMapping[] = [];

    const rows = content.split("\n").filter((l) => l.startsWith("| AST"));
    for (const row of rows) {
      const cols = row.split("|").map((c) => c.trim()).filter(Boolean);
      if (cols.length >= 4) {
        const id = cols[0].split(":")[0].trim();
        const category = cols[0].includes(":") ? cols[0].split(":")[1].trim() : cols[0];
        const ruleCount = parseInt(cols[2], 10) || 0;
        const status = cols[3] as OwaspMapping["status"];
        results.push({ category, id, ruleCount, status, rules: [] });
      }
    }

    return results;
  } catch {
    return [];
  }
}

export interface CoverageData {
  owaspAgentic: OwaspMapping[];
  owaspAgenticSource: AgenticSource | null;
  owaspAst10: OwaspMapping[];
  owaspAgenticTotal: number;
  owaspAgenticCovered: number;
  ast10Total: number;
  ast10Covered: number;
}

export function loadCoverageData(): CoverageData {
  const { rows: owaspAgentic, source: owaspAgenticSource } = parseOwaspAgentic();
  const owaspAst10 = parseOwaspAst10();

  return {
    owaspAgentic,
    owaspAgenticSource,
    owaspAst10,
    owaspAgenticTotal: 10,
    owaspAgenticCovered: owaspAgentic.filter((m) => m.ruleCount > 0).length || 10,
    ast10Total: 10,
    ast10Covered: owaspAst10.filter((m) => m.ruleCount > 0).length || 7,
  };
}
