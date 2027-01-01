import { loadCoverageData } from "@/lib/coverage";
import { loadSiteStats } from "@/lib/stats";
import { Reveal } from "@/components/Reveal";
import { StatsHydrator } from "@/components/StatsHydrator";
import { locales, t, type Locale } from "@/lib/i18n";
import Link from "next/link";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/coverage",
    title: "Coverage",
    description: "How ATR rules cover OWASP Agentic Top 10, OWASP AST10, SAF-MCP and MITRE ATLAS.",
  });
}

// Status is plain text: ink where a mapping holds, stone where it is thin.
const STATUS_COLORS: Record<string, string> = {
  STRONG: "text-ink",
  MODERATE: "text-ink",
  LIMITED: "text-stone",
  PARTIAL: "text-stone",
  GAP: "text-stone",
};

/** The mapping writes some statuses with a note, as "GAP (meta-concern)"; the text colour keys on the first word. */
function statusColor(status: string): string {
  return STATUS_COLORS[status.split(" ")[0]] ?? "";
}

const EN_LIST = new Intl.ListFormat("en", { type: "conjunction" });

/** AST10 rows with no rule, and the ones the mapping marks as process or meta-level concerns. */
function ast10Gaps(rows: ReadonlyArray<{ id: string; ruleCount: number; status: string }>) {
  const none = rows.filter((m) => m.ruleCount === 0);
  return {
    none: none.map((m) => m.id),
    notPattern: none.filter((m) => /meta|process/i.test(m.status)).map((m) => m.id),
  };
}

export default async function CoveragePage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const coverage = loadCoverageData();
  const stats = loadSiteStats();
  const gaps = ast10Gaps(coverage.owaspAst10);
  const source = coverage.owaspAgenticSource;

  return (
    <Phrased>
    <div className="pt-20 pb-16 px-6 md:px-14">
      <StatsHydrator />
      <Reveal>
        <div className="lab-kicker">{t(locale, "coverage.label")}</div>
      </Reveal>
      <Reveal delay={0.1}>
        <h1 className="text-[36px] md:text-[56px] xl:text-[68px] leading-[1.06] tracking-[-0.01em] mb-5">
          {t(locale, "coverage.heading")}
        </h1>
      </Reveal>
      <Reveal delay={0.2}>
        <p className="text-base text-stone mb-10">
          {t(locale, "coverage.sub")}
        </p>
      </Reveal>

      {/* Summary cards */}
      <Reveal delay={0.3}>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-px bg-fog mb-12">
          <div className="bg-paper p-6 text-center">
            <div className="text-[15px] text-stone mb-2">OWASP Agentic</div>
            <div className="font-data text-3xl font-bold text-ink">{stats.owaspAgentic}</div>
          </div>
          <div className="bg-paper p-6 text-center">
            <div className="text-[15px] text-stone mb-2">{locale === "zh" ? "SAF-MCP（候選）" : "SAF-MCP (candidate)"}</div>
            <div className="font-data text-3xl font-bold text-ink">{stats.safeMcp}</div>
          </div>
          <div className="bg-paper p-6 text-center">
            <div className="text-[15px] text-stone mb-2">OWASP AST10</div>
            <div className="font-data text-3xl font-bold text-ink">{stats.owaspAst10}</div>
          </div>
        </div>
      </Reveal>

      <Reveal>
        <p className="text-sm text-stone -mt-6 mb-4">
          {locale === "zh" ? "規則數不代表召回率。召回率和誤報的量測數字在" : "Rule counts are not recall. Measured recall and false-positive figures are on the "}
          <Link href={`/${locale}/research#measurements`} className="text-blue hover:underline">{locale === "zh" ? "研究頁" : "research page"}</Link>
          {locale === "zh" ? "。" : "."}
        </p>
      </Reveal>

      {/* OWASP Agentic Top 10 */}
      <Reveal>
        <h2 className="font-display text-[30px] md:text-[40px] tracking-[-1px] mb-3 mt-16">OWASP Agentic Top 10</h2>
        <p className="text-sm text-stone mb-6">
          {locale === "zh"
            ? `${stats.owaspAgentic} 個類別有規則。一條規則標了幾類，就在每一類各算一次。8 條以上記 STRONG，4 到 7 條記 MODERATE，1 到 3 條記 LIMITED。${source ? `資料是 ${source.generatedAt} 從 ATR ${source.atrVersion} 的 ${source.ruleFiles} 個規則檔算出來的。` : ""}`
            : `${stats.owaspAgentic} categories have rules. A rule tagged with several categories counts once in each. STRONG is 8 or more rules, MODERATE is 4 to 7, LIMITED is 1 to 3.${source ? ` The data was generated on ${source.generatedAt} from the ${source.ruleFiles} rule files in ATR ${source.atrVersion}.` : ""}`}{" "}
          <Link href={`/${locale}/docs/crosswalks/owasp-agentic-top-10`} className="text-blue hover:underline">
            {locale === "zh" ? "對應文件用的也是這份資料" : "The crosswalk document shows the same data"}
          </Link>
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border border-fog">
          <div className="hidden md:grid grid-cols-[100px_minmax(0,1fr)_100px_180px] bg-ash border-b border-fog">
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">ID</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "類別" : "Category"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "規則數" : "Rules"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "狀態" : "Status"}</div>
          </div>
          {coverage.owaspAgentic.map((m) => (
            <div key={m.id} className="grid grid-cols-[72px_minmax(0,1fr)_56px] md:grid-cols-[100px_minmax(0,1fr)_100px_180px] border-b border-fog last:border-b-0 hover:bg-ash/50 transition-colors">
              <div className="px-4 py-3 font-data text-sm text-blue">{m.id}</div>
              <div className="px-4 py-3 text-sm text-ink">{m.category}</div>
              <div className="px-4 py-3 font-data text-sm text-ink text-right md:text-left">{m.ruleCount}</div>
              <div className="col-start-2 md:col-start-auto px-4 pb-3 md:py-3">
                <span className={`font-data text-xs ${statusColor(m.status) || "text-stone"}`}>
                  {m.status}
                </span>
              </div>
            </div>
          ))}
        </div>
      </Reveal>

      {/* OWASP AST10 */}
      <Reveal>
        <h2 className="font-display text-[30px] md:text-[40px] tracking-[-1px] mb-3 mt-16">OWASP Agentic Skills Top 10 (AST10)</h2>
        <p className="text-sm text-stone mb-6">
          {stats.owaspAst10} {locale === "zh" ? "個類別有規則。" : "categories have rules."}
          {gaps.none.length > 0 && (locale === "zh" ? `${gaps.none.join("、")} 沒有規則。` : ` ${EN_LIST.format(gaps.none)} have no rule.`)}
          {gaps.notPattern.length > 0 && (locale === "zh" ? `對應表把 ${gaps.notPattern.join("、")} 列為流程或整體層面的問題，pattern 抓不到。` : ` The mapping lists ${EN_LIST.format(gaps.notPattern)} as process or meta-level concerns, which pattern matching cannot detect.`)}
          {locale === "zh" ? "規則數算的是全部規則。狀態欄只看其中 stable（enforce 車道）的有幾條，20 條以上記 STRONG，5 條以上記 MODERATE，不到 5 條記 PARTIAL。" : " The rule count is all rules. Status looks only at the stable (enforce-lane) ones among them: STRONG at 20 or more, MODERATE at 5 or more, PARTIAL below that."}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border border-fog">
          <div className="hidden md:grid grid-cols-[100px_minmax(0,1fr)_100px_180px] bg-ash border-b border-fog">
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">ID</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "類別" : "Category"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "規則數" : "Rules"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "狀態" : "Status"}</div>
          </div>
          {coverage.owaspAst10.map((m) => (
            <div key={m.id} className="grid grid-cols-[72px_minmax(0,1fr)_56px] md:grid-cols-[100px_minmax(0,1fr)_100px_180px] border-b border-fog last:border-b-0 hover:bg-ash/50 transition-colors">
              <div className="px-4 py-3 font-data text-sm text-blue">{m.id}</div>
              <div className="px-4 py-3 text-sm text-ink">{m.category}</div>
              <div className="px-4 py-3 font-data text-sm text-ink text-right md:text-left">{m.ruleCount}</div>
              <div className="col-start-2 md:col-start-auto px-4 pb-3 md:py-3">
                <span className={`font-data text-xs ${statusColor(m.status) || "text-stone"}`}>
                  {m.status}
                </span>
              </div>
            </div>
          ))}
        </div>
      </Reveal>

      {/* SAFE-MCP */}
      <Reveal>
        <h2 className="font-display text-[30px] md:text-[40px] tracking-[-1px] mb-3 mt-16">SAF-MCP</h2>
        <p className="text-sm text-stone mb-4">{locale === "zh" ? `SAF Framework Model v2 現行的技術裡，有 ${stats.safeMcp} 項至少對到一條審查過的 ATR 規則。對應分兩種，partial 是規則只對到這項技術的一部分，adjacent 是只沾到邊、光靠它偵測不到這項技術。每一組對應都是看規則實際的 pattern 提出來的，兩位獨立審查者都同意才留下。這些是候選對應，SAF 沒有驗證過，也不代表偵測成效。沒有對應規則的技術，列在對應表最後面。` : `${stats.safeMcp} active SAF Framework Model v2 techniques have at least one reviewed ATR rule mapped to them. A partial rule covers a bounded part of the technique. An adjacent rule adds supporting context and does not detect the technique on its own. Each pair was proposed from the rule's actual patterns and kept only when two independent reviewers agreed. These are candidate mappings. SAF has not validated them, and they make no claim about detection effectiveness. Techniques with no mapped rule are listed at the end of the mapping.`}</p>
        <a
          href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/SAFE-MCP-MAPPING.md"
          target="_blank"
          rel="noopener noreferrer"
          className="font-data text-sm text-blue hover:underline"
        >
          {locale === "zh" ? "到 GitHub 看完整的 SAF-MCP 對應表" : "Full SAF-MCP mapping on GitHub"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
        </a>
      </Reveal>

      {/* MITRE ATLAS */}
      <Reveal>
        <h2 className="font-display text-[30px] md:text-[40px] tracking-[-1px] mb-3 mt-16">MITRE ATLAS</h2>
        <p className="text-sm text-stone mb-4">{locale === "zh" ? "每條規則的 YAML 都帶 MITRE ATLAS 參照，再加上 OWASP Agentic、OWASP LLM、EU AI Act、NIST AI RMF、ISO 42001，一共標六個框架，少標一個就進不了 main。想照戰術找規則，到規則瀏覽器看。" : "Every rule's YAML carries a MITRE ATLAS reference, along with OWASP Agentic, OWASP LLM, EU AI Act, NIST AI RMF and ISO 42001 tags, six frameworks in all. A rule missing any of the six does not reach main. The rule explorer groups rules by tactic."}</p>
        <Link
          href={`/${locale}/rules`}
          className="font-data text-sm text-blue hover:underline"
        >
          {locale === "zh" ? "看有 MITRE 對應的規則" : "Browse rules with MITRE mappings"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
        </Link>
      </Reveal>
      <p className="text-xs text-stone mt-12 max-w-2xl">
        {locale === "zh"
          ? "利益揭露：維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
          : "Interests: the maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
      </p>
    </div>
    </Phrased>
  );
}
