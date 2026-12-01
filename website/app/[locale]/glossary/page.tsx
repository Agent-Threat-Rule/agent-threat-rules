/* ATR Glossary — definitions for key terms used throughout the
 * specification. Terms stay English (memory rule); definitions flip per
 * locale. Each entry anchored by slug for deep linking.
 */
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import { locales, type Locale, t } from "@/lib/i18n";
import { getSpecMeta } from "@/lib/spec-meta";
import { DocumentStatus } from "@/components/spec/DocumentStatus";
import Phrased from "@/components/Phrased";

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
    path: "/glossary",
    title: "Glossary",
    description:
      locale === "zh"
        ? "ATR 規格中關鍵術語的定義。"
        : "Definitions for key terms used throughout the ATR specification.",
  });
}

interface GlossaryEntry {
  term: string;
  en: string;
  zh: string;
}

// Terms remain English regardless of locale; only the definition flips.
// Sorted alphabetically (case-insensitive) at render time.
const ENTRIES: GlossaryEntry[] = [
  {
    term: "agent runtime",
    en: "An execution environment that hosts one or more AI agents and mediates their access to tools, model APIs, and external resources.",
    zh: "跑 AI agent 的環境。agent 要用工具、呼叫模型 API、碰外部資源，都得經過它。",
  },
  {
    term: "ATR engine",
    en: "An implementation that consumes ATR rules and emits matches. A conforming engine MUST satisfy the requirements in /conformance §1.",
    zh: "讀 ATR 規則、拿輸入去比對、回報命中結果的程式。引擎要說自己符合 ATR 規格，MUST 符合 /conformance §1 的要求。",
  },
  {
    term: "ATR rule",
    en: "A single YAML document declaring an attack pattern, the field it inspects, its test cases, and its cross-framework mappings.",
    zh: "一份 YAML 文件，寫明一種攻擊模式、要檢查哪個欄位、測試案例，以及它對到各框架的哪些條目。",
  },
  {
    term: "canary",
    en: "The observation period a rule goes through before it can move to test maturity. Wild false positives are measured during it, and a rule with an unresolved false-positive report does not advance. The promotion criteria are listed on /quality-standard.",
    zh: "規則升到 test 成熟度之前的觀察期，這段時間量野外誤報。誤報回報還沒解決的規則不能升級，條件列在 /quality-standard。",
  },
  {
    term: "confirm",
    en: "An optional rule field requesting a second-stage check before the rule may fire in the enforce or alert lane. The only defined method is confirm: embedding, which re-evaluates a pattern hit against attack-content similarity and keeps the match only when similarity meets the configured threshold. The confirm gate is narrowing only: it may remove a match but never create one. A rule declaring confirm MUST have maturity stable or test, and a detection method of pattern, signature, or semantic. Trace and behavioral rules match on structure and have no content to compare, so confirm does not apply to them.",
    zh: "選用的規則欄位，讓規則在 enforce 或 alert 車道命中前多過一道檢查。目前只有 confirm: embedding 一種，拿命中的內容跟攻擊內容比相似度，過了門檻才算數，所以它只會讓命中變少。要用 confirm 的規則，maturity MUST 是 stable 或 test，detection method MUST 是 pattern、signature 或 semantic。",
  },
  {
    term: "conformance level",
    en: "One of L1 (Engine), L2 (Publisher), or L3 (Sub-range Authority). Defined normatively in /conformance.",
    zh: "符合規格的等級，分 L1（引擎）、L2（發布者）、L3（管理一段編號的單位）三級，定義在 /conformance。",
  },
  {
    term: "crystallization",
    en: "The process that turns an observed attack into a candidate ATR rule and sends it to review. It is not part of the normative standard.",
    zh: "把觀察到的攻擊寫成 ATR 候選規則、再送去審查的流程。規格的規範性內容不包含這個流程。",
  },
  {
    term: "detection.conditions",
    en: "The array of field/operator/value triples in a rule body that determine whether the rule matches.",
    zh: "規則裡的一個陣列，每一項是 field、operator、value 三個值，規則命不命中就看它。",
  },
  {
    term: "detection lane",
    en: "A setting that decides which rule maturities are allowed to fire. Whoever runs the engine chooses it, according to how many false positives they can tolerate. It is not declared on the rule. Three lanes are defined. enforce fires stable rules only and is the auto-block lane. alert fires stable and test rules and is the analyst / correlation lane. hunt fires every non-deprecated rule as an advisory signal; it is the default and the eval lane. Deprecated rules fire in no lane. The same rule corpus fires a different set of rules in each lane, so false-positive rates have to be measured per lane.",
    zh: "使用引擎的人選的一道閘，決定哪些成熟度的規則可以命中，放得越寬誤報越多。enforce 只放 stable，用來自動封鎖。alert 放 stable 和 test，給分析師看。hunt 放所有還沒棄用的規則當提醒訊號，是預設車道。誤報率要一條車道一條車道量。",
  },
  {
    term: "fixture",
    en: "A set of test files pairing a rule with a fixed input and the expected evaluation outcome. The fixtures you can run today are under conformance/v1.0/fixtures/, each case an input.yaml with an expect.json.",
    zh: "一組測試檔，把一條規則、一個固定輸入和預期結果配在一起。現在能跑的放在 conformance/v1.0/fixtures/，每個案例是一份 input.yaml 加一份 expect.json。",
  },
  {
    term: "Implementer Report",
    en: "A self-declared public record of an organization's ATR integration, listed on /implementers.",
    zh: "組織自己宣告、公開登記的 ATR 整合紀錄，列在 /implementers。",
  },
  {
    term: "MCP exchange",
    en: "A single request/response pair between an MCP client and an MCP server. ATR rules with scan_target: mcp_exchange evaluate against this shape.",
    zh: "MCP client 和 MCP server 之間的一次請求加回應。scan_target: mcp_exchange 的規則，比對的就是這種事件。",
  },
  {
    term: "maturity",
    en: "The promotion stage of a rule, drawn from a fixed ladder: draft → experimental → test → stable → deprecated. A rule advances on evidence (false-positive rate, sample volume, confidence), not on age. Maturity is what each detection lane gates on: enforce admits stable only, alert admits stable and test, hunt admits everything non-deprecated. An unrecognized maturity value normalizes to experimental — a typo never silently reaches the enforce lane. Promotion and demotion rules are defined in RFC-001.",
    zh: "規則的成熟度，照 draft → experimental → test → stable → deprecated 這道階梯走，各車道依它放行。升級看證據（誤報率、樣本量、信心分數），跟放了多久無關。引擎認不得的值一律當 experimental，所以打錯字的規則進不了 enforce 車道。升降級的規則定義在 RFC-001。",
  },
  {
    term: "normative",
    en: "Content that defines requirements for conformance. Engines and rules MUST follow normative sections.",
    zh: "規範性內容，寫的是怎樣才算符合規格。引擎和規則 MUST 遵守。",
  },
  {
    term: "informative",
    en: "Content that provides context but does not define conformance requirements.",
    zh: "說明用的內容，只給背景，不照做也不影響符不符合規格。",
  },
  {
    term: "provenance",
    en: "Metadata on a rule recording who authored it and where it came from, such as a garak probe or a CVE. Every rule has an author field, and some rules also record their source in metadata_provenance.",
    zh: "規則上記作者和來源的 metadata，來源可能是 garak probe 或某個 CVE。每條規則都有 author 欄位，部分規則另外用 metadata_provenance 記來源。",
  },
  {
    term: "RFC-001",
    en: "The internal numbering of ATR's quality standard for rule promotion. See /quality-standard.",
    zh: "規則升級要過的品質標準，內部編號叫 RFC-001，內容在 /quality-standard。",
  },
  {
    term: "scan_target",
    en: "A required field on every rule declaring what shape of event the rule expects: skill, mcp_exchange, agent_config, etc.",
    zh: "每條規則必填的欄位，宣告這條規則要比對哪一種事件，例如 skill、mcp_exchange、agent_config。",
  },
  {
    term: "severity",
    en: "One of {informational, low, medium, high, critical} declared on every rule.",
    zh: "每條規則都要標的嚴重程度，從 informational、low、medium、high、critical 裡選一個。",
  },
  {
    term: "SKILL.md",
    en: "A Markdown manifest format used by some MCP skill ecosystems (OpenClaw, Skills.sh, ClawHub) to declare an agent skill's tools, prompts, and metadata.",
    zh: "OpenClaw、Skills.sh、ClawHub 這些 MCP skill 生態系用的 Markdown 格式，用來宣告一個 agent skill 的工具、prompt 和 metadata。",
  },
  {
    term: "status",
    en: "A required field gating whether a rule loads into production matching at all. Rules with status: draft or status: deprecated MUST NOT participate in production matching without explicit opt-in. Status is the coarse load-time gate; maturity is the finer per-lane gate applied to the rules that do load. The two are distinct fields and may differ — a rule may be status: stable yet maturity: experimental, in which case it loads but only fires in the hunt lane.",
    zh: "必填欄位，決定規則會不會被載入正式環境。status: draft 或 status: deprecated 的規則，除非使用者明確選擇載入，MUST NOT 參與正式環境的比對。status 管載不載入，maturity 管載入後在哪條車道命中，兩個欄位的值可以不同。",
  },
  {
    term: "sub-range",
    en: "A contiguous segment of the ATR-YYYY-NNNNN identifier space reserved for a specific publisher (e.g., ATR-TW-2026-NNNNN for Taiwan).",
    zh: "ATR-YYYY-NNNNN 編號空間裡保留給特定發布者的一段連續編號，例如台灣的 ATR-TW-2026-NNNNN。",
  },
  {
    term: "Technical Steering Committee (TSC)",
    en: "The body that governs ATR's evolution. It has two members, both ATR maintainers. See /charter.",
    zh: "技術指導委員會，負責 ATR 往哪裡走。現在有兩位成員，都是 ATR 維護者。詳見 /charter。",
  },
];

function slugify(term: string): string {
  return term
    .toLowerCase()
    .replace(/[()._]+/g, "-")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

function firstCharLabel(term: string): string {
  const ch = term.trim().charAt(0).toUpperCase();
  return /[A-Z]/.test(ch) ? ch : "#";
}

export default async function GlossaryPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: l } = await params;
  const locale = (locales.includes(l as Locale) ? l : "en") as Locale;
  const meta = getSpecMeta();
  const zh = locale === "zh";

  // Alphabetical sort, case-insensitive.
  const sorted = [...ENTRIES].sort((a, b) =>
    a.term.toLowerCase().localeCompare(b.term.toLowerCase()),
  );

  // Compute first-letter index for the A/B/C jump bar.
  const letters: string[] = [];
  for (const e of sorted) {
    const ch = firstCharLabel(e.term);
    if (!letters.includes(ch)) letters.push(ch);
  }

  return (
    <Phrased>
    <main
      id="main-content"
      className="spec-document w-full px-6 md:px-14 pt-24 md:pt-28 pb-24"
      lang={zh ? "zh-Hant" : "en"}
    >
      {/* Header */}
      <header className="mb-8 md:mb-10 max-w-3xl">
        <p
          className="text-[13px] text-stone mb-3"
          style={{ fontFamily: "var(--font-data)" }}
        >
          {zh ? "詞彙 — Glossary" : "Glossary"}
        </p>
        <h1
          className="text-[32px] md:text-[48px] font-bold text-navy-ink mb-4 leading-[1.1]"
          style={{
            fontFamily: "var(--font-display)",
            letterSpacing: "-0.02em",
          }}
        >
          {t(locale, "glossary.title")}
        </h1>
        <p
          className="text-base md:text-[18px] text-graphite leading-[1.7] mb-6"
          style={{ fontFamily: "var(--font-body)", maxWidth: "42em" }}
        >
          {t(locale, "glossary.subtitle")}
        </p>
        <DocumentStatus locale={locale} />
      </header>

      {/* Two-column spec body */}
      <div className="grid grid-cols-1 lg:grid-cols-[14rem_minmax(0,1fr)] gap-10 lg:gap-14">
        {/* ToC sidebar — index of first-letters */}
        <aside aria-label="Alphabetical index" className="lg:order-first">
          <nav className="spec-toc" aria-label={t(locale, "spec.toc_aria")}>
            <p
              className="text-[13px] text-stone mb-3"
              style={{ fontFamily: "var(--font-body)" }}
            >
              {zh ? "字母索引" : "Alphabetical Index"}
            </p>
            <ol className="not-prose flex flex-wrap gap-x-4 lg:block">
              {letters.map((ch) => (
                <li key={ch}>
                  <a href={`#letter-${ch.toLowerCase()}`}>
                    <span className="toc-section-num">{ch}</span>
                  </a>
                </li>
              ))}
            </ol>
          </nav>
        </aside>

        {/* Main body — alphabetical definition list */}
        <div className="min-w-0 spec-measure-wide">
          <section id="terms" aria-labelledby="terms-heading">
            <h2 id="terms-heading">
              <a href="#terms" className="section-anchor" aria-hidden="true">
                §1
              </a>
              {zh ? "術語定義" : "Term Definitions"}
            </h2>

            <dl className="not-prose">
              {sorted.map((entry, i) => {
                const slug = slugify(entry.term);
                const id = `glossary-${slug}`;
                const ch = firstCharLabel(entry.term);
                const prev = i > 0 ? firstCharLabel(sorted[i - 1].term) : null;
                const showLetterAnchor = prev !== ch;
                const definition = zh ? entry.zh : entry.en;

                return (
                  <div
                    key={id}
                    className="border-t border-fog py-5 first:border-t-0"
                  >
                    {showLetterAnchor ? (
                      <span
                        id={`letter-${ch.toLowerCase()}`}
                        aria-hidden="true"
                        className="block -mt-2"
                      />
                    ) : null}
                    <dt
                      id={id}
                      className="text-lg font-semibold text-navy-ink mb-2 scroll-mt-24"
                      style={{ fontFamily: "var(--font-display)" }}
                    >
                      <a
                        href={`#${id}`}
                        className="section-anchor"
                        aria-hidden="true"
                      >
                        §
                      </a>
                      <span lang="en">{entry.term}</span>
                    </dt>
                    <dd
                      className="text-graphite leading-relaxed"
                      style={{
                        fontFamily: "var(--font-body)",
                        maxWidth: "42em",
                      }}
                    >
                      {definition}
                    </dd>
                  </div>
                );
              })}
            </dl>
          </section>

          {/* End matter */}
          <hr className="my-12 border-fog" />
          <p className="spec-meta">
            {zh ? "編輯" : "Editor"}: {meta.editors[0].name}
            {" <"}
            <a
              href={`mailto:${meta.editors[0].email}`}
              className="text-navy underline"
            >
              {meta.editors[0].email}
            </a>
            {">"} — DOI{" "}
            <a
              href={`https://doi.org/${meta.doi}`}
              target="_blank"
              rel="noopener noreferrer"
              className="text-navy underline"
            >
              {meta.doi}
            </a>{" "}
            — MIT License — ISO 8601 {meta.lastModified}
          </p>
        </div>
      </div>
    </main>
    </Phrased>
  );
}
