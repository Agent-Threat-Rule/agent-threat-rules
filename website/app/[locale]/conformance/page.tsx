/* ATR Conformance — normative definition of the three conformance levels
 * (L1 Engine / L2 Publisher / L3 Sub-range Authority), the L1 test suite
 * structure, and the self-certification procedure.
 */
import Link from "next/link";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import { locales, type Locale, t } from "@/lib/i18n";
import { getSpecMeta } from "@/lib/spec-meta";
import { DocumentStatus } from "@/components/spec/DocumentStatus";
import { RFC2119 } from "@/components/spec/RFC2119";
import { NormativeBadge } from "@/components/spec/Badges";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { loadSiteStats } from "@/lib/stats";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";

const REPO = "https://github.com/Agent-Threat-Rule/agent-threat-rules";
const REPO_ROOT = join(process.cwd(), "..");

/** Number of sub-directories under a repo path (one per rule or case); 0 when missing. */
function countDirs(...parts: string[]): number {
  try {
    return readdirSync(join(REPO_ROOT, ...parts), { withFileTypes: true }).filter((d) => d.isDirectory()).length;
  } catch {
    return 0;
  }
}

/** Fixture counts read from disk at build time, so the page never types them in. */
function loadSuiteCounts() {
  const tpRules = countDirs("conformance", "v1.0", "fixtures", "tp");
  const tnRules = countDirs("conformance", "v1.0", "fixtures", "tn");
  return {
    suiteRules: Math.max(tpRules, tnRules),
    edgeCases: countDirs("conformance", "v1.0", "fixtures", "edge"),
    proposedFixtures: countDirs("spec", "conformance", "baseline", "fixtures"),
  };
}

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
    path: "/conformance",
    title: "Conformance",
    description:
      locale === "zh"
        ? "ATR 三個符規等級（L1 Engine、L2 Publisher、L3 Sub-range Authority）的規範定義，加上 L1 測試套件和自我宣告程序。"
        : "The normative definition of ATR's three conformance levels (L1 Engine, L2 Publisher, L3 Sub-range Authority), plus the L1 test suite and the self-declaration procedure.",
  });
}

const ADOPTERS_URL =
  "https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/ADOPTERS.md";

export default async function ConformancePage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: l } = await params;
  const locale = (locales.includes(l as Locale) ? l : "en") as Locale;
  const meta = getSpecMeta();
  const prefix = `/${locale}`;
  const zh = locale === "zh";
  const suite = loadSuiteCounts();
  const ruleCount = loadSiteStats().ruleCount;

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
          {zh ? "符規" : "Conformance"}
        </p>
        <h1
          className="text-[32px] md:text-[48px] font-bold text-navy-ink mb-4 leading-[1.1]"
          style={{
            fontFamily: "var(--font-display)",
            letterSpacing: "-0.02em",
          }}
        >
          {t(locale, "conformance.title")}
        </h1>
        <p
          className="text-base md:text-[18px] text-graphite leading-[1.7] mb-6"
          style={{ fontFamily: "var(--font-body)", maxWidth: "42em" }}
        >
          {zh
            ? "在台北寫的規則，要能原封不動跑在西雅圖的引擎上，靠的就是符規。一個系統要做到哪些事才能說自己實作了 ATR，三個等級各自寫清楚。測試 fixture 都在 repo 裡，誰都能拿去跑。"
            : "A rule written in Taipei should run unchanged on an engine in Seattle. Conformance is what makes that true. Three levels spell out what a system has to do before it can say it implements ATR. The test fixtures are in the repository for anyone to run."}
        </p>
        <DocumentStatus locale={locale} />
      </header>

      {/* Two-column spec body */}
      <div className="grid grid-cols-1 lg:grid-cols-[14rem_minmax(0,1fr)] gap-10 lg:gap-14">
        {/* ToC sidebar */}
        <aside aria-label="Table of contents" className="lg:order-first">
          <nav className="spec-toc" aria-label={t(locale, "spec.toc_aria")}>
            <p
              className="text-[13px] text-stone mb-3"
              style={{ fontFamily: "var(--font-body)" }}
            >
              {t(locale, "spec.toc")}
            </p>
            <ol>
              <li>
                <a href="#l1">
                  <span className="toc-section-num">§1</span>
                  {t(locale, "conformance.l1.title")}
                </a>
              </li>
              <li>
                <a href="#l2">
                  <span className="toc-section-num">§2</span>
                  {t(locale, "conformance.l2.title")}
                </a>
              </li>
              <li>
                <a href="#l3">
                  <span className="toc-section-num">§3</span>
                  {t(locale, "conformance.l3.title")}
                </a>
              </li>
              <li>
                <a href="#testsuite">
                  <span className="toc-section-num">§4</span>
                  {t(locale, "conformance.testsuite.h")}
                </a>
              </li>
              <li>
                <a href="#self">
                  <span className="toc-section-num">§5</span>
                  {t(locale, "conformance.self.h")}
                </a>
              </li>
            </ol>
            <hr className="my-5 border-fog" />
            <p
              className="text-[13px] text-stone mb-2"
              style={{ fontFamily: "var(--font-body)" }}
            >
              {zh ? "完整規格" : "Full specification"}
            </p>
            <Link
              href={`${prefix}/spec`}
              className="text-sm text-navy underline decoration-navy/30 hover:decoration-navy"
              style={{ fontFamily: "var(--font-body)" }}
            >
              {t(locale, "spec.read_full")}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </Link>
          </nav>
        </aside>

        {/* Main body */}
        <div className="min-w-0 spec-measure-wide">
          {/* RFC 2119 callout between header and §1 */}
          <RFC2119 locale={locale} />

          {/* §1 L1 Engine */}
          <section id="l1" aria-labelledby="l1-heading">
            <h2 id="l1-heading">
              <a href="#l1" className="section-anchor" aria-hidden="true">
                §1
              </a>
              {t(locale, "conformance.l1.title")} <NormativeBadge />
            </h2>
            <p>{t(locale, "conformance.l1.body")}</p>
          </section>

          {/* §2 L2 Publisher */}
          <section id="l2" aria-labelledby="l2-heading">
            <h2 id="l2-heading">
              <a href="#l2" className="section-anchor" aria-hidden="true">
                §2
              </a>
              {t(locale, "conformance.l2.title")} <NormativeBadge />
            </h2>
            <p>{t(locale, "conformance.l2.body")}</p>
          </section>

          {/* §3 L3 Sub-range Authority */}
          <section id="l3" aria-labelledby="l3-heading">
            <h2 id="l3-heading">
              <a href="#l3" className="section-anchor" aria-hidden="true">
                §3
              </a>
              {t(locale, "conformance.l3.title")} <NormativeBadge />
            </h2>
            <p>
              {zh
                ? "L3 是子範圍管理單位，也就是用自己的主權前綴發規則的國家或組織，例如 ATR-TW-2026-NNNNN。授權照 /charter §5 的程序給。"
                : "An L3 sub-range authority is a national or organizational body that issues rules under a sovereign prefix, such as ATR-TW-2026-NNNNN. Authority is granted through the procedure in /charter §5."}
            </p>
            <p className="text-sm text-stone mt-3" style={{ maxWidth: "42em" }}>
              {zh
                ? "L3 授權和 §5 的查核，現在由首席維護者 Adam Lin 負責。技術指導委員會（TSC）的外部席次就任之後，這兩件事交給 TSC。"
                : "Adam Lin, the lead maintainer, currently decides L3 authority and does the check in §5. Once an external seat on the Technical Steering Committee is taken up, both tasks move to the TSC."}
            </p>
          </section>

          {/* §4 Test Suite */}
          <section id="testsuite" aria-labelledby="testsuite-heading">
            <h2 id="testsuite-heading">
              <a
                href="#testsuite"
                className="section-anchor"
                aria-hidden="true"
              >
                §4
              </a>
              {t(locale, "conformance.testsuite.h")}
            </h2>
            <p>
              {zh ? (
                <>
                  符規測試用{" "}
                  <a href={`${REPO}/tree/main/conformance/v1.0`} target="_blank" rel="noopener noreferrer" className="text-navy underline">
                    conformance/v1.0/<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                  </a>
                  。裡面有 {suite.suiteRules} 條規則的 true positive 和 true negative fixture，另外有 {suite.edgeCases} 個邊界案例。參考引擎跑這套測試的結果，一項一項列在它的 README。
                </>
              ) : (
                <>
                  The conformance suite is{" "}
                  <a href={`${REPO}/tree/main/conformance/v1.0`} target="_blank" rel="noopener noreferrer" className="text-navy underline">
                    conformance/v1.0/<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                  </a>
                  . It has true-positive and true-negative fixtures for {suite.suiteRules} rules, plus {suite.edgeCases} edge cases. Its README lists the reference engine&apos;s result on each fixture.
                </>
              )}
            </p>
            <pre>
              <code>{`conformance/v1.0/
├── fixtures/
│   ├── tp/<rule_id>/input.yaml + expect.json
│   ├── tn/<rule_id>/input.yaml + expect.json
│   └── edge/<case_id>/input.yaml + expect.json
├── runner/run-conformance.ts
├── README.md
└── SUITE.md

spec/conformance/        (${zh ? "未批准" : "not ratified"})
├── baseline/
├── README.md
└── SIGNING.md`}</code>
            </pre>
            <p className="text-sm text-stone mt-4" style={{ maxWidth: "42em" }}>
              {zh ? (
                <>
                  <a href={`${REPO}/tree/main/spec/conformance`} target="_blank" rel="noopener noreferrer" className="text-navy underline">
                    spec/conformance/<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                  </a>{" "}
                  是還在提案階段的語料庫。
                </>
              ) : (
                <>
                  <a href={`${REPO}/tree/main/spec/conformance`} target="_blank" rel="noopener noreferrer" className="text-navy underline">
                    spec/conformance/<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                  </a>{" "}
                  is a proposed corpus.
                </>
              )}
            </p>
          </section>

          {/* §5 Self-Certification */}
          <section id="self" aria-labelledby="self-heading">
            <h2 id="self-heading">
              <a href="#self" className="section-anchor" aria-hidden="true">
                §5
              </a>
              {t(locale, "conformance.self.h")}
            </h2>
            <p>
              {zh
                ? "要自我宣告，先在本機跑測試套件，再對 ADOPTERS.md 開一個 pull request，附上整合資訊。每一份自我宣告，誰都可以拿你發布的版本重跑一次測試來查。"
                : "To self-declare, run the test suite locally, then open a pull request against ADOPTERS.md with your integration details. Any self-declaration can be checked at any time by re-running the suite against a published artifact."}
            </p>
            <p className="text-sm text-stone mt-3" style={{ maxWidth: "42em" }}>
              {zh ? "這項查核由誰負責，見 " : "For who does this check, see "}
              <a href="#l3" className="text-blue hover:underline">§3</a>
              {zh ? "。" : "."}
            </p>
            <p>
              {zh
                ? "通過測試套件之後，實作者到 "
                : "After passing the test suite, implementers open a pull request against "}
              <a
                href={ADOPTERS_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="text-navy underline"
              >
                ADOPTERS.md<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
              {zh
                ? " 開一個 pull request，寫上組織名稱、規格版本、整合日期（ISO 8601）、一個查得到的公開證據連結，以及自己宣告的符規等級。維護者的目標是七天內做完 schema 驗證並合併。完整流程和合併紀錄，見 "
                : ". The entry gives the organization name, the spec version, the integration date (ISO 8601), a public evidence link anyone can verify, and the conformance level they claim. Maintainers aim to validate and merge within seven days. The full procedure and the merge record are at "}
              <Link href={`${prefix}/implementers`} className="text-navy underline">
                /implementers
              </Link>
              {zh ? "。" : "."}
            </p>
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
