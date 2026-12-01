/* ATR Project Charter — defines what ATR is, what it is not, how
 * decisions are made, and how the Technical Steering Committee is
 * seated. Single source of truth for project-level governance scope.
 */
import Link from "next/link";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import { locales, type Locale, t } from "@/lib/i18n";
import { getSpecMeta } from "@/lib/spec-meta";
import { DocumentStatus } from "@/components/spec/DocumentStatus";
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
    path: "/charter",
    title: "Charter",
    description:
      locale === "zh"
        ? "ATR 章程寫明 ATR 是什麼、不做什麼、決定怎麼做成，以及技術指導委員會（TSC）的席次怎麼產生。"
        : "The ATR charter defines what ATR is, what it is not, how decisions are made, and how the Technical Steering Committee is seated.",
  });
}

const GOVERNANCE_URL =
  "https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/GOVERNANCE.md";

interface SeatCriterion {
  en: string;
  zh: string;
}

const TSC_CRITERIA: SeatCriterion[] = [
  {
    en: "A seat is held by an individual, not an organization. The seat follows the person when they change roles, and a seat-holder MUST disclose a change of employment within 14 days.",
    zh: "席次跟人，不跟組織。持有人換了工作，席次還是他的，但要在 14 天內公開新雇主。",
  },
  {
    en: "The industry seat goes to an external maintainer at an organization that ships ATR rules in production at the time of nomination.",
    zh: "產業席次給一位外部維護者。提名的時候，他所在的組織已經把 ATR 規則用在正式環境。",
  },
  {
    en: "The community and threat-intel seat goes to an external maintainer at a standards body, a government CERT or a recognized open threat-intel project.",
    zh: "社群與威脅情資席次給一位外部維護者，來自標準組織、政府 CERT，或有公信力的開放威脅情資專案。",
  },
  {
    en: "The TSC meets in public every two weeks and MUST meet at least once a month. A member who misses three regular meetings in a row without apology may be removed.",
    zh: "TSC 每兩週公開開會一次，再少也要每月一次。連續三次例會無故缺席，可以被解任。",
  },
];

export default async function CharterPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: l } = await params;
  const locale = (locales.includes(l as Locale) ? l : "en") as Locale;
  const meta = getSpecMeta();
  const prefix = `/${locale}`;
  const zh = locale === "zh";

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
          {zh ? "章程（Project Charter）" : "Project Charter"}
        </p>
        <h1
          className="text-[32px] md:text-[48px] font-bold text-navy-ink mb-4 leading-[1.1]"
          style={{
            fontFamily: "var(--font-display)",
            letterSpacing: "-0.02em",
          }}
        >
          {t(locale, "charter.title")}
        </h1>
        <p
          className="text-base md:text-[18px] text-graphite leading-[1.7] mb-6"
          style={{ fontFamily: "var(--font-body)", maxWidth: "42em" }}
        >
          {t(locale, "charter.subtitle")}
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
                <a href="#mission">
                  <span className="toc-section-num">§1</span>
                  {t(locale, "charter.mission.h")}
                </a>
              </li>
              <li>
                <a href="#scope">
                  <span className="toc-section-num">§2</span>
                  {t(locale, "charter.scope.h")}
                </a>
              </li>
              <li>
                <a href="#governance">
                  <span className="toc-section-num">§3</span>
                  {t(locale, "charter.governance.h")}
                </a>
              </li>
              <li>
                <a href="#ip">
                  <span className="toc-section-num">§4</span>
                  {t(locale, "charter.ip.h")}
                </a>
              </li>
              <li>
                <a href="#decisions">
                  <span className="toc-section-num">§5</span>
                  {zh ? "決策機制" : "Decision-Making"}
                </a>
              </li>
              <li>
                <a href="#tsc">
                  <span className="toc-section-num">§6</span>
                  {zh ? "技術指導委員會（TSC）的席次" : "Technical Steering Committee (TSC) Seats"}
                </a>
              </li>
            </ol>
            <hr className="my-5 border-fog" />
            <p
              className="text-[13px] text-stone mb-2"
              style={{ fontFamily: "var(--font-body)" }}
            >
              {zh ? "完整規格" : "Full Specification"}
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
          {/* §1 Mission */}
          <section id="mission" aria-labelledby="mission-heading">
            <h2 id="mission-heading">
              <a href="#mission" className="section-anchor" aria-hidden="true">
                §1
              </a>
              {t(locale, "charter.mission.h")}
            </h2>
            <p>{t(locale, "charter.mission.body")}</p>
          </section>

          {/* §2 Scope — in/out side-by-side */}
          <section id="scope" aria-labelledby="scope-heading">
            <h2 id="scope-heading">
              <a href="#scope" className="section-anchor" aria-hidden="true">
                §2
              </a>
              {t(locale, "charter.scope.h")}
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 my-5 not-prose">
              {/* In scope */}
              <div
                className="border-l-4 border-navy bg-paper  p-5"
                style={{ borderColor: "#0b1d3a" }}
              >
                <p
                  className="text-[13px] text-stone mb-3"
                  style={{ fontFamily: "var(--font-data)" }}
                >
                  <span
                    aria-hidden="true"
                    className="inline-block mr-2 text-navy"
                  >
                    ✓
                  </span>
                  {zh ? "範圍內（In scope）" : "In scope"}
                </p>
                <p
                  className="text-graphite leading-relaxed text-sm"
                  style={{ fontFamily: "var(--font-body)" }}
                >
                  {t(locale, "charter.scope.in")}
                </p>
              </div>

              {/* Out of scope */}
              <div className="border-l-4 border-stone bg-paper  p-5">
                <p
                  className="text-[13px] text-stone mb-3"
                  style={{ fontFamily: "var(--font-data)" }}
                >
                  <span aria-hidden="true" className="inline-block mr-2">
                    ✗
                  </span>
                  {zh ? "範圍外（Out of scope）" : "Out of scope"}
                </p>
                <p
                  className="text-graphite leading-relaxed text-sm"
                  style={{ fontFamily: "var(--font-body)" }}
                >
                  {t(locale, "charter.scope.out")}
                </p>
              </div>
            </div>
          </section>

          {/* §3 Governance */}
          <section id="governance" aria-labelledby="governance-heading">
            <h2 id="governance-heading">
              <a
                href="#governance"
                className="section-anchor"
                aria-hidden="true"
              >
                §3
              </a>
              {t(locale, "charter.governance.h")}
            </h2>
            <p>
              {zh
                ? "維護 ATR 的有三個人。發起人 Adam Lin 是章程裡說的首席維護者（BDFL），最後由他拍板。技術指導委員會（TSC）目前兩位，都是維護者。交接的規定另外寫在 TSC-CHARTER.md 和 docs/BDFL-charter.md。"
                : "Three people maintain ATR. Adam Lin, who started the project, is the lead maintainer (BDFL) and makes the final call. The Technical Steering Committee has two members today, both maintainers. The handover is also described in TSC-CHARTER.md and docs/BDFL-charter.md."}
            </p>
            <p>
              {zh
                ? "維護者各自管什麼、談不攏的時候找誰、決定權怎麼從首席維護者交到 TSC，都以 "
                : "What each maintainer is responsible for, who settles a disagreement, and how authority moves from the lead maintainer to the TSC are defined in "}
              <a
                href={GOVERNANCE_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="text-navy underline"
              >
                GOVERNANCE.md<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
              {zh ? " 為準。" : "."}
            </p>
          </section>

          {/* §4 IP */}
          <section id="ip" aria-labelledby="ip-heading">
            <h2 id="ip-heading">
              <a href="#ip" className="section-anchor" aria-hidden="true">
                §4
              </a>
              {t(locale, "charter.ip.h")}
            </h2>
            <p>{t(locale, "charter.ip.body")}</p>
          </section>

          {/* §5 Decision-Making — hand-written, two short paragraphs */}
          <section id="decisions" aria-labelledby="decisions-heading">
            <h2 id="decisions-heading">
              <a
                href="#decisions"
                className="section-anchor"
                aria-hidden="true"
              >
                §5
              </a>
              {zh ? "決策機制" : "Decision-Making"}
            </h2>
            <p className="text-sm text-stone" style={{ maxWidth: "42em" }}>
              {zh
                ? "這一節的每一項決定，現在由首席維護者 Adam Lin 最後拍板。TSC 目前兩位，都是 ATR 維護者。外部席次就任之後，交給 TSC 表決。"
                : "Adam Lin, the lead maintainer, currently makes the final call on every decision in this section. The TSC has two members today, both ATR maintainers. Once an external seat is taken up, these decisions go to a TSC vote."}
            </p>
            <p>
              {zh
                ? "規格層級（spec-level）的變更走 RFC 流程。誰都可以在 repo 開一個 RFC issue 或 PR 說明提案，維護者標成 RFC 之後，公開討論就開始。通常討論十四天，複雜的提案可以延長到三十天。討論結束，有共識就照共識，沒有共識由維護者裁決，通過就合併。引擎層級（engine-level）的修正、文件編輯和新增規則不走 RFC，照一般的 PR 流程。"
                : "Spec-level changes go through the RFC process. Anyone may open an RFC issue or PR describing the proposal. The maintainer labels it as RFC, and a public discussion window opens. It usually runs fourteen days, or up to thirty for a complex proposal. When discussion closes, the proposal follows consensus if there is one, and the maintainer decides if there is not. Engine-level fixes, documentation edits and new rules do not need an RFC and follow the standard PR flow."}
            </p>
            <p>
              {zh
                ? "通過的門檻是活躍貢獻者之間的大致共識（rough consensus），也就是公開討論期間，實質貢獻者（定義見 GOVERNANCE.md）之間沒有一直解決不了的反對意見。每一份 RFC 最後由首席維護者裁決，理由公開寫在那份 RFC 的討論串裡。"
                : "A proposal passes on rough consensus among active contributors. That means no substantive contributor (defined in GOVERNANCE.md) still has a sustained, unresolved objection when the discussion window ends. The lead maintainer makes the final call on every RFC and records the reason in public on the RFC thread."}
            </p>
            <p className="text-sm text-stone mt-4" style={{ maxWidth: "42em" }}>
              {zh ? "完整流程見 " : "Full procedure: "}
              <a
                href={GOVERNANCE_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="text-navy underline"
              >
                GOVERNANCE.md<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
              {zh ? "。" : "."}
            </p>
          </section>

          {/* §6 TSC Seating Criteria */}
          <section id="tsc" aria-labelledby="tsc-heading">
            <h2 id="tsc-heading">
              <a href="#tsc" className="section-anchor" aria-hidden="true">
                §6
              </a>
              {zh ? "技術指導委員會（TSC）的席次" : "Technical Steering Committee (TSC) Seats"}
            </h2>
            <p className="text-sm text-stone" style={{ maxWidth: "42em" }}>
              {zh
                ? "TSC 現在有幾位，見 §5。"
                : "How many members the TSC has today is in §5."}
            </p>
            <p>
              {zh
                ? "TSC-CHARTER.md 草案對席次有下面四項規定。兩個外部席次的第一任人選由首席維護者邀請，對方書面確認之後才公布姓名。之後有席次出缺，TSC 在 14 天內公開徵求人選，至少徵求 30 天，再由在任成員表決選出。"
                : "The draft TSC-CHARTER.md sets the four rules below for seats. The lead maintainer invites the first holders of the two external seats, and no name is published before the candidate confirms in writing. When a seat later falls vacant, the TSC issues a public call for candidates within 14 days, keeps it open for at least 30 days, and the seated members vote on the replacement."}
            </p>
            <ol>
              {TSC_CRITERIA.map((c, i) => (
                <li key={i}>
                  <strong>
                    {zh ? `規定 ${i + 1}` : `Rule ${i + 1}`}.
                  </strong>{" "}
                  {zh ? c.zh : c.en}
                </li>
              ))}
            </ol>
            <p className="text-sm text-stone mt-4" style={{ maxWidth: "42em" }}>
              {zh
                ? "只有產業席次要求所屬組織已經在正式環境用 ATR。TSC 擴到五席的時候，會多一席學術與研究席次，給獨立的 AI 資安研究者，還有一席給政府與標準組織。"
                : "Only the industry seat requires an organization that ships ATR in production. When the TSC expands to five seats, it adds an academic and research seat for an independent AI security researcher, and a government and standards-body seat."}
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
