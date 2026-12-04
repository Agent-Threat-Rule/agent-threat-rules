/* ATR merge record — formal table of pull requests the ATR maintainer sent
 * to other organizations' open-source projects and those projects'
 * maintainers merged. None is a self-certification or a conformance claim,
 * and a merged PR is not a statement about any vendor's commercial product.
 * The route stays /implementers; §2 is where an independent implementation
 * self-certifies.
 */
import Link from "next/link";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import { locales, type Locale, t } from "@/lib/i18n";
import { getSpecMeta, formatSpecDate } from "@/lib/spec-meta";
import { loadVersionLabels } from "@/lib/versions";
import { InformativeBadge } from "@/components/spec/Badges";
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
    path: "/implementers",
    title: locale === "zh" ? "合併紀錄" : "Merge record",
    description:
      locale === "zh"
        ? "ATR 送進其他開源專案、被對方維護者合併的 pull request。每一筆都寫了合併的是什麼、哪一天、誰合併的。"
        : "Pull requests the ATR maintainer sent to other open-source projects and those projects' maintainers reviewed and merged, each with what was merged, when and by whom.",
  });
}

// Merged pull requests in other organizations' public repositories.
// Checked with `gh pr view` on 2026-11-04: every PR here was opened by the ATR
// maintainer (eeee2345) and merged by that project's maintainer on the date
// shown (UTC). OWASP #74: the four scenario files do not mention ATR.
// Cisco: skill-scanner #289 comment by vineethsai7, 2026-11-02.
// None of these is a conformance claim, so the table has no level column.
const IMPLEMENTERS = [
  {
    org: "Microsoft Agent Governance Toolkit",
    what: {
      en: "Example directory: an adapter that runs ATR rules through the ACS annotator",
      zh: "範例目錄裡的一支 adapter，讓 ATR 規則透過 ACS annotator 執行",
    },
    date: "2026-06-15",
    mergedBy: "imran-siddique",
    refLabel: "PR #3025",
    refUrl: "https://github.com/microsoft/agent-governance-toolkit/pull/3025",
  },
  {
    org: "Cisco AI Defense (skill-scanner)",
    what: {
      en: "ATR rule pack, at skill_scanner/data/packs/atr/",
      zh: "ATR 規則包，放在 skill_scanner/data/packs/atr/",
    },
    date: "2026-04-22",
    mergedBy: "vineethsai7",
    refLabel: "PR #99",
    refUrl: "https://github.com/cisco-ai-defense/skill-scanner/pull/99",
  },
  {
    org: "MISP (CIRCL), galaxy",
    what: { en: "ATR galaxy and cluster", zh: "ATR 的 galaxy 和 cluster" },
    date: "2026-05-10",
    mergedBy: "adulau",
    refLabel: "galaxy #1207",
    refUrl: "https://github.com/MISP/misp-galaxy/pull/1207",
  },
  {
    org: "MISP (CIRCL), taxonomies",
    what: { en: "agent-threat-rules taxonomy", zh: "agent-threat-rules 分類法" },
    date: "2026-05-10",
    mergedBy: "adulau",
    refLabel: "taxonomies #323",
    refUrl: "https://github.com/MISP/misp-taxonomies/pull/323",
  },
  {
    org: "OWASP Agent Security Regression Harness",
    what: {
      en: "4 regression scenarios derived from ATR rules.",
      zh: "4 個從 ATR 規則改寫的回歸情境。",
    },
    date: "2026-05-11",
    mergedBy: "mertsatilmaz",
    refLabel: "PR #74",
    refUrl:
      "https://github.com/OWASP/Agent-Security-Regression-Harness/pull/74",
  },
  {
    org: "Gen Digital Sage",
    what: {
      en: "Agent-layer threat patterns in threats/agent-layer.yaml",
      zh: "threats/agent-layer.yaml 裡的 agent 層威脅 pattern",
    },
    date: "2026-05-11",
    mergedBy: "vaclavbelak",
    refLabel: "PR #33",
    refUrl: "https://github.com/gendigitalinc/sage/pull/33",
  },
] as const;

const ADOPTERS_URL =
  "https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/ADOPTERS.md";
const CONFORMANCE_FIXTURES_URL =
  "https://github.com/Agent-Threat-Rule/agent-threat-rules/tree/main/conformance/v1.0";

export default async function ImplementersPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: l } = await params;
  const locale = (locales.includes(l as Locale) ? l : "en") as Locale;
  const meta = getSpecMeta();
  const versions = await loadVersionLabels();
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
          {zh ? "合併紀錄" : "Merge record"}
        </p>
        <h1
          className="text-[32px] md:text-[48px] font-bold text-navy-ink mb-4 leading-[1.1]"
          style={{
            fontFamily: "var(--font-display)",
            letterSpacing: "-0.02em",
          }}
        >
          {zh ? "ATR 送出去、被對方合併的 pull request" : "Pull requests ATR sent and other projects merged"}
        </h1>
        <p
          className="text-base md:text-[18px] text-graphite leading-[1.7] mb-6"
          style={{
            fontFamily: "var(--font-body)",
            maxWidth: "42em",
          }}
        >
          {zh
            ? "這裡一筆一筆記下 ATR 送出去、被對方合併的 pull request。Cisco AI Defense、Microsoft、Gen Digital、CIRCL 的開源專案都在裡面。每一列寫了合併的是什麼、哪一天、誰按下合併，都能上 GitHub 核對。"
            : "This record lists, one by one, the pull requests ATR sent and other projects merged. Open-source projects at Cisco AI Defense, Microsoft, Gen Digital and CIRCL are all here. Each row says what was merged, when and by whom, and every row can be checked on GitHub."}
        </p>
        <div className="doc-status not-prose" role="note" aria-label={t(locale, "spec.status_aria")}>
          <strong>{zh ? "合併紀錄" : "Merge record"}</strong>
          <span className="pipe">·</span>
          <span>
            <span className="opacity-70">{t(locale, "spec.generated")}</span>{" "}
            {formatSpecDate(versions.generatedAt, locale)}
          </span>
          <span className="pipe">·</span>
          <span>
            <span className="opacity-70">{t(locale, "spec.canonical")}</span>{" "}
            <a href={`${prefix}/implementers`}>/implementers</a>
          </span>
          <span className="pipe">·</span>
          <span>
            <span className="opacity-70">{zh ? "資料來源" : "source"}</span>{" "}
            <a href={ADOPTERS_URL}>ADOPTERS.md</a>
          </span>
          <span className="pipe">·</span>
          <span>
            <span className="opacity-70">{t(locale, "spec.editor")}</span> {meta.editors[0].name}
          </span>
        </div>
        <p
          className="text-sm text-stone mt-5"
          style={{ maxWidth: "42em", fontFamily: "var(--font-body)" }}
        >
          {zh
            ? "想宣告符合規格（符規）的等級，要先跑過符規測試套件，做法在 §2。"
            : "A conformance level is declared by running the conformance suite, and §2 has the procedure."}
          {" "}
          <Link href={`${prefix}/conformance`} className="text-navy underline">
            {zh ? "看等級怎麼定義" : "See how the levels are defined"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
        </p>
      </header>

      {/* §1 Merged pull requests */}
      <section id="current" aria-labelledby="current-heading" className="spec-measure-wide">
        <h2 id="current-heading">
          <a href="#current" className="section-anchor" aria-hidden="true">
            §1
          </a>
          {zh ? "已合併的 pull request" : "Merged pull requests"}
        </h2>
        <p>
          {zh
            ? "每一列是一個 pull request，合併進另一個組織的公開 repo。PR 都是 ATR 維護者開的，對方專案的維護者看過才合併。表裡記的是合併當時的內容，現在長什麼樣子，以對方的 repo 為準。"
            : "Each row is a pull request merged into another organization's public repository. The ATR maintainer opened every one of them, and that project's maintainers reviewed and merged it. A row records what was merged at the time, and the project's repository shows the current state."}
        </p>

        {/* Desktop / tablet table */}
        <div className="hidden md:block overflow-x-auto -mx-2 my-5">
          <table>
            <thead>
              <tr>
                <th>{zh ? "組織與專案" : "Organization and project"}</th>
                <th>{zh ? "合併了什麼" : "What was merged"}</th>
                <th>{zh ? "誰開的 PR" : "Opened by"}</th>
                <th>{zh ? "合併（UTC）" : "Merged (UTC)"}</th>
                <th>{t(locale, "implementers.col.ref")}</th>
              </tr>
            </thead>
            <tbody>
              {IMPLEMENTERS.map((imp) => (
                <tr key={imp.refUrl}>
                  <td className="font-semibold text-navy-ink">{imp.org}</td>
                  <td className="text-sm">{zh ? imp.what.zh : imp.what.en}</td>
                  <td className="text-xs">{zh ? "ATR 維護者" : "ATR maintainer"}</td>
                  <td className="font-data text-xs tnum">
                    {imp.date}
                    <br />
                    {zh ? "由 " : "by "}@{imp.mergedBy}
                  </td>
                  <td>
                    <a
                      href={imp.refUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-navy underline"
                    >
                      {imp.refLabel}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Mobile stacked cards */}
        <div className="md:hidden my-5 space-y-3">
          {IMPLEMENTERS.map((imp) => (
            <div
              key={imp.refUrl}
              className="border border-fog  p-4 bg-paper"
            >
              <p
                className="font-semibold text-navy-ink mb-2"
                style={{ fontFamily: "var(--font-body)" }}
              >
                {imp.org}
              </p>
              <dl
                className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs tnum text-graphite mb-2"
                style={{ fontFamily: "var(--font-data)" }}
              >
                <dt className="text-stone">
                  {zh ? "合併了什麼" : "What was merged"}
                </dt>
                <dd>{zh ? imp.what.zh : imp.what.en}</dd>
                <dt className="text-stone">
                  {zh ? "誰開的 PR" : "Opened by"}
                </dt>
                <dd>{zh ? "ATR 維護者" : "ATR maintainer"}</dd>
                <dt className="text-stone">
                  {zh ? "合併（UTC）" : "Merged (UTC)"}
                </dt>
                <dd>{imp.date} @{imp.mergedBy}</dd>
              </dl>
              <a
                href={imp.refUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-navy underline text-sm inline-flex items-center min-h-[44px]"
              >
                {imp.refLabel}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
            </div>
          ))}
        </div>

        <p className="text-sm text-stone mt-4" style={{ maxWidth: "42em" }}>
          {zh
            ? `這張表挑了其中 ${IMPLEMENTERS.length} 個 PR。完整的紀錄在 ADOPTERS.md，生態系頁列的也是同一份。`
            : `This table lists ${IMPLEMENTERS.length} of the pull requests. The full record is ADOPTERS.md, and the ecosystem page lists every entry from that file.`}
          {" "}
          <a
            href={ADOPTERS_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="text-navy underline"
          >
            ADOPTERS.md<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
        </p>

        {/* Separate aside: standards-body submissions still in review */}
        <div className="border border-fog  p-4 mt-6 bg-paper" style={{ maxWidth: "42em" }}>
          <p className="text-[13px] text-stone mb-2" style={{ fontFamily: "var(--font-data)" }}>
            {zh ? "送到標準機構、還在審的提案" : "Standards-body submissions in review"}
          </p>
          <p className="text-sm text-graphite" style={{ fontFamily: "var(--font-body)" }}>
            {zh
              ? "我們把兩份 AI RMF profile 範例送進 NIST 的 usnistgov/oscal-content，編號是 PR #338。7 月 NIST 把自己的 AI RMF catalog 放上 develop 分支，8 月我們照它重做了一版。PR 現在還開著，等 NIST 審，合併了就會進上面的表。"
              : "ATR offered two AI RMF profile examples to NIST's usnistgov/oscal-content repo as PR #338. NIST added its own AI RMF catalog to the develop branch in July, and the PR was reworked against it in August. It is still open, waiting for NIST review, and it enters the table above once it is merged."}
            {" "}
            <a
              href="https://github.com/usnistgov/oscal-content/pull/338"
              target="_blank"
              rel="noopener noreferrer"
              className="text-navy underline"
            >
              #338<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
          </p>
        </div>
      </section>

      {/* §2 How to self-certify */}
      <section id="self-certify" aria-labelledby="self-certify-heading" className="spec-measure-wide">
        <h2 id="self-certify-heading">
          <a href="#self-certify" className="section-anchor" aria-hidden="true">
            §2
          </a>
          {zh ? "怎麼自我宣告" : "How to self-declare"}
        </h2>
        <p>
          {zh
            ? "合不合規格由你自己宣告，測試跑得過才算數。你在本機跑符規測試套件，然後對 ADOPTERS.md 送 PR，附上整合資料。不用過審查委員會，也不用付認證費。照下面三步做就行。"
            : "ATR uses self-declaration, and conformance is shown by passing the tests. You run the conformance test suite locally, then open a pull request against ADOPTERS.md with your integration metadata. There is no review board and no paid certification. The procedure has three steps."}
        </p>

        <ol>
          <li>
            <strong>
              {zh
                ? "在本機跑符規測試套件。"
                : "Run the conformance test suite locally."}
            </strong>{" "}
            {zh
              ? "測試套件放在主 repo 的 "
              : "The test suite is under "}
            <a
              href={CONFORMANCE_FIXTURES_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="text-navy underline"
            >
              <code>conformance/v1.0/</code><Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
            {zh
              ? "。每個 fixture 是一個用規則編號命名的資料夾，裡面 input.yaml 是輸入，expect.json 是預期結果。全部跑出預期結果，就算通過。參考引擎的結果一項一項列在套件的 README，可以拿來對照。"
              : ". Each fixture is a directory named after the rule, with the input in input.yaml and the expected result in expect.json. An implementation passes when every fixture comes out as expected. The suite's README lists the reference engine's result on each fixture, for comparison."}
          </li>
          <li>
            <strong>
              {zh
                ? "對 ADOPTERS.md 送 pull request。"
                : "Open a pull request against ADOPTERS.md."}
            </strong>{" "}
            {zh ? "PR 送到主分支的 " : "Submit against "}
            <a
              href={ADOPTERS_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="text-navy underline"
            >
              ADOPTERS.md<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
            {zh
              ? "。維護者通常七天內檢查完格式就合併。"
              : " on the main branch. Maintainers usually validate the schema and merge within seven days."}
          </li>
          <li>
            <strong>
              {zh ? "PR 裡附上完整的整合資料。" : "Include full integration metadata in the PR."}
            </strong>{" "}
            {zh
              ? "至少要有組織名稱、整合用的規格版本、整合日期（ISO 8601）、一個公開查得到的證據連結（PR、commit 或公開文件的網址），還有你自己宣告的符規等級（L1 Engine、L2 Publisher 或 L3 Sub-range Authority）。"
              : "At minimum: the organization name, the spec version your integration targets, the integration date (ISO 8601), a public evidence link anyone can check (a PR, a commit or a public documentation URL), and the conformance level you claim (L1 Engine, L2 Publisher or L3 Sub-range Authority)."}
          </li>
        </ol>

        <p className="text-sm text-stone mt-4" style={{ maxWidth: "42em" }}>
          {zh
            ? "已經公布的自我宣告，維護者隨時可能拿測試套件重跑一次，看結果跟宣告的對不對得上。"
            : "The maintainers may re-run the test suite against any published self-declaration at any time, to check the declared result."}
        </p>
      </section>

      {/* §3 Conformance levels at a glance — informative summary */}
      <section
        id="levels"
        aria-labelledby="levels-heading"
        className="spec-measure-wide"
      >
        <h2 id="levels-heading">
          <a href="#levels" className="section-anchor" aria-hidden="true">
            §3
          </a>
          {zh ? "符規等級一覽" : "Conformance levels at a glance"}
          {" "}
          <InformativeBadge />
        </h2>
        <p>
          {zh
            ? "這一節只是摘要，正式的規範文字以 /conformance 為準。"
            : "This section is informative. The normative text for each level is at /conformance."}
        </p>

        <h3>{t(locale, "conformance.l1.title")}</h3>
        <p>{t(locale, "conformance.l1.body")}</p>

        <h3>{t(locale, "conformance.l2.title")}</h3>
        <p>{t(locale, "conformance.l2.body")}</p>

        <h3>{t(locale, "conformance.l3.title")}</h3>
        <p>{t(locale, "conformance.l3.body")}</p>

        <p className="text-sm text-stone mt-4" style={{ maxWidth: "42em" }}>
          <Link href={`${prefix}/conformance`} className="text-navy underline">
            {zh ? "看完整的規範文字" : "Read the full normative text"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
          {zh ? "：" : ": "}
          {zh
            ? "測試套件的結構、自我宣告程序，還有符規怎麼驗證。"
            : "the test-suite structure, the self-declaration procedure, and how conformance gets verified."}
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
    </main>
    </Phrased>
  );
}
