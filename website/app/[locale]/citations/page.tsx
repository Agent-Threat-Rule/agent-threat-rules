/* ATR Citation — formal citation block (BibTeX / APA / IEEE / Chicago)
 * plus related identifiers (DOI, Zenodo, repository, npm, PyPI). For
 * citing ATR in academic work, security research, and institutional
 * documentation.
 */
import Link from "next/link";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import { locales, type Locale, t } from "@/lib/i18n";
import { getSpecMeta } from "@/lib/spec-meta";
import { loadVersionLabels } from "@/lib/versions";
import { DocumentStatus } from "@/components/spec/DocumentStatus";
import { CitationBlock } from "@/components/spec/CitationBlock";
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
    path: "/citations",
    title: "Citation",
    description:
      locale === "zh"
        ? "ATR 的引用格式（BibTeX、APA、IEEE、Chicago）和相關識別碼。"
        : "Citation formats (BibTeX, APA, IEEE, Chicago) and related identifiers for citing ATR.",
  });
}

export default async function CitationsPage({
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

  const doiUrl = `https://doi.org/${meta.doi}`;
  const zenodoUrl = `https://zenodo.org/doi/${meta.doi}`;
  const npmPackage = "agent-threat-rules";
  const npmUrl = `https://www.npmjs.com/package/${npmPackage}`;
  const pypiPackage = "pyatr";
  const pypiUrl = `https://pypi.org/project/${pypiPackage}/`;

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
          {zh ? "引用" : "Citation"}
        </p>
        <h1
          className="text-[32px] md:text-[48px] font-bold text-navy-ink mb-4 leading-[1.1]"
          style={{
            fontFamily: "var(--font-display)",
            letterSpacing: "-0.02em",
          }}
        >
          {t(locale, "citations.title")}
        </h1>
        <p
          className="text-base md:text-[18px] text-graphite leading-[1.7] mb-6"
          style={{ fontFamily: "var(--font-body)", maxWidth: "42em" }}
        >
          {t(locale, "citations.subtitle")}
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
                <a href="#when">
                  <span className="toc-section-num">§1</span>
                  {zh ? "何時引用 ATR" : "When to cite ATR"}
                </a>
              </li>
              <li>
                <a href="#formats">
                  <span className="toc-section-num">§2</span>
                  {zh ? "引用格式" : "Citation Formats"}
                </a>
              </li>
              <li>
                <a href="#ids">
                  <span className="toc-section-num">§3</span>
                  {zh ? "相關識別碼" : "Related Identifiers"}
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
          {/* §1 When to cite */}
          <section id="when" aria-labelledby="when-heading">
            <h2 id="when-heading">
              <a href="#when" className="section-anchor" aria-hidden="true">
                §1
              </a>
              {zh ? "何時引用 ATR" : "When to cite ATR"}
            </h2>
            <p>
              {zh
                ? "網址會搬，專案會改名，網頁會 404，所以下面這些場合請用正式引用，不要只貼網址。版本以你寫的當下 /spec 上的最新版為準，引用裡把版本號寫出來。之後版本再往前走，你引的那一版還是找得到。"
                : "URLs move, projects get renamed and pages go missing. So in the contexts below, cite this specification formally instead of only linking to a URL. Cite the latest version on /spec at the time you write, and include its version number. Versions move forward. The one you cited stays reachable."}
            </p>
            <ul>
              <li>
                <strong>
                  {zh ? "學術出版品" : "Academic publications"}.
                </strong>{" "}
                {zh
                  ? "會議論文、期刊文章、學位論文，提到 ATR 規則格式、ATR engine、ATR benchmark 結果，或拿 ATR 當 baseline 來比較。"
                  : "Conference papers, journal articles and theses that reference the ATR rule format, an ATR engine or ATR benchmark results, or use ATR as a baseline for comparison."}
              </li>
              <li>
                <strong>
                  {zh ? "安全研究與技術報告" : "Security research and technical reports"}.
                </strong>{" "}
                {zh
                  ? "外部報告重用 ATR 規則、引用 ATR 的偵測覆蓋數字，或在威脅情資文件裡用 ATR-YYYY-NNNNN 編號指某一個威脅。"
                  : "External reports that reuse ATR rules, cite ATR coverage figures, or reference specific threats by their ATR-YYYY-NNNNN identifier in threat-intelligence documents."}
              </li>
              <li>
                <strong>
                  {zh ? "機構文件" : "Institutional documentation"}.
                </strong>{" "}
                {zh
                  ? "標準組織、研究機構或政府機關的出版品、白皮書和建議書，把 ATR 列為參考標準或互通格式。"
                  : "Standards-body publications, research-institute white papers, and government recommendations that list ATR as a reference standard or interoperability format."}
              </li>
              <li>
                <strong>
                  {zh ? "主權 AI 的法規申報與符合規格（符規）宣告" : "Sovereign-AI compliance and conformance filings"}.
                </strong>{" "}
                {zh
                  ? "交給主管機關的 AI 風險管理或 agent 安全文件，把 ATR 當成偵測規則層的依據來引用，或宣告組織的符規等級。L1 是實作引擎，L2 是用自己的前綴發布規則，L3 是管理一段主權前綴的編號。"
                  : "AI risk-management and agent-security filings to regulators that cite ATR as the basis for the detection-rule layer, or declare an organization's conformance level. L1 is implementing an engine, L2 is publishing rules under the organization's own prefix, and L3 is administering a sovereign-prefix sub-range."}
              </li>
            </ul>
          </section>

          {/* §2 Citation Formats */}
          <section id="formats" aria-labelledby="formats-heading">
            <h2 id="formats-heading">
              <a href="#formats" className="section-anchor" aria-hidden="true">
                §2
              </a>
              {zh ? "引用格式" : "Citation Formats"}
            </h2>
            <p>
              {zh
                ? "寫工程論文、政策白皮書、法規對照文件的人，各有各的引用格式，所以這裡四種都給。BibTeX 是 LaTeX 原生的格式，APA 用在社會科學，IEEE 用在工程，Chicago 常見於人文學科。照目標期刊或機構的要求選一種，四種引的是同一份規格、同一個網址。"
                : "Engineering papers, policy white papers and compliance filings each use their own citation style, so all four are given here. BibTeX is native to LaTeX. APA is the social-sciences standard. IEEE is the engineering standard. Chicago is common in the humanities. Pick the one your target journal or institution asks for. All four cite the same specification at the same URL."}
            </p>
            <CitationBlock
              locale={locale}
              meta={{
                // The written spec and the npm release move apart, so the
                // citation names each with its own label.
                specVersion: meta.specVersion,
                packageVersion: versions.npm,
                packageSource: versions.npmVerified ? "npm" : "package.json",
                lastModified: meta.lastModified,
                canonicalUrl: meta.canonicalUrl,
                doi: meta.doi,
                editorName: meta.editors[0].name,
              }}
            />
          </section>

          {/* §3 Related Identifiers */}
          <section id="ids" aria-labelledby="ids-heading">
            <h2 id="ids-heading">
              <a href="#ids" className="section-anchor" aria-hidden="true">
                §3
              </a>
              {zh ? "相關識別碼" : "Related Identifiers"}
            </h2>
            <p>
              {zh
                ? "ATR 有好幾個對外的入口。引用規格，用上面的格式和 canonical URL。引用論文，用下面的 DOI，它指向存在 Zenodo 的那篇預印本，內容不會再變。GitHub、npm 和 PyPI 是給實作者拿東西用的，每一版都在動。"
                : "ATR can be reached several ways. To cite the specification, use the formats above and the canonical URL. To cite the paper, use the DOI below. It resolves to the preprint archived on Zenodo, which does not change. GitHub, npm and PyPI are where implementers get the code, and they move with every release."}
            </p>

            <div className="hidden md:block overflow-x-auto -mx-2 my-5">
              <table>
                <thead>
                  <tr>
                    <th>{zh ? "識別碼類型" : "Identifier"}</th>
                    <th>{zh ? "值" : "Value"}</th>
                    <th>{zh ? "連結" : "Link"}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td className="font-data text-xs tnum">{zh ? "論文 DOI" : "Paper DOI"}</td>
                    <td className="font-data text-xs tnum">{meta.doi}</td>
                    <td>
                      <a
                        href={doiUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-navy underline"
                      >
                        {doiUrl}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className="font-data text-xs tnum">Zenodo</td>
                    <td className="font-data text-xs tnum">{meta.doi}</td>
                    <td>
                      <a
                        href={zenodoUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-navy underline"
                      >
                        {zenodoUrl}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className="font-data text-xs tnum">GitHub</td>
                    <td className="font-data text-xs tnum">
                      Agent-Threat-Rule/agent-threat-rules
                    </td>
                    <td>
                      <a
                        href={meta.repository}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-navy underline"
                      >
                        {meta.repository}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className="font-data text-xs tnum">npm</td>
                    <td className="font-data text-xs tnum">{npmPackage}</td>
                    <td>
                      <a
                        href={npmUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-navy underline"
                      >
                        {npmUrl}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className="font-data text-xs tnum">PyPI</td>
                    <td className="font-data text-xs tnum">{pypiPackage}</td>
                    <td>
                      <a
                        href={pypiUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-navy underline"
                      >
                        {pypiUrl}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                      </a>
                    </td>
                  </tr>
                  <tr>
                    <td className="font-data text-xs tnum">Canonical URL</td>
                    <td className="font-data text-xs tnum">
                      {meta.canonicalUrl}
                    </td>
                    <td>
                      <a
                        href={meta.canonicalUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-navy underline"
                      >
                        {meta.canonicalUrl}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                      </a>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            {/* Mobile list */}
            <div className="md:hidden my-5 space-y-3">
              {[
                {
                  label: zh ? "論文 DOI" : "Paper DOI",
                  value: meta.doi,
                  url: doiUrl,
                },
                {
                  label: "Zenodo",
                  value: meta.doi,
                  url: zenodoUrl,
                },
                {
                  label: "GitHub",
                  value: "Agent-Threat-Rule/agent-threat-rules",
                  url: meta.repository,
                },
                {
                  label: "npm",
                  value: npmPackage,
                  url: npmUrl,
                },
                {
                  label: "PyPI",
                  value: pypiPackage,
                  url: pypiUrl,
                },
                {
                  label: "Canonical URL",
                  value: meta.canonicalUrl,
                  url: meta.canonicalUrl,
                },
              ].map((row) => (
                <div
                  key={row.label}
                  className="border border-fog  p-4 bg-paper"
                >
                  <p
                    className="text-[13px] text-stone mb-1"
                    style={{ fontFamily: "var(--font-data)" }}
                  >
                    {row.label}
                  </p>
                  <p
                    className="font-data text-xs tnum text-navy-ink mb-2 break-all"
                    style={{ fontFamily: "var(--font-data)" }}
                  >
                    {row.value}
                  </p>
                  <a
                    href={row.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-navy underline text-sm inline-flex items-center min-h-[44px] break-all"
                  >
                    {row.url}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                  </a>
                </div>
              ))}
            </div>

            <p className="text-sm text-stone mt-4" style={{ maxWidth: "42em" }}>
              {zh
                ? "要指到單一條規則，用 ATR-YYYY-NNNNN 編號，寫法跟 CVE、CWE 類似。編號發布後不會改，規則內容修訂了編號也不動，所以論文、威脅情資和 CI 腳本都可以放心指向某一條規則。"
                : "To point at a single rule, use its ATR-YYYY-NNNNN identifier, written the way CVE and CWE identifiers are. An ID never changes after publication. A rule's content may be revised while its identifier stays put, so a paper, a threat-intel feed or a CI script can safely point at one specific rule instead of the whole standard."}
            </p>
          </section>

          {/* End matter */}
          <hr className="my-12 border-fog" />
          <p className="spec-meta">
            {zh ? "編輯：" : "Editor: "}{meta.editors[0].name}
            {" <"}
            <a
              href={`mailto:${meta.editors[0].email}`}
              className="text-navy underline"
            >
              {meta.editors[0].email}
            </a>
            {">"} · {zh ? "論文 DOI" : "Paper DOI"}{" "}
            <a
              href={`https://doi.org/${meta.doi}`}
              target="_blank"
              rel="noopener noreferrer"
              className="text-navy underline"
            >
              {meta.doi}
            </a>{" "}
            · MIT License · ISO 8601 {meta.lastModified}
          </p>
        </div>
      </div>
    </main>
    </Phrased>
  );
}
