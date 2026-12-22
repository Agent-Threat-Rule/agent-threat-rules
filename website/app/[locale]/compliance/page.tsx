import { Reveal } from "@/components/Reveal";
import { locales, type Locale } from "@/lib/i18n";
import { loadSiteStats } from "@/lib/stats";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Link from "next/link";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { NistSubcategories } from "@/components/NistSubcategories";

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
    path: "/compliance",
    title: "Compliance",
    description:
      "Regulations say you must manage AI agent risk. ATR maps every rule to the frameworks it answers to: OWASP Agentic, MITRE ATLAS, NIST AI RMF, EU AI Act and ISO 42001, plus candidate SAF-MCP technique mappings. The mappings are ATR's own tags, not a statement of compliance.",
  });
}

// Per-rule mapping completeness is enforced in CI by
// `npm run audit:mappings -- --require-full=...` (validate.yml), so the
// "every rule" claims below cannot silently drift. They say every rule carries
// a mapping, not that ATR covers the whole framework, so the cards read
// "Every rule" rather than "100%". SAFE-MCP is technique-level (not
// per-rule) and is labelled as such. Update copy only alongside the gate.
// ruleCount is the effective count; fileCount adds the draft and deprecated
// files, which is what docs/OWASP-AGENTIC-MAPPING.md counts.
const NIST_ANCHOR = "nist-ai-rmf";

interface Framework {
  id: string;
  anchor?: string;
  coverage: string;
  coverage_zh: string;
  desc_en: string;
  desc_zh: string;
  links?: ReadonlyArray<{ href: string; en: string; zh: string }>;
}

function buildFrameworks(ruleCount: number, fileCount: number): ReadonlyArray<Framework> {
  const inert = fileCount - ruleCount;
  return [
    {
      id: "OWASP LLM Top 10 (2025)",
      coverage: "Every rule",
      coverage_zh: "每條規則",
      desc_en: `All ${ruleCount} rules carry an OWASP LLM Top 10 (2025) reference.`,
      desc_zh: `全部 ${ruleCount} 條規則都標了 OWASP LLM Top 10（2025）的參照。`,
    },
    {
      id: "OWASP Agentic Top 10",
      coverage: "Every rule",
      coverage_zh: "每條規則",
      desc_en: `All ${ruleCount} effective rules carry an OWASP Agentic Top 10 reference, and each of the 10 ASI categories has rules tagged to it. The crosswalk document also counts the ${inert} draft or deprecated files, so it reads ${fileCount}.`,
      desc_zh: `${ruleCount} 條生效規則都標了 OWASP Agentic Top 10 的參照，10 個 ASI 類別每一類都有規則。對應文件連 ${inert} 個草稿或停用的規則檔一起算，所以那邊寫 ${fileCount}。`,
    },
    {
      id: "MITRE ATLAS",
      coverage: "Every rule",
      coverage_zh: "每條規則",
      desc_en: `All ${ruleCount} rules carry a MITRE ATLAS technique reference, and the rule explorer groups them by tactic.`,
      desc_zh: `全部 ${ruleCount} 條規則都標了 MITRE ATLAS 的技術參照，在規則瀏覽器裡可以照戰術分組來看。`,
    },
    {
      id: "NIST AI RMF",
      coverage: "Every rule",
      coverage_zh: "每條規則",
      desc_en: `All ${ruleCount} rules carry NIST AI RMF subcategory mappings across the GV, MP, MS and MG functions. A community-written OSCAL catalog (CC0) is self-published. Two example AI RMF profiles are in an open pull request (#338) to NIST's OSCAL content repository, waiting for NIST review. NIST has not endorsed or adopted them.`,
      desc_zh: `全部 ${ruleCount} 條規則都對到 NIST AI RMF 的子類別，涵蓋 GV、MP、MS、MG 四個功能。社群寫的 OSCAL catalog 已經用 CC0 自行發布。另外有兩份 AI RMF profile 範例送進 NIST 的 OSCAL 內容 repo（PR #338），目前在等 NIST 審查。NIST 沒有採用，也沒有背書。`,
      anchor: NIST_ANCHOR,
      links: [
        { href: "https://github.com/Agent-Threat-Rule/ai-rmf-oscal-catalog", en: "Community catalog (CC0)", zh: "社群 catalog（CC0）" },
        { href: "https://github.com/usnistgov/oscal-content/pull/338", en: "usnistgov/oscal-content #338", zh: "usnistgov/oscal-content #338" },
      ],
    },
    {
      id: "EU AI Act",
      coverage: "Every rule",
      coverage_zh: "每條規則",
      desc_en: `Each of the ${ruleCount} rules cites at least one of Articles 9, 10, 12, 13, 14 and 15, pointing to the duty its runtime detection may relate to. Those articles cover high-risk AI systems only.`,
      desc_zh: `${ruleCount} 條規則每條至少標了第 9、10、12、13、14、15 條裡的一條，意思是這條規則抓到的東西可能跟那一條的義務有關。這幾條只管高風險 AI 系統。`,
    },
    {
      id: "ISO 42001",
      coverage: "Every rule",
      coverage_zh: "每條規則",
      desc_en: `All ${ruleCount} rules map to AI management system clauses (6.2, 8.1–8.4, 9.1).`,
      desc_zh: `全部 ${ruleCount} 條規則都對到 AI 管理系統的條款（6.2、8.1–8.4、9.1）。`,
    },
    {
      id: "SAF-MCP",
      coverage: "55/78 techniques",
      coverage_zh: "55/78 項技術",
      desc_en: "Counted per technique: 55 of 78 active SAF Framework Model v2 techniques have at least one reviewed ATR rule, as a partial or adjacent match. These are candidate mappings. SAF has not validated them, and SAF validates outside mappings in its own registry.",
      desc_zh: "這一項按技術算。SAF Framework Model v2 的 78 項有效技術中，55 項至少有一條審查過的 ATR 規則對到，有的只對到一部分（partial），有的只沾到邊（adjacent）。這些是候選對應，SAF 還沒驗證，要不要收由 SAF 在自己的 registry 決定。",
    },
  ];
}

export default async function CompliancePage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const stats = loadSiteStats();
  const frameworks = buildFrameworks(stats.ruleCount, stats.ruleFileCount);

  return (
    <Phrased>
    <div className="pt-20 pb-20 px-6 md:px-14">
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "法規與框架對照" : "Compliance coverage"}
        </div>
      </Reveal>
      <Reveal delay={0.05}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] font-medium text-ink mb-5">
          {zh ? "每條規則都標了 6 個框架的對應條目。" : "Every rule is tagged against 6 frameworks."}
        </h1>
      </Reveal>
      <Reveal delay={0.1}>
        <p className="text-[17px] text-ink max-w-[720px] leading-[1.7] mb-6">
          {zh
            ? `法規要你管好 AI agent 的風險，卻沒說怎麼在真實的檔案上證明你做了。ATR 的 ${stats.ruleCount} 條規則，每一條都標了 OWASP LLM、OWASP Agentic、MITRE ATLAS、NIST AI RMF、EU AI Act、ISO 42001 六個框架的條目。規則直接跑在 SKILL.md、MCP 工具說明和 agent 設定檔上，命中的時候，這些標記告訴你這次偵測可能跟哪幾項要求有關。SAF-MCP 另外按技術對應，目前是候選（${stats.safeMcp}，SAF 還沒驗證）。全部 metadata 都是 MIT 授權，可以下載，每一筆都能自己核對。`
            : `Regulations ask you to manage AI agent risk. They do not say how to prove it on a real artifact. Each of ATR's ${stats.ruleCount} rules is tagged against six frameworks: OWASP LLM, OWASP Agentic, MITRE ATLAS, NIST AI RMF, EU AI Act and ISO 42001. Each rule's detection runs on a SKILL.md file, an MCP tool description or an agent config, and when it fires the tags tell you which requirements that detection may relate to. SAF-MCP is mapped per technique, as candidate mappings (${stats.safeMcp}, not validated by SAF). All of the metadata is MIT-licensed. You can download it and check every entry yourself.`}
        </p>
      </Reveal>
      <div className="mb-8 max-w-[720px] border-y border-fog py-4 space-y-3 text-[13px] leading-[1.7] text-graphite">
      <p>
        {zh
          ? "這些對應是 ATR 自己標的，請當成參考，不要拿去當稽核證據。有更正的都列在勘誤。"
          : "The mappings are ATR's own tags. Treat them as a reference and do not use them as audit evidence. Corrections are listed in the errata."}{" "}
        <a href={`/${locale}/errata`} className="text-blue hover:underline">{zh ? "看勘誤" : "See the errata"}</a>
      </p>
      {/* EU AI Act applicability. Article 26 = deployer obligations per
          data/compliance-frameworks/eu_ai_act.json; the Article 40 sentence
          follows the note in data/compliance-frameworks/cen_jtc21.json. */}
      <p>
        {zh
          ? "EU AI Act 的第 9 到 15 條，只適用於高風險 AI 系統。是不是高風險，要看第 6 條和附件 III。這些義務主要落在提供者（provider）身上，部署者（deployer）另外有第 26 條要守。規則對到這些條文，是說它的偵測可能跟那項義務有關，營運方可以拿來當風險管理的線索。是否符合法規，還是由營運方自己評估。部分規則也引用 CEN-CENELEC JTC 21 的標準。這裡引用這些標準，不等於拿到第 40 條說的符合性推定。"
          : "Articles 9 to 15 of the EU AI Act apply to high-risk AI systems, as classified under Article 6 and Annex III. The obligations sit mainly with the provider. A deployer has its own duties under Article 26. An ATR mapping to one of these articles means the rule's detection may relate to that duty, and an operator can use it as a lead in its own risk management. Compliance is decided by the operator's own assessment. Some rules also cite CEN-CENELEC JTC 21 standards. Citing a standard here does not create a presumption of conformity under Article 40."}
      </p>
      </div>

      {/* Procurement: no packaged download exists (no release carries an asset), so link the policy and allowlists */}
      <Reveal delay={0.15}>
        <div className="border-y border-ink py-5 md:py-6 mb-10 flex flex-col md:flex-row md:items-center md:gap-8">
          <div className="flex-1 mb-4 md:mb-0">
            <div className="text-[13px] text-stone mb-2">
              {zh ? "給採購團隊" : "For procurement teams"}
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {zh
                ? "每條規則的對應寫在它自己的 YAML 裡，各框架可以引用哪些編號，放在 repo 的 data/compliance-frameworks/。一筆對應代表什麼，對照政策有寫。審的人不必先相信 ATR，每一條都能自己驗。"
                : "Each rule's mappings live in its own YAML file, and the identifiers each framework allows live in data/compliance-frameworks/ in the repo. The coverage policy says what a mapping means and what it does not. Because the rules and their mappings are public, a reviewer doesn't have to trust ATR. They can check every mapping themselves."}
            </p>
          </div>
          <div className="flex flex-col gap-3 flex-shrink-0">
            <a
              href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/COMPLIANCE-COVERAGE-POLICY.md"
              target="_blank"
              rel="noopener noreferrer"
              className="text-[14px] text-ink underline underline-offset-[6px] decoration-ink/30 hover:decoration-ink"
            >
              {zh ? "讀對照政策" : "Read the coverage policy"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
            <a
              href="https://github.com/Agent-Threat-Rule/agent-threat-rules/tree/main/data/compliance-frameworks"
              target="_blank"
              rel="noopener noreferrer"
              className="text-[13px] text-stone hover:text-ink"
            >
              {zh ? "在 GitHub 看各框架的編號清單" : "Framework identifier lists on GitHub"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
          </div>
        </div>
      </Reveal>

      {/* Crosswalk disclaimer */}
      <Reveal delay={0.18}>
        <p className="text-xs text-stone leading-[1.7] max-w-[720px] mb-4">
          {zh
            ? "下面列到的機構都沒有替這些對應背書。"
            : "None of these mappings is endorsed by the bodies named here."}
        </p>
      </Reveal>

      {/* Framework matrix */}
      <Reveal delay={0.2}>
        <div className="border-t border-ink mb-12">
          {frameworks.map((fw) => (
            <div key={fw.id} id={fw.anchor} className="py-6 md:py-8 border-b border-fog scroll-mt-28">
              <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-start">
                <div className="md:col-span-3">
                  <div className="font-display text-base font-bold text-ink mb-1">{fw.id}</div>
                  <div className="font-data text-[14px] text-ink">{zh ? fw.coverage_zh : fw.coverage}</div>
                </div>
                <div className="md:col-span-9">
                  <p className="text-sm text-graphite leading-[1.7] max-w-[620px]">
                    {zh ? fw.desc_zh : fw.desc_en}
                  </p>
                  {fw.links && (
                    <div className="mt-3 flex flex-wrap gap-x-6 gap-y-1">
                      {fw.links.map((l) => (
                        <a key={l.href} href={l.href} target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">
                          {zh ? l.zh : l.en}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                        </a>
                      ))}
                    </div>
                  )}
                  {fw.anchor === NIST_ANCHOR && <NistSubcategories zh={zh} />}
                </div>
              </div>
            </div>
          ))}
        </div>
      </Reveal>

      {/* Per-rule verifiability note */}
      <Reveal>
        <div className="border-t border-ink pt-5 mb-8">
          <div className="text-[13px] text-stone mb-2">
            {zh ? "每一條都能驗" : "Check it rule by rule"}
          </div>
          <p className="text-sm text-graphite leading-[1.7] mb-3">
            {zh
              ? "一筆對應標得對不對，打開規則檔就看得出來。每一筆都附一段 context，寫為什麼這樣標。同一個檔案裡就有這條規則的偵測條件和測試案例，兩邊擺在一起比就知道。"
              : "You can judge a mapping by opening the rule file. ATR's compliance mappings live in each rule's YAML. Each entry has a context field saying why the rule was tagged that way, and the same file holds the rule's detection conditions and test cases. Anyone can put that explanation next to what the rule actually detects and compare them."}
          </p>
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/tree/main/rules"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs text-blue hover:underline"
          >
            {zh ? "在 GitHub 看規則的原始 YAML" : "Browse raw rule YAML on GitHub"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
          <p className="text-sm text-graphite leading-[1.7] mt-4 mb-3">
            {zh
              ? "覺得哪一條標錯了，開 issue 講，或直接送 PR 來改。"
              : "If you think a mapping is wrong, open an issue or send a PR to fix it."}
          </p>
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs text-blue hover:underline"
          >
            {zh ? "覺得哪一筆標錯？開 issue 講" : "Open an issue about a mapping"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
        </div>
      </Reveal>

      {/* Links */}
      <Reveal>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <Link href={`/${locale}/coverage`} className="font-data text-xs text-blue hover:underline">
            {zh ? "框架覆蓋" : "Framework coverage"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
          <Link href={`/${locale}/quality-standard`} className="font-data text-xs text-blue hover:underline">
            {zh ? "品質標準" : "Quality standard"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
        </div>
      </Reveal>
    </div>
    </Phrased>
  );
}
