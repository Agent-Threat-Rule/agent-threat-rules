import { Reveal } from "@/components/Reveal";
import { loadSiteStats } from "@/lib/stats";
import { loadAdopters } from "@/lib/adopters";
import { locales, type Locale } from "@/lib/i18n";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Link from "next/link";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { LabLink } from "@/components/RhoLab";
import { LAB_HERO, LAB_MENTION } from "@/lib/rho-lab";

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
    path: "/about",
    title: "About",
    description:
      "ATR is a set of open detection rules for AI agent threats, on its way to an open standard. Where it came from, how it is run, and who maintains it.",
  });
}

type Bilingual = { en: string; zh: string };

interface Milestone {
  date: string;
  title: Bilingual;
  detail: Bilingual;
}

const MILESTONES: Milestone[] = [
  {
    date: "2026-03-09",
    title: {
      en: "ATR founded · v0.1.0 released",
      zh: "ATR 啟動 · v0.1.0 發布",
    },
    detail: {
      en: "29 rules in 9 threat categories, a TypeScript engine, and 325 tests, all passing.",
      zh: "29 條規則，9 個威脅類別，一個 TypeScript 偵測引擎，325 個測試全部通過。",
    },
  },
  {
    date: "2026-04-03",
    title: {
      en: "Cisco AI Defense merges 34 rules (PR #79)",
      zh: "Cisco AI Defense 合併 34 條規則（PR #79）",
    },
    detail: {
      en: "1,272 lines added, merged the day after it was submitted.",
      zh: "新增 1,272 行，送出隔天就合併。",
    },
  },
  {
    date: "2026-04-06",
    title: {
      en: "v1.0.0 released",
      zh: "v1.0.0 發布",
    },
    detail: {
      en: "OWASP Agentic coverage reached 10/10.",
      zh: "OWASP Agentic 覆蓋到 10/10。",
    },
  },
  {
    date: "2026-04-14",
    title: {
      en: "Research on a mass malware campaign published",
      zh: "發表研究，記錄一波大規模散布的惡意 skill",
    },
    detail: {
      en: "101,280 agent skills and MCP definitions scanned across five registries, and 1,434 flagged (engine v2.0.0, data as of 2026-04-13). The report documents accounts that published malicious skills in bulk, two of them with entry-level scan records, and notified NousResearch in issue #9809.",
      zh: "在五個 registry 掃描了 101,280 個 agent skill 與 MCP 定義，1,434 個被標記（engine v2.0.0，資料截至 2026-04-13）。報告記了大量散布惡意 skill 的帳號，其中兩個有逐筆的掃描紀錄，也開了 issue #9809 通報 NousResearch。",
    },
  },
  {
    date: "2026-04-15",
    title: {
      en: "v2.0.0 released",
      zh: "v2.0.0 發布",
    },
    detail: {
      en: "113 detection rules in 8 categories, with full coverage mappings to MITRE ATLAS, OWASP Agentic, OWASP LLM and OWASP AST.",
      zh: "113 條偵測規則，分成 8 個類別。對 MITRE ATLAS、OWASP Agentic、OWASP LLM、OWASP AST 都有完整對應。",
    },
  },
  {
    date: "2026-04-21",
    title: {
      en: "v2.0.11 · NVIDIA garak coverage",
      zh: "v2.0.11 · 涵蓋 NVIDIA garak",
    },
    detail: {
      en: "193 new rules, many written from the NVIDIA garak probe corpus, for 311 in total. Current garak figures are on the research page.",
      zh: "新增 193 條規則，不少是照著 NVIDIA garak 的 probe 語料寫的，總數來到 311 條。garak 目前的數字在研究頁。",
    },
  },
  {
    date: "2026-04-22",
    title: {
      en: "ATR rule pack merged into cisco-ai-defense/skill-scanner (PR #99)",
      zh: "ATR 規則集合併進 cisco-ai-defense/skill-scanner（PR #99）",
    },
    detail: {
      en: "A follow-up to the 34-rule PoC. It lands the ATR rule pack in skill-scanner, the Cisco AI Defense team's open-source repository, which consumes it two ways: through the rule-packs CLI and through skill-scanner itself.",
      zh: "34 條 PoC 之後接著送的 PR，把 ATR 規則集放進 Cisco AI Defense 團隊的開源 repo skill-scanner。在那裡有兩條路會用到這組規則，一條是 rule-packs CLI，一條是 skill-scanner 本身。",
    },
  },
  {
    date: "2026-05-10",
    title: {
      en: "MISP / CIRCL taxonomy and galaxy merged",
      zh: "MISP / CIRCL 合併 taxonomy 與 galaxy",
    },
    detail: {
      en: "Alexandre Dulaunoy (CIRCL) merged the ATR rule-ID taxonomy (misp-taxonomies #323) and a threat-intel galaxy (misp-galaxy #1207) into MISP's taxonomy and galaxy repositories. The ATR maintainer opened both pull requests.",
      zh: "CIRCL 的 Alexandre Dulaunoy 把 ATR 的規則編號 taxonomy（misp-taxonomies #323）和威脅情資 galaxy（misp-galaxy #1207）合進 MISP 的 taxonomy 與 galaxy 兩個 repo。兩個 PR 都是 ATR 維護者開的。",
    },
  },
  {
    date: "2026-05-11",
    title: {
      en: "OWASP Agent Security Regression Harness (#74) and Gen Digital Sage (#33) merged on the same day",
      zh: "OWASP Agent Security Regression Harness（#74）與 Gen Digital Sage（#33）同一天合併",
    },
    detail: {
      en: "The OWASP Agent Security Regression Harness project merged four regression scenarios derived from ATR rules (PR #74, merged by Mert Satilmaz). The same day, Gen Digital, the parent of Norton, Avast and LifeLock, merged 27 ATR patterns into the Sage agentic-AI risk-scoring layer (PR #33, opened by the ATR maintainer).",
      zh: "OWASP 的 Agent Security Regression Harness 專案合併了四個從 ATR 規則改寫的回歸情境（PR #74，由 Mert Satilmaz 合併）。同一天，Norton、Avast、LifeLock 的母集團 Gen Digital，把 27 個 ATR pattern 合進 Sage 的 agentic AI 風險評分層（PR #33，由 ATR 維護者開出）。",
    },
  },
  {
    date: "2026-05-18",
    title: {
      en: "Microsoft AGT merges an example that imports ATR (PR #2308)",
      zh: "Microsoft AGT 合併匯入 ATR 的範例（PR #2308）",
    },
    detail: {
      en: "The example in the Agent Governance Toolkit repository compiles ATR YAML into AGT policies. A second one, an ACS annotator adapter, was merged on 2026-06-15 (PR #3025). The ATR maintainer opened both.",
      zh: "這個範例放在 Agent Governance Toolkit 的 repo，把 ATR 的 YAML 編譯成 AGT 的政策。第二個範例是 ACS annotator adapter，2026-06-15 合併（PR #3025）。兩個 PR 都是 ATR 維護者開的。",
    },
  },
  {
    date: "2026-05-22",
    title: {
      en: "ATR website rewritten in standards form",
      zh: "ATR 官網改寫成標準文件的體裁",
    },
    detail: {
      en: "The site was rewritten to read like peer standards such as Sigma, YARA, ATT&CK and NIST AI RMF. An intake pipeline for integrations shipped with it: a structured issue form, an auto-triage workflow, and ADOPTERS.md as the machine-readable source of truth.",
      zh: "首頁、頁尾和整站的架構全部重寫，照 Sigma、YARA、ATT&CK、NIST AI RMF 這類標準的寫法來。整合申請的流程也一起上線，有結構化的 issue 表單、自動分流的 workflow，還有一份機器讀得懂的 ADOPTERS.md。",
    },
  },
  {
    date: "2026-06",
    title: {
      en: "v3.5.0 · detection lanes ship",
      zh: "v3.5.0 · 偵測車道上線",
    },
    detail: {
      en: "v3.5.0 (652 rules at release) introduced detection lanes: enforce, alert and hunt. The more mature a rule is, the stricter the lane it can enter.",
      zh: "v3.5.0（發布時 652 條規則）加入 enforce、alert、hunt 三條偵測車道。規則愈成熟，能進的車道愈嚴。",
    },
  },
  {
    date: "2026-07",
    title: {
      en: "Adoption re-verified · site rebuilt from the repo",
      zh: "採用紀錄全部重驗 · 網站改由 repo 產生",
    },
    detail: {
      en: "Every adopter PR was re-checked against GitHub, and newly shipped integrations were recorded, among them FINOS, SigmaHQ, rulezet/CIRCL, AMD GAIA and AG2. The rule count, spec version and adopter wall on this site are all rebuilt from the repository at deploy time.",
      zh: "每個採用者 PR 的狀態都回 GitHub 重新對過一次，新上線的整合也一起記進來，有 FINOS、SigmaHQ、rulezet/CIRCL、AMD GAIA、AG2。這個網站上的規則數、規格版本和採用者牆，現在每次部署都從 repo 重新產生。",
    },
  },
  {
    date: "2026-08-22",
    title: {
      en: "v4.0.0 released · blocking becomes opt-in",
      zh: "v4.0.0 發布 · 攔截改為自行開啟",
    },
    detail: {
      en: "By default ATR now reports what it detects and leaves the permission decision to the host. Blocking has to be switched on.",
      zh: "預設只回報偵測到什麼，要不要放行，交給執行 agent 的程式自己的權限流程。要攔截，得自己開。",
    },
  },
  {
    date: "2026-11",
    title: {
      en: "ATR Eval source public · site redesigned as a public record",
      zh: "ATR Eval 原始碼公開 · 官網改版成公開紀錄",
    },
    detail: {
      en: "atr-eval, the program that runs the agent hijacking tests, is a public repository. The site was redesigned as a public record of the rules, with a member directory that lists people only after they confirm their entry.",
      zh: "執行 agent 劫持測試的程式 atr-eval 是公開的 repo。官網改版成規則的公開紀錄，並加上成員名錄，本人確認過才會列名。",
    },
  },
  {
    date: "2026-12-19",
    title: {
      en: "Rho Security Lab's website goes live",
      zh: "Rho Security Lab 網站上線",
    },
    detail: {
      en: "The lab that researches and maintains ATR has its own website, rhosecuritylab.org. Its research directions, the method drafts open for review and its work on sovereign security are there.",
      zh: "研究並維護 ATR 的實驗室有了自己的網站 rhosecuritylab.org。研究方向、徵求審閱的方法草案與主權資安方向都在那裡。",
    },
  },
];

export default async function AboutPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = (locales.includes(rawLocale as Locale) ? rawLocale : "en") as Locale;
  const zh = locale === "zh";
  const ruleCount = loadSiteStats().ruleCount;
  const adopters = loadAdopters();
  const allAdopters = [...adopters.tierS, ...adopters.tier1, ...adopters.tier2, ...adopters.tier3, ...adopters.tier4];
  const shippedCount = allAdopters.filter((a) => a.status === "shipped").length;
  const inReviewCount = allAdopters.filter((a) => a.status === "in-review").length;

  return (
    <Phrased>
    <div className="pt-20 pb-20 px-6 md:px-14 max-w-[972px]">
      {/* Header */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "關於 ATR" : "About ATR"}
        </div>
      </Reveal>
      <Reveal delay={0.05}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] font-medium text-ink">
          {zh ? "開放的規則，邁向開放標準。" : "Open rules, toward an open standard."}
          <br />
          {zh ? "從一位維護者開始。" : "Started by one maintainer."}
        </h1>
      </Reveal>
      <Reveal delay={0.1}>
        <p className="text-sm md:text-base text-graphite max-w-[640px] mt-5 md:mt-6 leading-[1.8]">
          {zh
            ? "ATR 是一套開放的偵測規則，用來偵測衝著 AI agent 來的攻擊，目標是成為開放標準。這一頁講它做什麼、一路怎麼走到現在，還有現在誰在維護。"
            : "ATR is a set of open detection rules for AI agent security threats, on its way to an open standard. This page covers what it does, how it got here and who maintains it."}
        </p>
      </Reveal>

      {/* Mission */}
      <Section label={zh ? "它做什麼" : "What it does"} delay={0.15}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh
            ? "ATR 寫的是拿來就能跑的偵測規則。MITRE ATLAS、OWASP Agentic、NIST AI RMF 這些框架把威脅分門別類，也定義風險該怎麼管。ATR 的規則直接跑在 agent 真正會用到的檔案上，像 SKILL.md、MCP 工具描述、agent 設定檔。Sigma 規則對 ATT&CK 是什麼角色，ATR 對 MITRE ATLAS 就是什麼角色。"
            : "ATR is a set of detection rules you can run. Frameworks such as MITRE ATLAS, OWASP Agentic and NIST AI RMF sort threats into categories and define how to manage risk. ATR's rules run on the files an agent actually uses: SKILL.md files, MCP tool descriptions, agent configs. ATR is to MITRE ATLAS what Sigma rules are to ATT&CK."}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh
            ? "規則用 MIT 授權公開，以 YAML 格式放在 GitHub 上。誰都可以整合、修改，或把改動送回上游。不用付費，也不會被綁在哪一家廠商。維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
            : "The rules are YAML files on GitHub under the MIT license. Anyone may integrate them, change them, or send changes back upstream. It is free and does not tie you to a vendor. The maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh
            ? <>六月到現在，規則從 462 條長到 {ruleCount} 條。有的來自掃 CVE 和安全公告，有的是 benchmark 漏掉、回頭補上的攻擊，也有貢獻者自己送來的。誰都可以送，每一條都走公開的 pull request，維護者看過才進 main。</>
            : <>Since June the ruleset has grown from 462 to {ruleCount} rules. They come from sweeps of CVEs and advisories, from attacks the benchmark missed, and from contributors. Anyone can send one. Each rule goes through a public pull request, and it reaches main once a maintainer has reviewed it.</>}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh
            ? "v3.5.0 加了偵測車道（lane），每條規則都標上成熟度，用的人自己決定信到什麼程度。enforce 車道只讓最成熟的規則觸發。預設的 hunt 車道跑全部生效的規則，結果只當建議。"
            : "The v3.5.0 release introduced detection lanes: every rule declares a maturity, and whoever runs the rules decides how far to trust them. The enforce lane fires only the most mature rules. The default hunt lane runs every effective rule, as advisory."}
        </p>
      </Section>

      {/* History Timeline */}
      <Section label={zh ? "歷程" : "History"} delay={0.2}>
        <ol className="space-y-0">
          {MILESTONES.map((m, i) => (
            <li key={i} className="relative border-t border-fog pt-4 md:border-t-0 md:pt-0 md:flex md:gap-6 md:pl-1">
              {/* Phones: the date sits above the entry so the text gets the full width. */}
              <div className="font-data text-xs text-stone md:w-[92px] md:shrink-0 md:pt-1.5 whitespace-nowrap">
                {m.date}
              </div>
              <div className="hidden md:flex flex-col items-center shrink-0 pt-2.5" aria-hidden="true">
                <div className="w-2 h-2 bg-ink" />
                {i < MILESTONES.length - 1 && (
                  <div className="w-px flex-1 bg-fog mt-1 min-h-[48px]" />
                )}
              </div>
              <div className="mt-1.5 md:mt-0 pb-5 md:pb-7 flex-1 min-w-0">
                <div className="font-display text-sm md:text-base font-semibold text-ink leading-[1.4]">
                  {zh ? m.title.zh : m.title.en}
                </div>
                <p className="text-sm text-graphite mt-1.5 leading-[1.7]">
                  {zh ? m.detail.zh : m.detail.en}
                </p>
              </div>
            </li>
          ))}
        </ol>
      </Section>

      {/* The lab */}
      <Section label={zh ? "研究與維護" : "Research and maintenance"} delay={0.22}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh ? LAB_HERO.lead.zh : LAB_HERO.lead.en}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? LAB_MENTION.governed.zh : LAB_MENTION.governed.en}{zh ? "" : " "}
          {zh ? LAB_MENTION.sovereign.zh : LAB_MENTION.sovereign.en}
        </p>
        <div className="mt-5 flex flex-wrap gap-x-5 gap-y-2">
          <LabLink locale={locale} className="font-data text-xs md:text-sm text-blue hover:underline">
            {zh ? LAB_MENTION.site.zh : LAB_MENTION.site.en}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </LabLink>
          <LabLink locale={locale} page="/sovereign" className="font-data text-xs md:text-sm text-blue hover:underline">
            {zh ? LAB_MENTION.sovereignLink.zh : LAB_MENTION.sovereignLink.en}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </LabLink>
        </div>
      </Section>

      {/* Governance */}
      <Section label={zh ? "治理" : "Governance"} delay={0.25}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh
            ? "規則要改，一律開公開的 GitHub pull request，審查也在上面。要收進來，描述得寫清楚，要附 true positive 和 true negative 的 test case，要符合 schema，也不能跟現有的規則衝突。"
            : "Every rule change is proposed and reviewed in a public GitHub pull request. The acceptance criteria include a clear description, test cases covering true positives and true negatives, schema compliance, and no conflict with existing rules."}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh
            ? "規則編號照 CVE/CWE 的編法（ATR-YYYY-NNNNN），發布之後就不再改。規則內容可以修訂（rule_version++），編號還是同一個，所以文件、論文、CI 腳本都可以放心引用。"
            : "Rule IDs follow the CVE/CWE style (ATR-YYYY-NNNNN) and never change after publication. A rule can be revised (rule_version++) while its ID stays the same, so external docs, papers and CI scripts can cite it safely."}
        </p>
        <div className="mt-5">
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/GOVERNANCE.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs md:text-sm text-blue hover:underline"
          >
            {zh ? "完整治理文件（GOVERNANCE.md）" : "Read the full governance document (GOVERNANCE.md)"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
        </div>
      </Section>

      {/* Maintainers */}
      <Section label={zh ? "維護者" : "Maintainers"} delay={0.3}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh
            ? "ATR 是林冠辛一個人起的頭，就像 1991 年 Linus Torvalds 起頭寫 Linux、Florian Roth 起頭做 Sigma。現在維護的人有三位，最後拍板的還是他。專案走不走得遠，要看外面的人能不能真的把東西貢獻進來。"
            : "Kuan-Hsin Lin started ATR on his own, the way Linus Torvalds started Linux in 1991 and Florian Roth started Sigma. Three people maintain it now, and he still makes the final call. What decides how far it goes is whether people outside the project can make real contributions."}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh
            ? <>外面的採用都記在 repo 根目錄的 ADOPTERS.md。目前 {shippedCount} 筆已經上線，{inReviewCount} 筆在審查中，每一筆都附了誰都查得到的證據連結。完整清單在<Link href={`/${locale}/ecosystem`} className="text-blue hover:underline">生態系頁</Link>。另外有一個提案還開著，是送到 NIST OSCAL 內容庫的 usnistgov/oscal-content#338，提供 AI RMF profile 範例，正在等 NIST 審查。</>
            : <>External adoption is recorded in ADOPTERS.md at the repository root: {shippedCount} entries have shipped and {inReviewCount} are in review, each with a public evidence link anyone can check. The full list and its evidence are on the <Link href={`/${locale}/ecosystem`} className="text-blue hover:underline">ecosystem page</Link>. One proposal is still open: usnistgov/oscal-content#338 offers AI RMF profile examples to NIST&apos;s OSCAL content repository and is awaiting NIST review; it is not a NIST endorsement.</>}
        </p>
        <div className="mt-5 flex flex-wrap gap-x-5 gap-y-2">
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/CONTRIBUTORS.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs md:text-sm text-blue hover:underline"
          >
            {zh ? "貢獻者名單" : "Contributors list"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
          <Link
            href={`/${locale}/contribute`}
            className="font-data text-xs md:text-sm text-blue hover:underline"
          >
            {zh ? "如何貢獻" : "How to contribute"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
        </div>
      </Section>

      {/* Independence notice */}
      <Section label={zh ? "獨立聲明" : "Independence"} delay={0.35}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh
            ? "ATR 不屬於任何商業公司，規則獨立發布，不附屬於任何產品。誰的產品都可以拿它當基礎，維護者自己那家公司的產品也是這樣用的。規則是公共財。誰都可以採用、擴充或 fork，競爭廠商也一樣。"
            : "No commercial entity owns ATR, and the rules are published on their own, not as part of any product. Products may build on them, including those sold by the maintainer's company disclosed above. The rules are a public good. Anyone may adopt, extend or fork them, competing vendors included."}
        </p>
      </Section>
    </div>
    </Phrased>
  );
}

function Section({
  label,
  children,
  delay = 0,
}: {
  label: string;
  children: React.ReactNode;
  delay?: number;
}) {
  return (
    <Reveal delay={delay}>
      <section className="mt-12 md:mt-16">
        <div className="text-[13px] text-stone mb-4 md:mb-5">
          {label}
        </div>
        {children}
      </section>
    </Reveal>
  );
}
