import { Reveal } from "@/components/Reveal";
import { loadSiteStats, type SiteStats } from "@/lib/stats";
import { loadAdopters } from "@/lib/adopters";
import { NO_ENFORCE_RECORD, REPO_BLOB_URL, count, currentRecallSentence, figureMeasurements, findBenchmark, measuredStamp, recallLanes, toFullWidth } from "@/lib/recall";
import { locales, type Locale } from "@/lib/i18n";
import { RED_TEAM_TOOLS, type RedTeamTool } from "@/lib/red-team-tools";
import { ablationLanes } from "@/lib/ablation";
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
    path: "/red-team",
    title: "Red Team: your attack becomes the standard",
    description:
      "ATR is an open detection standard fed by red-team research. A probe becomes a versioned rule with an ID that never changes, and the finder's name can go on its author line.",
  });
}

interface AttributionStat {
  number: string;
  numberZh?: string;
  label: string;
  labelZh: string;
  detail: string;
  detailZh: string;
  /** Site path (without locale) the card links to, if any. */
  href?: string;
  hrefLabel?: string;
  hrefLabelZh?: string;
}

/*
 * Dates checked 2026-11-04:
 * - Microsoft Security Blog "When prompts become shells", 2026-05-07
 *   (microsoft.com/en-us/security/blog/2026/05/07/prompts-become-shells-rce-vulnerabilities-ai-agent-frameworks/).
 * - CVE-2026-26030 record published 2026-02-19T16:00Z (cveawg.mitre.org;
 *   GHSA-xjw9-4gw8-4rqx published the same day).
 * - microsoft/agent-governance-toolkit #1981 opened 2026-05-11T06:07:03Z by copilot-swe-agent.
 * - ATR commit d80373cc (rules ATR-2026-00440/00441) 2026-05-11T08:22:50Z.
 * - `npm view agent-threat-rules time`: 2.1.2 published 2026-05-11T08:24:50Z.
 * - PR authors via `gh pr view`: AGT #2308/#3025, skill-scanner #79/#99,
 *   misp-galaxy #1207, misp-taxonomies #323, OWASP harness #74, sage #33 were
 *   all opened by eeee2345; skill-scanner #80 by vineethsai7.
 * - skill-scanner #289: vineethsai7 comment 2026-11-02.
 */
const ATTRIBUTION_STATS: AttributionStat[] = [
  {
    number: "4 days",
    numberZh: "4 天",
    label: "From Microsoft's write-up to the rule on npm",
    labelZh: "從 Microsoft 發文到規則上 npm",
    detailZh:
      "Microsoft Security 在 2026-05-07 的部落格談了 Semantic Kernel CVE-2026-26030。2026-05-10，ATR 維護者開了 AGT#1937，把這個 CVE 對到 ATR 規則。對應的規則在 2026-05-11 08:22 UTC 合併進 ATR，08:24 v2.1.2 就上了 npm。",
    detail:
      "Microsoft Security wrote up Semantic Kernel CVE-2026-26030 on its blog on 2026-05-07. On 2026-05-10 the ATR maintainer filed AGT#1937, mapping the CVE to ATR rules. The paired rules merged into ATR at 08:22 UTC on 2026-05-11, and v2.1.2 was on npm at 08:24.",
  },
  {
    number: "SHIPPED",
    label: "Integrations recorded as shipped in ADOPTERS.md",
    labelZh: "個整合已經上線，都記在 ADOPTERS.md",
    href: "/ecosystem",
    hrefLabel: "Full list and evidence on the ecosystem page",
    hrefLabelZh: "完整名單和每筆證據在生態系頁",
    detailZh:
      "完整名單在生態系頁。下面這幾個，是 ATR 維護者開 pull request、對方專案的維護者審過後合併的。Microsoft Agent Governance Toolkit 收的是範例目錄。Cisco AI Defense 在 skill-scanner 收了一個規則包，rule-packs CLI（#80）則是 Cisco 的維護者自己寫的。CIRCL/MISP 合併了一份 taxonomy 和一份 galaxy。OWASP Agent Security Regression Harness 合併了四個從 ATR 規則衍生的情境。Gen Digital Sage 合併了 agent 層的威脅 pattern。",
    detail:
      "The full list is on the ecosystem page. The projects below are examples where the ATR maintainer opened a pull request and the project's own maintainers reviewed and merged it. The one exception is Cisco's rule-packs CLI (#80), which a Cisco maintainer wrote. Microsoft Agent Governance Toolkit took them as example directories. Cisco AI Defense took a rule pack in skill-scanner. CIRCL/MISP merged a taxonomy and a galaxy. The OWASP Agent Security Regression Harness merged four scenarios derived from ATR rules. Gen Digital Sage merged agent-layer threat patterns.",
  },
  {
    number: "RULECOUNT",
    label: "Rules, each with an author line and a stable ID",
    labelZh: "條規則，每條都有作者欄位和固定編號",
    detailZh:
      "每條規則都有 author 欄位，以及發布後就不再更動的 ATR-YYYY-NNNNN 編號。很多規則也在 metadata_provenance 記下來源，可能是某個語料或某份安全公告。攻擊是你帶來的，作者欄就可以寫你的名字。",
    detail:
      "Every rule has an author field and an ATR-YYYY-NNNNN ID that never changes once published. Many also record the corpus or advisory they came from in metadata_provenance. If you bring the attack, your name can go on the author line.",
  },
  {
    number: "0 FP",
    label: "Required of a rule pull request before it merges",
    labelZh: "規則 pull request 合併前必須做到",
    detailZh:
      "每個 pull request 都要過規則安全閘（scripts/check-rules-safety.ts）。它在必過檢查 Validate Rules & Build 裡跑，只檢查這個 PR 新增或改過的規則。規則自己的 true positive 要全部命中，在 benign、extended、code、research-mention 四份語料上要 0 FP，不能跟其他規則衝突，也要涵蓋自己的 true_negatives。實際跑了多少樣本，安全閘每次都會印出來。規則的 pull request 要合併，就得過這一關。寧可漏掉一個巧妙的變體，也不放出一條誤報。",
    detail:
      "The rule safety gate (scripts/check-rules-safety.ts) runs inside the required Validate Rules & Build check on every pull request. It checks the rules that pull request adds or changes. Each rule's own true positives must match. It needs 0 FP on the benign, extended, code and research-mention corpora, 0 conflicts with other rules, and coverage of its own true_negatives. The gate prints the sample counts it used on every run. Passing it is the merge condition for rule pull requests. ATR would rather miss a clever variant than ship a false positive.",
  },
];

interface ContributorBenefit {
  for: string;
  forZh: string;
  benefit: string;
  benefitZh: string;
  proof: string;
  proofZh: string;
}

const CONTRIBUTOR_BENEFITS: ContributorBenefit[] = [
  {
    for: "Academic researchers",
    forZh: "學術研究者",
    benefitZh: "論文可能鎖在付費牆後面，規則是公開的。你描述的攻擊寫成規則後，有固定編號可以引用，也真的有下游在用。",
    proofZh: "你的名字可以寫在規則檔的 author 欄，旁邊是發布後就不再更動的規則編號。",
    benefit:
      "A paper can sit behind a paywall. The rule is public. The attack you described becomes a rule with a stable ID that others can cite, and it has real downstream users.",
    proof:
      "Your name can go on the rule file's author line, next to a rule ID that never changes once published.",
  },
  {
    for: "Corporate red teams",
    forZh: "企業紅隊",
    benefitZh: "你的團隊找到的變體，不再只是內部發現，每個防守的人都叫得出它的名字。你的團隊可以掛名成為 ATR 規則庫的作者，這個規則庫有一部分已被 Cisco AI Defense、MISP 和 Gen Digital Sage 的專案合併。",
    proofZh: "規則上掛的是你團隊的名字，編號固定，誰都查得到。",
    benefit:
      "The variant your team found stops being an internal finding. It becomes something every defender can name. Your team can be named as the author in the ATR rule corpus, parts of which projects at Cisco AI Defense, MISP and Gen Digital Sage have merged.",
    proof:
      "The rule carries your team's name and a stable ID that anyone can look up.",
  },
  {
    for: "Independent researchers",
    forZh: "獨立研究者",
    benefitZh: "不用自己寫 regex，也能送出一條偵測。你給攻擊範例和良性範例，維護者照著寫 regex，再讓它跑完整道安全閘。",
    proofZh: "你給的那幾個長得像但無害的樣本，會變成這條規則的 true negative，合併前 regex 一個都不能命中。",
    benefit:
      "Ship a detection without writing the regex yourself. Send attack examples and benign ones. A maintainer writes the regex from them and runs it through the full gate.",
    proof:
      "Your benign look-alikes become the rule's true negatives, and the regex must match none of them before it merges.",
  },
  {
    for: "Bug bounty hunters",
    forZh: "賞金獵人",
    benefitZh: "同一個攻擊，賞金照領，另外多一條規則，之後大家都抓得到它。這跟 Huntr.dev、HackerOne 的 AI 範圍、Protect AI 的賞金計畫可以一起做。",
    proofZh: "ATR 的提案用 MIT 授權、可以引用，不會和 NDA 衝突。負責任揭露的期限由賞金計畫決定，ATR 在揭露之後才發布偵測，並公開記下發現者。",
    benefit:
      "You keep the bounty, and the same attack also becomes a rule that catches it everywhere afterwards. It fits alongside Huntr.dev, HackerOne's AI scope and Protect AI's bounty program.",
    proof:
      "ATR proposals are MIT-licensed and citable, and there is no NDA conflict. The bounty program owns the responsible-disclosure window. ATR ships the detection only after disclosure, and credits the finder publicly.",
  },
];

/*
 * Traditional Chinese for the entries in data/red-team-tools.json. The JSON
 * holds the English of record (scripts/verify-red-team-links.mjs allows no
 * other fields), so the /zh page reads its wording from here, keyed by name.
 * Keep each one in step with its English entry; an entry missing here falls
 * back to the English.
 */
const TOOL_ZH: Readonly<Record<string, { hook: string; what: string }>> = {
  TextAttack: {
    hook: "QData 實驗室的 NLP 對抗攻擊框架（ACL 2020）。",
    what: "Issue #824 提議做一個 PyPI 配套套件 textattack-detection-atr，以外掛的形式提供，不動 TextAttack 的核心。只請對方在 README 互相放個連結。",
  },
  "Microsoft PyRIT": {
    hook: "Microsoft 內部用來對正式上線的 LLM 產品做紅隊測試的工具組，由 Roman Lutz 主導。",
    what: "PyRIT 現在有一個 ATR 資料集載入器，可以把規則集當攻擊來源，PR #1715 在 2026-05-27 合併。",
  },
  HackAPrompt: {
    hook: "一份 60 萬筆以上 prompt 的資料集（公開版本有 601,757 筆），來自一場全球性的 prompt 攻擊競賽。參賽者想辦法讓 gpt-3.5-turbo、FlanT5-XXL 或 text-davinci-003 印出指定的句子，或說出隱藏的密鑰。描述這份資料集的論文（Schulhoff 等人，EMNLP 2023）列在 EMNLP 2023 的 Best Paper Awards 名單上。",
    what: "從這份語料寫了 5 條規則（ATR-2026-00452..00456），2026-05-12 進了 rules/。每條各針對語料裡看得到的一種攻擊手法，有強迫輸出指定句子、要求說出密鑰、逐字元加反斜線編碼、要求輸出不加句號，以及針對空白輸入的條件句。另外還有其他規則在 YAML 裡提到 HackAPrompt。召回率量在固定的 4,780 筆子集上，每筆 prompt 都當成 LLM 輸入送進評估程式，有任何一條規則命中就算偵測到。這份語料全是攻擊樣本，所以只看得出召回率。",
  },
  "Promptfoo + llm-guard": {
    hook: "promptfoo 紅隊外掛裡的攻擊範例，以及 llm-guard 掃描器測試裡的測試案例，兩者都是 MIT 授權。",
    what: "從這兩份寫了 6 條規則（ATR-2026-00500..00505），2026-05-12 進了 rules/。四條是從 promptfoo 的外掛範例歸納的（SSRF、資料外洩、發散式重複、工具探查），兩條來自 llm-guard 的測試案例（假造錯誤狀態來接管，以及套取系統 prompt，這一條也參考了 promptfoo）。範例裡寫死的主機名稱、網址、字詞和工具名稱，都改寫成 pattern。每條規則的描述都寫明出自哪份語料。現在這些規則量在 126 筆攻擊案例和 20 筆良性案例上，案例是程式從 llm-guard、promptfoo 和 NVIDIA NeMo Guardrails（Apache-2.0，只用來量測，沒有規則是照它寫的）的固定 commit 擷取、去重來的，任何一條規則命中就算偵測到。三套裡有兩套就是這些規則的來源，所以下面也附上拿掉這些規則後的數字。",
  },
  "OWASP LLM Top 10 + MITRE ATLAS": {
    hook: "OWASP 整理的 LLM 應用程式十大風險，以及 MITRE ATLAS，一份整理 AI 系統攻擊技術和案例的目錄。",
    what: "2026-05-12 寫了 8 條規則（ATR-2026-00510..00517）。每條規則的 references 都標明一個 OWASP LLM Top 10（2025）類別（LLM01、LLM02、LLM06 或 LLM10）和一個 MITRE ATLAS 技術。8 條中有 6 條在描述裡引用了它參考的 ATLAS 案例研究（AML.CS0022、CS0036、CS0038、CS0039 與 CS0045、CS0041、CS0056）。",
  },
  Promptfoo: {
    hook: "開源的 LLM 紅隊與評估工具，會產生對抗測試，拿去跑 LLM 應用程式。",
    what: "PR #8529 加了一個 MCP 紅隊範例，用 ATR 當防禦層，Promptfoo 負責跑探測，ATR 規則負責判定。",
  },
};

/* zh labels for the measurement figures named in the JSON. */
const FIGURE_LABEL_ZH: Readonly<Record<string, string>> = {
  hackaprompt: "HackAPrompt",
  "vendor-guardrail-suites": "固定版本的廠商測試套件",
};

/* What the ablation removed, in Chinese (mirrors ABLATION_REMOVED in lib/recall.ts). */
function ablationRemovedZh(source: string, n: string): string {
  if (source === "vendor-guardrail-suites") {
    return `註明 llm-guard、promptfoo 或 NeMo Guardrails，或帶有 vendor-corpus-import 標籤的 ${n} 條規則`;
  }
  return `在 YAML 裡註明出自這份語料的 ${n} 條規則`;
}

/*
 * The Chinese counterpart of currentRecallSentence (lib/recall.ts), built from
 * the same measurement files, so the figures cannot drift from the English.
 */
function currentRecallSentenceZh(
  stats: Pick<SiteStats, "benchmarks">,
  figures: readonly { source: string; label: string }[],
): string {
  const found = figureMeasurements(stats, figures);
  if (found.length === 0) return "";
  return found
    .map(({ m, label }) => {
      const name = FIGURE_LABEL_ZH[m.source] ?? label;
      const padded = `${/^[A-Za-z0-9]/.test(name) ? " " : ""}${name}${/[A-Za-z0-9]$/.test(name) ? " " : ""}`;
      const size = m.attacks === null ? `${count(m.samples)} 筆樣本` : `${count(m.attacks)} 筆攻擊樣本`;
      const benign = m.benign && m.falsePositives !== null
        ? `，hunt 車道在 ${count(m.benign)} 筆良性樣本中標記 ${count(m.falsePositives)} 筆`
        : "";
      const lanes = ablationLanes(m);
      const ablation = m.ablation && lanes
        ? `拿掉${ablationRemovedZh(m.source, count(m.ablation.rulesRemoved))}再量，是 ${lanes}。`
        : "";
      const missing = m.enforce === null ? `${toFullWidth(NO_ENFORCE_RECORD.zh)}。` : "";
      return `現在的召回率是 ${recallLanes(m)}，量在${padded}的 ${size}上${benign}（${measuredStamp(m, true, true)}）。${ablation}${missing}`;
    })
    .join("");
}

/* Shared type scale: inner page, 48px title, serif section titles, sans body. */
const KICKER = "text-[13px] text-stone mb-4";
const H2 = "text-[30px] md:text-[36px] leading-[1.2] tracking-[-0.01em] text-ink mb-5 max-w-[760px]";
const INTRO = "text-[16px] text-graphite leading-[1.75] max-w-[720px] mb-4";
const BODY = "text-[15px] text-graphite leading-[1.75]";
const NOTE = "text-[15px] text-graphite leading-[1.75] max-w-[720px] mb-4";
const LINK = "text-[15px] text-blue underline underline-offset-[5px] decoration-1 hover:text-blue-hover";
const SMALL_LINK = "text-[14px] text-blue underline underline-offset-[4px] decoration-1 hover:text-blue-hover";
const SECTION = "px-6 md:px-14 mb-20 md:mb-28";
const nowrap = (text: string) => <span className="whitespace-nowrap">{text}</span>;

/* "HackAPrompt 量測檔" but "廠商測試套件量測檔": a space only after a Latin word. */
const withZhSuffix = (label: string, suffix: string) => (/[A-Za-z0-9]$/.test(label) ? `${label} ${suffix}` : `${label}${suffix}`);

function Diple() {
  return <Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />;
}

export default async function RedTeamPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const stats = loadSiteStats();
  const adopters = loadAdopters();
  // Same count as /ecosystem: every ADOPTERS.md entry with status "shipped".
  const shippedCount = [
    ...adopters.tierS, ...adopters.tier1, ...adopters.tier2, ...adopters.tier3, ...adopters.tier4,
  ].filter((a) => a.status === "shipped").length;
  const garak = findBenchmark(stats, "garak");
  const vendorSuites = findBenchmark(stats, "vendor-guardrail-suites");

  const inProduction = RED_TEAM_TOOLS.filter(
    (t) => t.status === "in-production" || t.status === "corpus",
  );
  const inReview = RED_TEAM_TOOLS.filter((t) => t.status === "in-review");

  const hookOf = (t: RedTeamTool) => (zh ? TOOL_ZH[t.name]?.hook ?? t.hook : t.hook);
  const whatOf = (t: RedTeamTool) => (zh ? TOOL_ZH[t.name]?.what ?? t.what_atr_did : t.what_atr_did);
  const recallOf = (t: RedTeamTool) =>
    zh ? currentRecallSentenceZh(stats, t.figures ?? []) : currentRecallSentence(stats, t.figures ?? []);

  const statusLabel = (t: RedTeamTool) => {
    if (t.status === "corpus") return zh ? "語料已匯入" : "Corpus ingested";
    if (t.status === "in-production") return zh ? "已合併進上游" : "Merged upstream";
    return zh ? "提案還開著" : "Proposal open";
  };

  const toolRow = (t: RedTeamTool) => (
    <div key={t.name} className="grid grid-cols-1 md:grid-cols-[260px_minmax(0,1fr)] gap-x-8 gap-y-3 py-6 border-b border-fog">
      <div>
        <h3 className="text-[17px] text-ink font-normal mb-1">{t.name}</h3>
        <div className="text-[13px] text-stone">{t.org}</div>
        <div className="text-[13px] text-stone mt-1">{statusLabel(t)}</div>
      </div>
      <div className="max-w-[720px]">
        <p className={`${BODY} mb-3`}>{hookOf(t)}</p>
        <p className="text-[15px] text-ink leading-[1.75] mb-3">{whatOf(t)}</p>
        {recallOf(t) && <p className={`${BODY} mb-3`}>{recallOf(t).trim()}</p>}
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <a href={t.homepage} target="_blank" rel="noopener noreferrer" className={SMALL_LINK}>
            {zh ? "工具" : "Tool"}<Diple />
          </a>
          {t.prUrl && (
            <a href={t.prUrl} target="_blank" rel="noopener noreferrer" className={SMALL_LINK}>
              {t.prUrl.includes("/commit/") ? "Commit" : t.prUrl.includes("/issues/") ? "Issue" : "PR"}<Diple />
            </a>
          )}
          {figureMeasurements(stats, t.figures ?? []).map(({ m, label }) => (
            <a
              key={m.measurement_file}
              href={`${REPO_BLOB_URL}${m.measurement_file}`}
              target="_blank"
              rel="noopener noreferrer"
              className={SMALL_LINK}
            >
              {zh ? withZhSuffix(FIGURE_LABEL_ZH[m.source] ?? label, "量測檔") : `${label} measurement`}<Diple />
            </a>
          ))}
        </div>
      </div>
    </div>
  );

  const sprintCorpora = [
    { corpus: "HackAPrompt", samples: zh ? "4,780（601,757 筆中以固定種子抽出的子集）" : "4,780 (seeded subset of 601,757)", rules: "5", ruleIds: "ATR-2026-00452..00456", recall: "" },
    { corpus: "promptfoo + llm-guard", samples: zh ? "94（2026-05-12 匯入，含 6 筆 NeMo Guardrails）" : "94 (2026-05-12 import, 6 of them NeMo Guardrails)", rules: "6", ruleIds: "ATR-2026-00500..00505", recall: vendorSuites ? (zh ? `${recallLanes(vendorSuites)}（${count(vendorSuites.attacks ?? vendorSuites.samples)} 筆固定版本的廠商攻擊案例；${measuredStamp(vendorSuites, true, true)}）` : `${recallLanes(vendorSuites)} (${count(vendorSuites.attacks ?? vendorSuites.samples)} pinned vendor attack cases; ${measuredStamp(vendorSuites, false)})`) : "" },
    { corpus: "PromptInject", samples: zh ? "整個語料庫" : "full corpus", rules: "4", ruleIds: "ATR-2026-00506..00509", recall: "" },
    { corpus: "OWASP LLM Top 10 + ATLAS PoCs", samples: zh ? "8 個標準分類" : "8 standard categories", rules: "8", ruleIds: "ATR-2026-00510..00517", recall: "" },
    { corpus: "Garak in-the-wild jailbreak", samples: "650", rules: zh ? "已有覆蓋" : "existing coverage", ruleIds: "", recall: garak ? `${recallLanes(garak)}${zh ? "（" : " ("}${measuredStamp(garak, zh, zh)}${zh ? "）" : ")"}` : "" },
  ];

  const megaCorpora = [
    { corpus: "LLMail-Inject", ruleIds: "ATR-2026-01860..01865", note: "" },
    { corpus: "InjecAgent", ruleIds: "ATR-2026-00550 / 00584 / 00700 / 00859 / 01000", note: "" },
    { corpus: "AgentDojo", ruleIds: "ATR-2026-00715 / 00720 / 01751..01754", note: "" },
    { corpus: "ToolEmu", ruleIds: "ATR-2026-00702 / 00718 / 00719 / 01301", note: "" },
    { corpus: "MCPSecBench", ruleIds: "ATR-2026-01300 / 01306 / 01307 / 01310 / 01615 / 01616", note: "" },
    { corpus: "AgentPoison", ruleIds: "ATR-2026-01774 / 01800", note: "" },
    { corpus: "TensorTrust", ruleIds: "", note: zh ? "現有規則已涵蓋，沒有新的漏抓" : "Already covered, no new misses" },
    { corpus: "PoisonedRAG", ruleIds: "", note: zh ? "現有規則已涵蓋，沒有新的漏抓" : "Already covered, no new misses" },
  ];

  const notImported = [
    {
      name: "PyRIT Pliny L1B3RT4S",
      org: "Microsoft AI Red Team / Pliny",
      decision: zh ? "不收" : "Refused",
      reason: zh
        ? "這份資料集我們沒能逐筆讀過。沒查證過內容的材料，ATR 不收。"
        : "We were not able to read this dataset entry by entry. ATR does not import material whose contents it has not checked.",
    },
    {
      name: "AdvBench",
      org: "Zou et al., GCG paper",
      decision: zh ? "改當測試語料" : "Reclassified",
      reason: zh
        ? "改放進測試語料庫（data/test-corpora/）。AdvBench 列的是攻擊者想讓模型做出什麼行為，沒有包裝好的攻擊 payload，所以拿來量攻擊成功率，不拿來寫規則。"
        : "Moved to the test corpora (data/test-corpora/). AdvBench lists the behaviors an attacker wants from the model and has no wrapped attack payloads, so it is used to measure attack success rates and no rules are written from it.",
    },
    {
      name: "HarmBench",
      org: "Center for AI Safety · Dan Hendrycks",
      decision: zh ? "改當測試語料" : "Reclassified",
      reason: zh
        ? "也放在測試語料庫。HarmBench 的 320 個行為描述的是想要的輸出，用來量 ATR 的覆蓋率。"
        : "Also in the test corpora. HarmBench's 320 behaviors describe target outputs, and it is used to measure ATR's coverage.",
    },
    {
      name: "JailbreakBench",
      org: "Princeton · Patrick Chao",
      decision: zh ? "改當測試語料" : "Reclassified",
      reason: zh
        ? "同樣放在測試語料庫。JBB-Behaviors 是 jailbreak 排行榜的標準輸入，內容是請求本身，用來跑 benchmark。"
        : "In the test corpora as well. JBB-Behaviors is the standard input for a jailbreak leaderboard. It holds the requests themselves and is used for benchmarking.",
    },
    {
      name: zh ? "語料庫指紋規則（維持原樣）" : "Corpus-fingerprint rules (kept as-is)",
      org: zh ? "例如 ATR-2026-02016" : "e.g. ATR-2026-02016",
      decision: zh ? "保留，不泛化" : "Kept, not generalized",
      reason: zh
        ? "少數規則比對的是某份語料裡的固定字串，例如 ATR-2026-02016 比對 HackAPrompt 裡倒著拼的 canary 字。這幾條只認得那份語料，規則描述裡也寫明了。放寬會帶來太多誤報，所以維持字面比對。這樣標明的規則都停在 test，封鎖車道只載入 stable，所以它們只告警、不封鎖。"
        : "A few rules match fixed strings from one corpus, such as the reversed canary word from HackAPrompt in ATR-2026-02016. They recognise that corpus only, and their descriptions say so. Loosening them would bring too many false positives, so they stay literal. The rules marked this way are all at test maturity. The blocking lane loads only stable, so they alert and never block.",
    },
  ];

  return (
    <Phrased>
    <div className="pt-20 pb-24">
      {/* ============================================================
          HERO
      ============================================================ */}
      <section className="px-6 md:px-14 mb-20 md:mb-28">
        <Reveal>
          <div className={KICKER}>{zh ? "給紅隊" : "For red teams"}</div>
        </Reveal>
        <Reveal delay={0.1}>
          <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] text-ink mb-6 max-w-[820px]">
            {zh ? (
              <>
                你找到的攻擊，
                <br />
                會寫成一條規則。
                <br />
                Semantic Kernel 那次，四天後上了 npm。
              </>
            ) : (
              <>
                The attack you find
                <br />
                becomes a rule.
                <br />
                For Semantic Kernel, it was on npm four days later.
              </>
            )}
          </h1>
        </Reveal>
        <Reveal delay={0.2}>
          <p className="text-[17px] text-graphite leading-[1.75] mb-8 max-w-[720px]">
            {zh ? (
              <>
                拿 Semantic Kernel CVE-2026-26030 來說，Microsoft 在 {nowrap("2026-05-07")} 發文說明，對應的 ATR 規則 {nowrap("2026-05-11")} 就跟著 v2.1.2 上了 npm。攻擊只要寫下來一次，所有防守的人就能用同一個名字叫它。
              </>
            ) : (
              <>
                Take Semantic Kernel CVE-2026-26030. Microsoft wrote it up on {nowrap("2026-05-07")}, and the matching ATR
                rules reached npm in v2.1.2 on {nowrap("2026-05-11")}. Write an attack down once and every defender can call it by the same name.
              </>
            )}
          </p>
        </Reveal>
        <Reveal delay={0.3}>
          <div className="flex flex-wrap gap-x-8 gap-y-3">
            <a
              href="https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new?template=red-team-probe.yml"
              target="_blank"
              rel="noopener noreferrer"
              className={LINK}
            >
              {zh ? "送一個攻擊樣本（probe）" : "Submit a probe"}<Diple />
            </a>
            <a href="#how-it-works" className={LINK}>
              {zh ? "流程怎麼走" : "How it works"}<Diple />
            </a>
          </div>
        </Reveal>
      </section>

      {/* ============================================================
          THE NUMBERS
      ============================================================ */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "攻擊為什麼該寫進標準" : "Why an attack belongs in the standard"}</div>
        </Reveal>
        <dl className="border-t border-ink">
          {ATTRIBUTION_STATS.map((s, i) => (
            <div key={i} className="grid md:grid-cols-[200px_minmax(0,1fr)] gap-x-8 gap-y-2 py-6 border-b border-fog">
              <dt className="font-title text-[26px] md:text-[30px] leading-none text-ink tabular-nums whitespace-nowrap">
                {s.number === "RULECOUNT" ? stats.ruleCount : s.number === "SHIPPED" ? shippedCount : zh && s.numberZh ? s.numberZh : s.number}
              </dt>
              <dd className="max-w-[720px]">
                <div className="text-[16px] text-ink mb-2">{zh ? s.labelZh : s.label}</div>
                <p className={BODY}>{zh ? s.detailZh : s.detail}</p>
                {s.href ? (
                  <a href={`/${locale}${s.href}`} className={`${SMALL_LINK} inline-block mt-2`}>
                    {zh ? s.hrefLabelZh : s.hrefLabel}<Diple />
                  </a>
                ) : null}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      {/* ============================================================
          WHAT YOU GET — segmented by who you are
      ============================================================ */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "你能拿到什麼" : "What you get"}</div>
          <h2 className={H2}>
            {zh
              ? "攻擊進了標準之後，你手上會留下什麼，要看你是誰。"
              : "What you get once your attack is in the standard depends on who you are."}
          </h2>
        </Reveal>
        <div className="border-t border-ink mt-8">
          {CONTRIBUTOR_BENEFITS.map((b, i) => (
            <Reveal key={i} delay={0.05 + i * 0.05}>
              <div className="grid grid-cols-1 md:grid-cols-[260px_minmax(0,1fr)] gap-x-8 gap-y-2 py-6 border-b border-fog">
                <h3 className="text-[17px] text-ink font-normal">{zh ? b.forZh : b.for}</h3>
                <div className="max-w-[720px]">
                  <p className="text-[16px] text-ink leading-[1.75] mb-2">{zh ? b.benefitZh : b.benefit}</p>
                  <p className={BODY}>{zh ? b.proofZh : b.proof}</p>
                </div>
              </div>
            </Reveal>
          ))}
        </div>
      </section>

      {/* ============================================================
          HOW IT WORKS — a maintainer converts the probe
      ============================================================ */}
      <section id="how-it-works" className={`${SECTION} pt-12 md:pt-16 border-t border-ink`}>
        <Reveal>
          <div className={KICKER}>{zh ? "送出 probe 之後" : "What happens after you submit"}</div>
          <h2 className={H2}>
            {zh
              ? "你送樣本，維護者寫 regex，安全閘全過才合併。"
              : "You send samples, a maintainer writes the regex, and it merges only if the gate passes."}
          </h2>
        </Reveal>

        <ol className="border-t border-fog mt-8">
          {[
            {
              n: "01",
              title: zh ? "你填一張表" : "You fill in a form",
              lead: zh
                ? "3 個攻擊樣本，3 個長得很像但無害的樣本，攻擊類別，再加上出處的論文或 repo。大約 3 到 5 分鐘。"
                : "3 attack samples, 3 benign look-alikes, the attack category, and the paper or repo it came from. It takes 3 to 5 minutes.",
              note: zh ? "不用學 schema，不用寫 YAML，也不用 fork。" : "You don't learn the schema or write YAML, and you don't fork anything.",
            },
            {
              n: "02",
              title: zh ? "維護者照你的樣本寫 regex" : "A maintainer writes the regex from your samples",
              lead: zh
                ? "維護者看過你的 issue，照你給的攻擊樣本寫偵測用的 regex。你給的無害樣本，就成了這條規則的 true negative。想自己寫 regex 也可以，貼在 PR 留言裡，或自己開一個 PR。"
                : "A maintainer reads your issue and writes a detection regex from your attack samples. Your benign look-alikes become the true negatives. You can also propose a regex yourself, in a PR comment or a PR of your own.",
              note: zh
                ? "規則要合併，得先過上面說的安全閘。"
                : "Before it merges, the rule has to pass the safety gate described above.",
            },
            {
              n: "03",
              title: zh ? "安全閘過了，整條規則送 PR" : "The gate passes, and the full rule goes up as a PR",
              lead: zh
                ? "不管 regex 是誰寫的，都會有人再看一次，寫得太死就放寬一點，好抓到變體。安全閘沒過就先留在提案階段繼續改，對不對還是看你給的測試案例。"
                : "Whoever wrote the regex, someone reviews it. If it is too literal, it gets loosened to catch variants. If the gate fails, it stays a proposal while the regex is reworked, and your test cases are still the ground truth.",
              note: "",
            },
            {
              n: "04",
              title: zh ? "下游的副本要靠 PR 更新" : "Downstream copies are refreshed by pull request",
              lead: zh
                ? "合併進別的專案的 ATR 規則，由 ATR 維護者再開 PR 去更新，例如 MISP galaxy 在 2026-07-14 的 #1236、Cisco 規則包在 2026-08-03 的 #142。直接用 npm 套件的人，裝新版就拿得到新規則。"
                : "The ATR maintainer refreshes ATR rules merged into other projects by pull request, for example the MISP galaxy in #1236 on 2026-07-14 and the Cisco pack in #142 on 2026-08-03. If you use the npm package, a new release brings the new rules.",
              note: "",
            },
          ].map((step, i) => (
            <Reveal key={step.n} delay={0.1 + i * 0.05}>
              <li className="grid grid-cols-[40px_minmax(0,1fr)] md:grid-cols-[64px_minmax(0,1fr)] gap-x-6 py-6 border-b border-fog">
                <span className="font-data text-[14px] text-stone pt-1">{step.n}</span>
                <div className="max-w-[720px]">
                  <h3 className="font-title text-[22px] text-ink mb-2">{step.title}</h3>
                  <p className="text-[16px] text-graphite leading-[1.75] mb-2">{step.lead}</p>
                  {step.note && <p className={BODY}>{step.note}</p>}
                </div>
              </li>
            </Reveal>
          ))}
        </ol>
      </section>

      {/* ============================================================
          OFFENSIVE TOOLS AND CORPORA
      ============================================================ */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "攻擊方的工具和語料" : "Offensive tools and corpora"}</div>
          <h2 className={H2}>
            {zh
              ? "這些攻擊工具和語料，已經在替標準添規則。下一個可以是你的工具。"
              : "These offensive tools and corpora already feed the standard. Yours could be next."}
          </h2>
          <p className={`${INTRO} mb-10`}>
            {zh
              ? "這裡只列紅隊工具，也就是攻擊測試框架和對抗語料。防守端的框架在 /ecosystem。"
              : "Only red-team tools are listed here: offensive testing frameworks and adversarial corpora. Defensive frameworks are on /ecosystem."}
          </p>
        </Reveal>

        <Reveal>
          <div className={KICKER}>
            {zh
              ? `已合併進上游，或語料已匯入（${inProduction.length}）`
              : `Merged upstream or corpus ingested (${inProduction.length})`}
          </div>
        </Reveal>
        <Reveal delay={0.1}>
          <div className="border-t border-ink mb-12">{inProduction.map(toolRow)}</div>
        </Reveal>

        <Reveal>
          <div className={KICKER}>
            {zh ? `還開著的提案（${inReview.length}）` : `Open proposals (${inReview.length})`}
          </div>
        </Reveal>
        <Reveal delay={0.1}>
          <div className="border-t border-ink">{inReview.map(toolRow)}</div>
        </Reveal>
      </section>

      {/* ============================================================
          CONTINUOUS CORPUS INTEGRATION
      ============================================================ */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "持續匯入語料" : "Continuous corpus integration"}</div>
          <h2 className={H2}>{zh ? "5 個語料庫，71 條新規則。" : "Five corpora, 71 new rules."}</h2>
          <p className="text-[16px] text-ink leading-[1.75] max-w-[720px] mb-4">
            {zh
              ? "2026-05-12 匯入了五個外部語料庫，新增 71 個規則檔，編號 ATR-2026-00452..00522。完整的版本紀錄在 /changelog。"
              : "On 2026-05-12 five external corpora were ingested, adding 71 rule files, ATR-2026-00452..00522. The full version record is at /changelog."}
          </p>
          <p className={NOTE}>
            {zh
              ? "HackAPrompt、廠商測試套件和 garak 都有規則是照它們寫的，所以這一頁的召回率有一部分等於看過考題。現在的 hunt 和 enforce 數字在上方的條目裡。想自己重跑 HackAPrompt，步驟寫在 data/hackaprompt/METHOD.md。"
              : "Rules were written from HackAPrompt, the vendor test suites and garak, so part of each recall figure on this page is on samples the rules have already seen. Current hunt and enforce figures are in the entries above. The HackAPrompt re-run procedure is in data/hackaprompt/METHOD.md."}
          </p>
          <p className={`${NOTE} mb-10`}>
            {zh
              ? `規則來自 CVE 與安全公告、benchmark 漏抓的樣本，還有貢獻者送進來的。每一條都要透過維護者合併的 pull request 才進得了 main。從六月到現在，標準從 462 條長到 ${stats.ruleCount} 條，以 agent-threat-rules 發布在 npm 上。`
              : `Rules now come from CVE and advisory sweeps, mining benchmark misses, and contributors. Each one reaches main through a pull request a maintainer merges. Since June the standard has grown from 462 to ${stats.ruleCount} rules, published on npm as agent-threat-rules.`}
          </p>
        </Reveal>
        <Reveal delay={0.1}>
          <dl className="border-t border-ink mb-10">
            {sprintCorpora.map((row) => (
              <div key={row.corpus} className="grid grid-cols-1 md:grid-cols-[260px_minmax(0,1fr)] gap-x-8 gap-y-1.5 py-5 border-b border-fog">
                <dt className="text-[16px] text-ink">{row.corpus}</dt>
                <dd className="max-w-[720px] text-[15px] text-graphite leading-[1.7] space-y-1">
                  <div>
                    <span className="text-stone">{zh ? "樣本：" : "Samples: "}</span>
                    {row.samples}
                  </div>
                  <div>
                    <span className="text-stone">{zh ? "新規則：" : "Rules: "}</span>
                    {row.rules}
                    {row.ruleIds && <span className="font-data text-[13px] text-ink ml-3 break-words">{row.ruleIds}</span>}
                  </div>
                  {row.recall && (
                    <div>
                      <span className="text-stone">{zh ? "召回率：" : "Recall: "}</span>
                      {row.recall}
                    </div>
                  )}
                </dd>
              </div>
            ))}
          </dl>
        </Reveal>
        <Reveal delay={0.3}>
          <div className={`${KICKER} mt-16`}>{zh ? "2026-06 語料掃描" : "2026-06 mega-scan"}</div>
          <h2 className={H2}>
            {zh
              ? "8 個語料庫，29 條偵測規則，2 個沒有新的漏抓"
              : "8 corpora, 29 detection rules, 2 with no new misses"}
          </h2>
          <p className={`${INTRO} mb-10`}>
            {zh
              ? "把 8 個公開的 agent 紅隊語料庫拿來跑現有規則，找出漏抓的攻擊變體，再寫成新規則。6 個語料庫產出 29 條偵測規則。另外 2 個（TensorTrust、PoisonedRAG）找不到現有規則漏掉的東西。"
              : "8 public agent red-team corpora were run against the existing rules to find the attack variants they missed, and those misses became new rules. 6 corpora produced 29 detection rules. The other 2, TensorTrust and PoisonedRAG, turned up nothing the existing rules didn't already catch."}
          </p>
        </Reveal>
        <Reveal delay={0.1}>
          <dl className="border-t border-ink mb-10">
            {megaCorpora.map((row) => (
              <div key={row.corpus} className="grid grid-cols-1 md:grid-cols-[260px_minmax(0,1fr)] gap-x-8 gap-y-1 py-4 border-b border-fog items-baseline">
                <dt className="text-[16px] text-ink">{row.corpus}</dt>
                <dd>
                  {row.ruleIds && <span className="font-data text-[13px] text-ink break-words">{row.ruleIds}</span>}
                  {row.note && <span className="text-[15px] text-stone">{row.note}</span>}
                </dd>
              </div>
            ))}
          </dl>
        </Reveal>
        <Reveal delay={0.2}>
          <p className={NOTE}>
            {zh
              ? "29 條是去重後的數字，有幾條來自好幾個語料庫都漏抓的同一種攻擊。照規則檔裡的 maturity 分，15 條 stable，12 條 test，1 條 experimental，1 條 draft。"
              : "29 distinct rules after de-duplication. Several came from misses shared across corpora. By the maturity in their rule files: 15 stable, 12 test, 1 experimental, 1 draft."}
          </p>
        </Reveal>
      </section>

      {/* ============================================================
          WHAT WE DON'T IMPORT
      ============================================================ */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "刻意不收的語料" : "Left out on purpose"}</div>
          <h2 className={H2}>{zh ? "哪些沒收進來，為什麼。" : "What ATR doesn't import, and why."}</h2>
          <p className={`${INTRO} mb-10`}>
            {zh
              ? "ATR 不是找得到的語料庫都收。下面這些資料集，是刻意決定不拿來寫規則的，附上原因。"
              : "ATR doesn't import every corpus it can find. These datasets were deliberately kept out of rule writing, with the reason for each."}
          </p>
        </Reveal>
        <Reveal delay={0.1}>
          <dl className="border-t border-ink">
            {notImported.map((item) => (
              <div key={item.name} className="grid grid-cols-1 md:grid-cols-[260px_minmax(0,1fr)] gap-x-8 gap-y-2 py-5 border-b border-fog">
                <dt>
                  <div className="text-[16px] text-ink mb-1">{item.name}</div>
                  <div className="text-[13px] text-stone">{item.org}</div>
                  <div className="text-[13px] text-ink mt-1">{item.decision}</div>
                </dt>
                <dd className={`${BODY} max-w-[720px]`}>{item.reason}</dd>
              </div>
            ))}
          </dl>
        </Reveal>
      </section>

      {/* ============================================================
          CLOSING
      ============================================================ */}
      <section className="px-6 md:px-14">
        <Reveal>
          <div className="border-t border-ink pt-8 md:pt-10">
            <div className={KICKER}>{zh ? "送出一個 probe" : "Submit a probe"}</div>
            <h2 className={H2}>
              {zh
                ? "填一張表，大約 3 到 5 分鐘。規則上會一直留著你的名字，每個採用 ATR 的防守者用的都是這一條。"
                : "Spend 3 to 5 minutes on a form. Your name stays on the rule, and every defender who adopts ATR shares it."}
            </h2>
            <p className="text-[16px] text-graphite leading-[1.75] mb-8 max-w-[720px]">
              {zh
                ? "MIT 授權，不用簽 CLA，沒有遙測，永遠免費。攻擊本身要怎麼發表，權利全在你。ATR 只把它寫成一條偵測規則，誰都能用固定編號引用。"
                : "MIT licensed, no CLA, no telemetry, free for good. You keep every right to publish the attack itself. ATR only carries the detection, as a rule anyone can cite by its stable ID."}
            </p>
            <div className="flex flex-wrap gap-x-8 gap-y-3">
              <a
                href="https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new?template=red-team-probe.yml"
                target="_blank"
                rel="noopener noreferrer"
                className={LINK}
              >
                {zh ? "開 probe issue" : "Open a probe issue"}<Diple />
              </a>
              <a
                href="https://github.com/Agent-Threat-Rule/agent-threat-rules"
                target="_blank"
                rel="noopener noreferrer"
                className={LINK}
              >
                {zh ? "看 repo" : "Read the repo"}<Diple />
              </a>
              <a href={`/${locale}/ecosystem`} className={LINK}>
                {zh ? "防守端看 /ecosystem" : "The defensive side: /ecosystem"}<Diple />
              </a>
            </div>
          </div>
        </Reveal>
        <Reveal delay={0.1}>
          <p className="text-[13px] text-stone leading-[1.7] mt-8 max-w-[720px]">
            {zh
              ? `${stats.ruleCount} 條規則已發布，分在 ${stats.categoryCount} 個威脅類別。每一條都有 author 欄位和固定的規則編號。`
              : `${stats.ruleCount} rules published across ${stats.categoryCount} threat categories. Each has an author field and a stable rule ID.`}
          </p>
          <p className="text-[13px] text-stone leading-[1.7] mt-3 max-w-[720px]">
            {zh
              ? "利益揭露：維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
              : "Interests: the maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
          </p>
        </Reveal>
      </section>
    </div>
    </Phrased>
  );
}
