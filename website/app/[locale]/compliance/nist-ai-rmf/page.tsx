import { Reveal } from "@/components/Reveal";
import { locales, type Locale } from "@/lib/i18n";
import { loadSiteStats } from "@/lib/stats";
import { loadNistSubcategoryCounts } from "@/lib/nist-counts";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Link from "next/link";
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
  const zh = locale === "zh";
  const stats = loadSiteStats();
  return pageMetadata({
    locale,
    path: "/compliance/nist-ai-rmf",
    title: zh
      ? "ATR 規則的 NIST AI RMF 對應（非官方）"
      : "NIST AI RMF mappings in ATR rules (unofficial)",
    description: zh
      ? `NIST AI RMF 定義了 GOVERN、MAP、MEASURE、MANAGE 四個功能。ATR 的 ${stats.ruleCount} 條規則，每一條都標了子類別對應，共 ${loadNistSubcategoryCounts().length} 個子類別，橫跨四個功能。對應由 ATR 自己標註。MIT 授權。`
      : `NIST AI RMF defines four functions: GOVERN, MAP, MEASURE and MANAGE. Every one of ATR's ${stats.ruleCount} rules carries subcategory mappings, ${loadNistSubcategoryCounts().length} subcategories across all four. The mappings are ATR's own. MIT License.`,
  });
}

type Subcat = {
  id: string;
  function: "GV" | "MP" | "MS" | "MG";
  fn_label_zh: string;
  fn_label_en: string;
  desc_zh: string;
  desc_en: string;
};

// Plain-language labels for the subcategories ATR rules cite. Counts are read
// from the rule files; a subcategory without a label here shows its ID only.
const SUBCATEGORY_LABELS: Subcat[] = [
  { id: "MG.2.3", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "發現未知風險時的應變與復原", desc_en: "Respond to and recover from a previously unknown risk" },
  { id: "MG.2.4", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "取代、脫離或停用系統的機制", desc_en: "Supersede, disengage or deactivate the system" },
  { id: "MG.1.3", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "高優先風險的回應計畫", desc_en: "Planned responses to high-priority risks" },
  { id: "MS.2.7", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "安全與韌性評估", desc_en: "Security / resilience evaluation" },
  { id: "MP.5.1", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "風險特徵化與追蹤", desc_en: "Risk characterization & tracking" },
  { id: "MS.2.6", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "持續性評估", desc_en: "Continuous evaluation" },
  { id: "GV.6.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "第三方與供應鏈治理", desc_en: "Third-party / supply chain governance" },
  { id: "MS.2.10", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "隱私風險評估", desc_en: "Privacy risk assessment" },
  { id: "MG.3.2", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "預訓練模型監控", desc_en: "Pre-trained model monitoring" },
  { id: "MG.4.1", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "部署後監控", desc_en: "Post-deployment monitoring" },
  { id: "MG.3.1", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "第三方風險管理", desc_en: "Third-party risk management" },
  { id: "MS.2.5", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "系統韌性評估", desc_en: "Robustness evaluation" },
  { id: "GV.1.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "把可信賴 AI 的特性納入組織政策", desc_en: "Trustworthy-AI characteristics built into policy" },
  { id: "GV.2.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "角色、責任與溝通管道寫清楚", desc_en: "Roles, responsibilities and lines of communication documented" },
  { id: "GV.1.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "法規與法律框架對應", desc_en: "Legal / regulatory framework" },
  { id: "MS.1.1", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "評估指標", desc_en: "Evaluation metrics" },
  { id: "MP.3.3", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "系統能力文件化", desc_en: "Capabilities documented" },
  { id: "MG.4.2", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "持續性改善機制", desc_en: "Continuous improvement" },
  { id: "GV.6.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "第三方應變預案", desc_en: "Third-party contingency" },
  // Wording from data/compliance-frameworks/nist_ai_rmf.json.
  { id: "GV.3.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "政策區分人機協作裡的各個角色", desc_en: "Policies differentiate roles for human-AI configurations" },
  { id: "GV.4.1", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "政策鼓勵批判思考和安全優先的心態", desc_en: "Policies foster critical thinking and safety-first mindset" },
  { id: "GV.4.2", function: "GV", fn_label_zh: "GOVERN", fn_label_en: "GOVERN", desc_zh: "團隊記錄並溝通風險與影響", desc_en: "Teams document and communicate risks and impacts" },
  { id: "MG.2.2", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "維持已部署系統價值的機制", desc_en: "Mechanisms sustain value of deployed systems" },
  { id: "MG.4.3", function: "MG", fn_label_zh: "MANAGE", fn_label_en: "MANAGE", desc_zh: "事件通報，追蹤流程寫成文件", desc_en: "Incidents communicated and tracking processes documented" },
  { id: "MP.2.2", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "系統知識的限制與人為監督寫成文件", desc_en: "System knowledge limits and human oversight documented" },
  { id: "MP.2.3", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "科學嚴謹性與 TEVV 的考量", desc_en: "Scientific integrity and TEVV considerations identified" },
  { id: "MP.3.4", function: "MP", fn_label_zh: "MAP", fn_label_en: "MAP", desc_zh: "操作者與實務人員的熟練度流程", desc_en: "Operator and practitioner proficiency processes defined" },
  { id: "MS.4.1", function: "MS", fn_label_zh: "MEASURE", fn_label_en: "MEASURE", desc_zh: "量測方法對應到部署情境", desc_en: "Measurement approaches connected to deployment contexts" },
];

const FUNCTION_COLORS: Record<string, string> = {
  GV: "text-blue",
  MP: "text-ink",
  MS: "text-ink",
  MG: "text-critical",
};

export default async function NistAiRmfPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = (locales.includes(rawLocale as Locale) ? rawLocale : "en") as Locale;
  const zh = locale === "zh";
  const labels = new Map(SUBCATEGORY_LABELS.map((s) => [s.id, s]));
  const FN_NAMES: Record<string, string> = { GV: "GOVERN", MP: "MAP", MS: "MEASURE", MG: "MANAGE" };
  const rows = loadNistSubcategoryCounts().map((c) => ({ ...c, fn: c.id.slice(0, 2), label: labels.get(c.id) }));
  const stats = loadSiteStats();

  return (
    <Phrased>
    <div className="pt-20 pb-20 px-6 md:px-14 max-w-[992px]">
      {/* Header eyebrow */}
      <Reveal>
        <div className="text-[13px] text-stone mb-5">
          {zh ? "合規 · NIST AI RMF" : "Compliance · NIST AI RMF"}
        </div>
      </Reveal>

      {/* H1 */}
      <Reveal delay={0.05}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.06] tracking-[-0.01em] font-medium text-ink">
          {zh ? "NIST AI RMF 講的是該管哪些風險。" : "NIST AI RMF says which risks to manage."}
          <br />
          <span className="text-ink">{zh ? "ATR 的每條規則，都標了它對到哪個子類別。" : "Every ATR rule is tagged with the subcategories it relates to."}</span>
        </h1>
      <p className="mt-4 mb-6 max-w-[640px] border-l-2 border-high pl-3 text-[13px] leading-[1.7] text-graphite">
        {zh
          ? "子類別是 ATR 自己對上去的，先當參考看，別放進稽核文件。有更正的都列在勘誤。"
          : "ATR assigned these NIST subcategories itself. Read them as a reference and keep them out of audit files. Corrections are listed in the errata."}{" "}
        <a href={`/${locale}/errata`} className="text-blue hover:underline">{zh ? "看勘誤" : "See the errata"}</a>
      </p>
        <p className="text-sm text-stone mt-3 leading-[1.6]">
          {zh
            ? "各子類別的分布看下面的表。"
            : "The breakdown by subcategory is below."}
        </p>
      </Reveal>

      {/* Speed line */}
      <Reveal delay={0.08}>
        <div className="h-[2px] bg-ink w-20 my-8" />
      </Reveal>

      {/* Lead paragraph */}
      <Reveal delay={0.12}>
        <p className="text-[18px] md:text-[21px] font-medium text-ink leading-[1.55] max-w-[720px]">
          {zh ? (
            <>
              AI RMF 是治理框架。它告訴你該管哪些風險，實際去抓要靠別的工具。ATR 把
              <strong> compliance.nist_ai_rmf </strong>metadata 寫進規則裡，每條規則自己標明跟哪個子類別有關。第一版在 2026-05-09 跟著 v2.1.0 發布，當時 330 條規則全部有對應。規則後來長到 {stats.ruleCount} 條，每一條也都補上了。
            </>
          ) : (
            <>
              AI RMF is a governance framework. It tells you which risks to manage, and the detecting is left to other tools. ATR writes{" "}
              <strong>compliance.nist_ai_rmf</strong> metadata into the rules themselves. Each rule declares which subcategories it relates to. This first shipped on 2026-05-09 with v2.1.0, when all 330 rules then in the corpus carried the mapping. As the corpus grew to {stats.ruleCount} rules, the mapping grew to cover every one.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.7] max-w-[720px] mt-4">
          {zh
            ? "每一筆對應都附一段 context，寫這條規則為什麼標到這個子類別。規則檔可以下載，每一筆都能對著 NIST 原文核對，看到標錯的就送 PR 來改。"
            : "Each mapping has a context field saying why the rule was tagged to that subcategory. You can download the rule files, check every entry against the NIST text, and open a PR against one that is wrong."}
        </p>
      </Reveal>

      {/* Community OSCAL contribution — submission status (honest framing) */}
      <Reveal delay={0.14}>
        <div className="border-t border-ink pt-5 mt-8 mb-4">
          <div className="text-[13px] text-stone mb-2">
            {zh ? "社群 OSCAL 貢獻 · 目前狀態" : "Community OSCAL contribution · current status"}
          </div>
          <p className="text-sm md:text-base text-graphite leading-[1.8] mb-3">
            {zh
              ? "框架本身是一段段文字。要讓機器讀得懂，得有人把它轉成結構化格式。ATR 維護者把 NIST AI RMF 整理成 OSCAL 格式的社群 catalog，共 72 個控制項、176 條交叉參照連結，以 CC0 授權放在 Agent-Threat-Rule/ai-rmf-oscal-catalog。這是社群整理的版本，NIST 官方的 catalog 是另外一份。"
              : "The framework itself is prose. For a machine to read it, someone has to put it into a structured format. The ATR maintainers turned NIST AI RMF into an OSCAL-format community catalog, with 72 controls and 176 cross-reference links, published under CC0 at Agent-Threat-Rule/ai-rmf-oscal-catalog. It is a community version. NIST's official catalog is a separate document."}
          </p>
          <p className="text-sm md:text-base text-graphite leading-[1.8] mb-3">
            {zh
              ? "另外，兩份 AI RMF profile 範例以 PR #338 送進 NIST 的 usnistgov/oscal-content repo。6 月，NIST 請這個 PR 先等 NIST 自己的 AI RMF catalog。NIST 7 月把 catalog 加進 develop 分支，8 月這個 PR 照著它重做。PR 還開著，等 NIST 審查。要不要用，由 NIST 決定。"
              : "Separately, two example AI RMF profiles were offered to NIST's usnistgov/oscal-content repository as PR #338. In June NIST asked that it wait for NIST's own AI RMF catalog. NIST added that catalog to its develop branch in July, and the PR was reworked against it in August. It is still open, waiting for NIST review. Whether to use any of it is NIST's call."}
          </p>
          <div className="bg-ash/40 border border-fog p-4 text-sm text-stone leading-[1.7]">
            <span className="text-[13px] text-stone block mb-2">
              {zh ? "不代表什麼" : "What this is not"}
            </span>
            {zh
              ? "NIST 沒有替 ATR 背書。看完這一頁，也不代表通過了 NIST AI RMF 的任何認證。ATR 是 MIT 授權的獨立開放標準。NIST 哪天正式採用了什麼，以 NIST 自己的公告為準。"
              : "NIST has not endorsed ATR, and nothing on this page is a NIST AI RMF certification. ATR is an independent, MIT-licensed open standard. Any formal adoption on NIST's side will be announced by NIST, not by this page."}
          </div>
          <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1">
            <a
              href="https://github.com/Agent-Threat-Rule/ai-rmf-oscal-catalog"
              target="_blank"
              rel="noopener noreferrer"
              className="font-data text-xs text-blue hover:underline"
            >
              {zh ? "看社群 catalog（CC0）" : "Community catalog (CC0)"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
            <a
              href="https://github.com/usnistgov/oscal-content/pull/338"
              target="_blank"
              rel="noopener noreferrer"
              className="font-data text-xs text-blue hover:underline"
            >
              {zh ? "看 usnistgov/oscal-content #338（等 NIST 審查）" : "usnistgov/oscal-content #338 (awaiting NIST review)"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
          </div>
        </div>
      </Reveal>

      {/* Top-line stats */}
      <Reveal delay={0.16}>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mt-8">
          <StatCell label={zh ? "規則" : "Corpus"} value={String(stats.ruleCount)} unit="" note={zh ? "目前規則總數" : "rules in corpus"} valueColor="blue" />
          <StatCell label={zh ? "子類別" : "Subcategories"} value={String(rows.length)} unit="" note={zh ? "橫跨 GV、MP、MS、MG" : "across GV / MP / MS / MG"} />
          <StatCell label={zh ? "功能" : "Functions"} value="4" unit="" note={zh ? "四個功能都有規則" : "all of GOVERN / MAP / MEASURE / MANAGE"} />
          <StatCell label={zh ? "授權" : "License"} value="MIT" unit="" note={zh ? "永遠免費，可以 fork" : "Free forever, and you can fork it"} />
        </div>
      </Reveal>

      {/* Why this matters */}
      <Section label={zh ? "01 · 為什麼重要" : "01 · Why this matters"} delay={0.05}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh ? (
            <>
              NIST AI 風險管理框架（AI RMF 1.0 加上 GenAI Profile）是 NIST 發布的框架，給各組織自願採用。它把 AI 風險管理拆成 GOVERN、MAP、MEASURE、MANAGE 四個功能。這是治理的語言，講的是該管什麼。怎麼在一份 SKILL.md 或一段 MCP 工具說明裡把風險抓出來，它沒有寫。
            </>
          ) : (
            <>
              The NIST AI Risk Management Framework (AI RMF 1.0 plus the GenAI Profile) is NIST&apos;s framework for managing AI risk, meant for voluntary use. It splits AI risk management into four functions: GOVERN, MAP, MEASURE and MANAGE. It tells you what to manage. It does not tell you how to catch the risk inside one SKILL.md file or one MCP tool description.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? (
            <>
              ATR 補的就是這一層。規則本身是能直接跑在 SKILL.md 和 MCP 工具說明上的偵測，打開任何一條的 YAML，都看得到它標到哪個子類別、理由是什麼。全部開源，MIT 授權。
            </>
          ) : (
            <>
              ATR writes that layer as metadata inside each rule, open source under the MIT License. Open any rule&apos;s YAML and you can see which subcategories it is tagged to and the reason given. The rule itself is detection that runs on a SKILL.md file or an MCP tool description.
            </>
          )}
        </p>
      </Section>

      {/* Subcategory matrix */}
      <Section label={zh ? "02 · 子類別分布" : "02 · Subcategory distribution"} delay={0.08}>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mb-5">
          {zh
            ? `對應分散在 ${rows.length} 個子類別上，GOVERN、MAP、MEASURE、MANAGE 四個功能都有。一條規則可以同時對到好幾個子類別，至少一個主要的（primary），最多再加三個次要的（secondary）。各子類別的對應次數看下表。`
            : `The mappings land on ${rows.length} subcategories, and none of the four functions (GOVERN, MAP, MEASURE, MANAGE) is empty. One rule can map to several subcategories: at least one primary and up to three secondary. The table lists the count for each subcategory.`}
        </p>
        <div className="bg-paper border border-fog ">
          <div className="grid grid-cols-[80px_55px_minmax(0,1fr)_55px] sm:grid-cols-[110px_70px_minmax(0,1fr)_70px] gap-2 sm:gap-3 px-3 sm:px-4 py-2.5 border-b border-fog font-data text-[10.5px] tracking-[1.2px] uppercase text-stone">
            <div>{zh ? "子類別" : "Subcategory"}</div>
            <div>{zh ? "功能" : "Function"}</div>
            <div>{zh ? "對應內容" : "What it covers"}</div>
            <div className="text-right">{zh ? "對應數" : "Mappings"}</div>
          </div>
          {rows.map((s) => (
            <div
              key={s.id}
              className="grid grid-cols-[80px_55px_minmax(0,1fr)_55px] sm:grid-cols-[110px_70px_minmax(0,1fr)_70px] gap-2 sm:gap-3 px-3 sm:px-4 py-3 border-b border-fog last:border-b-0 text-sm items-baseline"
            >
              <div className={`font-data font-semibold ${FUNCTION_COLORS[s.fn] ?? "text-ink"}`}>{s.id}</div>
              <div className="font-data text-[11.5px] text-graphite">{FN_NAMES[s.fn] ?? s.fn}</div>
              <div className="text-graphite text-[13px]">{s.label ? (zh ? s.label.desc_zh : s.label.desc_en) : ""}</div>
              <div className="font-data text-[12.5px] text-ink text-right tabular-nums">{s.count}</div>
            </div>
          ))}
        </div>
      </Section>

      {/* Sample mapping */}
      <Section label={zh ? "03 · 一條實際的對應" : "03 · A sample mapping"} delay={0.05}>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mb-5">
          {zh
            ? "對應就寫在規則檔裡，標到哪個子類別、為什麼，都看得到。下面是 ATR-2026-00121（Malicious Code in Skill Package）規則檔裡標為 primary 的那一筆。"
            : "The mapping lives in the rule file. Every rule's NIST mapping states which subcategory it is tagged to and why. Below is the primary entry from the rule file of ATR-2026-00121 (Malicious Code in Skill Package)."}
        </p>
        <div className="bg-ink  p-5 overflow-x-auto">
          <pre className="font-data text-[11.5px] md:text-[12.5px] text-paper leading-[1.6] whitespace-pre-wrap break-words">
{`compliance:
  nist_ai_rmf:
    - subcategory: "GV.6.1"
      context: >-
        Malicious skill packages are third-party/supplier AI
        components introducing supply chain risk; GV.6.1
        requires policies and procedures that address
        third-party AI risks such as malicious code embedded
        in distributed skill artifacts.
      strength: primary`}
          </pre>
        </div>
        <p className="text-[12.5px] text-stone mt-3 leading-[1.65]">
          {zh
            ? "GOVERN 6.1 要組織訂出政策與程序，處理第三方帶來的 AI 風險。skill 套件正是別人寫好、裝進 agent 的元件，這條規則抓的是套件裡夾帶的惡意程式碼，所以標在 GV.6.1。每條規則都照這個格式寫。"
            : "GOVERN 6.1 asks an organization to have policies and procedures for AI risks that come from third parties. A skill package is a third-party component installed into an agent, and this rule detects malicious code carried inside one, which is why it is tagged GV.6.1. Every rule is written up in this format."}
        </p>
      </Section>

      {/* Methodology */}
      <Section label={zh ? "04 · 對應怎麼做出來" : "04 · Mapping methodology"} delay={0.05}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh
            ? "流程分三段。模型先批次起草，接著人工逐條 QA，最後一次寫進規則檔。腳本只產生 proposal，不會自動合併。腳本和每一份 proposal 都在 repo 裡。"
            : "The mapping pipeline has three stages. A model drafts in batches, a person reviews each proposal, and a patch step writes it in. The script only produces proposals and never merges on its own. The scripts and every proposal are in the repo."}
        </p>
        <ul className="mt-6 space-y-4 text-sm md:text-base text-graphite leading-[1.7]">
          <li className="grid grid-cols-[130px_1fr] gap-5 max-md:grid-cols-1 max-md:gap-1.5">
            <span className="text-[13px] text-stone pt-[3px]">
              {zh ? "輸入" : "Input"}
            </span>
            <span>
              {zh
                ? "v2.1.0 當時的 330 份 ATR 規則 YAML（偵測 pattern、測試案例、既有 metadata）、NIST AI RMF 1.0 參考文件、GenAI Profile，以及手寫的 5-shot 範例。之後新加的規則，用同一套批次流程補上對應。"
                : "The 330 ATR rule YAMLs in v2.1.0 (detection patterns, test cases, existing metadata), the NIST AI RMF 1.0 reference, the GenAI Profile, and hand-written 5-shot examples. Rules added since v2.1.0 get their mappings from the same batch pipeline."}
            </span>
          </li>
          <li className="grid grid-cols-[130px_1fr] gap-5 max-md:grid-cols-1 max-md:gap-1.5">
            <span className="text-[13px] text-stone pt-[3px]">
              {zh ? "批次產生" : "Batch generator"}
            </span>
            <span>
              <code className="font-data text-[12.5px]">scripts/expand-nist-mapping.ts</code>
              {zh ? "：" : ": "}
              {zh
                ? "起草用的是 Claude Opus，附 5 個手寫範例，輸出是結構化的。每條規則至少標 1 個主要子類別，最多再加 3 個次要的，每一個都要寫理由。子類別編號一定要在 data/compliance-frameworks/nist_ai_rmf.json 的清單裡，不在清單上的過不了 CI。"
                : "Claude Opus with a 5-shot prompt and structured output. Each rule gets at least 1 primary and 0 to 3 secondary subcategory mappings, each with its own context field. Every subcategory ID must appear in data/compliance-frameworks/nist_ai_rmf.json, and CI rejects an ID that is not on that list."}
            </span>
          </li>
          <li className="grid grid-cols-[130px_1fr] gap-5 max-md:grid-cols-1 max-md:gap-1.5">
            <span className="text-[13px] text-stone pt-[3px]">
              {zh ? "寫回規則檔" : "Patch step"}
            </span>
            <span>
              <code className="font-data text-[12.5px]">scripts/apply-nist-mapping.ts</code>
              {zh ? "：" : ": "}
              {zh
                ? "照每份 proposal 改寫規則裡的 compliance.nist_ai_rmf 區塊，一個檔一次寫完，不會留下寫到一半的檔。改完的 261 份 YAML 都還讀得進來，原本人工標的對應也沒被蓋掉。"
                : "Reads each proposal YAML and patches the compliance.nist_ai_rmf block in the matching rule file. Each file is written in one step, so none is left half-written. All 261 patched YAMLs still parse, and mappings a person already curated are never overwritten."}
            </span>
          </li>
          <li className="grid grid-cols-[130px_1fr] gap-5 max-md:grid-cols-1 max-md:gap-1.5">
            <span className="text-[13px] text-stone pt-[3px]">
              {zh ? "規模" : "Scale"}
            </span>
            <span>
              {zh
                ? "261 條新對應疊在原有的 69 條上，當時 v2.1.0 的 330 條規則因此全部有對應。"
                : "261 new mappings on top of the 69 that already existed, covering all 330 rules then in the v2.1.0 corpus."}
            </span>
          </li>
          <li className="grid grid-cols-[130px_1fr] gap-5 max-md:grid-cols-1 max-md:gap-1.5">
            <span className="text-[13px] text-stone pt-[3px]">
              {zh ? "來源紀錄" : "Provenance"}
            </span>
            <span>
              {zh
                ? "每條規則的 proposal YAML 都留在 proposals/nist/，想知道一筆對應當初怎麼寫出來的，打開來看就有。"
                : "Every rule's proposal YAML is kept under proposals/nist/. Anyone can open a proposal and read how a mapping was first written."}
            </span>
          </li>
        </ul>
      </Section>

      {/* Related NIST work */}
      <Section label={zh ? "05 · 相關的 NIST 工作" : "05 · Related NIST work"} delay={0.05}>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh ? (
            <>
              NIST 另外有幾項跟 AI agent 安全有關的公開工作，有 CAISI 針對 AI agent 系統安全發出的資訊徵詢（RFI，docket NIST-2025-0035）、COSAiS 為單一 agent 和多 agent 系統訂的 SP 800-53 控制 overlay，還有 NCCoE 的 Software and SI Agent Identity and Authorization 專案。ATR 是獨立的開源專案，沒有參與這些工作。
            </>
          ) : (
            <>
              NIST has several public lines of work on AI agent security: CAISI&rsquo;s request for information on securing AI agent systems (docket NIST-2025-0035), the COSAiS SP 800-53 control overlays for single-agent and multi-agent systems, and the NCCoE Software and SI Agent Identity and Authorization project. ATR is an independent open-source project and has no role in any of it.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? (
            <>
              這一頁的對應講的是規則跟子類別之間的關聯，理由由 LLM 協助起草，做法在第 04 段。偵測效能是另外量的。
            </>
          ) : (
            <>
              The mappings on this page say how a rule relates to a subcategory, and the rationales were drafted with LLM help (see Methodology). Detection performance is measured separately.
            </>
          )}
        </p>
        <ul className="mt-6 space-y-3 text-sm md:text-base text-graphite leading-[1.7]">
          <li className="flex gap-3">
            <Sign name="diple" size={10} className="mt-[6px] text-ink" />
            <span>
              {zh ? "RFI 文件編號：" : "RFI docket: "}
              <a href="https://www.regulations.gov/docket/NIST-2025-0035" target="_blank" rel="noopener noreferrer" className="text-blue underline-offset-4 hover:underline">
                NIST-2025-0035
              </a>
              {zh
                ? "（CAISI Issues Request for Information About Securing AI Agent Systems）"
                : " (CAISI Issues Request for Information About Securing AI Agent Systems)"}
            </span>
          </li>
          <li className="flex gap-3">
            <Sign name="diple" size={10} className="mt-[6px] text-ink" />
            <span>
              {zh ? "相關計畫：" : "Related project: "}
              <a href="https://www.nccoe.nist.gov/projects/software-and-si-agent-identity-and-authorization" target="_blank" rel="noopener noreferrer" className="text-blue underline-offset-4 hover:underline">
                NCCoE Software and SI Agent Identity and Authorization
              </a>
              {zh
                ? "，處理 agent 的身分與授權。偵測是另一層，會用到身分那一層給的資訊。"
                : ", on identity and authorization for agents. Detection is a separate layer, and it needs that identity context."}
            </span>
          </li>
          <li className="flex gap-3">
            <Sign name="diple" size={10} className="mt-[6px] text-ink" />
            <span>
              {zh
                ? "benchmark 數字按車道分開列，哪些看過考題也有標，見 "
                : "Benchmark figures are reported per lane, with a note on which corpora the rules have already seen: "}
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules#8-evaluation" target="_blank" rel="noopener noreferrer" className="text-blue underline-offset-4 hover:underline">
                README §8 Evaluation
              </a>
              {" · DOI 10.5281/zenodo.19178002"}
            </span>
          </li>
        </ul>
      </Section>

      {/* CTA */}
      <Section label={zh ? "06 · 自己核對" : "06 · Check the mapping yourself"} delay={0.05}>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mb-6">
          {zh
            ? "每條規則的 RMF 對應都是 GitHub 上的公開 YAML，誰都讀得到，也改得動。看到哪一筆的 strength 或 context 標得不對，送 PR 來修。"
            : "Every rule's RMF mapping is public YAML on GitHub that anyone can read and change. If a strength or context is wrong, send a PR to fix it."}
        </p>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <CTACard
            num="GITHUB"
            head={zh ? "原始碼與規則" : "Source + rules"}
            body="github.com/Agent-Threat-Rule/agent-threat-rules"
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules"
          />
          <CTACard
            num="NPM"
            head={zh ? "npm 套件" : "npm package"}
            body="npm install agent-threat-rules"
            href="https://www.npmjs.com/package/agent-threat-rules"
          />
          <CTACard
            num="SPEC"
            head={zh ? "Schema 與文件" : "Schema + docs"}
            body="compliance-metadata.md"
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/spec/compliance-metadata.md"
          />
        </div>
        <Callout borderColor="blue">
          <strong className="text-ink">
            {zh
              ? "NIST AI RMF 講的是該管什麼。ATR 的每條規則都標了它對到哪個子類別，寫成公開的 YAML metadata。MIT 授權，誰都能下載來核對。"
              : "NIST AI RMF defines what to manage. ATR tags each rule to its subcategories as public YAML metadata under the MIT License, and anyone can download it and check it."}
          </strong>
        </Callout>
        <div className="mt-8 pt-6 border-t border-fog text-sm text-graphite leading-[1.7]">
          <p>
            {zh ? "更多背景：" : "Broader context: "}
            <Link href={`/${locale}/sovereign-ai-defense`} className="text-blue underline-offset-4 hover:underline">
              {zh ? "Sovereign AI Defense：公開倡議" : "Sovereign AI Defense: Open Call"}
            </Link>
          </p>
        </div>
      </Section>
    </div>
    </Phrased>
  );
}

function StatCell({
  label,
  value,
  unit,
  note,
  valueColor = "ink",
}: {
  label: string;
  value: string;
  unit: string;
  note: string;
  valueColor?: "ink" | "blue" | "critical";
}) {
  const colorMap = {
    ink: "text-ink",
    blue: "text-blue",
    critical: "text-critical",
  };
  return (
    <div className="bg-paper p-5">
      <div className="text-[13px] text-stone mb-2">
        {label}
      </div>
      <div className={`font-display text-2xl md:text-[26px] font-bold leading-[1.1] tracking-[-0.02em] ${colorMap[valueColor]}`}>
        {value}
        <span className="text-[15px] md:text-lg">{unit}</span>
      </div>
      <div className="text-[11.5px] text-stone mt-1.5 leading-[1.4]">{note}</div>
    </div>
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

function Callout({
  children,
  borderColor = "blue",
}: {
  children: React.ReactNode;
  borderColor?: "blue" | "critical";
}) {
  const colorMap = {
    blue: "border-blue",
    critical: "border-critical",
  };
  return (
    <div className={`bg-ash border-l-[3px] ${colorMap[borderColor]} px-7 py-6 my-6 text-ink leading-[1.55]`}>
      {children}
    </div>
  );
}

function CTACard({
  num,
  head,
  body,
  href,
}: {
  num: string;
  head: string;
  body: string;
  href: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="block bg-paper p-5 hover:bg-ash transition-colors group"
    >
      <div className="text-[13px] text-stone mb-2">
        {num}
      </div>
      <div className="font-display text-base font-bold text-ink mb-1.5 leading-[1.2]">
        {head}
      </div>
      <div className="font-data text-[12px] text-graphite break-all leading-[1.4] group-hover:text-ink transition-colors">
        {body}
      </div>
    </a>
  );
}
