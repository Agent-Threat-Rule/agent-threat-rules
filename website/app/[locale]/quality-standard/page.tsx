import { Reveal } from "@/components/Reveal";
import { DocumentStatus } from "@/components/spec/DocumentStatus";
import { loadVersionLabels, npmInstallSpec } from "@/lib/versions";
import { locales, type Locale } from "@/lib/i18n";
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
    path: "/quality-standard",
    title: "Quality Standard (RFC-001 v1.1)",
    description:
      "An open detection-rule quality standard for the AI agent era. A maturity ladder with explicit gates, three detection lanes, and a vendor-neutral validator anyone can run. MIT licensed. Effective 2026-04-14.",
  });
}

/* =============================================================
   RFC-001 data — the formula, maturity ladder, gauntlet, evidence
   ============================================================= */

const FORMULA_COMPONENTS = [
  {
    name: "Precision",
    nameZh: "精確度",
    weight: "40%",
    formula: "(1 − wild_fp_rate) × 100",
    meaning: "Measured false-positive rate on real-world corpora.",
    meaningZh: "在真實語料上量到的誤報率。",
  },
  {
    name: "Wild validation",
    nameZh: "野外驗證",
    weight: "30%",
    formula: "min(wild_samples / 10,000, 1) × 100",
    meaning: "How much real data the rule has survived.",
    meaningZh: "規則跑過多少真實資料仍然站得住。",
  },
  {
    name: "Coverage",
    nameZh: "涵蓋深度",
    weight: "20%",
    formula: "min(conditions / 5, 1) × 100",
    meaning: "Detection depth: the distinct attack layers covered.",
    meaningZh: "偵測深度，也就是涵蓋了幾個不同的攻擊層。",
  },
  {
    name: "Evasion docs",
    nameZh: "繞過紀錄",
    weight: "10%",
    formula: "min(documented_evasions / 5, 1) × 100",
    meaning: "Honest acknowledgment of known bypass techniques.",
    meaningZh: "老實記下已知的繞過手法。",
  },
];

const SCORE_BANDS = [
  { range: "90–100", band: "Very High", bandZh: "很高", use: "Blocking candidate; verify on your own traffic first", useZh: "可列為封鎖候選，先在自己的流量上驗證" },
  { range: "60–79", band: "Medium", bandZh: "中", use: "Alert-only with monitoring", useZh: "僅告警、持續監控" },
  { range: "<40", band: "Draft", bandZh: "草稿", use: "Do not deploy", useZh: "不得部署" },
];

// Canonical maturity ladder = the rule `status` field progression:
// draft, experimental, test, stable, deprecated. Keep this aligned with
// the glossary `maturity` entry.
const MATURITY_LEVELS = [
  {
    label: "draft",
    gate: "Valid schema · ≥1 TP + 1 TN · no ReDoS",
    gateZh: "schema 合法 · 至少 1 個 TP 和 1 個 TN · 沒有 ReDoS",
    deploy: "Not deployed",
    deployZh: "不部署",
  },
  {
    label: "experimental",
    gate: "3+ TP + 3+ TN · CI pass · OWASP + MITRE mapping encouraged (not required) · evasion tests encouraged (not required)",
    gateZh: "3 個以上 TP 和 3 個以上 TN · 通過 CI · 建議（不強制）對應 OWASP 與 MITRE · 建議（不強制）附繞過測試",
    deploy: "Alert-only",
    deployZh: "只告警",
  },
  {
    label: "test",
    gate: "Canary observation passed · wild FP measured · no unresolved false-positive reports in the canary window",
    gateZh: "通過 canary 觀察期 · 已量測野外誤報 · 觀察期內沒有未解決的誤報回報",
    deploy: "Alert-only, promotion candidate",
    deployZh: "只告警，可列為升級候選",
  },
  {
    label: "stable",
    gate: "Wild-validated (1,000+ samples) · FP rate ≤ 0.5% · human-verified provenance · ≥3 evasion tests",
    gateZh: "通過野外驗證（1,000 筆以上樣本）· 誤報率 ≤ 0.5% · 來源經人工確認 · 至少 3 個繞過測試",
    deploy: "Candidate for blocking; run it on your own traffic first",
    deployZh: "可以考慮拿來擋，先在自己的流量上跑過",
  },
  {
    label: "deprecated",
    gate: "Superseded or demoted · retained for provenance · engines MUST NOT enable by default",
    gateZh: "已被取代或降級 · 為保留來源紀錄而留著 · 引擎預設 MUST NOT 啟用",
    deploy: "Off by default",
    deployZh: "預設關閉",
  },
];

const LANES = [
  {
    lane: "enforce",
    word: "Narrowest",
    wordZh: "最窄",
    admits: "stable only",
    admitsZh: "僅 stable",
    detail:
      "Admits only rules whose maturity is stable. It gives up recall for precision, and it is the lane to use when a match blocks something. Run it on your own traffic before you turn blocking on.",
    detailZh:
      "只放行成熟度為 stable 的規則。用召回率換精確度，命中就要擋的話用這條。打開攔截之前，先在自己的流量上跑過。",
  },
  {
    lane: "alert",
    word: "Alert",
    wordZh: "告警",
    admits: "stable + test · for alerting",
    admitsZh: "stable + test · 用來告警",
    detail:
      "Adds promotion-candidate test rules, surfacing more of the attack surface. It is meant for alerts that a person reads.",
    detailZh: "納入晉升候選的 test 規則，給人看告警用，看得到的攻擊面比較大。",
  },
  {
    lane: "hunt",
    word: "Widest (default)",
    wordZh: "最寬（預設）",
    admits: "every effective rule, advisory",
    admitsZh: "全部生效規則，建議性",
    detail:
      "Runs every rule as an advisory signal, giving threat hunters maximum visibility. It flags more than the enforce lane does. The engine and the Claude Code hook do not block in this lane by default; the Mastra, OpenShell and NemoClaw adapters block high and critical matches unless their settings are changed.",
    detailZh:
      "把所有規則都當成建議性訊號打開，讓做威脅獵捕的人看得最多。標記的東西比 enforce 車道多。引擎和 Claude Code hook 在這條車道預設不封鎖；Mastra、OpenShell、NemoClaw 轉接器預設會擋 high 和 critical，可以在設定裡改。",
  },
];

// The path every rule takes today, whoever drafted it. Stages 2 to 4 are CI
// jobs in .github/workflows (validate.yml, rule-quality.yml, redos-gate.yml,
// re2-portability.yml, maturity-fp-gate.yml); stage 6 is publish.yml.
const GAUNTLET_STAGES = [
  {
    stage: "1",
    title: "Pull request",
    titleZh: "Pull request",
    detailZh: "規則來自 CVE 與安全公告掃描、benchmark 漏報挖掘和貢獻者。不管是人寫的還是 LLM 協助起草的，都要開 pull request 才能進 main。",
    detail:
      "Rules come from CVE and advisory sweeps, benchmark-miss mining and contributors. Whether a person or an LLM drafted it, a rule reaches main only through a pull request.",
  },
  {
    stage: "2",
    title: "Schema and own tests",
    titleZh: "Schema 與自身測試",
    detailZh: "規則要符合 schema，對應的框架條款要在允許清單裡，而且要抓到自己列出的每一個真陽性樣本。",
    detail:
      "The rule must match the schema, its framework mappings must be on the allowlists, and it must catch every true positive it lists.",
  },
  {
    stage: "3",
    title: "Benign corpus",
    titleZh: "良性語料",
    detailZh: "新規則在公開的良性 skill 語料和「提到攻擊但不是攻擊」的研究語料上都不能有誤報，也不能命中其他規則的真陰性樣本。",
    detail:
      "A new rule may not fire on the public benign skill corpus or on the corpus of text that mentions attacks without being one, and may not match any other rule's true negatives.",
  },
  {
    stage: "4",
    title: "Regex safety",
    titleZh: "Regex 安全",
    detailZh: "regex 要過 ReDoS 閘和 RE2 可攜性檢查。已知的舊問題記在 baseline 裡，數量只能減少，不能增加。",
    detail:
      "Regexes must pass the ReDoS gate and the RE2 portability check. Known older problems are tracked in a baseline that may shrink but not grow.",
  },
  {
    stage: "5",
    title: "Maintainer review",
    titleZh: "維護者審查",
    detailZh: "由維護者審查後合併。把規則升到 stable 的 PR，還要在良性語料上維持零誤報，否則 CI 不會過。",
    detail:
      "A maintainer reviews and merges. A pull request that promotes a rule to stable must also stay at zero false positives on the benign corpus, or CI fails.",
  },
  {
    stage: "6",
    title: "Staged release",
    titleZh: "分段發布",
    detailZh: "維護者推版本 tag 後，CI 把新版 stage 到 npm，再由維護者用 2FA 核准才會上線。",
    detail:
      "After a maintainer pushes a version tag, CI stages the release on npm, and it goes live only once a maintainer approves it with 2FA.",
  },
];

type Support = "yes" | "no" | "partial";

type ComparisonRow = {
  feature: string;
  featureZh: string;
  atr: Support;
  sigma: Support;
  yara: Support;
  owasp: Support;
  suricata: Support;
};

const STANDARDS: { key: keyof Omit<ComparisonRow, "feature" | "featureZh">; name: string }[] = [
  { key: "atr", name: "ATR" },
  { key: "sigma", name: "Sigma" },
  { key: "yara", name: "YARA" },
  { key: "owasp", name: "OWASP CRS" },
  { key: "suricata", name: "Suricata" },
];

const COMPARISON: ComparisonRow[] = [
  {
    feature: "Maturity ladder with explicit gates",
    featureZh: "成熟度階梯，每一階都有明確門檻",
    atr: "yes",
    sigma: "yes",
    yara: "no",
    owasp: "yes",
    suricata: "yes",
  },
  {
    feature: "Formula-based confidence score (0–100)",
    featureZh: "以公式計算的信心分數（0–100）",
    atr: "yes",
    sigma: "no",
    yara: "no",
    owasp: "no",
    suricata: "partial",
  },
  {
    feature: "Wild validation required for production",
    featureZh: "上正式環境前必須通過野外驗證",
    atr: "partial",
    sigma: "no",
    yara: "no",
    owasp: "no",
    suricata: "no",
  },
  {
    feature: "Per-field provenance tracking",
    featureZh: "逐欄位記錄來源",
    atr: "partial",
    sigma: "no",
    yara: "no",
    owasp: "no",
    suricata: "no",
  },
  {
    feature: "Automatic demotion on quality regression",
    featureZh: "品質退化時自動降級",
    atr: "partial",
    sigma: "no",
    yara: "no",
    owasp: "no",
    suricata: "no",
  },
  {
    feature: "Open-source reference implementation",
    featureZh: "開源的參考實作",
    atr: "yes",
    sigma: "yes",
    yara: "yes",
    owasp: "yes",
    suricata: "yes",
  },
];

const SUPPORT_WORD: Record<Support, { en: string; zh: string; tone: string }> = {
  yes: { en: "yes", zh: "有", tone: "text-ink" },
  partial: { en: "partial", zh: "部分", tone: "text-stone" },
  no: { en: "no", zh: "無", tone: "text-mist" },
};

function SupportWord({ v, zh }: { v: Support; zh: boolean }) {
  const w = SUPPORT_WORD[v];
  return <span className={w.tone}>{zh ? w.zh : w.en}</span>;
}

// Static evidence literals. This page does not bind to lib/stats.ts, so each
// figure carries an explicit "as of" date. Re-verify against data/stats.json
// before citing externally — rule/scan counts move.
const EVIDENCE = [
  { stat: "101,280", statZh: "101,280", label: "Real agent skills and MCP definitions scanned across 5 registries (engine v2.0.0, as of 2026-04-13)", labelZh: "在 5 個 registry 掃描過的真實 agent skill 與 MCP 定義（engine v2.0.0，截至 2026-04-13）" },
  { stat: "1,434", statZh: "1,434", label: "Items flagged by that scan (as of 2026-04-13)", labelZh: "那次掃描標記出的項目（截至 2026-04-13）" },
];

const RFC_URL =
  "https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/proposals/001-atr-quality-standard-rfc.md";

/* Shared type scale for this page (inner page: 48px title, serif section
   titles, sans body in ink and graphite, mono only for figures and code). */
const KICKER = "text-[13px] text-stone mb-3";
const H2 = "text-[30px] md:text-[36px] leading-[1.2] tracking-[-0.01em] text-ink mb-4 max-w-[760px]";
const INTRO = "text-[16px] text-graphite leading-[1.75] max-w-[720px] mb-8";
const BODY = "text-[15px] text-graphite leading-[1.75]";
const SUBHEAD = "text-[13px] text-stone mb-2";
const LINK = "text-[15px] text-blue underline underline-offset-[5px] decoration-1 hover:text-blue-hover";
const SECTION = "mb-20 md:mb-24";
const isFigure = (s: string) => /\d/.test(s);
const nowrap = (text: string) => <span className="whitespace-nowrap">{text}</span>;

/* =============================================================
   PAGE
   ============================================================= */

export default async function QualityStandardPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const installSpec = npmInstallSpec(await loadVersionLabels());

  return (
    <Phrased>
    <div className="pt-20 pb-16 px-6 md:px-14">
      {/* ── HERO ───────────────────────────────────────────── */}
      <section className="mb-16 md:mb-20">
        <Reveal>
          <div className={KICKER}>{zh ? "RFC-001 · 品質標準" : "RFC-001 · Quality Standard"}</div>
        </Reveal>
        <Reveal delay={0.1}>
          <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] text-ink mb-6 max-w-[860px] text-wrap">
            {zh ? (
              <>
                具備來源追溯的 <span className="whitespace-nowrap">AI agent</span> 規則品質標準
              </>
            ) : (
              "An AI agent rule standard with provenance tracking"
            )}
          </h1>
        </Reveal>
        <Reveal delay={0.2}>
          <p className="text-[17px] text-graphite leading-[1.75] max-w-[720px] mb-8">
            {zh
              ? "每條規則都有可以自己算的信心分數。現在規則要往上升一階，得先拿出那一階要求的證據。規則對應到哪個框架，可以在規則檔裡記下是誰標的。公式公開，程式碼開源，誰都能重算。"
              : "Every rule has a confidence score you can compute yourself, and under the current gates a rule moves up a level only on the evidence that level asks for. A rule file can record who set each framework mapping. The formula is public and the code is open source, so anyone can recompute it."}
          </p>
        </Reveal>
        {/* DocumentStatus banner — keeps this RFC-001 page aligned with /spec,
            /conformance. SPEC.md's own header says "Draft". */}
        <Reveal delay={0.25}>
          <div className="mb-8">
            <DocumentStatus locale={locale} statusOverride={zh ? "草案" : "Draft"} />
          </div>
        </Reveal>
        <Reveal delay={0.3}>
          <div className="flex flex-wrap items-baseline gap-x-8 gap-y-3">
            <a href={RFC_URL} target="_blank" rel="noopener noreferrer" className={LINK}>
              {zh ? "閱讀 RFC-001" : "Read RFC-001"}
              <Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
            <code className="font-data text-[13px] text-stone break-all">{`npm install ${installSpec}`}</code>
          </div>
        </Reveal>
      </section>

      {/* ── EVIDENCE ───────────────────────────────────────── */}
      <Reveal>
        <dl className={`border-t border-ink ${SECTION}`}>
          {EVIDENCE.map((e) => {
            const stat = zh ? e.statZh : e.stat;
            return (
              <div
                key={e.label}
                className="grid grid-cols-1 md:grid-cols-[200px_minmax(0,1fr)] gap-x-6 gap-y-1 py-4 border-b border-fog items-baseline"
              >
                <dt className={isFigure(stat) ? "font-data text-[15px] text-ink tabular-nums" : "text-[15px] text-ink"}>
                  {stat}
                </dt>
                <dd className={BODY}>{zh ? e.labelZh : e.label}</dd>
              </div>
            );
          })}
        </dl>
      </Reveal>

      {/* ── THE FORMULA ────────────────────────────────────── */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "公式" : "The formula"}</div>
          <h2 className={H2}>
            {zh ? "信心分數是數字，不是意見" : "Confidence is a number, not an opinion"}
          </h2>
          <p className={INTRO}>
            {zh
              ? "每個組成都由可測量的事實計算而來。公式是公開的，你可以自己跑。"
              : "Every component is computed from measurable facts. Run it yourself — the formula is public."}
          </p>
        </Reveal>

        <Reveal delay={0.1}>
          <div className="border-t border-ink py-4 overflow-x-auto">
            <code className="font-data text-[14px] text-ink whitespace-nowrap">
              confidence = 0.4 × precision + 0.3 × wild + 0.2 × coverage + 0.1 × evasion
            </code>
          </div>
        </Reveal>

        <Reveal delay={0.15}>
          <div className="border-t border-fog mb-10">
            <div className="hidden md:grid md:grid-cols-[200px_72px_320px_minmax(0,1fr)] gap-x-6 py-2 border-b border-fog text-[13px] text-stone">
              <span>{zh ? "組成" : "Component"}</span>
              <span>{zh ? "權重" : "Weight"}</span>
              <span>{zh ? "計算" : "Computed as"}</span>
              <span>{zh ? "量的是什麼" : "What it measures"}</span>
            </div>
            {FORMULA_COMPONENTS.map((c) => (
              <div
                key={c.name}
                className="grid grid-cols-[minmax(0,1fr)_56px] md:grid-cols-[200px_72px_320px_minmax(0,1fr)] gap-x-6 gap-y-1 py-4 border-b border-fog items-baseline"
              >
                <div className="text-[15px] text-ink">{zh ? c.nameZh : c.name}</div>
                <div className="font-data text-[14px] text-ink tabular-nums text-right md:text-left">{c.weight}</div>
                <code className="font-data text-[13px] text-graphite col-span-2 md:col-span-1 break-words">{c.formula}</code>
                <p className={`${BODY} col-span-2 md:col-span-1`}>{zh ? c.meaningZh : c.meaning}</p>
              </div>
            ))}
          </div>
        </Reveal>

        <Reveal>
          <div className={SUBHEAD}>{zh ? "分數怎麼用" : "What a score allows"}</div>
          <dl className="border-t border-fog">
            {SCORE_BANDS.map((b) => (
              <div
                key={b.range}
                className="grid grid-cols-[96px_minmax(0,1fr)] md:grid-cols-[200px_160px_minmax(0,1fr)] gap-x-6 gap-y-1 py-3 border-b border-fog items-baseline"
              >
                <dt className="font-data text-[14px] text-ink tabular-nums">{b.range}</dt>
                <dd className="text-[15px] text-stone">{zh ? b.bandZh : b.band}</dd>
                <dd className="text-[15px] text-ink col-start-2 md:col-start-auto">{zh ? b.useZh : b.use}</dd>
              </div>
            ))}
          </dl>
        </Reveal>
      </section>

      {/* ── TWO-DIMENSIONAL COMPLIANCE ─────────────────────── */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "核心差異" : "The differentiator"}</div>
          <h2 className={H2}>{zh ? "雙維度合規模型" : "Two-dimensional compliance model"}</h2>
          <p className={INTRO}>
            {zh
              ? "將「規則有沒有必要 metadata」與「誰驗證的」分開處理。LLM 只在撰寫階段參與；偵測核心本身是 deterministic regex / AST 比對，執行時不呼叫 LLM。"
              : "Separating 'does the rule have the metadata' from 'who verified it'. The LLM participates only at authoring time; the detection core itself is deterministic regex / AST matching and calls no LLM at evaluation time."}
          </p>
        </Reveal>

        <Reveal delay={0.1}>
          <dl className="border-t border-ink mb-10">
            {[
              {
                title: zh ? "維度 1：技術合規" : "Dimension 1: technical compliance",
                body: zh
                  ? "規則有沒有必要的 metadata？偵測條件、test cases、OWASP + MITRE 對應、false positive 文件。機器可在毫秒內驗證。"
                  : "Does the rule have the required metadata? Detection conditions, test cases, OWASP and MITRE references, false positive documentation. Machine-verifiable in under a millisecond.",
                code: "validateRuleMeetsStandard(rule)",
              },
              {
                title: zh ? "維度 2：信任合規" : "Dimension 2: trust compliance",
                body: zh
                  ? <>誰驗證了 metadata？{nowrap("human-reviewed")}、{nowrap("community-contributed")}、{nowrap("auto-generated")} 或 {nowrap("llm-generated")}。升級 stable 要求「已驗證來源」，不只是「有」。</>
                  : <>Who verified the metadata? {nowrap("human-reviewed")}, {nowrap("community-contributed")}, {nowrap("auto-generated")}, or {nowrap("llm-generated")}. Stable promotion requires verified provenance — not just presence.</>,
                code: "metadata_provenance: { mitre_atlas: human-reviewed }",
              },
            ].map((d) => (
              <div
                key={d.code}
                className="grid grid-cols-1 md:grid-cols-[260px_minmax(0,1fr)] gap-x-6 gap-y-2 py-5 border-b border-fog"
              >
                <dt className="text-[15px] text-ink">{d.title}</dt>
                <dd>
                  <p className={`${BODY} mb-2`}>{d.body}</p>
                  <code className="font-data text-[13px] text-stone break-words">{d.code}</code>
                </dd>
              </div>
            ))}
          </dl>
        </Reveal>

        <Reveal>
          <div className="max-w-[720px]">
            <h3 className="font-title text-[22px] text-ink mb-3">{zh ? "為什麼這件事重要" : "Why this matters"}</h3>
            <p className="text-[15px] text-ink leading-[1.75] mb-3">
              {zh
                ? "傳統的規則標準（Sigma、YARA、OWASP CRS）把合規看成二選一：有 metadata 就過，沒有就不過。結果廠商為了過關而補填 metadata，並沒有真的審核。"
                : "Traditional rule standards (Sigma, YARA, OWASP CRS) treat compliance as binary — either the metadata is there or it is not. This creates a perverse incentive: vendors pad metadata to pass the check without doing the underlying review work."}
            </p>
            <p className={BODY}>
              {zh
                ? "ATR 將這兩個維度分開。自動生成的對應可以通過 experimental 的門檻，方便快速迭代；現在要升到 stable 的規則，來源必須經過人工審查。"
                : "ATR separates the two dimensions. Auto-generated mappings can pass the experimental gate for fast iteration. A rule promoted to stable today must have its provenance reviewed by a person."}
            </p>
          </div>
        </Reveal>
      </section>

      {/* ── MATURITY LADDER ────────────────────────────────── */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "成熟度階梯" : "The ladder"}</div>
          <h2 className={H2}>
            {zh ? "往上升一階，要靠證據" : "A rule moves up on evidence"}
          </h2>
          <p className={INTRO}>
            {zh
              ? "階梯共五階：draft、experimental、test、stable、deprecated。每一階的晉升條件都明確，由機器檢查。現在規則靠累積的證據往上走，放得再久也不會自己升級；比這些門檻更早的 stable 規則還在補齊，進度寫在研究頁。品質退化時，系統會開 PR 把規則降級，由人審查後合併。"
              : "Five rungs: draft, experimental, test, stable, deprecated. Each gate is explicit and mechanical — a rule now moves up on the evidence it has accumulated, never on how long it has sat in the repository. Stable rules older than these gates are being brought up to them; the research page has the progress. When quality regresses, a pull request demotes the rule, and a person reviews it before it merges."}
          </p>
        </Reveal>

        <Reveal delay={0.1}>
          <div className="border-t border-ink mb-10">
            <div className="hidden md:grid md:grid-cols-[160px_minmax(0,1fr)_240px] gap-x-6 py-2 border-b border-fog text-[13px] text-stone">
              <span>{zh ? "成熟度" : "Maturity"}</span>
              <span>{zh ? "晉升門檻" : "Promotion gate"}</span>
              <span>{zh ? "部署建議" : "Deployment guidance"}</span>
            </div>
            {MATURITY_LEVELS.map((m) => (
              <div
                key={m.label}
                className="grid grid-cols-1 md:grid-cols-[160px_minmax(0,1fr)_240px] gap-x-6 gap-y-1.5 py-4 border-b border-fog items-baseline"
              >
                <div className="font-data text-[14px] text-ink">{m.label}</div>
                <p className="text-[15px] text-ink leading-[1.7]">
                  <span className="md:hidden text-[13px] text-stone mr-2">{zh ? "晉升門檻" : "Gate"}</span>
                  {zh ? m.gateZh : m.gate}
                </p>
                <p className="text-[15px] text-graphite leading-[1.7]">
                  <span className="md:hidden text-[13px] text-stone mr-2">{zh ? "部署" : "Deploy"}</span>
                  {zh ? m.deployZh : m.deploy}
                </p>
              </div>
            ))}
          </div>
        </Reveal>

        <Reveal>
          <div className="max-w-[720px]">
            <h3 className="font-title text-[22px] text-ink mb-3">{zh ? "降級" : "Demotion"}</h3>
            <p className={BODY}>
              {zh
                ? "每週把每條 stable 規則對目前整份良性語料重跑一次。只要命中任何一筆良性樣本，就自動開 PR 把它從 stable 降到 test，退出封鎖車道，但仍在 alert 和 hunt 車道告警。這個 PR 跟其他規則改動一樣，要過 CI、由人審查後才合併。良性語料會收進確認過的誤報回報，所以會一直變大。"
                : "Every week each stable rule is re-run against the whole current benign corpus. A rule that matches any benign sample is demoted from stable to test in an automatically opened pull request: it leaves the blocking lane but keeps alerting in the alert and hunt lanes. That pull request goes through CI and human review like any other rule change. The benign corpus grows as confirmed false-positive reports are added to it."}
            </p>
          </div>
        </Reveal>
      </section>

      {/* ── DETECTION LANES ───────────────────────────────────
          v3.5.0: the maturity ladder above drives three lanes. */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "偵測車道" : "Detection lanes"}</div>
          <h2 className={H2}>
            {zh ? "成熟度決定一條規則被允許做什麼" : "Maturity decides what a rule is allowed to do"}
          </h2>
          <p className={INTRO}>
            {zh
              ? "階梯不只是標籤，它決定了三條偵測車道。每條車道都是一個取捨：放行哪些成熟度，能容忍多少誤報。"
              : "The ladder is not just a label — it drives three detection lanes. Each lane is an explicit tradeoff between which maturities it admits and how much false positive it tolerates."}
          </p>
        </Reveal>

        <Reveal delay={0.1}>
          <dl className="border-t border-ink mb-10">
            {LANES.map((l) => (
              <div
                key={l.lane}
                className="grid grid-cols-1 md:grid-cols-[260px_minmax(0,1fr)] gap-x-6 gap-y-2 py-5 border-b border-fog"
              >
                <dt>
                  <div className="text-[15px] text-ink">
                    <span className="font-data">{l.lane}</span>
                    {zh ? " 車道" : " lane"}
                    <span className="text-stone">{" · "}{zh ? l.wordZh : l.word}</span>
                  </div>
                  <div className="text-[13px] text-stone mt-1">{zh ? l.admitsZh : l.admits}</div>
                </dt>
                <dd className={BODY}>{zh ? l.detailZh : l.detail}</dd>
              </div>
            ))}
          </dl>
        </Reveal>

      </section>

      {/* ── THE GAUNTLET ───────────────────────────────────── */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "六道關卡" : "The gauntlet"}</div>
          <h2 className={H2}>
            {zh ? "一條規則從 PR 到 npm 要過六關" : "Six steps between a pull request and npm"}
          </h2>
          <p className={INTRO}>
            {zh
              ? "每條規則都走同一條路，不管是誰起草的。第 2 到第 4 關是 CI 自動檢查，條件都寫在公開的 workflow 裡。"
              : "Every rule takes the same path, whoever drafted it. Steps 2 to 4 run in CI, and their criteria are in the public workflows."}
          </p>
        </Reveal>

        <Reveal delay={0.1}>
          <ol className="border-t border-ink">
            {GAUNTLET_STAGES.map((s) => (
              <li
                key={s.stage}
                className="grid grid-cols-[40px_minmax(0,1fr)] md:grid-cols-[48px_212px_minmax(0,1fr)] gap-x-6 gap-y-1 py-4 border-b border-fog items-baseline"
              >
                <span className="font-data text-[14px] text-stone tabular-nums">{s.stage}</span>
                <h3 className="text-[15px] text-ink font-normal">{zh ? s.titleZh : s.title}</h3>
                <p className={`${BODY} col-start-2 md:col-start-auto`}>{zh ? s.detailZh : s.detail}</p>
              </li>
            ))}
          </ol>
        </Reveal>
      </section>

      {/* ── COMPARISON ─────────────────────────────────────── */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "同業比較" : "The landscape"}</div>
          <h2 className={H2}>
            {zh ? "ATR 與既有規則標準的比較" : "How ATR compares to existing rule standards"}
          </h2>
          <p className={INTRO}>
            {zh
              ? "Sigma、YARA、OWASP CRS、Suricata 分別為惡意軟體、SIEM、WAF、IDS 做過規則品質這件事。AI agent 還沒有同類的標準。"
              : "Sigma, YARA, OWASP CRS, and Suricata solved this for malware, SIEM, WAF, and IDS. AI agents do not have an equivalent standard yet."}
          </p>
        </Reveal>

        <Reveal>
          {/* Desktop: one table. Phone: one row per feature, one line per standard. */}
          <table className="hidden md:table w-full border-t border-ink mb-5">
            <thead>
              <tr className="border-b border-fog">
                <th className="text-left text-[13px] text-stone font-normal py-2 pr-6">{zh ? "功能" : "Feature"}</th>
                {STANDARDS.map((s) => (
                  <th key={s.key} className="text-left text-[13px] text-stone font-normal py-2 px-3 whitespace-nowrap">
                    {s.name}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {COMPARISON.map((row) => (
                <tr key={row.feature} className="border-b border-fog">
                  <td className="py-3 pr-6 text-[15px] text-ink">{zh ? row.featureZh : row.feature}</td>
                  {STANDARDS.map((s) => (
                    <td key={s.key} className="py-3 px-3 text-[15px]">
                      <SupportWord v={row[s.key]} zh={zh} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          <dl className="md:hidden border-t border-ink mb-5">
            {COMPARISON.map((row) => (
              <div key={row.feature} className="py-4 border-b border-fog">
                <dt className="text-[15px] text-ink mb-2">{zh ? row.featureZh : row.feature}</dt>
                <dd className="grid grid-cols-[112px_minmax(0,1fr)] gap-y-0.5 text-[14px]">
                  {STANDARDS.map((s) => (
                    <div key={s.key} className="contents">
                      <span className="text-stone">{s.name}</span>
                      <SupportWord v={row[s.key]} zh={zh} />
                    </div>
                  ))}
                </dd>
              </div>
            ))}
          </dl>
          <p className="text-[14px] text-stone leading-[1.7] max-w-[720px]">
            {zh
              ? "標成「部分」的三項，是 RFC-001 寫了要求、規則還在補齊的地方。降級要開 PR，由人審過才合併。"
              : "The three marked partial are requirements in RFC-001 that the rules are still being brought up to. Demotion goes through a pull request that a person reviews."}{" "}
            <a href={`/${locale}/research#limits`} className="text-blue underline underline-offset-4 hover:text-blue-hover">{zh ? "看做到哪裡" : "How far that has got"}</a>
          </p>
        </Reveal>
      </section>

      {/* ── VERIFY IT YOURSELF ─────────────────────────────── */}
      <section className={SECTION}>
        <Reveal>
          <div className={KICKER}>{zh ? "自己驗證" : "Verify it yourself"}</div>
          <h2 className={H2}>{zh ? "不用信任誰，自己跑驗證器" : "Run the validator yourself"}</h2>
          <p className={INTRO}>
            {zh
              ? "每個函式都是純函式，開源，有文件。你可以在一分鐘內為自己的規則（或 ATR 的規則）算出分數。"
              : "Every function is pure, open-source, and documented. Score your own rules — or ours — in under a minute."}
          </p>
        </Reveal>

        <Reveal>
          <div className={SUBHEAD}>{zh ? "安裝" : "Install"}</div>
          <pre className="font-data text-[13px] md:text-[14px] text-ink border-t border-b border-fog py-4 mb-8 overflow-x-auto">
            {`npm install ${installSpec}`}
          </pre>
          <div className={SUBHEAD}>{zh ? "為任何規則計算分數" : "Score any rule"}</div>
          <pre className="font-data text-[13px] md:text-[14px] text-ink border-t border-b border-fog py-4 overflow-x-auto leading-relaxed">
{`import {
  parseATRRule,
  computeConfidence,
  validateRuleMeetsStandard,
} from 'agent-threat-rules/quality';

const rule = parseATRRule(yamlContent);
const score = computeConfidence(rule);
const gate = validateRuleMeetsStandard(rule, 'stable');

console.log('Confidence:', score.total);    // 0-100
console.log('Passes stable:', gate.passed);
console.log('Issues:', gate.issues);`}
          </pre>
        </Reveal>
      </section>

      {/* ── CLOSING ─────────────────────────────────────────── */}
      <Reveal>
        <section className="border-t border-ink pt-8 md:pt-10">
          <h2 className={H2}>
            {zh ? "公式公開，人人可以重算。" : "The formula is public, and anyone can recompute it."}
          </h2>
          <p className="text-[16px] text-graphite leading-[1.75] max-w-[720px] mb-6">
            {zh
              ? "公式和計分函式庫都公開。任何掃描器都能用同一個函式庫、同樣的維度替規則計分，自己驗證結果。"
              : "The formula and the scoring library are public. Any scanner can score rules on the same axes with the same library and check the result itself."}
          </p>
          <div className="flex flex-wrap items-baseline gap-x-8 gap-y-3">
            <a href={RFC_URL} target="_blank" rel="noopener noreferrer" className={LINK}>
              {zh ? "閱讀 RFC" : "Read the RFC"}
              <Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
            <a href={`/${locale}/rules`} className={LINK}>
              {zh ? "瀏覽規則" : "Browse rules"}
              <Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
            </a>
          </div>
          <p className="text-[13px] text-stone leading-[1.7] mt-10 max-w-[720px]">
            {zh
              ? "利益揭露：維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
              : "Interests: the maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
          </p>
        </section>
      </Reveal>
    </div>
    </Phrased>
  );
}
