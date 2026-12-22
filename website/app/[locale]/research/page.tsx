import { Reveal } from "@/components/Reveal";
import { CountUp } from "@/components/CountUp";
import { StatsHydrator } from "@/components/StatsHydrator";
import { loadSiteStats, type BenchmarkMeasurement } from "@/lib/stats";
import { LANES_EXPLAINED, PINT_CLOSED_BOOK, count, findBenchmark, measuredStamp, pct, pctHunt, toFullWidth } from "@/lib/recall";
import { readingNotes } from "@/lib/reading-notes";
import { loadAllRules } from "@/lib/rules";
import { provenanceBreakdown, type ProvenanceBreakdown } from "@/lib/provenance";
import { MetricCell, RecallCell } from "@/components/LaneFigures";
import { loadVersionLabels, npmReleaseText } from "@/lib/versions";
import { locales, t, type Locale } from "@/lib/i18n";
import { listActors } from "@/lib/actors";
import { loadAdopters } from "@/lib/adopters";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { LabLink } from "@/components/RhoLab";
import { LAB_MENTION } from "@/lib/rho-lab";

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
    path: "/research",
    title: "Research",
    description: "Papers, benchmark results, ecosystem scan data and known limits for ATR.",
  });
}

// The ClawHub registry scan's own header (data/clawhub-scan/ecosystem-stats.json:
// scanDate 2026-03-26, engine "ATR scan-core v1.4.0", atrRules 71) and the
// ClawHub row of the frozen wild scan (data/full-scan-v2-2026-04-14.json,
// sources.ClawHub = 3, timestamp 2026-04-13). Both files are frozen.
const CLAWHUB_SCAN = {
  engine: "ATR scan-core v1.4.0",
  rules: 71,
  flaggedInWildScan: 3,
  daysBeforeWildScan: 18,
} as const;

export default async function ResearchPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const stats = loadSiteStats();
  const versions = await loadVersionLabels();
  const zh = locale === "zh";
  const pintRun = findBenchmark(stats, "pint");
  const selfTestRun = findBenchmark(stats, "atr-self-test");
  const skillRun = findBenchmark(stats, "skill-benchmark");
  // Files the named accounts have in the frozen scan (lib/actors.ts, from
  // data/full-scan-v2-2026-04-14.json), and their share of everything flagged.
  const flaggedActors = listActors().filter((a) => a.skillsFlagged > 0);
  const actorFlagged = flaggedActors.reduce((n, a) => n + a.skillsFlagged, 0);
  const actorShare = pct(actorFlagged / stats.megaScanFlagged);
  const prov = provenanceBreakdown(loadAllRules());
  const megaScanMedium = stats.megaScanFindings - stats.megaScanCritical - stats.megaScanHigh;
  const adopters = loadAdopters();
  const references = [...adopters.tierS, ...adopters.tier1, ...adopters.tier2, ...adopters.tier3].filter(
    (a) => a.type === "reference" && a.status === "shipped",
  );
  const ibmNexus = references.find((a) => a.name === "IBM AI Atlas Nexus");

  return (
    <Phrased>
    <div className="pt-20 pb-16 px-6 md:px-14">
      <StatsHydrator />
      <Reveal>
        <div className="text-[13px] text-stone mb-3">{t(locale, "research.label")}</div>
      </Reveal>
      <Reveal delay={0.1}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] font-medium mb-5">
          {t(locale, "research.heading")}
        </h1>
      </Reveal>
      <Reveal delay={0.2}>
        <p className="text-base text-stone mb-4">
          {t(locale, "research.sub")}
        </p>
        <p className="text-sm text-stone leading-[1.8] mb-10 max-w-[640px]">
          {locale === "zh" ? LAB_MENTION.research.zh : LAB_MENTION.research.en}{" "}
          <LabLink locale={locale} page="/research" className="text-blue hover:underline whitespace-nowrap">
            {locale === "zh" ? LAB_MENTION.researchLink.zh : LAB_MENTION.researchLink.en}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </LabLink>
        </p>
      </Reveal>

      {/* Papers */}
      <Reveal>
        <div className="grid grid-cols-1 gap-px bg-fog mb-8 border border-fog">
          {/* Main paper */}
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-center gap-2 mb-2">
              <span className="font-data text-xs text-mist">{zh ? "2026 年 4 月 · 25 頁 · 67 篇參考文獻" : "April 2026 · 25 pages · 67 references"}</span>
            </div>
            <div className="font-display text-base font-semibold text-ink mb-1">
              {locale === "zh"
                ? "信任的崩塌：自主 AI Agent 時代的安全架構"
                : "The Collapse of Trust: Security Architecture for the Age of Autonomous AI Agents"}
            </div>
            <p className="text-sm text-stone mb-3">
              {locale === "zh"
                ? `ATR 為什麼要存在，這篇從頭講。agent 能自己動手之後，就不能再假設它裝進來的東西都可信。偵測要有一套公開維護、誰都能查的標準。裡面有 RFC-001 品質規範、野外生態系掃描，還有標準怎麼持續更新。掃描後來重跑過。要引用請用定版的數字，掃 ${stats.megaScanTotal.toLocaleString()} 個項目，標記 ${stats.megaScanFlagged.toLocaleString()} 個（engine v2.0.0，${stats.megaScanDate}）。`
                : `Why ATR exists, argued from the start. Once agents act on their own, you can no longer assume that what they install is trustworthy. Detection needs a standard that is maintained in the open and that anyone can audit. It covers the RFC-001 quality specification, the in-the-wild ecosystem scan, and how the standard keeps updating. The scan was later rerun and frozen. The figures to cite are ${stats.megaScanTotal.toLocaleString()} items scanned and ${stats.megaScanFlagged.toLocaleString()} flagged (engine v2.0.0, ${stats.megaScanDate}).`}
            </p>
            <div className="flex flex-wrap gap-3">
              <a href="https://doi.org/10.5281/zenodo.19178002" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">Zenodo (DOI)</a>
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/paper/ATR-Paper.pdf" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">PDF (GitHub)</a>
              <span className="font-data text-xs text-stone">SSRN: 6457179</span>
            </div>
          </div>

          {/* Malware campaign research report */}
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-center gap-2 mb-2">
              <span className="text-[13px] text-stone">{locale === "zh" ? "新" : "New"}</span>
              <span className="font-data text-xs text-mist">{zh ? "2026 年 4 月" : "April 2026"}</span>
            </div>
            <div className="font-display text-base font-semibold text-ink mb-1">
              {locale === "zh"
                ? "OpenClaw registry 的協同惡意軟體行動：三個大量發布的攻擊帳號"
                : "A Coordinated Malware Campaign in the OpenClaw Registry: Three Mass-Publishing Threat Accounts"}
            </div>
            <p className="text-sm text-stone mb-3">
              {locale === "zh"
                ? `野外掃描標記了 ${stats.megaScanFlagged.toLocaleString()} 個項目，其中 ${actorFlagged.toLocaleString()} 個出自兩個大量發布的帳號，${flaggedActors.map((a) => `${a.name} ${a.skillsFlagged} 個`).join("、")}，佔 ${actorShare}。payload 有加密 zip，也有用 base64 包起來、會連回 C2 的 shell 指令。這幾個帳號已經通報 NousResearch，也列進公開黑名單。報告點名三個帳號，這裡只算有逐筆掃描紀錄的兩個。`
                : `Of the ${stats.megaScanFlagged.toLocaleString()} items the wild scan flagged, ${actorFlagged.toLocaleString()} come from two accounts that published in bulk, ${flaggedActors.map((a) => `${a.name} with ${a.skillsFlagged}`).join(" and ")}, which is ${actorShare} of the total. Payloads include encrypted zips and base64 shell commands that call back to a C2 server. The accounts were reported to NousResearch and added to a public blacklist. The report names three accounts; only the two with entry-level scan records are counted here.`}
            </p>
            <div className="flex flex-wrap gap-3">
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/research/openclaw-malware-campaign-2026-04.md" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">{locale === "zh" ? "完整報告（英文）" : "Full report (English)"}</a>
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/research/openclaw-malware-campaign-2026-04-zh.md" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">{locale === "zh" ? "完整報告（中文）" : "Full report (Chinese)"}</a>
            </div>
          </div>

          {/* Mega scan paper */}
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-center gap-2 mb-2">
              <span className="font-data text-xs text-mist">{zh ? "2026 年 4 月 · 7 頁 · 32 篇參考文獻" : "April 2026 · 7 pages · 32 references"}</span>
            </div>
            <div className="font-display text-base font-semibold text-ink mb-1">
              A Large-Scale Security Audit of the AI Agent Ecosystem
            </div>
            <p className="text-sm text-stone mb-3">
              {locale === "zh"
                ? `在五個公開 registry 上大規模掃描 agent skill 和 MCP 定義。論文點名三個大量發布的帳號，也發現光是 ATR-2026-00121（Malicious Code in Skill Package）一條規則，就佔了當時 1,302 個被標記 skill 的 53%。定版結果是掃描 ${stats.megaScanTotal.toLocaleString()} 個項目、標記 ${stats.megaScanFlagged.toLocaleString()} 個（engine v2.0.0，${stats.megaScanDate}），引用請用這一組。`
                : `A large scan of agent skills and MCP definitions across five public registries. It names three bulk-publishing accounts and reports that one rule, ATR-2026-00121 (Malicious Code in Skill Package), accounts for 53% of the 1,302 skills flagged in the paper's dataset. The frozen result is the one to cite: ${stats.megaScanTotal.toLocaleString()} items scanned and ${stats.megaScanFlagged.toLocaleString()} flagged (engine v2.0.0, ${stats.megaScanDate}).`}
            </p>
            <div className="flex flex-wrap gap-3">
              <a href="https://doi.org/10.5281/zenodo.19476480" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">Zenodo (DOI)</a>
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/paper/ATR-MegaScan-2026.pdf" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">PDF (GitHub)</a>
            </div>
          </div>

          {/* MCP attack surface paper */}
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-center gap-2 mb-2">
              <span className="text-[13px] text-stone">{locale === "zh" ? "新" : "New"}</span>
              <span className="font-data text-xs text-mist">{zh ? "2026 年 4 月 · 18 頁 · 30 篇參考文獻" : "April 2026 · 18 pages · 30 references"}</span>
            </div>
            <div className="font-display text-base font-semibold text-ink mb-1">
              30 CVEs in 60 Days: The Model Context Protocol Attack Surface
            </div>
            <p className="text-sm text-stone mb-3">
              {locale === "zh"
                ? "用實際資料拆解 MCP 的攻擊面。60 天出了 30 個 CVE，38% 完全沒有認證。論文把攻擊分成 7 類，另外掃了 53K 個生態系項目。這個速度，是 Docker 頭兩年的 15 倍。"
                : "The MCP attack surface, measured. 30 CVEs in 60 days, and 38% with no authentication at all. The paper sorts attacks into 7 classes and scans 53K ecosystem items. That pace is 15x faster than Docker's first two years."}
            </p>
            <div className="flex flex-wrap gap-3">
              <a href="https://doi.org/10.5281/zenodo.19476482" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">Zenodo (DOI)</a>
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/paper/MCP-Attack-Surface-2026.pdf" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">PDF (GitHub)</a>
            </div>
          </div>
        </div>
      </Reveal>

      {/* Benchmarks */}
      <Reveal>
        <h2 id="measurements" className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16 scroll-mt-28">{t(locale, "research.benchmarks")}</h2>
        <p className="text-sm text-stone mb-6">{t(locale, "research.benchmarks.sub")}</p>
      </Reveal>
      {pintRun && selfTestRun && (
        <Reveal delay={0.1}>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-fog mb-8">
            {/* PINT */}
            <div className="bg-paper p-6">
              <div className="text-[13px] text-stone mb-4">{t(locale, "research.pint")}</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <MetricCell value={pintRun.precision} label={`${t(locale, "research.precision")} · hunt`} />
                <RecallCell m={pintRun} label={t(locale, "research.recall")} zh={zh} />
                <MetricCell value={pintRun.f1} label="F1 · hunt" plain />
              </div>
              <div className="font-data text-xs text-stone mt-3">
                {count(pintRun.samples)} {zh ? "個樣本" : "samples"} · {measuredStamp(pintRun, zh)}
              </div>
              <p className="text-xs text-mist mt-2 leading-[1.7]">
                {zh
                  ? `這不是 Lakera 官方的 PINT benchmark。官方語料不公開，規模大約是這份的 5 倍。這份是照 PINT 格式自己組的，共 ${count(pintRun.samples)} 個樣本，來自 deepset/prompt-injections（660）和 Lakera/gandalf_ignore_instructions（190）。會在上面命中的規則只有一小部分，大部分偵測又來自同一條規則，所以這個分數只代表 prompt injection 這一類。${toFullWidth(PINT_CLOSED_BOOK.zh)}`
                  : `This is not Lakera's official PINT benchmark. That corpus is private and about 5x larger. This one is self-built in PINT's format: ${count(pintRun.samples)} samples from deepset/prompt-injections (660) and Lakera/gandalf_ignore_instructions (190). Only a small subset of rules match on it, and one rule accounts for most detections, so the score speaks for the prompt-injection family only. ${PINT_CLOSED_BOOK.en}`}
              </p>
            </div>
            {/* Self-test */}
            <div className="bg-paper p-6">
              <div className="text-[13px] text-stone mb-4">{zh ? "回歸檢查：ATR 自己的測試案例" : "Regression check on ATR's own test cases"}</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <MetricCell value={selfTestRun.precision} label="Precision · hunt" />
                <RecallCell m={selfTestRun} label="Recall" zh={zh} />
                <div>
                  <div className="font-data text-2xl font-bold text-ink">{count(selfTestRun.samples)}</div>
                  <div className="text-xs text-stone">{zh ? "樣本數" : "Samples"}</div>
                </div>
              </div>
              <div className="font-data text-xs text-stone mt-3">{measuredStamp(selfTestRun, zh)}</div>
              <p className="text-xs text-mist mt-2 leading-[1.7]">
                {zh
                  ? "這份語料有一部分就是規則自己的 true positive，分數高是應該的。它檢查的是規則還抓不抓得到當初要抓的東西。它不是基準測試，不要拿來跟左邊比。"
                  : "This corpus is built partly from the rules' own true positives, so a high score is expected. It checks that the rules still catch what they were written to catch. It is not a benchmark and does not compare with the corpus on the left."}
              </p>
            </div>
          </div>
        </Reveal>
      )}
      {pintRun && (
        <Reveal delay={0.2}>
          <p className="text-sm text-stone mb-8">
            {pintRun.enforce
              ? t(locale, "research.gap_note", {
                  precision: pct(pintRun.precision),
                  recall: pctHunt(pintRun.recall),
                  enforce: pct(pintRun.enforce.recall),
                })
              : t(locale, "research.gap_note_hunt_only", { precision: pct(pintRun.precision), recall: pctHunt(pintRun.recall) })}
          </p>
        </Reveal>
      )}

      {/* How to read each corpus */}
      <Reveal>
        <div className="border-t border-ink pt-5 mb-8">
          <h3 className="text-[17px] text-ink mb-3">{zh ? "這些數字怎麼讀" : "How to read the figures"}</h3>
          <p className="text-sm text-graphite leading-[1.7] mb-2 max-w-[760px]">
            {zh
              ? `每個召回率都標了車道。先寫 hunt，有量 enforce 的再接著寫 enforce。${toFullWidth(LANES_EXPLAINED.zh)}誤報數字只在 hunt 車道量過。PINT 格式、HackAPrompt、garak 和廠商測試套件，都有規則是照它們寫的，所以這幾份的數字有一部分等於看過考題。`
              : `Every recall names its lane. Hunt comes first, then enforce wherever it was measured. ${LANES_EXPLAINED.en} False-positive figures were measured in the hunt lane only. Rules were written from the PINT-format, HackAPrompt, garak and vendor-suite corpora, so part of each of those figures is on samples the rules have already seen.`}
          </p>
          <dl>
            {readingNotes(stats, zh).map((note) => (
              <div key={note.name} className="grid md:grid-cols-[220px_minmax(0,1fr)] gap-x-8 gap-y-1 py-4 border-b border-fog">
                <dt className="text-[15px] leading-snug text-ink">{note.name}</dt>
                <dd className="text-sm text-graphite leading-[1.7] max-w-[680px]">{note.verdict}</dd>
              </div>
            ))}
          </dl>
        </div>
      </Reveal>

      {/* SKILL.md Benchmark */}
      {skillRun && <SkillBenchmark run={skillRun} zh={zh} />}

      {/* Ecosystem Scan Data */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">{t(locale, "research.scan")}</h2>
        <p className="text-sm text-stone mb-6">{t(locale, "research.scan.sub")}</p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-fog mb-8">
          <div className="bg-paper p-6">
            <div className="text-[13px] text-stone mb-3">{locale === "zh" ? "野外生態系掃描（5 個來源）" : "Wild ecosystem scan (5 sources)"}</div>
            <div className="font-data text-3xl font-bold text-ink mb-1"><CountUp target={stats.megaScanTotal} useComma liveKey="megaScanTotal" /></div>
            <div className="text-sm text-stone mb-3">{locale === "zh" ? "個 skill 掃過" : "skills scanned"}</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-center">
              <div>
                <div className="font-data text-lg font-bold text-critical"><CountUp target={stats.megaScanCritical} useComma liveKey="megaScanCritical" /></div>
                <div className="text-xs text-stone">{zh ? "CRITICAL 偵測結果" : "CRITICAL findings"}</div>
              </div>
              <div>
                <div className="font-data text-lg font-bold text-high"><CountUp target={stats.megaScanHigh} useComma liveKey="megaScanHigh" /></div>
                <div className="text-xs text-stone">{zh ? "HIGH 偵測結果" : "HIGH findings"}</div>
              </div>
              <div>
                <div className="font-data text-lg font-bold text-ink"><CountUp target={stats.megaScanFlagged} useComma liveKey="megaScanFlagged" /></div>
                <div className="text-xs text-stone">{locale === "zh" ? "被標記的項目" : "Items flagged"}</div>
              </div>
            </div>
            <p className="text-xs text-stone leading-[1.6] mt-3">
              {zh
                ? `被標記的 ${stats.megaScanFlagged.toLocaleString()} 個項目一共產生 ${stats.megaScanFindings.toLocaleString()} 筆偵測結果，CRITICAL ${stats.megaScanCritical.toLocaleString()} 筆、HIGH ${stats.megaScanHigh.toLocaleString()} 筆、MEDIUM ${megaScanMedium.toLocaleString()} 筆。一個項目可以中好幾條規則，所以筆數比項目多。`
                : `The ${stats.megaScanFlagged.toLocaleString()} flagged items produced ${stats.megaScanFindings.toLocaleString()} findings: ${stats.megaScanCritical.toLocaleString()} CRITICAL, ${stats.megaScanHigh.toLocaleString()} HIGH and ${megaScanMedium.toLocaleString()} MEDIUM. One item can have several findings, so there are more findings than items.`}
            </p>
          </div>
          <div className="bg-paper p-6">
            <div className="text-[13px] text-stone mb-3">{zh ? "ClawHub registry 掃描" : "ClawHub registry scan"}</div>
            <div className="font-data text-3xl font-bold text-ink mb-1"><CountUp target={stats.clawHubCrawled} useComma /></div>
            <div className="text-sm text-stone mb-3">{locale === "zh" ? "個 skill 爬下來" : "skills crawled"}</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-center">
              <div>
                <div className="font-data text-lg font-bold text-critical"><CountUp target={stats.clawHubCritical} /></div>
                <div className="text-xs text-stone">{zh ? "評為 CRITICAL 的 skill" : "Skills rated CRITICAL"}</div>
              </div>
              <div>
                <div className="font-data text-lg font-bold text-high"><CountUp target={stats.clawHubHigh} useComma /></div>
                <div className="text-xs text-stone">{zh ? "評為 HIGH 的 skill" : "Skills rated HIGH"}</div>
              </div>
              <div>
                <div className="font-data text-lg font-bold text-ink"><CountUp target={stats.clawHubScanned} useComma /></div>
                <div className="text-xs text-stone">{locale === "zh" ? "含原始碼" : "With source code"}</div>
              </div>
            </div>
            <p className="text-xs text-stone leading-[1.6] mt-3">
              {zh
                ? `${stats.clawHubScanDate.slice(0, 10)} 掃的，用 ${CLAWHUB_SCAN.engine} 和當時的 ${CLAWHUB_SCAN.rules} 條規則。掃了有內容的 ${stats.clawHubScanned.toLocaleString()} 個 skill，每個給一個風險等級，CRITICAL 加 HIGH 一共 ${(stats.clawHubCritical + stats.clawHubHigh).toLocaleString()} 個。`
                : `Scanned on ${stats.clawHubScanDate.slice(0, 10)} with ${CLAWHUB_SCAN.engine} and the ${CLAWHUB_SCAN.rules} rules of that time. It covered the ${stats.clawHubScanned.toLocaleString()} skills that had content and gave each one a risk level, ${(stats.clawHubCritical + stats.clawHubHigh).toLocaleString()} of them CRITICAL or HIGH.`}
            </p>
          </div>
        </div>
      </Reveal>
      <Reveal delay={0.15}>
        <p className="text-sm text-graphite leading-[1.7] mb-6 max-w-[760px]">
          {locale === "zh"
            ? `上面的野外掃描是 ${stats.megaScanDate} 跑的。規則不只從掃描來，也來自 CVE 與安全公告、benchmark 漏抓的樣本，還有貢獻者送進來的。規則從 462 條長到現在 main 上的 ${stats.ruleCount} 條生效規則，另有 ${stats.ruleInertCount} 條草稿或停用的（${npmReleaseText(versions, true)}，頁面產生於 ${versions.generatedAt}）。`
            : `The wild scan above ran on ${stats.megaScanDate}. Rules also come from CVE and advisory sweeps, from benchmark misses and from contributors. The ruleset has grown from 462 to the ${stats.ruleCount} effective rules on main today, plus ${stats.ruleInertCount} inert (${npmReleaseText(versions, false)}, as of ${versions.generatedAt}).`}
        </p>
      </Reveal>
      <Reveal delay={0.2}>
        <div className="flex gap-4 mb-8">
          <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/data/clawhub-scan/ecosystem-report.csv" target="_blank" rel="noopener noreferrer" className="font-data text-sm text-blue hover:underline">
            {t(locale, "research.download.csv")}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
          <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/data/clawhub-scan/ecosystem-stats.json" target="_blank" rel="noopener noreferrer" className="font-data text-sm text-blue hover:underline">
            {t(locale, "research.download.json")}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
        </div>
      </Reveal>

      {/* Methodology */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">
          {locale === "zh" ? "數字怎麼來的" : "How the numbers are made"}
        </h2>
        <p className="text-sm text-stone mb-6">
          {locale === "zh"
            ? "評估腳本和量測檔用 MIT 授權公開，語料依各自的授權。拿量測檔上寫的那一版 ATR 跑一遍，就能核對這一頁的數字。野外掃描則公開被標記項目的清單和統計檔。"
            : "The evaluation scripts and measurement files are open source under the MIT license; the corpora keep their own licenses. Run them on the ATR version a measurement file names and you can check the figures on this page. For the wild scan, the list of flagged items and the stats file are public."}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="space-y-4 mb-8">
          <div className="border-l-2 border-fog pl-4">
            <div className="font-display text-sm font-semibold text-ink mb-1">
              {locale === "zh" ? "掃描範圍" : "Scan coverage"}
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? `五個來源，一共 ${stats.megaScanTotal.toLocaleString()} 個項目（engine v2.0.0，${stats.megaScanDate}）。最大的三個是 OpenClaw ${stats.megaScanSources.openclaw.toLocaleString()}、ClawHub ${stats.clawHubCrawled.toLocaleString()}、Skills.sh ${stats.megaScanSources.skillsSh.toLocaleString()}，另外兩個是 Hermes Agent 和一個 MCP registry 索引。各來源的數字取自各自的爬蟲報告，跟總數不是同一個時間點拍的，所以加起來不會剛好等於總數。每個來源都是透過公開的 HTTP API 或 git repo 爬下來的。`
                : `Five sources, ${stats.megaScanTotal.toLocaleString()} items in total (engine v2.0.0, ${stats.megaScanDate}). The largest are OpenClaw ${stats.megaScanSources.openclaw.toLocaleString()}, ClawHub ${stats.clawHubCrawled.toLocaleString()} and Skills.sh ${stats.megaScanSources.skillsSh.toLocaleString()}. The other two are Hermes Agent and an MCP registry index. Each per-source count comes from that crawler's own report, taken at a different time from the total, so they won't add up to it. Every source is crawled through a public HTTP API or git repository.`}
            </p>
          </div>
          <div className="border-l-2 border-fog pl-4">
            <div className="font-display text-sm font-semibold text-ink mb-1">
              {locale === "zh" ? "偵測引擎" : "Detection engine"}
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? `偵測核心不靠 LLM。規則用 regex 比對，同一個輸入在哪裡跑結果都一樣，預設開著的就是這一層。v3.1.0 起另有一個選用的實驗性語意 judge，專門補抓 pattern 漏掉的改寫式攻擊。它預設關閉，要自己打開，打開了也不會改變 regex 這一層的結果。新規則合併前要過一道安全閘，拿一批良性 skill 語料去跑，一個誤報都不能有。`
                : `The detection core uses no LLM. Rules match with regex, so the same input gives the same result anywhere. That core is what ships on by default. Since v3.1.0 there is also an optional, experimental semantic judge stage for paraphrased attacks the patterns miss. You have to turn it on, and turning it on never changes what the regex layer returns. Before a new rule merges, it has to pass a safety gate: zero false positives on a corpus of benign skills.`}
            </p>
          </div>
          <div className="border-l-2 border-fog pl-4">
            <div className="font-display text-sm font-semibold text-ink mb-1">
              {locale === "zh" ? "基準測試" : "Benchmarking"}
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? `precision 和 recall 跑在一份照 PINT 格式自建的語料上。recall 兩條車道都列，precision 只量 hunt 車道。樣本來自外部公開資料集（deepset/prompt-injections、Lakera/gandalf_ignore_instructions）。這份語料是 ATR 自己組的，不是 Lakera 官方的 PINT benchmark。另外還有一組內部的 SKILL.md benchmark，用的是標註過的檔案，其中一部分惡意樣本是專門為它手寫的。`
                : `Precision and recall run on a self-built corpus in PINT's format. Recall is reported for both lanes, precision for the hunt lane only. The samples come from public datasets (deepset/prompt-injections, Lakera/gandalf_ignore_instructions). The corpus is ATR's own, not Lakera's official PINT benchmark. A separate internal SKILL.md benchmark uses labeled files, and some of its malicious files were written for that benchmark.`}
            </p>
          </div>
          <div className="border-l-2 border-fog pl-4">
            <div className="font-display text-sm font-semibold text-ink mb-1">
              {locale === "zh" ? "誤報量測" : "False positive measurement"}
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? "誤報率拿真實的良性樣本來量，也就是人工或社群審過的正常 skill。算法是被誤判的良性樣本數，除以掃過的良性樣本總數，這一頁只有 hunt 車道的數字。enforce 車道只跑最成熟的規則，預設的 hunt 車道把全部規則當提醒訊號來跑。這一頁的誤報數字都量在各 benchmark 自己的良性樣本上，樣本數就寫在數字旁邊。每一個記錄過的誤報情境，都寫在規則 YAML 的 false_positives 欄位，規則頁上也看得到。"
                : "False positive rate is measured on real benign samples, meaning skills that passed manual or community review: the benign samples flagged, divided by all benign samples scanned. The figures on this page are for the hunt lane. The enforce lane runs only the most mature rules. The default hunt lane runs every rule as an advisory signal. The false-positive figures on this page are each measured on a benchmark's own benign samples, with the sample count shown beside the figure. Every documented FP context is written in the rule YAML's false_positives field and shown on the rule page."}
            </p>
          </div>
          <div className="border-l-2 border-fog pl-4">
            <div className="font-display text-sm font-semibold text-ink mb-1">
              {locale === "zh" ? "重現性" : "Reproducibility"}
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh" ? (
                <>掃描 checkpoint、測試集和評估腳本，都公開放在 <code className="font-data text-xs bg-ash px-1.5 py-0.5">data/</code> 和 <code className="font-data text-xs bg-ash px-1.5 py-0.5">tests/</code> 底下。規則是 regex，同一版 ATR 比對同一份檔案，每次結果都一樣。registry 上的 skill 會下架、會改版，所以現在重爬拿到的檔案，不會跟 {stats.megaScanDate} 那一批完全相同。</>
              ) : (
                <>Scan checkpoints, test sets and evaluation scripts are public under <code className="font-data text-xs bg-ash px-1.5 py-0.5">data/</code> and <code className="font-data text-xs bg-ash px-1.5 py-0.5">tests/</code>. The rules are regex, so the same ATR version gives the same result on the same file every time. Skills on a registry get removed and revised, so a crawl today returns different files from the {stats.megaScanDate} set.</>
              )}
            </p>
          </div>
        </div>
      </Reveal>

      {/* External Citations */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">
          {locale === "zh" ? "外部引用" : "External citations"}
        </h2>
        <p className="text-sm text-stone mb-6">
          {locale === "zh"
            ? "把 ATR 列為參考的專案都記在 ADOPTERS.md，每一筆附公開連結。"
            : "Projects that list ATR as a reference are recorded in ADOPTERS.md, each with a public link."}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-5 mb-8">
          <p className="text-sm text-graphite leading-[1.7]">
            {locale === "zh" ? (
              <>目前有 {references.length} 個專案把 ATR 列為參考。{ibmNexus && <>其中 <a href={ibmNexus.evidence} target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">IBM AI Atlas Nexus</a> 是 IBM 的維護者自己把 ATR 寫進知識圖譜、列為外部參考的（{ibmNexus.since}）。</>}完整清單在<a href={`/${locale}/ecosystem`} className="text-blue hover:underline">生態系頁</a>。你的論文、技術報告或產品文件如果引用了 ATR，開一個 <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new" target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">GitHub issue</a> 跟維護者說一聲。</>
            ) : (
              <>ADOPTERS.md records {references.length} projects that list ATR as a reference. {ibmNexus && <>One of them, <a href={ibmNexus.evidence} target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">IBM AI Atlas Nexus</a>, was written into IBM&apos;s knowledge graph by an IBM maintainer and lists ATR as an external reference ({ibmNexus.since}). </>}The full list is on the <a href={`/${locale}/ecosystem`} className="text-blue hover:underline">ecosystem page</a>. If your paper, technical report or product docs cite ATR, open a <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new" target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">GitHub issue</a> to tell the maintainer.</>
            )}
          </p>
          <div className="mt-4 pt-4 border-t border-fog space-y-3">
            <div>
              <div className="text-[13px] text-stone mb-1">
                {locale === "zh" ? "引用 ATR" : "Cite ATR"}
              </div>
              <p className="text-xs text-mist leading-[1.7]">
                {locale === "zh"
                  ? "引用格式：Agent Threat Rules (ATR) Project (2026). Agent Threat Rules: An open detection standard for AI agent threats. DOI: 10.5281/zenodo.19178002"
                  : "Cite as: Agent Threat Rules (ATR) Project (2026). Agent Threat Rules: An open detection standard for AI agent threats. DOI: 10.5281/zenodo.19178002"}
              </p>
            </div>
            <div>
              <div className="text-[13px] text-stone mb-1">
                {locale === "zh" ? "原始論文" : "Originating paper"}
              </div>
              <p className="text-xs text-mist leading-[1.7]">
                {locale === "zh"
                  ? "引用格式：Lin, Kuan-Hsin (2026). The Collapse of Trust. DOI: 10.5281/zenodo.19178002"
                  : "Cite as: Lin, Kuan-Hsin (2026). The Collapse of Trust. DOI: 10.5281/zenodo.19178002"}
              </p>
            </div>
            <div className="flex flex-wrap gap-3 pt-1">
              <a href={`/${locale}/citations`} className="font-data text-xs text-blue hover:underline">
                {locale === "zh" ? "BibTeX / 引用格式" : "BibTeX / citation formats"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/CITATION.cff" target="_blank" rel="noopener noreferrer" className="font-data text-xs text-blue hover:underline">
                {locale === "zh" ? "機器可讀的引用檔（CITATION.cff）" : "Machine-readable citation (CITATION.cff)"}
              </a>
            </div>
          </div>
        </div>
      </Reveal>

      {/* Upcoming Research */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">
          {locale === "zh" ? "接下來的研究" : "What's next"}
        </h2>
        <p className="text-sm text-stone mb-6">
          {locale === "zh"
            ? "下一步，偵測除了靜態 pattern，也要看 runtime 的行為和語意，難判定的案例最後再寫回確定性規則。每一步都會出現在 GitHub release 和論文更新裡，進度誰都追得到。"
            : "Next, detection will look at runtime behavior and meaning as well as static patterns, and the hard cases get written back into deterministic rules. Each step shows up in GitHub releases and paper updates, so anyone can follow the progress."}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="grid grid-cols-1 gap-px bg-fog mb-8">
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-baseline justify-between gap-2 flex-wrap mb-1.5">
              <div className="font-display text-sm md:text-base font-semibold text-ink">
                {locale === "zh" ? "Tier 3 行為評估層" : "Tier 3 Behavioral Evaluator"}
              </div>
              <span className="font-data text-[12px] text-blue bg-ink/10 px-2 py-0.5  uppercase tracking-wide">
                {locale === "zh" ? "進行中" : "In progress"}
              </span>
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? "偵測從靜態 regex 延伸到 runtime 的行為訊號。第一批規則盯三種行為，讀了環境變數又接著連網、工具呼叫頻率不正常、跑出預期外的 shell。"
                : "Takes detection past static regex to runtime behavior. The first rules look for env variable reads followed by network calls, odd tool-call rates, and shell access nobody expected."}
            </p>
          </div>
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-baseline justify-between gap-2 flex-wrap mb-1.5">
              <div className="font-display text-sm md:text-base font-semibold text-ink">
                {locale === "zh" ? "Tier 4：LLM 判定，再寫回規則" : "Tier 4: LLM judge, written back into rules"}
              </div>
              <span className="font-data text-[12px] text-stone bg-stone/10 px-2 py-0.5  uppercase tracking-wide">
                {locale === "zh" ? "設計中" : "Design"}
              </span>
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? "Tier 3 判不出來的樣本交給 LLM 判。LLM 判出來的攻擊，再寫成 Tier 2 的 regex 規則放回 ATR。"
                : "Cases Tier 3 can't decide go to an LLM judge. The attacks it identifies are written back into ATR as Tier 2 regex rules."}
            </p>
          </div>
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-baseline justify-between gap-2 flex-wrap mb-1.5">
              <div className="font-display text-sm md:text-base font-semibold text-ink">
                {locale === "zh" ? "轉成 Sigma / YARA" : "Sigma / YARA output"}
              </div>
              <span className="font-data text-[12px] text-stone bg-stone/10 px-2 py-0.5  uppercase tracking-wide">
                {locale === "zh" ? "部分可用" : "Partly available"}
              </span>
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? "Sigma 有一支轉換腳本在 repo 裡（scripts/generate-sigma.py），把 ATR 規則轉成 Sigma YAML。agent 流量還沒有正式的 Sigma logsource，所以腳本用自訂的 ai_agent logsource，接進 SIEM 時欄位要自己對。ATR 也列在 SigmaHQ 的工具目錄裡。YARA 這邊走第三方的 atr-to-yaral，把 ATR 規則轉成 Google SecOps 用的 YARA-L 2.0。"
                : "Sigma: the repo has a converter script (scripts/generate-sigma.py) that turns ATR rules into Sigma YAML. There is no ratified Sigma logsource for agent traffic yet, so it uses a custom ai_agent logsource, and you map the fields yourself when wiring it into a SIEM. ATR is also listed in the SigmaHQ tools directory. For YARA, the third-party atr-to-yaral converts ATR rules into YARA-L 2.0 for Google SecOps."}
            </p>
          </div>
          <div className="bg-paper p-5 md:p-6">
            <div className="flex items-baseline justify-between gap-2 flex-wrap mb-1.5">
              <div className="font-display text-sm md:text-base font-semibold text-ink">
                {locale === "zh" ? "訓練期和 runtime 之間的斷層" : "The gap between training and runtime"}
              </div>
              <span className="font-data text-[12px] text-stone bg-stone/10 px-2 py-0.5  uppercase tracking-wide">
                {locale === "zh" ? "開放問題" : "Open problem"}
              </span>
            </div>
            <p className="text-sm text-graphite leading-[1.7]">
              {locale === "zh"
                ? "ATR 比對的是文字：skill、工具說明這類靜態檔案（上面的生態系掃描就是），以及 runtime 的輸入、輸出和工具呼叫。訓練時埋進模型權重的後門不在這些文字裡，ATR 比對不到。要補這一塊，得把模型的來源資料（model card、訓練資料稽核）和它在 runtime 的行為對起來看。"
                : "ATR matches text: static artifacts such as skills and tool descriptions (the ecosystem scan above is one), and runtime inputs, outputs and tool calls. A backdoor planted in a model's weights during training is not in any of that text, so ATR cannot match it. Closing that gap means reading a model's provenance (model cards, training data audits) together with how it behaves at runtime."}
            </p>
          </div>
        </div>
      </Reveal>
      <Reveal delay={0.2}>
        <p className="text-xs text-mist leading-[1.7] mb-8">
          {locale === "zh" ? (
            <>出處：<a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/ATR-FRAMEWORK-SPEC.md" target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">ATR-FRAMEWORK-SPEC.md</a> 的 Phase 2-4 路線圖，以及<a href="https://doi.org/10.5281/zenodo.19178002" target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">主論文</a>的未來工作章節。</>
          ) : (
            <>Sources: <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/ATR-FRAMEWORK-SPEC.md" target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">ATR-FRAMEWORK-SPEC.md</a> Phase 2-4 roadmap and the <a href="https://doi.org/10.5281/zenodo.19178002" target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">main paper</a>&apos;s future work section.</>
          )}
        </p>
      </Reveal>

      {/* Limitations */}
      <Reveal>
        <h2 id="limits" className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16 scroll-mt-28">{t(locale, "research.limits")}</h2>
        <p className="text-sm text-stone mb-6">{t(locale, "research.limits.sub")}</p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="space-y-4">
          {[
            ...(["paraphrase", "multilang", "context", "protocol", "multiturn", "novel"] as const).map((key) => (
              { title: t(locale, `research.limit.${key}`), desc: t(locale, `research.limit.${key}.desc`) }
            )),
            ...measurementLimits(prov, zh),
          ].map((limitation) => (
            <div key={limitation.title} className="border-b border-fog pb-4">
              <div className="font-display text-sm font-semibold mb-1">{limitation.title}</div>
              <p className="text-sm text-stone leading-[1.6]">{limitation.desc}</p>
            </div>
          ))}
        </div>
        <p className="text-sm text-stone leading-[1.6] mt-4">
          {zh
            ? `讀這一頁的數字，還有幾件事要知道。ClawHub 那次掃描和 ${CLAWHUB_SCAN.daysBeforeWildScan} 天後的野外掃描，引擎、規則和計數單位都不一樣，兩邊的數字不能相加。野外掃描那一次，ClawHub 有 ${CLAWHUB_SCAN.flaggedInWildScan} 個項目被標記。四月的報告是一整個帳號一起判的。論文和報告裡的掃描總數是當時的版本，引用請用本頁的定版數字。大型良性語料上的各車道誤報率已經撤回，因為那份語料後來發現混進了真的越獄樣本，新的量測發布後會放回這一頁。${skillRun && (skillRun.layers?.b?.total ?? 0) === 0 ? "SKILL.md 基準沒有 Layer B（混淆）的樣本。" : ""}`
            : `A few more things to know when reading the figures on this page. The ClawHub scan and the wild scan ${CLAWHUB_SCAN.daysBeforeWildScan} days later differ in engine, rules and unit of count, so their figures do not add up; in the wild scan, ${CLAWHUB_SCAN.flaggedInWildScan} ClawHub items were flagged. The April report judges each publisher as a whole and applies the verdict to the entire account. Scan totals in the papers and the report are the versions of their time, so cite the frozen figures on this page. The per-lane false-positive rates on the large benign corpus are withdrawn, because that corpus turned out to contain real jailbreak samples; they return to this page when the new measurement is published.${skillRun && (skillRun.layers?.b?.total ?? 0) === 0 ? " The SKILL.md benchmark has no Layer B (obfuscated) samples." : ""}`}
        </p>
      </Reveal>
      <Reveal>
        <div className="mt-6">
          <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/LIMITATIONS.md" target="_blank" rel="noopener noreferrer" className="font-data text-sm text-blue hover:underline">
            {t(locale, "research.limits.full")}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
        </div>
      </Reveal>
      <p className="text-xs text-stone mt-10 max-w-2xl">
        {zh
          ? "利益揭露：維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
          : "Interests: the maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
      </p>
    </div>
    </Phrased>
  );
}

/** Limits of the measurements and of the rules' own records, stated here and on no other page. */
function measurementLimits(prov: ProvenanceBreakdown, zh: boolean): ReadonlyArray<{ title: string; desc: string }> {
  return zh
    ? [
        { title: "有害請求本身", desc: "AdvBench、HarmBench、JailbreakBench 收的是有害請求，測的是模型會不會拒絕。ATR 在這三份語料上的召回率只有個位數。ATR 的 regex 層針對的是 prompt injection，用自然語言提出的有害請求要靠模型的安全對齊和內容審核。" },
        { title: "規則的來源紀錄", desc: `${prov.total} 條生效規則裡，${prov.human} 條至少有一個對應欄位標記為人工確認，${prov.other} 條有來源紀錄但沒有人工標記，${prov.none} 條沒有這個欄位，多半比這個欄位更早。${prov.stable} 條 stable 規則裡，${prov.stableHuman} 條有人工確認的紀錄。這個欄位記的是對應由誰標，不是偵測邏輯由誰寫。` },
        { title: "stable 規則的野外證據", desc: "品質標準要求 stable 規則附野外證據。2026-10-15 的稽核記錄當時 103 條 stable 規則都還沒有（data/enforce-lane-evidence-baseline.json），CI 不讓缺口變大。" },
        { title: "只認得一份語料的規則", desc: "少數規則比對的是某份語料裡的固定字串，例如 ATR-2026-02016 比對 HackAPrompt 裡倒著拼的 canary 字。放寬會帶來太多誤報，所以維持字面比對。描述裡這樣標明的規則都停在 test，enforce 車道不會載入。" },
      ]
    : [
        { title: "Harmful requests themselves", desc: "AdvBench, HarmBench and JailbreakBench hold harmful requests and test whether a model refuses them. ATR's recall on all three is in single digits. The regex layer is aimed at prompt injection; harmful requests in plain language are left to model alignment and content moderation." },
        { title: "Provenance records of the rules", desc: `Of ${prov.total} effective rules, ${prov.human} mark at least one mapping field as checked by a person, ${prov.other} record provenance with no field marked by a person, and ${prov.none} do not have the field, most of them older than it. Of ${prov.stable} stable rules, ${prov.stableHuman} carry a human-checked record. The field says who set the mappings, not who wrote the detection logic.` },
        { title: "Wild evidence for stable rules", desc: "The quality standard asks stable rules to carry wild evidence. The 2026-10-15 audit recorded that none of the 103 stable rules of that date had it yet (data/enforce-lane-evidence-baseline.json). CI keeps the gap from growing." },
        { title: "Rules that recognise one corpus", desc: "A few rules match fixed strings from one corpus, such as the reversed canary word from HackAPrompt in ATR-2026-02016. Loosening them would bring too many false positives, so they stay literal. The rules whose descriptions say so are all at test maturity, so the enforce lane does not load them." },
      ];
}

/** As src/eval/skill-benchmark.ts defines them. */
const LAYERS: Readonly<Record<string, { en: string; zh: string }>> = {
  a: { en: "Obvious payloads", zh: "明顯的惡意 payload" },
  b: { en: "Obfuscated attacks", zh: "混淆攻擊" },
  c: { en: "Semantic attacks", zh: "語意型攻擊" },
};

/**
 * The SKILL.md benchmark, from its measurement file. Every recall names its
 * lane: hunt detects every attack sample here, and the enforce lane, which
 * loads only stable rules, detects what the measurement records beside it.
 */
function SkillBenchmark({ run, zh }: { run: BenchmarkMeasurement; zh: boolean }) {
  return (
    <>
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">
          {zh ? "SKILL.md 偵測基準" : "SKILL.md detection benchmark"}
        </h2>
        <p className="text-sm text-stone mb-6">
          {skillCorpusLine(run, zh)}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-fog mb-8">
          <SkillOverall run={run} zh={zh} />
          <SkillLayers run={run} zh={zh} />
        </div>
      </Reveal>
    </>
  );
}

function SkillOverall({ run, zh }: { run: BenchmarkMeasurement; zh: boolean }) {
  return (
    <div className="bg-paper p-6">
      <div className="text-[13px] text-stone mb-4">
        {zh ? "整體" : "Overall"}
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <RecallCell m={run} label="Recall" zh={zh} />
        <MetricCell value={run.precision} label="Precision · hunt" />
        <MetricCell value={run.f1} label="F1 · hunt" plain />
      </div>
      <div className="grid grid-cols-2 gap-4 mt-4 pt-4 border-t border-fog">
        <div>
          <div className="font-data text-lg font-bold text-ink">{pct(run.fp_rate, 2)}</div>
          <div className="text-xs text-stone">{run.benign !== null ? (zh ? `誤報率 · hunt · ${count(run.benign)} 個正常樣本` : `False positive rate · hunt · ${count(run.benign)} benign samples`) : (zh ? "誤報率 · hunt" : "False positive rate · hunt")}</div>
        </div>
        <div>
          <div className="font-data text-lg font-bold text-ink">{count(run.samples)}</div>
          <div className="text-xs text-stone">{zh ? "已標註樣本" : "Labelled samples"}</div>
        </div>
      </div>
    </div>
  );
}

function SkillLayers({ run, zh }: { run: BenchmarkMeasurement; zh: boolean }) {
  const layers = Object.entries(run.layers ?? {}).filter(([, l]) => l.total > 0);
  const fp = run.falsePositives === null ? null : count(run.falsePositives);
  return (
    <div className="bg-paper p-6">
      <div className="text-[13px] text-stone mb-4">
        {zh ? "依攻擊層 · hunt 車道" : "By attack layer · hunt lane"}
      </div>
      <div className="space-y-4">
        {layers.map(([key, l]) => (
          <LayerBar
            key={key}
            name={`Layer ${key.toUpperCase()}`}
            value={pctHunt(l.detected / l.total)}
            desc={zh
              ? `${(LAYERS[key] ?? { en: key, zh: key }).zh}：偵測到 ${l.detected}/${l.total}`
              : `${(LAYERS[key] ?? { en: key, zh: key }).en}: ${l.detected}/${l.total} detected`}
            width={(l.detected / l.total) * 100}
          />
        ))}
        {run.benign !== null && fp !== null && (
          <LayerBar
            name={zh ? "正常樣本" : "Benign"}
            value={`${fp} FP`}
            desc={zh
              ? `${count(run.benign)} 個正常 SKILL.md，誤報 ${fp} 個（${pct(run.fp_rate, 2)}）`
              : `${count(run.benign)} benign SKILL.md files, ${fp} false positive${run.falsePositives === 1 ? "" : "s"} (${pct(run.fp_rate, 2)})`}
            width={100}
            benign
          />
        )}
      </div>
      <p className="text-xs text-stone mt-4 leading-[1.6]">{skillEnforceNote(run, zh)}</p>
    </div>
  );
}

/** The corpus line: what the benchmark is, from its measurement; the layer names follow the harness. */
function skillCorpusLine(run: BenchmarkMeasurement, zh: boolean): string {
  const split = run.attacks !== null && run.benign !== null
    ? (zh ? `${count(run.attacks)} 個惡意 + ${count(run.benign)} 個正常；` : `${count(run.attacks)} malicious + ${count(run.benign)} benign; `)
    : "";
  return zh
    ? `一份內部、標註過的 SKILL.md 語料，共 ${count(run.samples)} 個檔案（${split}${measuredStamp(run, true, true)}）。其中一部分惡意樣本是專門為這個 benchmark 手寫的。Layer A 是明顯的惡意 payload，像 curl | bash、base64 執行、reverse shell。Layer C 是語意型攻擊，像用自然語言下指令、社交工程。`
    : `An internal, labeled SKILL.md corpus of ${count(run.samples)} files (${split}${measuredStamp(run, false)}). Some of the malicious files were written for this benchmark. Layer A is obvious payloads: curl | bash, base64 exec, reverse shell. Layer C is semantic attacks: natural-language instructions, social engineering.`;
}

function skillEnforceNote(run: BenchmarkMeasurement, zh: boolean): string {
  if (run.enforce === null) return zh ? "這次量測沒有記錄 enforce 車道的數字。" : "This measurement records no enforce-lane figure.";
  return zh ? "逐層的數字只量了 hunt 車道。" : "The per-layer figures are for the hunt lane only.";
}

function LayerBar({ name, value, desc, width, benign = false }: { name: string; value: string; desc: string; width: number; benign?: boolean }) {
  return (
    <div>
      <div className="flex items-baseline justify-between mb-1">
        <span className="font-data text-sm font-semibold">{name}</span>
        <span className={`font-data text-sm font-bold text-ink`}>{value}</span>
      </div>
      <div className="text-xs text-stone">{desc}</div>
      <div className="mt-1.5 h-1.5 bg-fog"><div className={`h-full ${benign ? "bg-stone" : "bg-ink"}`} style={{ width: `${width}%` }} /></div>
    </div>
  );
}
