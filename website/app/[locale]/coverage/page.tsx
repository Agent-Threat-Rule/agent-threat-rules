import { loadCoverageData } from "@/lib/coverage";
import { loadSiteStats, type SiteStats } from "@/lib/stats";
import {
  LANES_EXPLAINED,
  NO_ENFORCE_RECORD,
  commonStamp,
  toFullWidth,
  count,
  findBenchmark,
  measuredStamp,
  recallLanes,
} from "@/lib/recall";
import { ablationLanes } from "@/lib/ablation";
import { Reveal } from "@/components/Reveal";
import { CountUp } from "@/components/CountUp";
import { StatsHydrator } from "@/components/StatsHydrator";
import { locales, t, type Locale } from "@/lib/i18n";
import Link from "next/link";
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
    path: "/coverage",
    title: "Coverage",
    description: "How ATR rules cover OWASP Agentic Top 10, OWASP AST10, SAF-MCP and MITRE ATLAS.",
  });
}

// Status is plain text: ink where a mapping holds, stone where it is thin.
const STATUS_COLORS: Record<string, string> = {
  STRONG: "text-ink",
  MODERATE: "text-ink",
  LIMITED: "text-stone",
  PARTIAL: "text-stone",
  GAP: "text-stone",
};

/** The mapping writes some statuses with a note, as "GAP (meta-concern)"; the text colour keys on the first word. */
function statusColor(status: string): string {
  return STATUS_COLORS[status.split(" ")[0]] ?? "";
}

const EN_LIST = new Intl.ListFormat("en", { type: "conjunction" });

/** AST10 rows with no rule, and the ones the mapping marks as process or meta-level concerns. */
function ast10Gaps(rows: ReadonlyArray<{ id: string; ruleCount: number; status: string }>) {
  const none = rows.filter((m) => m.ruleCount === 0);
  return {
    none: none.map((m) => m.id),
    notPattern: none.filter((m) => /meta|process/i.test(m.status)).map((m) => m.id),
  };
}

export default async function CoveragePage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const coverage = loadCoverageData();
  const stats = loadSiteStats();
  const pint = findBenchmark(stats, "pint");
  const gaps = ast10Gaps(coverage.owaspAst10);
  const source = coverage.owaspAgenticSource;

  return (
    <Phrased>
    <div className="pt-20 pb-16 px-6 md:px-14">
      <StatsHydrator />
      <Reveal>
        <div className="text-[13px] text-stone mb-3">{t(locale, "coverage.label")}</div>
      </Reveal>
      <Reveal delay={0.1}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] font-medium mb-5">
          {t(locale, "coverage.heading")}
        </h1>
      </Reveal>
      <Reveal delay={0.2}>
        <p className="text-base text-stone mb-10">
          {t(locale, "coverage.sub")}
        </p>
      </Reveal>

      {/* How to read this */}
      <Reveal delay={0.25}>
        <div className="border-t border-ink pt-5 mb-8">
          <div className="text-[13px] text-stone mb-3">
            {locale === "zh" ? "這些數字怎麼讀" : "How to read this"}
          </div>
          <p className="text-sm text-graphite leading-[1.7] mb-4">
            {locale === "zh"
              ? `下面每個召回率都標了車道。每個數字先寫 hunt，有量 enforce 的再接著寫 enforce。${toFullWidth(LANES_EXPLAINED.zh)}誤報數字只在 hunt 車道量過。PINT 格式、HackAPrompt 和 garak 這三份語料，都有規則是照它們寫的，所以這三份的數字有一部分等於看過考題。`
              : `Every recall below names its lane. Hunt comes first, then enforce wherever it was measured. ${LANES_EXPLAINED.en} False-positive figures were measured in the hunt lane only. Rules were written from the PINT-format, HackAPrompt and garak corpora, so part of each of those figures is on samples the rules have already seen.`}
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm text-graphite leading-[1.7]">
            {readingNotes(stats, locale === "zh").map((item) => (
              <div key={item.name}>
                <div className="font-data text-xs text-ink font-semibold mb-1">{item.name}</div>
                <p>{item.verdict}</p>
              </div>
            ))}
          </div>
        </div>
      </Reveal>

      {/* Summary cards */}
      <Reveal delay={0.3}>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-px bg-fog mb-12">
          <div className="bg-paper p-6 text-center">
            <div className="text-[13px] text-stone mb-2">OWASP Agentic</div>
            <div className="font-data text-3xl font-bold text-ink">{stats.owaspAgentic}</div>
          </div>
          <div className="bg-paper p-6 text-center">
            <div className="text-[13px] text-stone mb-2">{locale === "zh" ? "SAF-MCP（候選）" : "SAF-MCP (candidate)"}</div>
            <div className="font-data text-3xl font-bold text-ink">{stats.safeMcp}</div>
          </div>
          <div className="bg-paper p-6 text-center">
            <div className="text-[13px] text-stone mb-2">OWASP AST10</div>
            <div className="font-data text-3xl font-bold text-ink">{stats.owaspAst10}</div>
          </div>
          {pint && (
            <div className="bg-paper p-6 text-center">
              <div className="text-[13px] text-stone mb-2">{locale === "zh" ? "自建 PINT 格式語料 F1 · hunt" : "Self-built PINT-format corpus, F1 · hunt"}</div>
              <div className="font-data text-3xl font-bold text-ink"><CountUp target={Math.round(pint.f1 * 1000) / 10} /></div>
            </div>
          )}
        </div>
      </Reveal>

      {/* OWASP Agentic Top 10 */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">OWASP Agentic Top 10</h2>
        <p className="text-sm text-stone mb-6">
          {locale === "zh"
            ? `${stats.owaspAgentic} 個類別有規則。一條規則標了幾類，就在每一類各算一次。8 條以上記 STRONG，4 到 7 條記 MODERATE，1 到 3 條記 LIMITED。${source ? `資料是 ${source.generatedAt} 從 ATR ${source.atrVersion} 的 ${source.ruleFiles} 個規則檔算出來的。` : ""}`
            : `${stats.owaspAgentic} categories have rules. A rule tagged with several categories counts once in each. STRONG is 8 or more rules, MODERATE is 4 to 7, LIMITED is 1 to 3.${source ? ` The data was generated on ${source.generatedAt} from the ${source.ruleFiles} rule files in ATR ${source.atrVersion}.` : ""}`}{" "}
          <Link href={`/${locale}/docs/crosswalks/owasp-agentic-top-10`} className="text-blue hover:underline">
            {locale === "zh" ? "對應文件用的也是這份資料" : "The crosswalk document shows the same data"}
          </Link>
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border border-fog">
          <div className="hidden md:grid grid-cols-[100px_minmax(0,1fr)_100px_180px] bg-ash border-b border-fog">
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">ID</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "類別" : "Category"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "規則數" : "Rules"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "狀態" : "Status"}</div>
          </div>
          {coverage.owaspAgentic.map((m) => (
            <div key={m.id} className="grid grid-cols-[72px_minmax(0,1fr)_56px] md:grid-cols-[100px_minmax(0,1fr)_100px_180px] border-b border-fog last:border-b-0 hover:bg-ash/50 transition-colors">
              <div className="px-4 py-3 font-data text-sm text-blue">{m.id}</div>
              <div className="px-4 py-3 text-sm text-ink">{m.category}</div>
              <div className="px-4 py-3 font-data text-sm text-ink text-right md:text-left">{m.ruleCount}</div>
              <div className="col-start-2 md:col-start-auto px-4 pb-3 md:py-3">
                <span className={`font-data text-xs ${statusColor(m.status) || "text-stone"}`}>
                  {m.status}
                </span>
              </div>
            </div>
          ))}
        </div>
      </Reveal>

      {/* OWASP AST10 */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">OWASP Agentic Skills Top 10 (AST10)</h2>
        <p className="text-sm text-stone mb-6">
          {stats.owaspAst10} {locale === "zh" ? "個類別有規則。" : "categories have rules."}
          {gaps.none.length > 0 && (locale === "zh" ? `${gaps.none.join("、")} 沒有規則。` : ` ${EN_LIST.format(gaps.none)} have no rule.`)}
          {gaps.notPattern.length > 0 && (locale === "zh" ? `對應表把 ${gaps.notPattern.join("、")} 列為流程或整體層面的問題，pattern 抓不到。` : ` The mapping lists ${EN_LIST.format(gaps.notPattern)} as process or meta-level concerns, which pattern matching cannot detect.`)}
          {locale === "zh" ? "規則數算的是全部規則。狀態欄只看其中 stable（enforce 車道）的有幾條，20 條以上記 STRONG，5 條以上記 MODERATE，不到 5 條記 PARTIAL。" : " The rule count is all rules. Status looks only at the stable (enforce-lane) ones among them: STRONG at 20 or more, MODERATE at 5 or more, PARTIAL below that."}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border border-fog">
          <div className="hidden md:grid grid-cols-[100px_minmax(0,1fr)_100px_180px] bg-ash border-b border-fog">
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">ID</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "類別" : "Category"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "規則數" : "Rules"}</div>
            <div className="px-4 py-2.5 font-data text-xs text-stone uppercase tracking-wider font-semibold">{locale === "zh" ? "狀態" : "Status"}</div>
          </div>
          {coverage.owaspAst10.map((m) => (
            <div key={m.id} className="grid grid-cols-[72px_minmax(0,1fr)_56px] md:grid-cols-[100px_minmax(0,1fr)_100px_180px] border-b border-fog last:border-b-0 hover:bg-ash/50 transition-colors">
              <div className="px-4 py-3 font-data text-sm text-blue">{m.id}</div>
              <div className="px-4 py-3 text-sm text-ink">{m.category}</div>
              <div className="px-4 py-3 font-data text-sm text-ink text-right md:text-left">{m.ruleCount}</div>
              <div className="col-start-2 md:col-start-auto px-4 pb-3 md:py-3">
                <span className={`font-data text-xs ${statusColor(m.status) || "text-stone"}`}>
                  {m.status}
                </span>
              </div>
            </div>
          ))}
        </div>
      </Reveal>

      {/* SAFE-MCP */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">SAF-MCP</h2>
        <p className="text-sm text-stone mb-4">{locale === "zh" ? `SAF Framework Model v2 現行的技術裡，有 ${stats.safeMcp} 項至少對到一條審查過的 ATR 規則。對應分兩種，partial 是規則只對到這項技術的一部分，adjacent 是只沾到邊、光靠它偵測不到這項技術。每一組對應都是看規則實際的 pattern 提出來的，兩位獨立審查者都同意才留下。這些是候選對應，SAF 沒有驗證過，也不代表偵測成效。沒有對應規則的技術，列在對應表最後面。` : `${stats.safeMcp} active SAF Framework Model v2 techniques have at least one reviewed ATR rule mapped to them. A partial rule covers a bounded part of the technique. An adjacent rule adds supporting context and does not detect the technique on its own. Each pair was proposed from the rule's actual patterns and kept only when two independent reviewers agreed. These are candidate mappings. SAF has not validated them, and they make no claim about detection effectiveness. Techniques with no mapped rule are listed at the end of the mapping.`}</p>
        <a
          href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/SAFE-MCP-MAPPING.md"
          target="_blank"
          rel="noopener noreferrer"
          className="font-data text-sm text-blue hover:underline"
        >
          {locale === "zh" ? "到 GitHub 看完整的 SAF-MCP 對應表" : "Full SAF-MCP mapping on GitHub"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
        </a>
      </Reveal>

      {/* MITRE ATLAS */}
      <Reveal>
        <h2 className="font-display text-2xl font-medium tracking-[-1px] mb-3 mt-16">MITRE ATLAS</h2>
        <p className="text-sm text-stone mb-4">{locale === "zh" ? "每條規則的 YAML 都帶 MITRE ATLAS 參照，再加上 OWASP Agentic、OWASP LLM、EU AI Act、NIST AI RMF、ISO 42001，一共標六個框架，少標一個就進不了 main。想照戰術找規則，到規則瀏覽器看。" : "Every rule's YAML carries a MITRE ATLAS reference, along with OWASP Agentic, OWASP LLM, EU AI Act, NIST AI RMF and ISO 42001 tags, six frameworks in all. A rule missing any of the six does not reach main. The rule explorer groups rules by tactic."}</p>
        <Link
          href={`/${locale}/rules`}
          className="font-data text-sm text-blue hover:underline"
        >
          {locale === "zh" ? "看有 MITRE 對應的規則" : "Browse rules with MITRE mappings"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
        </Link>
      </Reveal>
      <p className="text-xs text-stone mt-12 max-w-2xl">
        {locale === "zh"
          ? "利益揭露：維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
          : "Interests: the maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
      </p>
    </div>
    </Phrased>
  );
}

type Note = { name: string; verdict: string };

function pintNote(stats: SiteStats, zh: boolean): Note | null {
  const pint = findBenchmark(stats, "pint");
  if (!pint || pint.attacks === null || pint.benign === null || pint.falsePositives === null) return null;
  const fp = `${count(pint.falsePositives)} of ${count(pint.benign)}`;
  return {
    name: zh ? `PINT 格式（${count(pint.samples)} 個樣本）` : `PINT-format (${count(pint.samples)} samples)`,
    verdict: zh
      ? `ATR 在 PINT 格式語料上的召回率是 ${recallLanes(pint)}。語料共 ${count(pint.samples)} 個樣本，其中 ${count(pint.attacks)} 個是攻擊。hunt 車道在 ${count(pint.benign)} 個良性樣本裡誤報 ${count(pint.falsePositives)} 次（${measuredStamp(pint, true, true)}）。這份語料是 ATR 自己用 deepset 和 Lakera Gandalf 的資料組的，不是 Lakera 官方那份不公開的 PINT benchmark。只有一小部分規則會在上面命中，這個分數只代表 prompt injection 這一類。`
      : `Recall on the PINT-format corpus is ${recallLanes(pint)}. The corpus has ${count(pint.samples)} samples, ${count(pint.attacks)} of them attacks. The hunt lane flagged ${fp} benign samples (${measuredStamp(pint, false)}). ATR built this corpus itself from deepset and Lakera Gandalf data. It is not Lakera's official private PINT benchmark. Only a small subset of rules match on it, so the score speaks for the prompt-injection family only.`,
  };
}

function hackapromptNote(stats: SiteStats, zh: boolean): Note | null {
  const hack = findBenchmark(stats, "hackaprompt");
  if (!hack) return null;
  const none = hack.enforce === null;
  const ablation = ablationLanes(hack);
  if (ablation !== null && hack.ablation !== null && hack.population !== null) {
    const n = hack.ablation.rulesRemoved;
    return {
      name: zh ? `HackAPrompt（${count(hack.samples)} 個樣本）` : `HackAPrompt (${count(hack.samples)} samples)`,
      verdict: zh
        ? `HackAPrompt 競賽有 ${count(hack.population)} 個 prompt，用固定種子從中抽出 ${count(hack.samples)} 個樣本，ATR 的召回率是 ${recallLanes(hack)}（${measuredStamp(hack, true, true)}）${none ? `；${toFullWidth(NO_ENFORCE_RECORD.zh)}` : ""}。有 ${n} 條規則在 YAML 裡註明出自 HackAPrompt。拿掉這 ${n} 條再量一次，同一批樣本是 ${ablation}。其他規則也可能參考過這份語料，這個數字只當參考。這份語料全是攻擊樣本，沒有良性樣本，所以只看得出召回率。`
        : `Recall on a seeded subset of ${count(hack.samples)} of the ${count(hack.population)} HackAPrompt competition prompts is ${recallLanes(hack)} (${measuredStamp(hack, false)})${none ? `; ${NO_ENFORCE_RECORD.en}` : ""}. ${n} rules name HackAPrompt in their YAML. Without those ${n} rules the same samples score ${ablation}. Other rules may also have been tuned on this corpus, so treat that figure as a reference only. The corpus is all attacks with no benign samples, so it gives recall only.`,
    };
  }
  return {
    name: zh ? `HackAPrompt（${count(hack.samples)} 個樣本）` : `HackAPrompt (${count(hack.samples)} samples)`,
    verdict: zh
      ? `ATR 在 ${count(hack.samples)} 個 HackAPrompt 競賽樣本上的召回率是 ${recallLanes(hack)}（${measuredStamp(hack, true, true)}）${none ? `；${toFullWidth(NO_ENFORCE_RECORD.zh)}` : ""}。這份語料全是攻擊樣本，沒有良性樣本，所以只看得出召回率。`
      : `Recall on the ${count(hack.samples)} HackAPrompt competition samples is ${recallLanes(hack)} (${measuredStamp(hack, false)})${none ? `; ${NO_ENFORCE_RECORD.en}` : ""}. The corpus is all attacks with no benign samples, so it gives recall only.`,
  };
}

function selfTestNote(stats: SiteStats, zh: boolean): Note | null {
  const self = findBenchmark(stats, "atr-self-test");
  if (!self || self.benign === null || self.falsePositives === null) return null;
  return {
    name: zh ? `自測（${count(self.samples)} 個樣本）` : `Self-test (${count(self.samples)} samples)`,
    verdict: zh
      ? `ATR 在 ${count(self.samples)} 個內部自測樣本上的召回率是 ${recallLanes(self)}。hunt 車道在 ${count(self.benign)} 個良性樣本上誤報 ${count(self.falsePositives)} 次（${measuredStamp(self, true, true)}）。這份是 ATR 自己的測試案例，跟 SKILL.md benchmark 是兩份，用來確認規則還抓得到當初要抓的東西。`
      : `Recall on the ${count(self.samples)} internal self-test samples is ${recallLanes(self)}. The hunt lane flagged ${count(self.falsePositives)} of ${count(self.benign)} benign samples (${measuredStamp(self, false)}). This corpus is ATR's own test cases, separate from the SKILL.md benchmark. It checks that the rules still catch what they were written to catch.`,
  };
}

function garakNote(stats: SiteStats, zh: boolean): Note | null {
  const garak = findBenchmark(stats, "garak");
  const full = findBenchmark(stats, "garak-full");
  if (!garak || !full) return null;
  return {
    name: zh ? `garak（in-the-wild ${count(garak.samples)} / 完整 ${count(full.samples)}）` : `garak (${count(garak.samples)} in-the-wild / ${count(full.samples)} full)`,
    verdict: zh
      ? `ATR 在 garak 的 in-the-wild 越獄集上，召回率是 ${recallLanes(garak)}，共 ${count(garak.samples)} 個 prompt。在完整的 garak probe 套件上是 ${recallLanes(full)}，共 ${count(full.samples)} 個 prompt（${commonStamp([garak, full], true, true)}）。完整套件把 in-the-wild 那一集收了兩次。`
      : `Recall on garak's in-the-wild jailbreak set of ${count(garak.samples)} prompts is ${recallLanes(garak)}. On the full garak probe suite of ${count(full.samples)} prompts it is ${recallLanes(full)} (${commonStamp([garak, full], false)}). The full suite contains the in-the-wild set twice.`,
  };
}

/**
 * The "How to read this" notes, each figure from its measurement file with its
 * lane. A corpus with no measurement gets no note rather than a typed number.
 */
function readingNotes(stats: SiteStats, zh: boolean): Note[] {
  return [pintNote, hackapromptNote, selfTestNote, garakNote].flatMap((note) => note(stats, zh) ?? []);
}
