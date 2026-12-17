/**
 * How to read each measured recall figure, in both languages. Every figure
 * comes from its measurement file with its lane; nothing here is typed. The
 * research page is the only page that prints them.
 */
import type { BenchmarkMeasurement, SiteStats } from "./stats";
import { ablationLanes } from "./ablation";
import {
  NO_ENFORCE_RECORD,
  commonStamp,
  count,
  ablationClause,
  figureMeasurements,
  findBenchmark,
  measuredStamp,
  recallLanes,
  toFullWidth,
} from "./recall";

/* zh labels for the measurement figures named in the JSON. */
export const FIGURE_LABEL_ZH: Readonly<Record<string, string>> = {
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

export type Note = { name: string; verdict: string };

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

const VENDOR_FIGURES = [{ source: "vendor-guardrail-suites", label: "Pinned vendor test suites" }] as const;

function vendorSentenceEn(m: BenchmarkMeasurement): string {
  const benign = m.benign && m.falsePositives !== null
    ? ` The hunt lane flagged ${count(m.falsePositives)} of ${count(m.benign)} benign samples.`
    : "";
  return `Recall on ${count(m.attacks ?? m.samples)} attack samples from the pinned suites is ${recallLanes(m)}${ablationClause(m)} (${measuredStamp(m, false)}).${benign}`;
}

function vendorNote(stats: SiteStats, zh: boolean): Note | null {
  const m = findBenchmark(stats, "vendor-guardrail-suites");
  if (!m) return null;
  const text = zh ? currentRecallSentenceZh(stats, VENDOR_FIGURES) : vendorSentenceEn(m);
  return {
    name: zh ? "廠商測試套件（llm-guard、promptfoo、NeMo Guardrails）" : "Vendor test suites (llm-guard, promptfoo, NeMo Guardrails)",
    verdict: `${text.trim()}${zh ? "三個套件裡有兩個也是規則的來源。" : " Two of the three suites are also sources the rules were written from."}`,
  };
}

/**
 * The notes beside the measured figures on the research page, each figure from its measurement file with its
 * lane. A corpus with no measurement gets no note rather than a typed number.
 */
export function readingNotes(stats: SiteStats, zh: boolean): Note[] {
  return [pintNote, hackapromptNote, garakNote, vendorNote, selfTestNote].flatMap((note) => note(stats, zh) ?? []);
}
