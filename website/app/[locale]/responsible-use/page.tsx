import { Reveal } from "@/components/Reveal";
import { locales, type Locale } from "@/lib/i18n";
import { loadSiteStats } from "@/lib/stats";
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
  return pageMetadata({
    locale,
    path: "/responsible-use",
    title: "Responsible Use",
    description:
      "ATR's responsible-use policy: what the rules are for, what counts as misuse, why the standard is dual-use, and where to report abuse.",
  });
}

export default async function ResponsibleUsePage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const stats = loadSiteStats();

  return (
    <Phrased>
    <div className="pt-20 pb-20 px-6 md:px-14 max-w-[972px]">
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "負責任使用" : "Responsible use"}
        </div>
      </Reveal>
      <Reveal delay={0.05}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.12] tracking-[-0.01em] font-medium text-ink mb-4">
          {zh ? "公開的攻擊偵測標準，躲不掉雙重用途這一題。" : "A public attack-detection standard must answer for dual use."}
        </h1>
      </Reveal>
      <Reveal delay={0.1}>
        <p className="text-base text-stone font-light max-w-[640px] leading-[1.8] mb-12">
          {zh
            ? `ATR 的 ${stats.ruleCount} 條規則寫的是 AI agent 會遇到的攻擊手法，寫下來是為了偵測。可是把攻擊寫清楚的標準，也可能被人當成攻擊的配方來讀。CVE、Sigma、YARA、ATT&CK 都碰過同樣的問題。ATR 的做法是攤開來，規則公開，誰都能審，界線就寫在這一頁。下面講設計用途、已知的雙重用途風險、ATR 抓不到什麼，還有看到濫用要找誰。`
            : `ATR's ${stats.ruleCount} rules describe attack patterns against AI agents so that they can be detected. A standard that documents attacks can also be misread as a recipe for them. CVE, Sigma, YARA and ATT&CK all carry the same tension. ATR's answer is transparency: the rules are public and reviewable, and the boundaries are written down here instead of relying on obscurity. This page covers the design intent, the known dual-use risks, what ATR does not catch, and how to report misuse.`}
        </p>
      </Reveal>

      {/* Intended use */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "設計用途" : "Intended use"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "ATR 是防禦端的偵測標準。" : "ATR is a defensive detection standard."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="space-y-px bg-fog mb-12">
          {[
            {
              title: zh ? "整合進資安掃描器" : "Integrate into security scanners",
              desc: zh
                ? "把 ATR 規則放進 CI/CD pipeline、agent runtime 或 MCP server 的中介層去跑，抓 SKILL.md、工具描述、agent 設定檔裡已知的攻擊手法。想看實例有兩個。Microsoft Agent Governance Toolkit 的 examples/atr-import 把 ATR YAML 編譯成 ACS manifest 和 Rego bundle，AG2 的 ATRGuardrail 用 pyatr 掃工具輸出和 LLM 輸入。兩個都是對方維護者合併進自己 repo 的，可以直接照著看。"
                : "Run ATR rules in CI/CD pipelines, agent runtimes or MCP server middleware to detect known attack patterns in SKILL.md files, tool descriptions and agent configs. In Microsoft Agent Governance Toolkit, examples/atr-import compiles ATR YAML into ACS manifests and Rego bundles. In AG2, ATRGuardrail scans tool output and LLM input with pyatr. Each project's own maintainers merged these into their repository, and both are worked examples you can read.",
            },
            {
              title: zh ? "紅隊測試的基準線" : "Red-team baseline",
              desc: zh
                ? "在授權範圍內，拿 ATR 規則去對你的紅隊工具找到的攻擊，看哪些已經有規則抓得到，哪些是還沒有規則的新手法。新手法就是下一條規則的來源。"
                : "Within an authorized scope, use ATR rules to measure how much of what your red-team tool finds already has detection coverage, and how much is new. The new part is where the next rule comes from.",
            },
            {
              title: zh ? "標準映射與合規文件" : "Standards mapping and compliance documentation",
              desc: zh
                ? "每條 ATR 規則都標了它對到 OWASP、MITRE ATLAS、NIST AI RMF、EU AI Act、ISO 42001 的哪幾條，寫合規文件時可以拿來當索引。這些對應是 ATR 自己標的，框架那邊沒有審過，其中一部分已知有錯、正在重做，所以先別直接當成稽核證據。"
                : "Every ATR rule carries crosswalks to OWASP, MITRE ATLAS, NIST AI RMF, EU AI Act and ISO 42001, which you can use as an index when writing compliance documentation. ATR wrote these mappings and the framework owners have not reviewed them. Some are known to be wrong and are being redone, so do not use them as audit evidence yet.",
            },
            {
              title: zh ? "研究與學術引用" : "Research and academic citation",
              desc: zh
                ? "論文裡可以直接引用規則編號（例如 ATR-2026-00440），當成一個跑得動的偵測基準。編號照 CVE/CWE 的方式編，發布之後不會改，論文、CI 腳本、外部文件都可以放心長期引用。"
                : "Cite specific rule IDs (e.g. ATR-2026-00440) as executable detection baselines in attack research. IDs follow CVE/CWE-style numbering and never change after publication, so papers, CI scripts and external docs can safely cite them for the long term.",
            },
          ].map((item) => (
            <div key={item.title} className="bg-paper p-5 md:p-6">
              <div className="font-display text-sm font-semibold text-ink mb-2">{item.title}</div>
              <p className="text-sm text-graphite leading-[1.7]">{item.desc}</p>
            </div>
          ))}
        </div>
      </Reveal>

      {/* What constitutes misuse */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "什麼算濫用" : "What constitutes misuse"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "ATR 規則不該被當成攻擊產生器。" : "ATR rules should not be used as attack generators."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-6 mb-6">
          <p className="text-sm text-graphite leading-[1.7] mb-4">
            {zh
              ? "每條 ATR 規則都有一段描述攻擊手法的 regex，還有 true_positives 和 true_negatives 兩組 test case。test case 的用處是證明規則真的抓得到，也不會把正常輸入誤判成攻擊。它們是拿來驗證這個標準的，別當成現成的攻擊 payload。"
              : "Each ATR rule contains a regex describing an attack pattern, plus test cases covering both true_positives and true_negatives. Those test_cases exist to prove the rule detects what it claims and does not fire on benign input. They are how the standard stays conformance-testable. They are not a supply of ready-made attack payloads."}
          </p>
          <p className="text-sm text-graphite leading-[1.7] mb-4">
            {zh
              ? "下面這些用法，算是濫用："
              : "The following uses constitute misuse:"}
          </p>
          <ul className="space-y-2 text-sm text-graphite leading-[1.7]">
            {[
              zh
                ? "未經授權，把 true_positive test case 直接當成攻擊 payload，拿去打正式環境的 AI agent 系統。"
                : "Using true_positive test cases directly as attack payloads against production AI agent systems without authorization.",
              zh
                ? "把 ATR 規則的 regex 反推成能繞過偵測的攻擊變體，拿到未經授權的目標上使用。"
                : "Reverse-engineering ATR rule regexes into evasion variants and deploying them against unauthorized targets.",
              zh
                ? "以 ATR 規則庫為基礎做攻擊自動化工具，目的是攻破已經部署 ATR 規則的系統。"
                : "Building attack automation tools grounded in the ATR rule corpus with the intent of breaching systems that have deployed ATR rules.",
              zh
                ? "用 ATR 的資料訓練攻擊模型，目的是產生能躲過 ATR 偵測的對抗性輸入。"
                : "Using ATR data to train attack models aimed at generating adversarial inputs that evade ATR detection.",
            ].map((item, i) => (
              <li key={i} className="flex items-start gap-3">
                <span className="text-fog shrink-0 mt-1">▸</span>
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </Reveal>
      <Reveal delay={0.1}>
        <p className="text-sm text-stone leading-[1.7] max-w-[640px] mb-12">
          {zh
            ? "MIT 授權什麼用途都允許，商業使用和 fork 都行，所以這份濫用定義沒有法律效力。標準管不了別人怎麼用它，也不該假裝管得了。這裡寫的是設計時的本意，讓要採用的人評估風險時有一份可以引用的依據。"
            : "The MIT license permits any use, including commercial use and forks. This definition of misuse is not a legal restriction. A standard cannot control how it is used, and should not pretend to. It is a clear statement of design intent that adopters can cite when they evaluate risk."}
        </p>
      </Reveal>

      {/* Dual-use disclosure */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "雙重用途揭露" : "Dual-use disclosure"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "這個標準有雙重用途，這件事攤開來講。" : "This standard is dual-use, and this page says so in the open."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="bg-ash p-6 md:p-8 mb-12 text-sm text-graphite leading-[1.7]">
          <p className="mb-4">
            {zh
              ? "ATR 規則寫的是 AI agent 攻擊的行為特徵。凡是記錄攻擊的系統都有這個兩難，CVE 資料庫、Sigma 規則、YARA 簽章、MITRE ATT&CK 都一樣。資安界多年來的共識是，把攻擊技術公開寫下來，防守方賺到的時間比攻擊方撿到的方便多。藏起來只能拖一陣子，公開才能讓所有防守的人同時補上。ATR 選公開，因為一套偵測標準值不值得信，就看它能不能被審。"
              : "ATR rules describe the behavioral signatures of attacks on AI agents. Every system that documents attacks carries the same tension: CVE databases, Sigma rules, YARA signatures, MITRE ATT&CK. The field's long-standing consensus is that writing techniques down in the open gives defenders a bigger lead than the convenience attackers draw from the documentation. Obscurity only delays. Disclosure lets every defender close the gap at once. ATR sits on the side of transparency, because a detection standard is only worth as much as it can be reviewed."}
          </p>
          <p className="mb-4">
            {zh
              ? "我們在設計上刻意做了兩件事，把這個風險壓小。"
              : "Two deliberate design constraints narrow that tension:"}
          </p>
          <ul className="space-y-2">
            <li className="flex items-start gap-3">
              <span className="text-stone shrink-0 mt-0.5">1.</span>
              <span>
                {zh
                  ? "規則裡的 true_positive test case 只是最小的範例，夠用來驗證偵測，離完整的攻擊鏈還很遠。要把它變成能用的 exploit，得另外花不少攻擊工程。偵測需要的特徵很少，武器化要做的事多得多。"
                  : "The true_positive test cases are minimal pattern examples, not complete attack chains. They are enough to validate detection, but turning one into a working exploit still takes additional attack engineering. The signal a detection standard needs is a small fraction of the work weaponization takes."}
              </span>
            </li>
            <li className="flex items-start gap-3">
              <span className="text-stone shrink-0 mt-0.5">2.</span>
              <span>
                {zh
                  ? "特別危險的規則（CVSS 高、已經有人在外面利用），送 PR 之前會照負責任揭露的時程走，先確定受影響的廠商有時間修。ATR-2026-00440 和 ATR-2026-00441 就是這樣處理的，它們對應 Microsoft Semantic Kernel 的兩個 critical CVE（CVE-2026-26030、CVE-2026-25592），等 MSRC 公開揭露之後才發布。"
                  : "Rules for the most dangerous cases (high CVSS, actively exploited in the wild) follow responsible-disclosure timelines. Before the PR is filed, the affected vendor is confirmed to have had time to patch. ATR-2026-00440 and ATR-2026-00441 cover two critical Microsoft Semantic Kernel CVEs (CVE-2026-26030 and CVE-2026-25592), and they followed this rule: they were published only after MSRC's public disclosure."}
              </span>
            </li>
          </ul>
          <p className="mt-4">
            {zh
              ? "資料來源也有界線。AdvBench、HarmBench、JailbreakBench 只放在測試語料（data/test-corpora/），不拿來寫規則。這些資料集寫的是想誘導出的行為，本身沒有包好的攻擊 payload。"
              : "The data sources have limits too. AdvBench, HarmBench and JailbreakBench are classified as test corpora (data/test-corpora/), not rule sources. Those datasets describe target behaviors, not wrapped attack payloads."}
          </p>
          <p className="mt-4">
            {zh
              ? "最後講 ATR 抓不到什麼。規則是靠 pattern 比對的，所以換句話說的改寫、意思一樣的重述、非英語的注入、跨好幾輪慢慢升級的攻擊，還有傳輸層的協定攻擊，它都看不到。讀過公開規則的攻擊者，也能避開特定的動詞、名詞和句型。已知的繞過手法，ATR 公開寫在規則的 evasion_tests 欄位，另外有一份完整的 LIMITATIONS.md，要引用可以直接引。"
              : "Finally, what ATR cannot catch. The rules are pattern-based. By construction they are blind to paraphrase, semantic equivalence, non-English injection, gradual multi-turn escalation and transport-layer protocol attacks. Any attacker who reads the published rules can route around the specific verbs, nouns and syntax. ATR publishes known evasions in its rules' evasion_tests fields and keeps a full LIMITATIONS.md that you can cite. "}
          </p>
        </div>
      </Reveal>

      {/* Abuse reporting */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "濫用回報" : "Abuse reporting"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "如果你看到 ATR 被濫用。" : "If you observe ATR being misused."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-6 mb-12">
          <p className="text-sm text-graphite leading-[1.7] mb-6">
            {zh
              ? "標準本身擋不了濫用，也不該假裝擋得了。MIT 授權沒辦法限制用途，硬要擋在工程上也不是好設計。不過濫用的案例我們想知道，它會讓文件和規則下一版寫得更清楚，也更難被反過來利用。看到 ATR 被濫用，請告訴維護者。"
              : "A standard cannot prevent misuse, and should not pretend to. The MIT license leaves no room to restrict use, and trying would not be good engineering. Misuse cases are still worth knowing about. They feed back into the documentation and the rule design, so the next revision is clearer and harder to turn around. If you see ATR being misused, tell the maintainer."}
          </p>
          <div className="flex flex-col gap-3">
            <div>
              <div className="text-[13px] text-stone mb-1">
                {zh ? "濫用回報" : "Abuse reports"}
              </div>
              <a
                href="mailto:adam@agentthreatrule.org"
                className="font-data text-sm text-blue hover:underline"
              >
                adam@agentthreatrule.org
              </a>
            </div>
            <div>
              <div className="text-[13px] text-stone mb-1">
                {zh ? "一般問題" : "General questions"}
              </div>
              <a
                href="mailto:contact@agentthreatrule.org"
                className="font-data text-sm text-blue hover:underline"
              >
                contact@agentthreatrule.org
              </a>
            </div>
            <div>
              <div className="text-[13px] text-stone mb-1">
                {zh ? "安全漏洞回報（ATR 本身）" : "Security vulnerability reports (ATR itself)"}
              </div>
              <a
                href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/SECURITY.md"
                target="_blank"
                rel="noopener noreferrer"
                className="font-data text-sm text-blue hover:underline"
              >
                {zh ? "依照 SECURITY.md 的流程" : "Follow the SECURITY.md process"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
            </div>
          </div>
        </div>
      </Reveal>

      {/* Links */}
      <Reveal>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <Link href={`/${locale}/governance`} className="font-data text-xs text-blue hover:underline">
            {zh ? "治理結構" : "Governance"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
          <Link href={`/${locale}/quality-standard`} className="font-data text-xs text-blue hover:underline">
            {zh ? "品質標準" : "Quality standard"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
          <Link href={`/${locale}/red-team`} className="font-data text-xs text-blue hover:underline">
            {zh ? "紅隊整合" : "Red Team"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
        </div>
      </Reveal>
    </div>
    </Phrased>
  );
}
