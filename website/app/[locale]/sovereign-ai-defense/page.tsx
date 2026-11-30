import { Reveal } from "@/components/Reveal";
import { locales, type Locale } from "@/lib/i18n";
import { loadSiteStats } from "@/lib/stats";
import { findBenchmark } from "@/lib/recall";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import { getSpecMeta } from "@/lib/spec-meta";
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
  return pageMetadata({
    locale,
    path: "/sovereign-ai-defense",
    title: zh
      ? "主權 AI 與中立偵測標準"
      : "Sovereign AI and a Neutral Detection Standard",
    description: zh
      ? "主權 AI 需要一套廠商中立的開放偵測標準，不受哪個國家或哪家公司控制。這一頁講 ATR 在其中的角色。"
      : "Sovereign AI needs a vendor-neutral detection standard controlled by no single country or company. ATR's role in the sovereign-AI context.",
  });
}

const ENCODED_SLOGAN_ZH = encodeURIComponent(
  '"Sovereign AI without Sovereign Defense is just Sovereign Risk."\n\n主權 AI 需要一個廠商中立的開放 agent 偵測標準。'
);
const ENCODED_SLOGAN_EN = encodeURIComponent(
  '"Sovereign AI without Sovereign Defense is just Sovereign Risk."\n\nSovereign AI needs a vendor-neutral open standard for agent threat detection.'
);
const ENCODED_URL_ZH = encodeURIComponent(
  "https://agentthreatrule.org/zh/sovereign-ai-defense"
);
const ENCODED_URL_EN = encodeURIComponent(
  "https://agentthreatrule.org/en/sovereign-ai-defense"
);

export default async function SovereignAIDefensePage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = (locales.includes(rawLocale as Locale) ? rawLocale : "en") as Locale;
  const zh = locale === "zh";
  const ENC_SLOGAN = zh ? ENCODED_SLOGAN_ZH : ENCODED_SLOGAN_EN;
  const ENC_URL = zh ? ENCODED_URL_ZH : ENCODED_URL_EN;
  const stats = loadSiteStats();
  const ruleCount = stats.ruleCount;
  // Shipped adopters, derived from ADOPTERS.md via lib/stats (never hand-typed).
  const shippedAdopterCount = stats.ecosystemIntegrations.filter((e) => e.type === "merged").length;
  const specVersion = getSpecMeta().specVersion;
  const garak = findBenchmark(stats, "garak");

  return (
    <Phrased>
    <div className="pt-20 pb-20 px-6 md:px-14 max-w-[992px]">
      {/* Header eyebrow */}
      <Reveal>
        <div className="text-[13px] text-stone mb-5">
{zh ? "主權 AI · 中立標準" : "Sovereign AI · A Neutral Standard"}
        </div>
      </Reveal>

      {/* Slogan callout */}
      <Reveal delay={0.03}>
        <div className="mb-7 md:mb-8 px-7 py-6 bg-ink ">
          <p className="font-display text-[18px] md:text-[22px] font-medium italic leading-[1.4] tracking-[-0.01em] text-paper">
            &ldquo;Sovereign AI without Sovereign Defense is just Sovereign Risk.&rdquo;
          </p>
        </div>
      </Reveal>

      {/* H1 */}
      <Reveal delay={0.08}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.06] tracking-[-0.01em] font-medium text-ink">
          {zh ? "每個國家都在做自己的主權 AI。" : "Every country is building sovereign AI."}
          <br />
          {zh ? "保護它的偵測規則，不該握在哪一家廠商手上。" : "The detection rules that defend it should belong to no single vendor."}
          <br />
          <span className="text-ink">{zh ? "這一層的標準要中立。" : "That layer has to be neutral."}</span>
        </h1>
      </Reveal>

      {/* Speed line */}
      <Reveal delay={0.12}>
        <div className="h-[2px] bg-ink w-20 my-8" />
      </Reveal>

      {/* Declarative opening */}
      <Reveal delay={0.15}>
        <p className="text-[18px] md:text-[21px] font-medium text-ink leading-[1.5] max-w-[720px]">
          {zh ? (
            <>
              各國都在砸大錢，做自己管得住的主權 AI。可是保護這些 agent 的偵測規則，
              到今天多半還是出自單一國家的私有廠商。主權 AI 想擺脫的，就是這種依賴。
            </>
          ) : (
            <>
              Countries are investing heavily in sovereign AI they can control and audit. The detection rules
              that defend those agents still come mostly from private vendors in a single country.
              That is the dependency sovereign AI was meant to remove.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.55] max-w-[720px] mt-3">
          {zh ? (
            <>
              ATR 要做的是這一層的<strong className="text-ink">中立基礎建設</strong>。它是 MIT 授權，有 {ruleCount} 條機器讀得懂的偵測規則，
              每一條都走公開的 pull request。哪個國家、哪個組織都能拿去用、拿去稽核、拿去擴充，也可以 fork，不必靠任何一家廠商。
              ATR 的規則集已經合併進 Cisco AI Defense 的開源 repo skill-scanner。Gen Digital 的 Sage 合併了改寫自 ATR 的威脅模式，放在風險評分層。Microsoft AGT 合併了 ATR 的範例目錄，MISP 合併了 ATR 的規則編號 taxonomy 與 galaxy，OWASP Agentic Skills Top 10 把 ATR 對應表收錄為外部參考。每一筆都查得到公開 repo 裡合併的 PR。
            </>
          ) : (
            <>
              ATR aims to be the <strong className="text-ink">neutral infrastructure</strong> for this layer. It is MIT-licensed and has
              {" "}{ruleCount} machine-readable detection rules, and maintainers review and merge every change in public. Any country or organization can adopt, audit, extend or fork it
              without depending on any vendor.
              An ATR rule pack has been merged into Cisco AI Defense&apos;s open-source skill-scanner repository. Gen Digital Sage merged ATR-derived threat patterns into its risk-scoring layer. Microsoft AGT merged ATR example directories, MISP merged the ATR rule-ID taxonomy and galaxy, and OWASP Agentic Skills Top 10 accepted the ATR crosswalk as an external reference. Each one is a merged pull request in a public repository.
            </>
          )}
        </p>
      </Reveal>

      {/* Stats bar */}
      <Reveal delay={0.2}>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-[2px] bg-fog border border-fog mt-9">
          <StatCell
            label="RULES"
            value={String(ruleCount)}
            unit={zh ? " 條" : ""}
            note={
              zh
                ? `MIT 授權 · 生效規則數`
                : `MIT licensed · effective rules`
            }
          />
          {garak && (
            <StatCell
              label="GARAK RECALL"
              value={zh ? "分車道" : "per lane"}
              unit=""
              note={
                zh
                  ? "hunt 和 enforce 兩條車道的數字在框架覆蓋頁"
                  : "hunt and enforce figures are on the coverage page"
              }
            />
          )}
          <StatCell
            label="FALSE POSITIVE"
            value={zh ? "分車道" : "per lane"}
            unit=""
            note={zh ? "誤報率一條車道一條車道量" : "FP rates are measured lane by lane"}
          />
        </div>
      </Reveal>

      {/* 01 · The moment */}
      <Section label={zh ? "01 · 時機" : "01 · THE MOMENT"} delay={0.05}>
        <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-ink mb-5">
          {zh
            ? "為什麼各國都把主權 AI 當成國家大事"
            : "Why Sovereign AI became a national imperative"}
        </h2>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh ? (
            <>
              很多國家已經把 AI 當成<strong className="text-ink">一定要握在自己手上的國家能力</strong>，
              大筆投資用自己的語言、自己的資料、自己的算力訓練的模型，免得關鍵系統得靠外國平台。
            </>
          ) : (
            <>
              Many countries now treat AI as a <strong className="text-ink">national capability they must control themselves</strong>,
              investing heavily in models built on their own language, data, and compute so that critical systems
              do not depend on foreign platforms.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-7">
          {zh
            ? "背後是對主權的不安。各國不想讓關鍵的資料和智慧跑到美國的雲端，也不想在要緊的時候被外國平台關掉或審查。"
            : "Behind this is unease about sovereignty. No country wants its critical data and intelligence running in US clouds, or to be shut off or censored by a foreign platform at a critical moment."}
        </p>
        <Callout borderColor="blue">
          {zh ? (
            <>
              「每個國家都需要擁有自己的智慧生產線。第一件事，就是把你文化的語言、資料，
              編碼到你自己的大型語言模型裡。」
            </>
          ) : (
            <>
              &ldquo;Every country needs to own the production of their own intelligence. The first thing I would do is
              codify the language, the data of your culture into your own large language model.&rdquo;
            </>
          )}
          <span className="text-[13px] text-stone block mt-3">
            Jensen Huang · World Governments Summit · {zh ? "杜拜 2024" : "Dubai 2024"}
          </span>
        </Callout>
      </Section>

      {/* 02 · The gap */}
      <Section label={zh ? "02 · 中立性的難題" : "02 · THE NEUTRALITY PROBLEM"} delay={0.05}>
        <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-ink mb-5">
          {zh
            ? "模型握在自己手上不難，難的是保護它的那套偵測規則"
            : "A country can own its model and still not own the detection rules that defend it."}
        </h2>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh ? (
            <>
              這些國家有了自己的模型，也有了自己的算力。
              可是這些 AI 一旦變成 <strong className="text-ink">agent</strong>，會自己行動、叫工具、接 MCP、做交易，
              <strong className="text-ink">到現在還沒有一套大家都認的 agent 偵測標準</strong>。
            </>
          ) : (
            <>
              These countries have their own models and their own compute.
              But once those AI systems become <strong className="text-ink">agents</strong> that act on their own, call tools, connect to MCP
              and execute transactions, <strong className="text-ink">no widely accepted agent security detection standard exists</strong>.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? (
            <>
              NIST 在 2026 年 2 月啟動 AI Agent Standards Initiative。ATR 的看法是，這些框架底下還缺
              一層<strong className="text-ink">可以直接執行的偵測</strong>。
            </>
          ) : (
            <>
              NIST launched its AI Agent Standards Initiative in February 2026. In ATR&rsquo;s view, what the
              frameworks still need underneath them is an{" "}
              <strong className="text-ink">executable detection layer</strong>.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? (
            <>
              現在拿得到的偵測規則庫，多數是閉源的，握在少數國家的私有廠商手裡。
              一個國家就算模型是自己的，保護它還是得靠一套打不開、沒辦法稽核的規則庫。
              <strong className="text-ink">規則庫如果打不開、不能 fork，主權就只做了一半。</strong>
            </>
          ) : (
            <>
              Most available detection rule sets are closed-source and concentrated in private vendors within a few countries.
              A country can control its model yet still defend it through proprietary, unauditable rule sets it cannot inspect.
              <strong className="text-ink"> If the rule set cannot be opened or forked, sovereignty is only half done.</strong>
            </>
          )}
        </p>
        <Callout borderColor="critical">
          &ldquo;While these systems promise significant benefits for productivity and innovation, they present unique security challenges.&rdquo;
          <a
            href="https://www.nist.gov/news-events/news/2026/01/caisi-issues-request-information-about-securing-ai-agent-systems"
            target="_blank"
            rel="noopener noreferrer"
            className="text-[13px] text-stone block mt-3 hover:underline"
          >
            NIST · {zh ? "2026-01-12 新聞稿：CAISI 發布 AI agent 系統安全 RFI" : "News release, 2026-01-12: CAISI's RFI on securing AI agent systems"}
          </a>
        </Callout>
      </Section>

      {/* 03 · Why a neutral standard fits */}
      <Section label={zh ? "03 · 為什麼需要中立標準" : "03 · WHY A NEUTRAL STANDARD"} delay={0.05}>
        <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-ink mb-5">
          {zh
            ? "這件事要靠開放標準，多一個產品解決不了"
            : "Why this calls for an open standard"}
        </h2>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh
            ? `MIT 授權，${ruleCount} 條偵測規則，不綁特定協定。規則從真實的攻擊情資寫出來，再對到 NVIDIA garak、OWASP Agentic 和 MITRE ATLAS 的分類。這些對應是 ATR 自己標的，那幾個單位沒有審過。哪個國家都能用，哪個組織都能貢獻，不會被哪家廠商綁住。`
            : `ATR is MIT-licensed, has ${ruleCount} detection rules and is not tied to one protocol. The rules are written from real attack corpora and classified to the NVIDIA garak, OWASP Agentic and MITRE ATLAS taxonomies. Those mappings are ATR's own and are not endorsed by those bodies. Any country can adopt it, any organization can contribute, and no vendor can lock you in.`}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? (
            <>
              {"ATR 的規則幾乎都是 regex，比對 agent 讀進來的內容和它做的動作，像 prompt、tool call、skill 檔、MCP 流量。"}
              <strong className="text-ink">偵測範圍</strong>
              {"寫在 "}
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/LIMITATIONS.md" className="text-blue hover:underline">LIMITATIONS.md</a>
              {"。有人找到繞過的手法，可以送 probe 進來。維護者可以把它寫成新規則，或擴充原有的規則，用固定的規則 ID 發布。"}
            </>
          ) : (
            <>
              Almost every ATR rule is a set of regular expressions matched against what an agent
              reads and does: prompts, tool calls, skill files, MCP traffic.{" "}
              <strong className="text-ink">The detection scope</strong> is set out in{" "}
              <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/LIMITATIONS.md" className="text-blue hover:underline">LIMITATIONS.md</a>. Someone who finds a bypass can submit it as a probe, and a
              maintainer can turn it into a new rule, or extend an existing one to cover it, under
              a stable ID.
            </>
          )}
        </p>
      </Section>

      {/* 03b · Interoperable with existing SOC tooling */}
      <Section label={zh ? "03B · 與既有工具互通" : "03B · INTEROPERABLE WITH EXISTING TOOLING"} delay={0.05}>
        <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-ink mb-5">
          {zh ? "不必丟掉現有的 SOC 工具鏈" : "No need to replace your existing SOC tooling"}
        </h2>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh ? (
            <>
              銀行、醫院、半導體廠的資安中心，早就各有一套在跑的偵測工具，
              像 Splunk、Elastic 和各家 SIEM。中立標準要是逼大家把這些換掉，不會有人用。
            </>
          ) : (
            <>
              Every bank, hospital, and semiconductor fab&rsquo;s security operations center already runs on
              an existing detection stack, such as Splunk, Elastic or another SIEM. Nobody would adopt a neutral
              standard that made them replace it.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? (
            <>
              所以 ATR 的規則做成<strong className="text-ink">可以匯出</strong>。同一條規則，
              可以轉成 Splunk SPL、Elastic 查詢或通用的 regex，直接接進原本的偵測管線。
              標準在規則本身，不綁哪一家廠商的執行引擎。
            </>
          ) : (
            <>
              So ATR rules are designed to be <strong className="text-ink">exportable</strong>. The same machine-readable
              rule can be emitted as Splunk SPL, an Elastic query, or generic regex, and fed straight into an existing
              detection pipeline. The standard is the rule itself, and it is tied to no vendor&rsquo;s execution engine.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-5">
          {zh ? (
            <>
              這個轉換器是 ATR 開放參考實作的一部分（MIT）。攻擊換了地方，SQL injection 進了推理鏈，command injection 進了 tool call，SSRF 進了 MCP 連線，原本那套偵測工具不用整套丟掉。
            </>
          ) : (
            <>
              The converter is part of ATR&rsquo;s open reference implementation (MIT). The attacks have moved: SQL injection into reasoning chains, command injection into tool calls, SSRF into MCP connections. The detection tooling you already run does not have to be thrown out.
            </>
          )}
        </p>
        <pre className="mt-7 bg-ink text-paper  p-5 text-[12.5px] md:text-[13px] leading-[1.7] overflow-x-auto font-data whitespace-pre">
          <code>{`# Open reference CLI (MIT) — export ATR rules into existing tooling
atr convert splunk --output ./atr-rules.spl`}</code>
        </pre>
      </Section>

      {/* 04 · Ecosystem */}
      <Section label={zh ? "04 · 生態系" : "04 · ECOSYSTEM"} delay={0.05}>
        <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-ink mb-5">
          {zh ? "已合併進公開 repo 的整合" : "Integrations merged into public repositories"}
        </h2>
        <div className="border-t border-fog">
          <TractionRow
            org="Cisco AI Defense"
            status={zh ? "已合併" : "Merged"}
            statusClass="text-ink"
            desc={zh ? "PR #99 已合併（2026-04-22）· ATR 規則集進了 Cisco AI Defense 的開源 repo cisco-ai-defense/skill-scanner" : "PR #99 merged (2026-04-22) · ATR rule pack in the open-source repo cisco-ai-defense/skill-scanner"}
          />
          <TractionRow
            org="Microsoft"
            status={zh ? "PR 已合併" : "PR Merged"}
            statusClass="text-stone"
            desc={zh ? "agent-governance-toolkit · PR #2308 + #3025 · ATR 匯入範例與 ACS annotator 範例" : "agent-governance-toolkit · PR #2308 + #3025 · ATR import and ACS annotator examples"}
          />
          <TractionRow
            org="Gen Digital Sage"
            status={zh ? "已合併" : "Merged"}
            statusClass="text-ink"
            desc={zh ? "PR #33 已合併（2026-05-11）· 改寫自 ATR 的 agent 層威脅模式，貢獻給 Sage 的 agentic AI 風險評分層（Gen Digital 為 Norton/Avast/LifeLock 母集團）" : "PR #33 merged (2026-05-11) · ATR-derived agent-layer threat patterns contributed to the Sage agentic-AI risk-scoring layer (Gen Digital is the Norton/Avast/LifeLock parent)"}
          />
        </div>
        <p className="text-xs md:text-sm text-stone mt-5">
          {zh
            ? `0 → ${ruleCount} 條規則 · ADOPTERS.md 目前列出 ${shippedAdopterCount} 筆已上線的採用，上面三筆只是其中一部分 · `
            : `0 → ${ruleCount} rules · ADOPTERS.md currently lists ${shippedAdopterCount} shipped adoptions; the three above are only part of that list · `}
          <a href={`/${locale}/ecosystem`} className="text-blue hover:underline">
            {zh ? "完整清單見生態系頁" : "full list on the ecosystem page"}
          </a>
          {zh ? " · MIT 永久授權 · " : " · MIT licensed · "}
          <a href="https://doi.org/10.5281/zenodo.19178002" className="text-blue hover:underline">
            DOI 10.5281/zenodo.19178002
          </a>
        </p>
      </Section>

      {/* 05 · Public process */}
      <Section label={zh ? "05 · 公開流程" : "05 · PUBLIC PROCESS"} delay={0.05}>
        <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-ink mb-5">
          {zh ? "規則怎麼進來，全程公開" : "An open standard with a public process"}
        </h2>
        <p className="text-sm md:text-base text-graphite leading-[1.8]">
          {zh ? (
            <>
              每條規則都走同一條公開、查得到的流程，
              <strong className="text-ink"> pull request → 自動安全閘 → 維護者審查 → 合併 → 發到 npm</strong>。
              PR 誰都能開，合不合併由維護者審過決定。
              治理怎麼運作寫在 GOVERNANCE.md，每條規則都記了來源。
              分類有問題，貢獻者都可以質疑、修正或擴充。
            </>
          ) : (
            <>
              Every rule goes through the same
              public process,
              <strong className="text-ink"> pull request → automated safety gate → maintainer review → merge → npm publish</strong>.
              Anyone can open a pull request, and the maintainers review and merge it.
              How governance works is written in GOVERNANCE.md, and every rule records where it came from.
              Any contributor can challenge, correct or extend the taxonomy.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-4">
          {zh ? "參與的方式有三種：" : "There are three ways to take part:"}
        </p>
        <ul className="mt-3 space-y-2">
          <ContribItem
            strong={zh ? "貢獻規則：" : "Contribute rules:"}
            text={zh ? "把你看過的 AI agent 攻擊樣本寫成 ATR 格式的 YAML 規則，開 PR 送進來" : "write the AI agent attack samples you have seen as ATR YAML rules and open a PR"}
          />
          <ContribItem
            strong={zh ? "貢獻 probe：" : "Contribute probes:"}
            text={zh ? "定義一類新的攻擊，之後的規則照這一類有系統地補上" : "define a new class of attack, so rules for that class can be added systematically"}
          />
          <ContribItem
            strong={zh ? "貢獻驗證：" : "Contribute validation:"}
            text={zh ? "拿真實的攻擊語料測誤報和召回，把規則的盲點找出來" : "test false positives and recall against real attack corpora, and find what the rules miss"}
          />
        </ul>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-5">
          {zh ? (
            <>
              主權 AI 要站得穩，流程公開是基本條件。
              <strong className="text-ink">攻擊長什麼樣子不該一間實驗室說了算，怎麼防也不該由一家廠商決定</strong>。
            </>
          ) : (
            <>
              For sovereign AI, a public process is a basic condition.
              <strong className="text-ink"> No single lab should define what an attack looks like, and no single vendor should decide how to defend</strong>.
            </>
          )}
        </p>
      </Section>

      {/* 06 · How any country adopts it */}
      <Section label={zh ? "06 · 各國如何採用" : "06 · HOW ANY COUNTRY ADOPTS IT"} delay={0.05}>
        <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-ink mb-5">
          {zh ? "一個國家要怎麼用這套標準" : "How any country adopts a public-good standard"}
        </h2>
        <p className="text-[17px] md:text-lg text-graphite leading-[1.55] mb-7">
          {zh ? (
            <>
              <strong className="text-ink">這個標準不歸哪個國家所有，哪個國家都能用</strong>。
              做法跟用 Linux、OpenSSL、Sigma 一樣。下載下來，自己稽核，在自己的環境裡跑，缺的規則補好再送回上游。
              它是 MIT 授權的公共財，要用不必經過誰同意，也沒有附帶地緣政治的條件。
            </>
          ) : (
            <>
              <strong className="text-ink">No country owns this standard, and any country can adopt it</strong>.
              It works the way adopting Linux, OpenSSL or Sigma does. Download it, audit it, run it in your own environment,
              and send the rules you were missing back upstream. It is an MIT-licensed public good, so adopting it needs no one&rsquo;s
              permission and comes with no geopolitical conditions.
            </>
          )}
        </p>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-5">
          {zh ? (
            <>
              國際上也正往這個方向走。AI Safety Institutes 國際網絡 2024 年在舊金山成立，創始成員有十個，
              現在跨國協調，目標是讓各國的安全評估可以互相比較。要能比，得先有一套大家共用、
              機器讀得懂的偵測格式。有了中立的標準，一個國家的發現，另一個國家才讀得懂，
              就像在東京登記的一筆 CVE，到了柏林還是同一個意思。
            </>
          ) : (
            <>
              International work is heading the same way. The AI Safety Institutes network was launched in
              San Francisco in 2024 with ten founding members and now coordinates across jurisdictions. It is working
              toward safety evaluations that are comparable from one country to the next. Comparing them needs a shared,
              machine-readable detection format. With a neutral standard, one country can read another&rsquo;s findings,
              the way a CVE filed in Tokyo means the same thing in Berlin.
            </>
          )}
        </p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <ConditionCard
            num="PROPERTY 01"
            head={zh ? "可稽核" : "Auditable"}
            body={zh
              ? "每條規則都是公開的 YAML，記了來源。採用者可以逐條檢視偵測邏輯，不用信任任何黑盒。"
              : "Every rule is public YAML with provenance metadata. Adopters can inspect the detection logic rule by rule, with no black box to trust."}
          />
          <ConditionCard
            num="PROPERTY 02"
            head={zh ? "可在地化" : "Localizable"}
            body={zh
              ? "規則可以 fork，也可以擴充。哪個國家都能把自己環境裡看到的攻擊樣本加進去，不用等外部廠商更新。"
              : "Rules are forkable and extensible. Any country can add attack samples it observes in its own environment, without depending on an external vendor's release cadence."}
          />
          <ConditionCard
            num="PROPERTY 03"
            head={zh ? "可貢獻回上游" : "Upstream-contributable"}
            body={zh
              ? "改進用公開的 PR 送回來，過了自動安全閘、維護者審過就合併。一個國家補好的盲點，所有用的人都受惠。"
              : "Improvements flow back via public pull requests through an automated safety gate and maintainer review. A gap one country fixes benefits every adopter."}
          />
          <ConditionCard
            num="PROPERTY 04"
            head={zh ? "ID 永久穩定" : "Stable identifiers"}
            body={zh
              ? "規則編號照 CVE 的編法（ATR-YYYY-NNNNN），發布之後不再變動，政府文件、稽核報告、CI 腳本都可以長期引用。"
              : "Rules use CVE-style IDs (ATR-YYYY-NNNNN) that never change after publication, so government documents, audit reports and CI scripts can cite them long-term."}
          />
        </div>
        <p className="text-sm md:text-base text-graphite leading-[1.8] mt-7">
          {zh
            ? "要採用，打三行指令就好。不用找誰授權，不用跑採購，也不用等誰點頭："
            : "Adopting it takes three commands. There is no license to request, no procurement and no one to ask:"}
        </p>
        <pre className="mt-4 bg-ink text-paper  p-5 text-[12.5px] md:text-[13px] leading-[1.7] overflow-x-auto font-data whitespace-pre">
          <code>{`# Adopt the open standard — MIT, no fee, no geopolitical strings
npm install -g agent-threat-rules
atr scan ./agent-config.json     # audit your own agents against ${ruleCount} rules
atr convert splunk               # or export into the SOC you already run`}</code>
        </pre>
      </Section>

      {/* 07 · Open call */}
      <Reveal delay={0.05}>
        <section className="mt-12 md:mt-16">
          <div className="bg-ink text-paper  p-10 md:p-12">
            <div className="text-[13px] text-stone mb-3">
              07 · OPEN CALL
            </div>
            <h2 className="font-display text-2xl md:text-[28px] font-bold tracking-[-0.01em] text-paper mb-4">
              {zh ? "誰能參與這個標準" : "Who can take part"}
            </h2>
            <p className="text-sm md:text-base text-[#D8D8D3] leading-[1.6] mb-5">
              {zh
                ? "ATR 是 MIT 授權的開放標準，不排他，也不歸哪一家廠商。你如果也認為主權 AI 需要一套廠商中立、可以稽核的偵測標準，下面每一種身分都能直接參與："
                : "ATR is an MIT-licensed open standard. It is non-exclusive, and no single vendor owns it. If you believe the sovereign-AI context needs a vendor-neutral, auditable detection standard, any of the following can take part directly:"}
            </p>
            <ul className="mt-5">
              <CallItem
                strong={zh ? "政府 / 公部門 / 國家資安機構" : "Governments · public sector · national cybersecurity agencies"}
                desc={zh
                  ? "可以把 ATR 當成 AI agent 安全的中立參考標準，拿來評估、稽核、改成在地版本，也可以把去識別化的攻擊樣本送回上游。"
                  : "Can evaluate, audit, or localize ATR as a neutral reference standard for AI agent security, or contribute anonymized attack samples upstream."}
              />
              <CallItem
                strong={zh ? "企業資安團隊 / CISO" : "Enterprise security teams · CISOs"}
                desc={zh
                  ? "金融、電信、醫療、關鍵基礎設施都算。把開放的規則接進自己的 agent runtime，實戰裡看到的偵測盲點再送回來。"
                  : "This includes finance, telecom, healthcare and critical infrastructure. They can integrate the open rules into their agent runtime and send back the detection gaps they hit."}
              />
              <CallItem
                strong={zh ? "研究機構 / 學術實驗室" : "Research institutions · academic labs"}
                desc={zh
                  ? "你如果在做 AI agent 攻擊、紅隊或威脅情資研究，可以拿 ATR 當 benchmark，也可以把研究寫成規則送進來。"
                  : "Groups working on AI agent attacks, red-teaming, or threat intelligence who want to use ATR as a benchmark or contribute rules."}
              />
              <CallItem
                strong={zh ? "開源社群 / 標準組織" : "Open-source communities · standards bodies"}
                desc={zh
                  ? "想把 ATR 接進現有資安標準和開源專案的團隊都可以來。已經做到的記在 ADOPTERS.md。MISP 合併了 ATR 的規則編號 taxonomy 與 galaxy，FINOS Common Cloud Controls 把 ATR 的對應合併進目錄，OWASP Agentic Skills Top 10 把 ATR 的對應表收錄為外部參考。"
                  : "Teams that want to connect ATR to existing security standards and open-source projects. ADOPTERS.md records the work so far. MISP merged the ATR rule-ID taxonomy and galaxy, FINOS Common Cloud Controls merged ATR mappings into its catalogue, and OWASP Agentic Skills Top 10 accepted the ATR crosswalk as an external reference."}
              />
              <CallItem
                strong={zh ? "資安廠商 / 工具開發者" : "Security vendors · tool builders"}
                desc={zh
                  ? "把 ATR 規則接進你們現有的產品，SIEM、SOC、agent runtime、MCP gateway 都可以。"
                  : "Teams willing to integrate ATR rules into existing products (SIEM, SOC, agent runtime, MCP gateways)."}
              />
              <CallItem
                strong={zh ? "記者 / 分析師 / 政策研究者" : "Journalists · analysts · policy researchers"}
                desc={zh
                  ? "你如果在報導或研究主權 AI、agent 安全或全球 AI 治理，這個標準的規則、數據和方法都是公開的，可以引用，也歡迎質疑。"
                  : "If you're reporting on or researching sovereign AI, agent security, or global AI governance, the standard's rules, data, and methodology are open to citation, scrutiny, and challenge."}
              />
            </ul>
          </div>
        </section>
      </Reveal>

      {/* Share */}
      <Section label={zh ? "分享" : "SHARE"} delay={0.05}>
        <h2 className="font-display text-xl md:text-2xl font-bold tracking-[-0.01em] text-ink mb-3">
          {zh ? "轉給同行" : "Pass this on"}
        </h2>
        <p className="text-sm text-stone mb-5">
          {zh
            ? "這篇如果對你的同行有用，歡迎轉給他們。"
            : "If this is useful to your peers, pass it along."}
        </p>
        <div className="flex flex-wrap gap-3">
          <a
            href={`https://twitter.com/intent/tweet?text=${ENC_SLOGAN}&url=${ENC_URL}`}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-block px-5 py-2.5 bg-ink text-paper no-underline rounded-[3px] font-display font-semibold text-sm"
          >
            {zh ? "轉到 X / Twitter" : "Share on X"}
          </a>
          <a
            href={`https://www.linkedin.com/sharing/share-offsite/?url=${ENC_URL}`}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-block px-5 py-2.5 bg-paper text-ink border border-ink no-underline rounded-[3px] font-display font-semibold text-sm"
          >
            {zh ? "轉到 LinkedIn" : "Share on LinkedIn"}
          </a>
          <a
            href={`mailto:?subject=Sovereign%20AI%20Defense%20%E2%80%94%20Open%20Call&body=${ENC_SLOGAN}%0A%0A${ENC_URL}`}
            className="inline-block px-5 py-2.5 bg-paper text-ink border border-ink no-underline rounded-[3px] font-display font-semibold text-sm"
          >
            {zh ? "用 Email 轉寄" : "Forward by Email"}
          </a>
        </div>
      </Section>

      {/* Footer */}
      <Reveal delay={0.05}>
        <div className="mt-14 pt-9 border-t border-fog flex flex-col md:flex-row justify-between gap-5 text-xs text-stone">
          <div>
            <div className="font-display text-base font-semibold text-ink mb-1.5">Adam Lin</div>
            <div>{zh ? "ATR 首席維護者" : "Lead maintainer, ATR"}</div>
            <div className="mt-2">
              <a href="mailto:adam@agentthreatrule.org" className="text-blue hover:underline">
                adam@agentthreatrule.org
              </a>
            </div>
            <div className="text-[13px] text-stone mt-3">
              MIT License · Open Standard
            </div>
            <p className="mt-3 max-w-[420px]">
              {zh
                ? "利益揭露：維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
                : "Interests: the maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
            </p>
          </div>
          <div className="md:text-right">
            <a href="https://agentthreatrule.org" className="font-display font-semibold text-sm text-blue hover:underline">
              agentthreatrule.org
            </a>
            <div className="text-[13px] text-stone mt-3">
              {zh
                ? `${ruleCount} 條生效規則 · NIST AI RMF 對應 · Spec ${specVersion}（Working Draft）`
                : `${ruleCount} Effective Rules · NIST AI RMF mappings · Spec ${specVersion} (Working Draft)`}
            </div>
          </div>
        </div>
      </Reveal>
    </div>
    </Phrased>
  );
}

// ───── Helper components ─────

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

function TractionRow({
  org,
  status,
  statusClass,
  desc,
}: {
  org: string;
  status: string;
  statusClass: string;
  desc: string;
}) {
  return (
    <div className="grid grid-cols-[160px_140px_1fr] gap-4 py-4 border-b border-fog items-center max-md:grid-cols-1 max-md:gap-1.5">
      <div className="font-display font-semibold text-ink">{org}</div>
      <div className={`text-[13px] ${statusClass}`}>
        {status}
      </div>
      <div className="text-graphite text-sm leading-[1.5]">{desc}</div>
    </div>
  );
}

function ConditionCard({ num, head, body }: { num: string; head: string; body: string }) {
  return (
    <div className="p-6 border border-fog  bg-paper">
      <div className="font-data text-[12px] text-stone mb-2">{num}</div>
      <div className="font-display text-[17px] font-bold text-ink mb-2">{head}</div>
      <div className="text-[13.5px] text-graphite leading-[1.55]">{body}</div>
    </div>
  );
}

function ContribItem({ strong, text }: { strong: string; text: string }) {
  return (
    <li className="relative pl-5 text-sm text-graphite leading-[1.55]">
      <Sign name="diple" size={10} className="absolute left-0 top-[6px] text-ink" />
      <strong className="text-ink">{strong}</strong> {text}
    </li>
  );
}

function CallItem({ strong, desc }: { strong: string; desc: string }) {
  return (
    <li className="py-4 border-t border-paper/15 text-[#D8D8D3] leading-[1.6] first:border-t-0 first:pt-2">
      <strong className="block text-paper font-display font-semibold text-base mb-1">{strong}</strong>
      <span className="text-sm">{desc}</span>
    </li>
  );
}
