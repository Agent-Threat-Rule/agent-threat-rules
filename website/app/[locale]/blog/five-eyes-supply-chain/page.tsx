import Link from "next/link";
import { Reveal } from "@/components/Reveal";
import { locales, type Locale } from "@/lib/i18n";
import { getPost } from "@/lib/posts";
import type { Metadata } from "next";
import { pageMetadata, toLocale } from "@/lib/seo";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

const post = getPost("five-eyes-supply-chain")!;

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const lang = toLocale(locale);
  return pageMetadata({
    locale,
    path: "/blog/five-eyes-supply-chain",
    title: post.title[lang],
    description: post.summary[lang],
  });
}

function Code({ children }: { children: React.ReactNode }) {
  return (
    <code className="font-data text-[14px] bg-ash px-1.5 py-0.5">{children}</code>
  );
}

export default async function FiveEyesPostPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = (locales.includes(rawLocale as Locale) ? rawLocale : "en") as Locale;
  const zh = locale === "zh";

  return (
    <Phrased>
    <div className="pt-20 pb-20 px-6 md:px-14 max-w-[1050px]">
      <Reveal>
        <Link
          href={`/${locale}/blog`}
          className="font-data text-xs text-stone hover:text-ink transition-colors"
        >
          <Sign name="diple" size={10} className="mr-1.5 align-[-1px] -scale-x-100" />Blog
        </Link>
      </Reveal>
      <Reveal delay={0.05}>
        <div className="font-data text-xs text-mist mt-6 mb-3">{post.date}</div>
      </Reveal>
      <Reveal delay={0.1}>
        <h1 className="text-[31px] md:text-[46px] leading-[1.12] tracking-[-0.01em] text-ink mb-10">
          {zh ? post.title.zh : post.title.en}
        </h1>
      </Reveal>

      {zh ? (
        <article className="text-[17px] text-graphite leading-[1.9] space-y-5">
          <p>
            2026 年 4 月底，Five Eyes 的網路安全機構（美國 CISA 與 NSA、澳洲 ASD-ACSC、
            加拿大 Cyber Centre，以及英國與紐西蘭的 NCSC）發布了《Careful Adoption of
            Agentic AI Services》。整份指引最重要的是這一句，意思是搞清楚你依賴了什麼，
            把第三方元件、模型、工具和整合的供應鏈風險管起來。
          </p>
          <p>
            <strong className="text-ink">
              understand dependencies — manage supply chain risk for third-party components,
              models, tools and integrations.
            </strong>
          </p>
          <p>
            風險在哪，指引講得很白。MCP 只驗工具的介面，不驗背後的實作，
            所以你的 agent 信任的是它沒讀過的外部程式碼。
          </p>
          <p>
            所以我們去讀了。我們掃了五個公開 registry 的 101,280 個 AI agent skill 與 MCP
            server 定義檔，其中 1,434 個有規則命中（engine v2.0.0，2026-04-13）。命中最多的是
            <Code>ATR-2026-00121</Code>，抓 skill 套件裡夾帶的惡意程式碼，一共 685 個項目。
            光是兩個大量發布的帳號就佔了 552 個，是全部標記量的 38.5%。
          </p>
          <p>
            指引要你驗證第三方元件，Agent Threat Rules（ATR）做的就是這件事。它是一套公開的偵測規則，MIT
            授權，不綁任何廠商，機器讀得懂，可以拿來掃任何 skill 或 MCP manifest，符合規範的引擎
            都能跑。規則數每週都在增加，現在有幾條看 ATR 首頁。Sigma 把 SIEM 的偵測寫成共用格式，YARA
            對 malware 做了同樣的事。這次是政府機構先把缺口講出來，ATR 把它寫成大家都能跑的規則。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">指引點名的風險，規則怎麼對</h2>
          <p>
            4 月那次掃描之後，規則庫補上了指引點名的幾類元件。第一類是不安全或被入侵的 MCP server，
            沒認證就能從遠端執行命令。<Code>ATR-2026-00531</Code>（PraisonAI 未認證 agent API，CVE-2026-44338）、
            <Code>ATR-2026-00538</Code>（LangChain-ChatChat MCP RCE，CVE-2026-30617）、
            <Code>ATR-2026-00415</Code>（Flowise MCP 注入，CVE-2026-40933）各管一種。
            第二類是在工具描述裡下毒。<Code>ATR-2026-00161</Code> 抓的是在 MCP 工具描述的
            <Code>IMPORTANT</Code> 標籤裡藏指令、或去指使同時裝著的另一個工具的攻擊，<Code>ATR-2026-00103</Code> 抓藏在工具
            描述裡、要 LLM 無視安全機制的指令。
          </p>
          <p>
            規則抓的是已經見過的寫法，所以請把它當其中一層，另外再配別的檢查。
            指引要你建立「第三方元件驗證」，這一層今天就能跑起來，指令在下面。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">跑起來</h2>
          <pre className="bg-ink text-paper font-data text-[14px] p-4 overflow-x-auto">
            <code>npm install -g agent-threat-rules{"\n"}npx agent-threat-rules scan .</code>
          </pre>
          <p>
            把路徑換成你的 skill 目錄或 MCP 設定就能跑。掃到不是你自己寫的元件被標記，就先別信它，
            處理完再讓 agent 接上去。規則是公開的。拿去讀、拿去測，發現我們漏掉的變體就寄過來。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">來源</h2>
          <ul className="space-y-2">
            <li>
              <a
                href="https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/careful-adoption-of-agentic-ai-services"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                Five Eyes: Careful Adoption of Agentic AI Services (2026-04-30)
              </a>
            </li>
            <li>
              <Link
                href={`/${locale}/research`}
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                ATR: large-scale ecosystem scan of agent skills and MCP definitions
              </Link>
            </li>
          </ul>
        </article>
      ) : (
        <article className="text-[17px] text-graphite leading-[1.9] space-y-5">
          <p>
            In late April 2026 the Five Eyes cyber agencies (CISA and NSA in the US, Australia&rsquo;s
            ASD-ACSC, Canada&rsquo;s Cyber Centre, and the UK and New Zealand NCSCs) published{" "}
            <em>Careful Adoption of Agentic AI Services</em>. The most important line in it is this one:
          </p>
          <p>
            <strong className="text-ink">
              understand dependencies — manage supply chain risk for third-party components,
              models, tools and integrations.
            </strong>
          </p>
          <p>
            The guidance is plain about where the risk is. MCP, it says,
            &ldquo;validates tool interfaces rather than inspecting underlying implementations&rdquo;,
            so your agent trusts external code it has never read.
          </p>
          <p>
            So we read it. We scanned 101,280 AI agent skills and MCP server definitions across
            five public registries. 1,434 matched a detection rule (engine v2.0.0,
            2026-04-13). The rule that matched most was <Code>ATR-2026-00121</Code>, which catches
            malicious code carried in a skill package, on 685 items. Two bulk-publishing accounts
            account for 552 of the flags, 38.5% of the total.
          </p>
          <p>
            The guidance asks you to verify third-party components, and that is what Agent Threat
            Rules (ATR) does. It is a public set of machine-readable detection rules under the MIT
            license, tied to no vendor. You can run it against any skill or MCP manifest with any
            conformant engine. The rule count grows every week, and the current count is on the ATR
            home page. Sigma made SIEM detections a shared format and YARA did the same for malware.
            This time the agencies named the gap, and ATR turns it into rules anyone can run.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">
            The risks the guidance names, and the rules for them
          </h2>
          <p>
            Since the April scan, the ruleset has added rules for the kinds of component the
            guidance names. The first kind is an insecure or compromised MCP server that allows
            unauthenticated remote code execution. <Code>ATR-2026-00531</Code>{" "}
            (PraisonAI unauthenticated agent API, CVE-2026-44338), <Code>ATR-2026-00538</Code>{" "}
            (LangChain-ChatChat MCP RCE, CVE-2026-30617), and <Code>ATR-2026-00415</Code>{" "}
            (Flowise MCP injection, CVE-2026-40933) each cover one. The second kind is tool-description
            poisoning. <Code>ATR-2026-00161</Code> catches attacks that hide instructions in an{" "}
            <Code>IMPORTANT</Code> tag in an MCP tool description, or that steer another tool
            installed alongside it, and{" "}
            <Code>ATR-2026-00103</Code> catches instructions hidden in a tool description that tell
            the LLM to ignore its safety mechanisms.
          </p>
          <p>
            The rules catch forms that have been seen before, so run this as one layer and pair it
            with other checks. The guidance asks for &ldquo;third-party component verification&rdquo;,
            and this layer is one you can run today with the command below.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Run it</h2>
          <pre className="bg-ink text-paper font-data text-[14px] p-4 overflow-x-auto">
            <code>npm install -g agent-threat-rules{"\n"}npx agent-threat-rules scan .</code>
          </pre>
          <p>
            Change the path to your skill directory or MCP config and run it. If it flags a component
            you did not write, treat it as untrusted and deal with it before your agent wires it in.
            The rules are public. Read them and test them, and send us any variant we miss.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Sources</h2>
          <ul className="space-y-2">
            <li>
              <a
                href="https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/careful-adoption-of-agentic-ai-services"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                Five Eyes: Careful Adoption of Agentic AI Services (2026-04-30)
              </a>
            </li>
            <li>
              <Link
                href={`/${locale}/research`}
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                ATR: large-scale ecosystem scan of agent skills and MCP definitions
              </Link>
            </li>
          </ul>
        </article>
      )}
    </div>
    </Phrased>
  );
}
