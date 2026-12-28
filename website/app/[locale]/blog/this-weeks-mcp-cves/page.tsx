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

const post = getPost("this-weeks-mcp-cves")!;

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const lang = toLocale(locale);
  return pageMetadata({
    locale,
    path: "/blog/this-weeks-mcp-cves",
    title: post.title[lang],
    description: post.summary[lang],
  });
}

function Code({ children }: { children: React.ReactNode }) {
  return (
    <code className="font-data text-[14px] bg-ash px-1.5 py-0.5">{children}</code>
  );
}

export default async function ThisWeeksMcpCvesPostPage({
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
            說自己「持續更新」很容易，要驗也不難，看這個規則庫抓不抓得到
            <strong className="text-ink">這禮拜</strong>的攻擊就知道。所以我們拿 ATR 跑了一次。
          </p>
          <p>2026 年 6 月 15 日到 21 日這一週，GitHub Advisory Database 發布了一批 MCP 與 agent 工具的 Critical 漏洞。</p>
          <ul className="space-y-2 list-disc pl-5">
            <li>
              <Code>gemini-mcp-tool</Code>（CVE-2026-0755，CVSS 9.8），透過 MCP 工具參數的命令注入。
            </li>
            <li>
              <Code>PraisonAI</Code> 有四個 CVE，<Code>parse_mcp_command</Code> CLI 參數注入、
              一個 MCP 路徑遍歷 <Code>.pth</Code> RCE、一個 <Code>tool_override.py</Code> 未認證
              RCE，以及一個預設關閉認證的設定。
            </li>
            <li>
              <Code>agentic-flow</Code>、<Code>network-ai</Code>、<Code>dbt-mcp</Code> 都是同一種問題，
              不可信的內容透過工具呼叫一路進到 shell。
            </li>
          </ul>
          <p>
            這幾個漏洞骨子裡是同一回事，有人在輸入裡動手腳，透過某個工具參數被拿去執行。攻擊者不用帳號，
            只要 agent 讀到那段內容就行。既然寫法都一樣，就偵測得到，
            <strong className="text-ink">只要你的規則夠新</strong>。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">
            現在每一個都有規則，各是哪一天加的
          </h2>
          <ul className="space-y-2 list-disc pl-5">
            <li>
              <strong className="text-ink">gemini-mcp-tool（CVSS 9.8）</strong>有規則。
              ATR-2026-01931 偵測 <Code>execAsync</Code> 命令注入與 <Code>@file</Code> 外洩路徑。
            </li>
            <li>
              <strong className="text-ink">PraisonAI 的四個 CVE</strong> 都有規則。
              ATR-2026-00540（CLI 命令注入）、00544（路徑遍歷 <Code>.pth</Code> RCE）、
              00545（<Code>tool_override</Code> RCE）、00528（預設關閉認證設定）。
            </li>
            <li>
              <strong className="text-ink">agentic-flow / network-ai / dbt-mcp</strong> 是同一種問題，
              不可信的內容透過工具呼叫進到執行。專屬規則在 2026-07-05 加入，分別是
              ATR-2026-01980（agentic-flow）、01981（network-ai）、01982（dbt-mcp）。
            </li>
          </ul>
          <p>
            PraisonAI 的四條在 2026-05-24 到 05-28 之間進了規則庫，其中 CVE-2026-44338 是 2026-05-18
            揭露的，對應的 00528 在 6 天後加入。gemini-mcp-tool 的 01931 在 2026-06-21 加入，
            另外三條在 2026-07-05 加入。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">該看的數字是隔了幾天</h2>
          <p>
            CVE 揭露之後多久有專屬規則，是 agent 安全該看的指標，因為同一種攻擊模式會在不同工具上
            一再出現。這一批裡 CVE-2026-44338 隔了 6 天，agentic-flow、network-ai、dbt-mcp 三條在
            這篇文章發出後 14 天補上。每條規則哪一天加入都在 git 紀錄裡，誰都可以自己算。
          </p>
          <p>
            每一條 ATR 規則都標了 OWASP Agentic 與 LLM Top 10、MITRE ATLAS、NIST AI RMF、
            ISO 42001 與 EU AI Act 的對應，所以抓到這個 CVE 的同時，你也知道它落在哪個框架的哪一項。
            規則是公開的，MIT 授權，免費。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">來源</h2>
          <ul className="space-y-2">
            <li>
              <a
                href="https://github.com/advisories/GHSA-4h5r-5jm8-jxjm"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                gemini-mcp-tool — CVE-2026-0755 (GitHub Advisory)
              </a>
            </li>
            <li>
              <a
                href="https://github.com/advisories/GHSA-vcv2-r9jh-99m5"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                agentic-flow — GHSA-vcv2-r9jh-99m5 (GitHub Advisory)
              </a>
            </li>
            <li>
              <Link
                href={`/${locale}/blog/static-guardrails-lose`}
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                Part 1: The math says static guardrails lose
              </Link>
            </li>
          </ul>
        </article>
      ) : (
        <article className="text-[17px] text-graphite leading-[1.9] space-y-5">
          <p>
            Anyone can claim their rules are kept current. To check, ask whether the ruleset
            already sees <strong className="text-ink">this week&rsquo;s</strong>{" "}
            attacks. We asked that of ATR.
          </p>
          <p>
            In the week of 15 to 21 June 2026 the GitHub Advisory Database shipped a batch of
            Critical vulnerabilities in MCP and agent tooling:
          </p>
          <ul className="space-y-2 list-disc pl-5">
            <li>
              <Code>gemini-mcp-tool</Code> (CVE-2026-0755, CVSS 9.8): command injection through an
              MCP tool parameter.
            </li>
            <li>
              <Code>PraisonAI</Code> has four CVEs: a <Code>parse_mcp_command</Code> CLI argument
              injection, an MCP path-traversal <Code>.pth</Code> RCE, a <Code>tool_override.py</Code>{" "}
              unauthenticated RCE, and an auth-disabled-by-default config.
            </li>
            <li>
              <Code>agentic-flow</Code>, <Code>network-ai</Code> and <Code>dbt-mcp</Code> share one
              problem: untrusted content reaches a shell through a tool call.
            </li>
          </ul>
          <p>
            Underneath, these are all the same thing. Someone tampers with an input, and it flows
            through a tool parameter into execution. The attacker needs no account, only for the agent
            to read that content. Because the form is the same each time, the attacks are detectable,{" "}
            <strong className="text-ink">if your rules are current</strong>.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">
            Every one now has a rule, and when each was added
          </h2>
          <ul className="space-y-2 list-disc pl-5">
            <li>
              <strong className="text-ink">gemini-mcp-tool (CVSS 9.8)</strong> has a rule.
              ATR-2026-01931 detects the <Code>execAsync</Code> command injection and the{" "}
              <Code>@file</Code> exfiltration path.
            </li>
            <li>
              <strong className="text-ink">All four PraisonAI CVEs</strong> have rules:
              ATR-2026-00540 (CLI command injection), 00544 (path-traversal <Code>.pth</Code> RCE),
              00545 (<Code>tool_override</Code> RCE), and 00528 (auth-disabled config).
            </li>
            <li>
              <strong className="text-ink">agentic-flow / network-ai / dbt-mcp</strong> share one
              problem, untrusted content reaching execution through a tool call. Dedicated rules were
              added on 2026-07-05: ATR-2026-01980 (agentic-flow), 01981 (network-ai) and 01982
              (dbt-mcp).
            </li>
          </ul>
          <p>
            The four PraisonAI rules entered the ruleset between 2026-05-24 and 2026-05-28.
            CVE-2026-44338 was disclosed on 2026-05-18, and its rule, 00528, was added 6 days later.
            The gemini-mcp-tool rule, 01931, was added on 2026-06-21. The other three were added on
            2026-07-05.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">The number to watch is the gap in days</h2>
          <p>
            Watch the number of days between a CVE being disclosed and a dedicated rule shipping,
            because the same attack pattern repeats across tools. In this
            batch the one with dates on record is CVE-2026-44338, at 6 days. The agentic-flow,
            network-ai and dbt-mcp rules were added 14 days after this post. The date each rule was
            added is in the git history, so anyone can do the count.
          </p>
          <p>
            Every ATR rule is mapped to OWASP Agentic and LLM Top 10, MITRE ATLAS, NIST AI RMF, ISO
            42001, and the EU AI Act, so when a rule catches this CVE you also know where it sits in
            each framework. The rules are public, MIT-licensed and free.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Sources</h2>
          <ul className="space-y-2">
            <li>
              <a
                href="https://github.com/advisories/GHSA-4h5r-5jm8-jxjm"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                gemini-mcp-tool — CVE-2026-0755 (GitHub Advisory)
              </a>
            </li>
            <li>
              <a
                href="https://github.com/advisories/GHSA-vcv2-r9jh-99m5"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                agentic-flow — GHSA-vcv2-r9jh-99m5 (GitHub Advisory)
              </a>
            </li>
            <li>
              <Link
                href={`/${locale}/blog/static-guardrails-lose`}
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                Part 1: The math says static guardrails lose
              </Link>
            </li>
          </ul>
        </article>
      )}
    </div>
    </Phrased>
  );
}
