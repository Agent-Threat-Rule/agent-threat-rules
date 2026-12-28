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

const post = getPost("nsa-mcp-security")!;

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const lang = toLocale(locale);
  return pageMetadata({
    locale,
    path: "/blog/nsa-mcp-security",
    title: post.title[lang],
    description: post.summary[lang],
  });
}

function Code({ children }: { children: React.ReactNode }) {
  return (
    <code className="font-data text-[14px] bg-ash px-1.5 py-0.5">{children}</code>
  );
}

export default async function NsaMcpPostPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = (locales.includes(rawLocale as Locale) ? rawLocale : "en") as Locale;
  const zh = locale === "zh";

  const mappingUrl =
    "https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/NSA-MCP-MAPPING.md";
  const csiUrl =
    "https://media.defense.gov/2026/Jun/02/2003943289/-1/-1/0/CSI_MCP_SECURITY.PDF";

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
            2026 年 5 月，NSA 的人工智慧安全中心發布了《Model Context Protocol (MCP):
            Security Design Considerations for AI-Driven Automation》。它把 MCP 的風險分成
            8 項，給了 9 條建議。跟其他政府指引一樣，裡面沒有能直接拿來跑的偵測規則。
          </p>
          <p>
            它最重要的一句話是<strong className="text-ink">
            「MCP 擴散得太快，安全模型跟不上。」
            </strong>NSA 說，安全的預設行為要靠實作做得扎實、程式寫得好、協定規範講得更清楚，
            再加上夠用的驗證工具。ATR 就是其中一種驗證工具，而且本來就只打算做這一層。
          </p>
          <p>
            九條建議裡，有兩條可以直接寫成規則。
          </p>
          <p>
            <strong className="text-ink">「追蹤並修補 MCP 相關漏洞」</strong>。CSI 要的是一套正式流程，
            監看 CVE、廠商公告和開源 issue tracker，訂閱安全情報。ATR 的 CVE 流程做的就是這件事。
            它盯 15 個來源，追蹤 2,262 個 CVE，已經有 88 條生效規則。
            列進 CISA KEV 的 LiteLLM 管理端 SQL injection 有 <Code>ATR-2026-00451</Code>，
            Akamai 六月揭露的阿里雲 RDS MCP 漏洞（沒認證就能把 metadata 送出去）有 <Code>ATR-2026-00534</Code>。
            Microsoft Semantic Kernel 的 CVE-2026-26030 也是一例。Microsoft 2026-05-07 發文，4 天後
            對應的規則已經合併進 ATR。
          </p>
          <p>
            <strong className="text-ink">「過濾並監控輸出管線與鏈式執行」</strong>。意思是把每個工具輸出
            都當成不可信，偵測間接注入和工具鏈跳轉。ATR 在這一塊的規則最多，例如
            <Code>ATR-2026-00002</Code>（間接 prompt 注入）、<Code>ATR-2026-00010</Code>（惡意工具回應）。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">其餘七條，ATR 做到哪裡</h2>
          <p>
            ATR 做什麼、不做什麼，要分清楚。CSI 也說要「掃描你的本地網路、找出開放或有漏洞的
            MCP server」，並點名了 MCP Scanner、Ramparts、CyberMCP、Proximity 這幾個掃描工具。
            ATR 是掃描器拿來跑的規則內容，網路探索是掃描器的事。「為日誌與偵測埋點」是 SIEM 的工作，
            ATR 提供的是給 SIEM 用的偵測內容。身分綁定、訊息簽章、沙箱隔離屬於基礎設施。
            所以 ATR 是其中一層，要跟這些搭著用。
          </p>
          <p>
            我們把全部 8 項顧慮、9 條建議都對到具體規則，每一條都標了對應強度，
            哪些只是互補、哪些 ATR 不碰，都寫在裡面。
            {" "}
            <a
              href={mappingUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="text-blue hover:underline"
            >
              完整對應在這裡
            </a>
            。這份對應是 ATR 自己做的，NSA 沒有審查，也沒有背書。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">跑起來</h2>
          <pre className="bg-ink text-paper font-data text-[14px] p-4 overflow-x-auto">
            <code>npm install -g agent-threat-rules{"\n"}npx agent-threat-rules scan .</code>
          </pre>
          <p>
            把路徑換成你的 skill 目錄或 MCP 設定就能跑。規則是公開的，MIT 授權。
            拿去讀、拿去測，發現我們漏掉的變體就寄過來。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">來源</h2>
          <ul className="space-y-2">
            <li>
              <a
                href={csiUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                NSA: Model Context Protocol (MCP) Security Design Considerations (May 2026 Ver. 1.0)
              </a>
            </li>
            <li>
              <a
                href={mappingUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                ATR → NSA MCP CSI mapping (8 concerns + 9 recommendations, per-rule)
              </a>
            </li>
          </ul>
        </article>
      ) : (
        <article className="text-[17px] text-graphite leading-[1.9] space-y-5">
          <p>
            In May 2026 the NSA&rsquo;s Artificial Intelligence Security center published{" "}
            <em>Model Context Protocol (MCP): Security Design Considerations for AI-Driven
            Automation</em>. It breaks MCP risk into 8 concerns and gives 9 recommendations. Like
            other government guidance, it contains no detection rules you can run.
          </p>
          <p>
            Its most important line is{" "}
            <strong className="text-ink">
              &ldquo;MCP&rsquo;s rapid proliferation has outpaced the development of its security
              model.&rdquo;
            </strong>{" "}
            Secure-by-default behavior, the NSA says, &ldquo;must be enforced through implementation
            rigor, proper coding practices, clearer protocol specifications, and robust validation
            tools.&rdquo; ATR is one such validation tool, and it was only ever meant to be that one layer.
          </p>
          <p>
            Two of the nine recommendations can be written directly as rules.
          </p>
          <p>
            <strong className="text-ink">&ldquo;Track and patch MCP related vulnerabilities&rdquo;</strong>.
            The CSI asks for a formal process that monitors CVEs, vendor advisories and open-source
            issue trackers and subscribes to security feeds. ATR&rsquo;s CVE process does that work. It
            tracks 2,262 CVEs across 15 feeds and has produced 88 active rules so far.{" "}
            <Code>ATR-2026-00451</Code> covers the LiteLLM admin SQL injection that landed in
            CISA&rsquo;s KEV. <Code>ATR-2026-00534</Code> covers the Alibaba RDS MCP flaw Akamai
            disclosed in June, where metadata can be pulled out without authentication. Microsoft
            Semantic Kernel CVE-2026-26030 is another case: the matching rules merged into ATR 4 days
            after Microsoft&rsquo;s write-up of 2026-05-07.
          </p>
          <p>
            <strong className="text-ink">
              &ldquo;Filter and monitor output pipelines and chained execution&rdquo;
            </strong>
            . This means treating every tool output as untrusted and detecting indirect injection and
            toolchain pivots. ATR has more rules here than anywhere else, for example{" "}
            <Code>ATR-2026-00002</Code> (indirect prompt injection) and <Code>ATR-2026-00010</Code>{" "}
            (malicious tool response).
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">
            The other seven, and where ATR stops
          </h2>
          <p>
            It helps to be clear about what ATR does and does not do. The CSI also says
            &ldquo;scan your local network for open or vulnerable MCP servers,&rdquo; and names the
            scanners MCP Scanner, Ramparts, CyberMCP and Proximity. ATR is the rule content a
            scanner runs, and network discovery is the scanner&rsquo;s job. &ldquo;Instrument for
            logging and detection&rdquo; is a SIEM&rsquo;s job, and ATR supplies the detection content a
            SIEM consumes. Identity binding, message signing and sandboxing are infrastructure. So ATR
            is one layer, to be used together with these.
          </p>
          <p>
            We mapped all 8 concerns and all 9 recommendations to specific rules, each with a strength
            rating. The mapping says where ATR is only complementary and what it does not touch.{" "}
            <a
              href={mappingUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="text-blue hover:underline"
            >
              The full mapping is here
            </a>
            . The mapping is ATR&rsquo;s own work. The NSA has not reviewed or endorsed it.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Run it</h2>
          <pre className="bg-ink text-paper font-data text-[14px] p-4 overflow-x-auto">
            <code>npm install -g agent-threat-rules{"\n"}npx agent-threat-rules scan .</code>
          </pre>
          <p>
            Change the path to your skill directory or MCP config and run it. The rules are public
            and MIT-licensed. Read them and test them, and send us any variant we miss.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Sources</h2>
          <ul className="space-y-2">
            <li>
              <a
                href={csiUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                NSA: Model Context Protocol (MCP) Security Design Considerations (May 2026 Ver. 1.0)
              </a>
            </li>
            <li>
              <a
                href={mappingUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                ATR → NSA MCP CSI mapping (8 concerns + 9 recommendations, per-rule)
              </a>
            </li>
          </ul>
        </article>
      )}
    </div>
    </Phrased>
  );
}
