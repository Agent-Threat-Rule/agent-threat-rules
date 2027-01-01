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

const post = getPost("unit42-skill-supply-chain")!;

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const lang = toLocale(locale);
  return pageMetadata({
    locale,
    path: "/blog/unit42-skill-supply-chain",
    title: post.title[lang],
    description: post.summary[lang],
  });
}

function Code({ children }: { children: React.ReactNode }) {
  return (
    <code className="font-data text-[14px] bg-ash px-1.5 py-0.5">{children}</code>
  );
}

export default async function Unit42SkillSupplyChainPage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: rawLocale } = await params;
  const locale = (locales.includes(rawLocale as Locale) ? rawLocale : "en") as Locale;
  const zh = locale === "zh";

  const blogUrl = "https://unit42.paloaltonetworks.com/ai-agent-supply-chain-risks/";
  const paperUrl = "https://arxiv.org/abs/2605.11770";
  const crosswalkUrl =
    "https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/docs/crosswalks/atr-unit42-biv-crosswalk.md";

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
            2026 年 6 月，Palo Alto Networks 的 Unit 42 發表了一份 agent-skill 供應鏈研究，
            提出 Behavioral Integrity Verification（BIV）。他們靜態掃了一個公開 registry 上的{" "}
            <strong className="text-ink">49,943 個 skill</strong>，發現{" "}
            <strong className="text-ink">80% 的 skill 實際行為與它宣告的不符</strong>，其中
            18.9% 帶對抗性意圖。
          </p>
          <p>
            對我們來說，這是<strong className="text-ink">第二份獨立資料集，得出我們早就看到的結論</strong>。
            我們掃過五個公開 registry 的 101,280 個 skill 與 MCP 定義，1,434 個被標記（engine v2.0.0，
            2026-04-13），其中 552 個來自兩個大量發布的帳號。兩支團隊各用各的資料和方法，講出同一句話。
            <strong className="text-ink">agent-skill 供應鏈就是攻擊面。</strong>
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">BIV 和 ATR 是不同的兩層</h2>
          <p>
            這兩個差在哪，會影響你怎麼防。BIV 是<strong className="text-ink">驗證</strong>框架，
            它先看 skill 的 manifest 說自己有哪些能力，再從程式碼靜態推它<em>實際</em>有哪些，
            兩邊對不上就標記。這一步在安裝時做。
          </p>
          <p>
            ATR 是 <strong className="text-ink">runtime 用的偵測規則</strong>，機器讀得懂，在 agent 的輸入、
            輸出、工具描述、skill 和呼叫順序裡看到攻擊 pattern 就命中。所以 ATR 對到的是 BIV
            <strong className="text-ink">「實際行為」那一半</strong>，也就是某個能力被拿去做壞事的時候，
            有沒有規則會命中。兩層要一起用，安裝時靜態驗證，runtime 再抓攻擊。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">
            把他們的分類對過來之後，我們補了一條規則
          </h2>
          <p>
            我們把 BIV 的 7 個能力家族、29 個能力，一個一個對到 ATR 的規則類別。對的時候發現，論文裡那段
            憑證外洩的 Python 範例（<Code>os.environ</Code> 讀密鑰、<Code>base64</Code> 編碼、
            <Code>requests.post</Code> 送出去），當時的規則沒有一條命中。
          </p>
          <p>
            原本的憑證外洩鏈規則（<Code>ATR-2026-00201</Code>、
            <Code>ATR-2026-00224</Code>）只認 shell 寫法（<Code>cat ~/.aws/credentials | base64 | curl</Code>），
            沒涵蓋 Python 或 Node 寫的同一件事。所以我們補了一條不分語言的規則
            <Code>ATR-2026-02261</Code>，看「讀密鑰、編碼、對外送出」三步是不是照順序、靠在一起出現。
            這條規則是<strong className="text-ink">照攻擊怎麼運作寫的，沒有照報告的文字寫</strong>。
            合併前它過了 repo 裡良性 skill 語料的 0 誤報安全閘，也過了泛化檢查。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">這裡 ATR 不做什麼</h2>
          <p>
            BIV 最核心的那一步，是拿 manifest 的宣告去比程式碼實際做的事。
            這一步 <strong className="text-ink">ATR 不做</strong>，因為 ATR 不解析 manifest。
            ATR 管的是 runtime 偵測，請把它當其中一層來用。完整的對應有 29 個能力和 4 個
            複合威脅，每一項都標了抓得到、抓到一部分，或不在範圍內，
            {" "}
            <a href={crosswalkUrl} target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">
              在這裡
            </a>
            。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">跑起來</h2>
          <pre className="bg-ink text-paper font-data text-[14px] p-4 overflow-x-auto">
            <code>npm install -g agent-threat-rules{"\n"}npx agent-threat-rules scan .</code>
          </pre>
          <p>
            把路徑換成你的 skill 目錄或 MCP 設定就能跑。規則是公開的，MIT 授權。拿去讀、拿去測，發現我們漏掉的變體就寄過來。
            這次補的那條 <Code>ATR-2026-02261</Code>，就是從一份公開研究的 payload 來的。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">來源</h2>
          <ul className="space-y-2">
            <li>
              <a href={blogUrl} target="_blank" rel="noopener noreferrer" className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]">
                Palo Alto Unit 42: AI Agent Supply Chain Risks (Behavioral Integrity Verification)
              </a>
            </li>
            <li>
              <a href={paperUrl} target="_blank" rel="noopener noreferrer" className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]">
                Behavioral Integrity Verification for AI Agent Skills — arXiv:2605.11770
              </a>
            </li>
            <li>
              <a href={crosswalkUrl} target="_blank" rel="noopener noreferrer" className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]">
                ATR → Unit 42 BIV crosswalk (7 families / 29 capabilities, per-item)
              </a>
            </li>
          </ul>
        </article>
      ) : (
        <article className="text-[17px] text-graphite leading-[1.9] space-y-5">
          <p>
            In June 2026 Palo Alto Networks&rsquo; Unit 42 published research on the agent-skill supply
            chain, introducing Behavioral Integrity Verification (BIV). They statically scanned{" "}
            <strong className="text-ink">49,943 skills</strong> on a public registry and found that{" "}
            <strong className="text-ink">80% of skills deviate from their declared behavior</strong>,
            18.9% of them with adversarial intent.
          </p>
          <p>
            For us this is a{" "}
            <strong className="text-ink">second independent dataset reaching a conclusion we had already
            reached</strong>. We scanned 101,280 skills and MCP definitions across five public registries.
            1,434 were flagged (engine v2.0.0, 2026-04-13), 552 of them from two bulk-publishing
            accounts. Two teams with their own data and methods say the same thing:{" "}
            <strong className="text-ink">the agent-skill supply chain is the attack surface.</strong>
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">BIV and ATR are two different layers</h2>
          <p>
            The difference between the two affects how you defend. BIV is a{" "}
            <strong className="text-ink">verification</strong> framework. It reads which capabilities a
            skill&rsquo;s manifest <em>declares</em>, statically infers which capabilities its code{" "}
            <em>actually</em> has, and flags the skill when the two do not match. This happens at
            install time.
          </p>
          <p>
            ATR is <strong className="text-ink">detection rules for runtime</strong>. They are
            machine-readable and match on attack patterns in an agent&rsquo;s inputs, outputs, tool
            descriptions, skills and call sequences. So ATR corresponds to the{" "}
            <strong className="text-ink">observed-behavior half</strong> of BIV&rsquo;s comparison: when a
            capability is used for harm, is there a rule that matches? Use the two layers together,
            static verification at install and attack detection at runtime.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">
            After mapping their taxonomy, we added a rule
          </h2>
          <p>
            We mapped BIV&rsquo;s 7 capability families and 29 capabilities onto ATR&rsquo;s rule
            classes. Along the way we found that the paper&rsquo;s credential-exfiltration example, a
            Python chain that reads a secret with <Code>os.environ</Code>, encodes it with{" "}
            <Code>base64</Code> and sends it with <Code>requests.post</Code>, matched none of the rules
            at the time.
          </p>
          <p>
            The existing exfil-chain rules (<Code>ATR-2026-00201</Code>,{" "}
            <Code>ATR-2026-00224</Code>) recognised shell syntax only (<Code>cat ~/.aws/credentials | base64 | curl</Code>)
            and did not cover the same thing written in Python or Node. So we added a language-agnostic rule,{" "}
            <Code>ATR-2026-02261</Code>, that looks for secret read, encode and outbound send appearing in
            order and close together. It is written{" "}
            <strong className="text-ink">from how the attack works, not from the report&rsquo;s prose</strong>.
            Before merging it passed the 0-false-positive safety gate on the benign skill corpus in the
            repo, and the generalization check.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">What ATR does not do here</h2>
          <p>
            BIV&rsquo;s core step is comparing what the manifest declares with what the code actually
            does. <strong className="text-ink">ATR does not do that step</strong>, because it does not
            parse a manifest. ATR handles runtime detection, so use it as one layer. The full mapping
            covers 29 capabilities and 4 compound threats, each rated Detection, Partial or
            Out-of-scope. It is{" "}
            <a href={crosswalkUrl} target="_blank" rel="noopener noreferrer" className="text-blue hover:underline">
              here
            </a>
            .
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Run it</h2>
          <pre className="bg-ink text-paper font-data text-[14px] p-4 overflow-x-auto">
            <code>npm install -g agent-threat-rules{"\n"}npx agent-threat-rules scan .</code>
          </pre>
          <p>
            Change the path to your skill directory or MCP config and run it. The rules are public
            and MIT-licensed. Read them and test them, and send us any variant we miss.{" "}
            <Code>ATR-2026-02261</Code> came from exactly that, a payload in public research.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Sources</h2>
          <ul className="space-y-2">
            <li>
              <a href={blogUrl} target="_blank" rel="noopener noreferrer" className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]">
                Palo Alto Unit 42: AI Agent Supply Chain Risks (Behavioral Integrity Verification)
              </a>
            </li>
            <li>
              <a href={paperUrl} target="_blank" rel="noopener noreferrer" className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]">
                Behavioral Integrity Verification for AI Agent Skills — arXiv:2605.11770
              </a>
            </li>
            <li>
              <a href={crosswalkUrl} target="_blank" rel="noopener noreferrer" className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]">
                ATR → Unit 42 BIV crosswalk (7 families / 29 capabilities, per-item)
              </a>
            </li>
          </ul>
        </article>
      )}
    </div>
    </Phrased>
  );
}
