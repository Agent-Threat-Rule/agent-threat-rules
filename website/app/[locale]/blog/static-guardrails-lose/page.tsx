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

const post = getPost("static-guardrails-lose")!;

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const lang = toLocale(locale);
  return pageMetadata({
    locale,
    path: "/blog/static-guardrails-lose",
    title: post.title[lang],
    description: post.summary[lang],
  });
}

export default async function StaticGuardrailsPostPage({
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
            NIST 資深科學家 Apostol Vassilev 在期刊 IEEE Security and Privacy 發表論文，NIST
            在 2026 年 6 月 9 日公布。論文用數學證明了一件事，guardrail 不管加幾條，只要數量有限，
            就擋不住所有的對抗式 prompt。論證借了哥德爾的想法，固定不動的防禦一定留著
            一條攻擊者找得到的縫。這是一位研究者的論文，不是 NIST 的正式立場。
          </p>
          <p>
            所以把牆蓋高沒有用。AI 安全沒辦法做一次就結束，要{" "}
            <strong className="text-ink">一直監測、一直更新</strong>，新攻擊出來就補，
            補到攻擊者覺得不划算。
          </p>
          <p>
            對防守 AI agent 的人來說，意思很直接。規則集發布一次就不管，
            一定有縫，這是證明過的。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">這個方向，業界已經在走</h2>
          <p>
            不只論文這樣講。2026 年 6 月 16 日，NVIDIA 發布了 SkillSpector，一個開源
            掃描器，在 agent skill 安裝前先檢查有沒有惡意模式。連全球最大的 AI 硬體公司都在做
            安裝前 skill 掃描，這件事已經有人當真在做了。
          </p>
          <p>
            要不要持續掃，已經不用問了。剩下兩件事，
            <strong className="text-ink">你拿什麼規則掃，新攻擊出來時規則多快跟上</strong>。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">持續更新的規則層長什麼樣</h2>
          <p>
            Agent Threat Rules（ATR）是為這個問題做的開放規則。它是一套可以執行的偵測規則，用 YAML 和
            JSON 寫，agent 攻擊發生時命中。這篇文章寫成時有 652 條規則（v3.5.0），每條都標了 OWASP Agentic
            與 LLM Top 10、MITRE ATLAS、NIST AI RMF、ISO 42001 與 EU AI Act 的對應，所以每一次偵測都能
            對回團隊本來就在用的框架。
          </p>
          <p>
            規則是這樣更新的。新的攻擊 payload 進來，先起草一條規則，拿乾淨語料跑誤報檢查，再由維護者
            合併、發版。Microsoft Semantic Kernel 的 CVE-2026-26030 留有完整的時間紀錄。Microsoft
            2026-05-07 發文，4 天後規則上了 npm，其中從 regression-test PR 開出來到規則合併只花了
            2 小時 16 分鐘。靜態的 guardrail 發布之後就不再動，而 Vassilev 的證明說的正是這一步不能省。
          </p>
          <p>
            這些規則是照真實世界的東西寫的。我們掃了五個公開 registry 的 101,280 個 agent
            skill 與 MCP 定義，1,434 個被標記（engine v2.0.0，2026-04-13）。命中最多的一條規則，
            抓的是 skill 套件裡夾帶的惡意程式碼。benchmark 數字放在{" "}
            <Link href={`/${locale}/research`} className="text-blue hover:underline">research 頁</Link>
            ，每個都標了語料、版本和量測日期。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">結論</h2>
          <p>
            防禦要撐得久，就得更新得跟攻擊一樣快。這件事現在有數學證明，NVIDIA 也下來做了。
            ATR 是這裡面公開的那一層規則，MIT 授權，免費，持續更新，每條都標了框架對應。
          </p>
          <p>
            下一篇，我們拿它對本週這批 MCP CVE 做實測。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">來源</h2>
          <ul className="space-y-2">
            <li>
              <a
                href="https://www.nist.gov/news-events/news/2026/06/nist-mathematical-proof-supports-transition-continuous-monitor-and-update"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                NIST: Mathematical Proof Supports Transition to Continuous Monitor-and-Update (2026-06-09)
              </a>
            </li>
            <li>
              <a
                href="https://github.com/NVIDIA/SkillSpector"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                NVIDIA SkillSpector — install-time agent-skill scanner (2026-06)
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
            In a paper in the journal IEEE Security and Privacy, which NIST announced on June 9,
            2026, NIST senior scientist Apostol Vassilev published a mathematical proof that no finite
            set of guardrails is universally robust against adversarial prompts. The argument
            borrows from G&ouml;del: any fixed defense leaves a gap an attacker can find. It is one
            researcher&rsquo;s paper, not a NIST position.
          </p>
          <p>
            So a taller wall does not help. AI safety cannot be done once and left. It needs{" "}
            <strong className="text-ink">continuous monitoring and updating</strong>, with a fix for
            each new attack, until attacking stops being worth the cost.
          </p>
          <p>
            For anyone defending AI agents, the meaning is direct. A rule set you ship once and
            leave has a gap, and that is now proven.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">The industry is already moving this way</h2>
          <p>
            The paper is not the only sign. On June 16, 2026, NVIDIA shipped SkillSpector, an
            open-source scanner that inspects agent skills for malicious patterns before they
            install. The largest AI hardware company is building install-time skill scanning, so
            people are already doing this for real.
          </p>
          <p>
            Whether to scan continuously is settled. Two things are left:{" "}
            <strong className="text-ink">
              what rules you scan with, and how fast those rules catch up
            </strong>{" "}
            when a new attack appears.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">What a continuously-updated rules layer looks like</h2>
          <p>
            Agent Threat Rules (ATR) is an open rule set built for that question. It is a set of
            executable detection rules, in YAML and JSON, that match when an agent
            attack happens. It had 652 rules when this post was written (v3.5.0), mapped to OWASP Agentic and LLM Top 10, MITRE ATLAS,
            NIST AI RMF, ISO 42001, and the EU AI Act, so a detection traces back to the framework a
            team already reports against.
          </p>
          <p>
            Here is how a rule gets updated. A new attack payload arrives, a rule is
            drafted and checked for false positives against a clean corpus, and a maintainer merges
            and releases it. One case has a full record of its timing, Microsoft Semantic Kernel
            CVE-2026-26030. From Microsoft&rsquo;s write-up on 2026-05-07 to the rule on npm took 4
            days, and within that, 2 hours 16 minutes from the regression-test PR opening to the
            rules merging. A static guardrail stops changing once it ships, and that update step is
            what Vassilev&rsquo;s proof says you cannot skip.
          </p>
          <p>
            The rules are written from what is actually in the wild. A scan of 101,280 published
            agent skills and MCP definitions flagged 1,434 of them (engine v2.0.0, 2026-04-13).
            The rule that matched most catches malicious code carried in a skill package. Benchmark
            figures are on the{" "}
            <Link href={`/${locale}/research`} className="text-blue hover:underline">research page</Link>
            , each with its corpus, version and measurement date.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">The takeaway</h2>
          <p>
            A defense that lasts has to update as fast as the attacks. That now has a mathematical
            proof behind it, and NVIDIA is doing it too. ATR is the public rules layer for it. It is
            MIT-licensed, free, continuously updated, and every rule is mapped to the frameworks.
          </p>
          <p>Next post: we put that to the test against this week&rsquo;s batch of MCP CVEs.</p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Sources</h2>
          <ul className="space-y-2">
            <li>
              <a
                href="https://www.nist.gov/news-events/news/2026/06/nist-mathematical-proof-supports-transition-continuous-monitor-and-update"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                NIST: Mathematical Proof Supports Transition to Continuous Monitor-and-Update (2026-06-09)
              </a>
            </li>
            <li>
              <a
                href="https://github.com/NVIDIA/SkillSpector"
                target="_blank"
                rel="noopener noreferrer"
                className="text-[16px] leading-[1.6] text-blue hover:underline underline-offset-4 [overflow-wrap:anywhere]"
              >
                NVIDIA SkillSpector — install-time agent-skill scanner (2026-06)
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
