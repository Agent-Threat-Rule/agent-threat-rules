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

const post = getPost("neutral-benchmarks")!;

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  const lang = toLocale(locale);
  return pageMetadata({
    locale,
    path: "/blog/neutral-benchmarks",
    title: post.title[lang],
    description: post.summary[lang],
  });
}

export default async function NeutralBenchmarksPostPage({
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
            自己量自己，數字很容易往好看的方向偏。比較站得住的做法，是拿別人做的 benchmark、
            用對方的 harness 來量。agent 安全現在有兩個開放的 benchmark，OpenGuardrails 和
            OASB，都不是 ATR 做的。兩個量的東西不一樣，這篇講差在哪。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">OpenGuardrails 量 runtime 偵測</h2>
          <p>
            OpenGuardrails 準備了一批 agent 在 runtime 會遇到的事件，有 prompt injection、
            惡意命令、資料外洩和憑證洩漏，讓各家偵測器去判。排名看 macro-F1，另外有 p95
            延遲的預算，太慢也不行。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">OASB 量靜態的 skill 與套件掃描</h2>
          <p>
            Open Agent Security Benchmark（OASB）測的是 agent 會裝進來的東西，也就是 skill
            和套件的原始碼。語料裡每一份都標好了良性或惡意。惡意的那些，很多是寫在程式碼裡的
            供應鏈手法，像寫死在 manifest 裡的持久化，或是埋在程式裡、晚一點才執行的外洩邏輯。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">ATR 落在哪一邊</h2>
          <p>
            ATR 的規則幾乎都是 regex，比對的是文字，像 prompt、工具回應、SKILL.md 和 MCP
            工具說明。攻擊指令只要寫在文字裡，規則就抓得到。要把程式碼讀懂、追資料怎麼流才
            看得出來的行為，是 AST 型靜態掃描器的工作。
          </p>
          <p>
            所以 OpenGuardrails 量的正是 ATR 設計來做的事。OASB 量的大半是另一層的工作，
            那一層該交給原始碼和套件掃描器。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">想看數字</h2>
          <p>
            ATR 有量測檔的數字都放在 research 頁，每一個都標了語料、ATR 版本、量測日期和
            車道。hunt 車道是引擎預設，載入所有成熟度的規則。enforce 車道只載入 stable
            規則，要開封鎖就用這一條。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">實務上怎麼搭</h2>
          <p>
            runtime 發生的事，用 runtime 的偵測規則去看。供應鏈送進來的原始碼和套件，再配一個
            原始碼與套件掃描器。兩層看的東西不同，少一層就少看一半。
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">來源</h2>
          <ul className="space-y-2">
            <li>
              <a href="https://github.com/openguardrails/openguardrails-bench" target="_blank" rel="noopener noreferrer" className="text-ink underline decoration-mist hover:decoration-ink">OpenGuardrails Benchmark</a>
            </li>
            <li>
              <a href="https://github.com/opena2a-org/oasb" target="_blank" rel="noopener noreferrer" className="text-ink underline decoration-mist hover:decoration-ink">Open Agent Security Benchmark (OASB)</a>
            </li>
            <li>
              <Link href={`/${locale}/research`} className="text-ink underline decoration-mist hover:decoration-ink">research 頁的 benchmark 數字</Link>
            </li>
          </ul>
        </article>
      ) : (
        <article className="text-[17px] text-graphite leading-[1.9] space-y-5">
          <p>
            Numbers a project measures on itself tend to flatter it. It is sounder to measure with
            a benchmark someone else built, using its harness.
            Agent security has two open benchmarks that ATR did not build, OpenGuardrails and OASB.
            They measure two different things, and this post lays out the difference.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">OpenGuardrails measures runtime detection</h2>
          <p>
            The OpenGuardrails benchmark scores detectors on a shared corpus of agent runtime events,
            covering prompt injection, malicious commands, data exfiltration and secret leakage. It
            ranks them by macro-F1 and sets a p95-latency budget, so a slow detector loses too.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">OASB measures static skill and package scanning</h2>
          <p>
            The Open Agent Security Benchmark (OASB) tests what an agent installs: the source of
            skills and packages, each labeled benign or malicious. Many of the malicious samples are
            supply-chain techniques written in source code, such as persistence baked into a manifest
            or exfiltration logic that only runs later.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Where ATR sits</h2>
          <p>
            Almost all ATR rules are regex. They match text: prompts, tool responses, SKILL.md files
            and MCP tool descriptions. A rule catches an attack instruction written in text. Behavior
            you can only see by reading the code and following its data flow is the job of an
            AST-based static scanner.
          </p>
          <p>
            So OpenGuardrails measures what ATR is designed to do. OASB mostly measures the work of
            another layer, the one that belongs to source and package scanners.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Where the numbers are</h2>
          <p>
            Every ATR figure that has a measurement file is on the research page, each with its
            corpus, ATR version, measurement date and lane. The hunt lane is the engine default and
            loads rules of every maturity. The enforce lane loads stable rules only and is the one to
            run with blocking on.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">How to combine them</h2>
          <p>
            Use runtime detection rules for what happens at runtime. Pair them with a source and
            package scanner for the code and packages that arrive through the supply chain. The two
            layers look at different things. If you run only one, you miss what the other sees.
          </p>

          <h2 className="font-display text-[26px] md:text-[34px] font-bold text-ink pt-4">Sources</h2>
          <ul className="space-y-2">
            <li>
              <a href="https://github.com/openguardrails/openguardrails-bench" target="_blank" rel="noopener noreferrer" className="text-ink underline decoration-mist hover:decoration-ink">OpenGuardrails Benchmark</a>
            </li>
            <li>
              <a href="https://github.com/opena2a-org/oasb" target="_blank" rel="noopener noreferrer" className="text-ink underline decoration-mist hover:decoration-ink">Open Agent Security Benchmark (OASB)</a>
            </li>
            <li>
              <Link href={`/${locale}/research`} className="text-ink underline decoration-mist hover:decoration-ink">ATR benchmark figures on the research page</Link>
            </li>
          </ul>
        </article>
      )}
    </div>
    </Phrased>
  );
}
