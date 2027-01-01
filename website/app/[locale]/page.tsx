/* ATR home page. Hero: three agent sessions with ATR's real verdicts. Then
 * the open-source projects that merged what ATR sent, why it matters now, how one real incident became a
 * rule, what the rules cover, the frameworks they map to, the three tools,
 * where to start, who maintains it, and the latest. Every number is read at build time. */
import Link from "next/link";
import type { CSSProperties } from "react";
import type { Metadata } from "next";
import { locales, type Locale } from "@/lib/i18n";
import { loadSiteStats } from "@/lib/stats";
import { getSpecMeta } from "@/lib/spec-meta";
import { loadAdopters, mergedProjects, mergedProjectsByOrg } from "@/lib/adopters";
import { loadAllRules, loadRuleDetail, categoryDisplayName } from "@/lib/rules";
import { rulesLanes, type Lane } from "@/lib/lanes";
import { loadCrosswalks } from "@/lib/crosswalks";
import { loadChangelog } from "@/lib/changelog";
import { posts } from "@/lib/posts";
import { CATEGORY_DESC } from "@/lib/category-desc";
import { CATEGORY_ORDER, categoryLetter } from "@/lib/docs-nav";
import { pageMetadata, SITE_NAME } from "@/lib/seo";
import { CategoryFrieze } from "@/components/classical/CategoryFrieze";
import { AgentConsole } from "@/components/home/AgentConsole";
import { RuleBirth, type BirthRule } from "@/components/home/RuleBirth";
import { HomeSection, SectionLabel } from "@/components/home/HomeSection";
import { BirthTimeline } from "@/components/home/BirthTimeline";
import { ToolDrawing } from "@/components/home/ToolDrawings";
import { PrecedentTimeline } from "@/components/PrecedentTimeline";
import { Draw } from "@/components/Draw";
import { AdoptGuide } from "@/components/AdoptGuide";
import { TOOLS } from "@/lib/adopt-guide";
import { clauses } from "@/lib/clauses";
import Phrased from "@/components/Phrased";
import { SLACK_PATH } from "@/lib/slack-rooms";
import { LabDoorList, LabLink } from "@/components/RhoLab";
import { LAB_HOME, LAB_HOME_DOORS, LAB_LOGO } from "@/lib/rho-lab";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  const stats = loadSiteStats();
  // No title: the home page keeps the root layout's default title.
  return pageMetadata({
    locale,
    path: "",
    openGraph: {
      title: SITE_NAME,
      description: `Open security rules for AI agents. ${stats.ruleCount} effective rules, MIT licensed.`,
    },
  });
}

type B = { en: string; zh: string };

// The rule the "how a rule is born" section follows, from incident to release.
const BIRTH_RULE = "ATR-2026-02403";
// Fixed historical dates for that rule, all UTC:
// - reported: the Manifold Security report date cited in the rule file itself.
// - mergedToMain: GitHub mergedAt of Agent-Threat-Rule/agent-threat-rules#390, the
//   PR that added the rule file (git log --diff-filter=A: commit 0d12b20).
// - firstNpm: the first npm release whose tarball contains the file (3.5.11 does
//   not, 3.5.12 does), dated by `npm view agent-threat-rules time`.
const BIRTH_REPORTED = "2026-07-22";
const BIRTH_MERGED_TO_MAIN = "2026-08-03";
const BIRTH_FIRST_NPM = { version: "3.5.12", date: "2026-08-11" };

const DAY_MS = 24 * 60 * 60 * 1000;
function daysBetween(from: string, to: string): number {
  return Math.round((Date.parse(`${to}T00:00:00Z`) - Date.parse(`${from}T00:00:00Z`)) / DAY_MS);
}

function laneSentence(lanes: ReadonlyArray<Lane>, maturity: string, zh: boolean): string {
  if (lanes.length === 0) return zh ? "它目前不在任何偵測車道裡。" : "No detection lane loads it today.";
  const list = lanes.join(zh ? "、" : " and ");
  if (lanes.includes("enforce")) {
    return zh ? `它的成熟度是 ${maturity}，${list} 車道都會載入。` : `Its maturity is ${maturity}, so the ${list} lanes load it.`;
  }
  return zh
    ? `它的成熟度是 ${maturity}，所以只在 ${list} 車道裡跑，enforce 車道不會載入。`
    : `Its maturity is ${maturity}, so it runs in the ${list} lanes and the enforce lane does not load it.`;
}

const REFERENCES = ["MITRE ATLAS", "OWASP Agentic", "OWASP LLM", "NIST AI RMF", "EU AI Act", "ISO/IEC 42001"];

const ROMAN = ["I", "II", "III"];
const order = (i: number) => ({ "--i": i }) as CSSProperties;

export default async function Home({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const pick = (t: B) => (zh ? t.zh : t.en);
  const title = (text: string) => (zh ? clauses(text) : text);

  const stats = loadSiteStats();
  const specVersion = getSpecMeta().specVersion;
  const rules = loadAllRules();
  const adopters = loadAdopters();
  const crosswalks = loadCrosswalks().filter((c) => c.published);
  const latestRelease = loadChangelog().find((e) => /^\d+\.\d+\.\d+/.test(e.version) && e.date);
  const latestPosts = [...posts].sort((a, b) => b.date.localeCompare(a.date)).slice(0, 2);

  // Open-source projects that merged a pull request ATR sent, grouped under
  // their organisation. The figure and the row below share this definition.
  const merged = mergedProjects(adopters);
  const mergedByOrg = mergedProjectsByOrg(adopters);

  const effectiveByCategory = new Map<string, number>();
  for (const r of rules) {
    if (rulesLanes(r).length > 0) effectiveByCategory.set(r.category, (effectiveByCategory.get(r.category) ?? 0) + 1);
  }
  const categories = [...CATEGORY_ORDER];

  const detail = loadRuleDetail(BIRTH_RULE);
  const birth: BirthRule | null = detail
    ? {
        id: detail.id,
        title: detail.title,
        severity: detail.severity,
        maturity: detail.maturity ?? "",
        category: detail.category,
        date: detail.date.replace(/\//g, "-"),
        truePositives: detail.truePositives.length,
        trueNegatives: detail.trueNegatives.length,
        mappings: [...detail.owaspAgentic, ...detail.owaspLlm, ...detail.mitreAtlas.map((m) => m.split(" - ")[0])],
        reported: BIRTH_REPORTED,
        mergedToMain: BIRTH_MERGED_TO_MAIN,
        firstNpmVersion: BIRTH_FIRST_NPM.version,
        firstNpmDate: BIRTH_FIRST_NPM.date,
      }
    : null;
  const birthLanes = detail ? rulesLanes({ status: detail.status, maturity: detail.maturity }) : [];

  const figures: Array<[string, string]> = [
    [String(stats.ruleCount), zh ? "生效規則" : "Effective rules"],
    [String(stats.categoryCount), zh ? "威脅類別" : "Threat categories"],
    [String(merged.length), zh ? "收了 ATR 的開源專案" : "Open-source projects that merged ATR"],
    ["MIT", zh ? "授權" : "License"],
  ];

  return (
    <Phrased>
    <>
      {/* First screen: a navy band from edge to edge, the statement on the
          left and one agent session, as a sheet of paper, on the right. */}
      <section className="lab-band tone-navy">
        <div className="grid lg:grid-cols-[1fr_1.02fr] gap-12 lg:gap-16 xl:gap-24 items-center px-6 md:px-14 py-16 md:py-20 lg:py-24 lg:min-h-[min(80vh,860px)]">
          <div className="min-w-0">
            <p className="lab-kicker">
              {zh ? "邁向開放標準 · Agent Threat Rules" : "Toward an open standard · Agent Threat Rules"}
            </p>
            <h1 className="lab-h1">
              {zh ? <>AI agent 的<br />資安規則。</> : <>Security rules<br />for AI agents.</>}
            </h1>
            <p className="lab-lede">
              {zh
                ? "agent 會讀網頁、收信、裝工具，也會照著藏在裡面的指令做事。ATR 把記錄過的攻擊寫成規則，每條都有編號和測試。規則在你自己的環境裡跑，比對到就回報。誰都可以用。"
                : "Agents read web pages, open mail and install tools, and they follow instructions hidden inside them. ATR writes documented attacks down as rules, each with an ID and tests. The rules run in your own environment and report what they match. Anyone can use them."}
            </p>
            <div className="mt-9 md:mt-11 flex flex-wrap items-center gap-x-8 gap-y-4">
              <Link href={`${prefix}/start`} className="lab-act">{zh ? "從這裡開始" : "Start here"}</Link>
              <Link href={`${prefix}/rules`} className="lab-link">{zh ? "看全部規則" : "Browse the rules"}</Link>
            </div>
          </div>
          <AgentConsole locale={locale} ruleCount={stats.ruleCount} />
        </div>
      </section>

      {/* The four figures, hanging on one line */}
      <section className="px-6 md:px-14 pt-14 md:pt-20">
        <Draw>
        <dl className="lab-figures">
          {figures.map(([value, label], i) => (
            <div key={label} className="flex flex-col-reverse justify-end" data-d="fade" style={order(i * 1.5)}>
              <dt>{label}</dt>
              <dd className="tabular-nums text-ink">{value}</dd>
            </div>
          ))}
        </dl>
        </Draw>
      </section>

      {/* Where ATR was sent and merged: organisation, then the repositories */}
      <section className="lab-sec px-6 md:px-14" data-nophrase="">
        <div className="flex flex-wrap items-baseline justify-between gap-x-10 gap-y-3">
          <p className="lab-body max-w-[34em]">{zh ? "這些開源專案收了 ATR，都是對方維護者看過才合併的。" : "These open-source projects carry ATR work, each merged by the project's own maintainers."}</p>
          <Link href={`${prefix}/ecosystem`} className="lab-link whitespace-nowrap">{zh ? "每一筆的合併紀錄" : "Every merge, with evidence"}</Link>
        </div>
        <ul className="lab-rule !mt-8 grid sm:grid-cols-2 lg:grid-cols-3">
          {mergedByOrg.map((g) => (
            <li key={g.org} className="py-5 pr-6 border-b border-fog">
              <span className="block text-[24px] md:text-[28px] leading-tight tracking-[-0.01em] text-ink">{g.org}</span>
              <span className="mt-1.5 block font-data text-[13px] leading-[1.7] text-stone">
                {g.projects.map((p, i) => (
                  <span key={p.repo}>
                    {i > 0 && " · "}
                    <a href={p.evidence} target="_blank" rel="noopener noreferrer" className="hover:text-ink hover:underline underline-offset-4">{p.repo.split("/")[1]}</a>
                  </span>
                ))}
              </span>
            </li>
          ))}
        </ul>
      </section>

      {/* Coverage */}
      <HomeSection
        n={1}
        label={zh ? "涵蓋範圍" : "Coverage"}
        title={title(zh ? "攻擊一旦記錄下來，就有了名字。" : "A documented attack gets a name.")}
        lede={zh ? "十個類別，從下了毒的工具說明，到暗中被調包的目標。點任一格，就能看到這一類的規則。" : "Ten categories, from a poisoned tool description to a goal quietly swapped for another. Each panel opens the rules in its category."}
      >
        <div className="mt-12 md:mt-16">
          <CategoryFrieze
            countLabel={zh ? "條規則" : "rules"}
            inscription={REFERENCES}
            items={categories.map((c) => ({
              key: c,
              letter: categoryLetter(c),
              name: categoryDisplayName(c, locale),
              desc: pick(CATEGORY_DESC[c]),
              count: effectiveByCategory.get(c) ?? 0,
              href: `${prefix}/docs/categories/${c}`,
            }))}
          />
        </div>
      </HomeSection>

      {/* Why now */}
      <section className="lab-band bg-ash mt-[clamp(88px,10vw,168px)]">
      <div className="px-6 md:px-14 py-[clamp(64px,7.5vw,128px)]">
      <div className="grid lg:grid-cols-[1fr_1.1fr] gap-10 lg:gap-20 xl:gap-28">
        <div>
          <SectionLabel n={2}>{zh ? "為什麼是現在" : "Why now"}</SectionLabel>
          <h2 className="lab-h2">{title(zh ? "以前，我們有幾十年可以慢慢來。" : "We used to have decades.")}</h2>
        </div>
        <div className="space-y-6 lab-body max-w-[34em] lg:pt-2">
          <p>
            {zh
              ? "飛機發明四十年後，各國才坐下來訂出共同的航空規則。軟體漏洞有了全世界通用的編號，是網路普及之後的事。每一次，我們都等得起。"
              : "Forty years passed between the first powered flight and the treaty that gave the world common rules for flying. Software flaws got shared numbers only after the internet was everywhere. Each time, we could afford to wait."}
          </p>
          <p>
            {zh
              ? "agent 不一樣。模型幾個禮拜就換一代，agent 已經在醫院、銀行、公家機關裡做事。攻擊傳得很快，防守的人卻還在互相寄信、等報告。"
              : "Agents are different. Models turn over in weeks, and agents already work in hospitals, banks and government offices. Attacks spread fast. Defenders are still trading emails and waiting on reports."}
          </p>
          <p className="text-navy">
            {zh
              ? "ATR 做的事情很小：把記錄過的攻擊寫成規則，讓下一個人認得出同一招。"
              : "ATR does one small thing: it writes down documented attacks so the next person can spot the same trick."}
          </p>
        </div>
      </div>
      <div className="mt-14 md:mt-20">
        <PrecedentTimeline locale={locale} thisYear={new Date().getUTCFullYear()} caption={false} />
      </div>
      </div>
      </section>

      {/* How a rule is born */}
      {birth && (
        <HomeSection
          n={3}
          label={zh ? "一條規則怎麼來" : "How a rule is made"}
          title={title(zh ? "一個人碰到的攻擊，變成所有人的規則。" : "An attack one person hit becomes everyone's rule.")}
          lede={
            <>
              {zh ? `以 ${birth.id} 為例，從回報到使用者裝得到，花了 ${daysBetween(birth.reported, birth.firstNpmDate)} 天。` : `Take ${birth.id}: it reached users ${daysBetween(birth.reported, birth.firstNpmDate)} days after it was reported.`}{" "}
              {laneSentence(birthLanes, birth.maturity, zh)}
            </>
          }
        >
          <div className="mt-12 md:mt-16">
            <BirthTimeline
              unit={zh ? "天" : "days"}
              caption={zh ? "從有人回報，到使用者更新就拿得到。每個日期都查得到出處。" : "From the report to the release users can install. Every date has a public record."}
              marks={[
                { date: birth.reported, label: zh ? "回報" : "Reported" },
                { date: birth.mergedToMain, label: zh ? "合進 main" : "Reached main" },
                { date: birth.firstNpmDate, label: zh ? `npm ${birth.firstNpmVersion}` : `npm ${birth.firstNpmVersion}` },
              ]}
            />
          </div>
          <RuleBirth locale={locale} rule={birth} />
        </HomeSection>
      )}

      {/* Crosswalks */}
      <HomeSection
        n={4}
        label={zh ? "框架對應" : "Crosswalks"}
        title={title(zh ? "一條規則，對應到你必須遵循的框架。" : "One rule, mapped to the frameworks you answer to.")}
      >
        <div className="mt-12 md:mt-16 grid lg:grid-cols-[minmax(0,440px)_1fr] gap-10 lg:gap-0 items-center">
          {birth && (
            <div className="relative border border-ink p-6 md:p-7 lg:mr-14">
              <div className="font-data text-[14px] text-navy">{birth.id}</div>
              <div className="mt-2 text-[20px] leading-snug text-ink">{birth.title}</div>
              <ul className="mt-5 flex flex-wrap gap-2">
                {[...birth.mappings, "EU AI Act Art. 14, 15", "NIST AI RMF Map · Measure · Manage"].map((m) => (
                  <li key={m} className="font-data text-[13px] px-2 py-1 border border-fog text-graphite">{m}</li>
                ))}
              </ul>
              <span className="hidden lg:block absolute top-1/2 -right-14 w-14 h-px bg-ink" aria-hidden="true" />
            </div>
          )}
          <ul className="relative lg:border-l lg:border-ink grid sm:grid-cols-2 gap-x-10">
            {crosswalks.map((c) => (
              <li key={c.slug} className="relative lg:pl-9">
                <span className="hidden lg:block absolute left-0 top-1/2 w-5 h-px bg-fog" aria-hidden="true" />
                <Link href={`${prefix}/docs/crosswalks/${c.slug}`} className="block py-4 border-b border-fog group">
                  <span className="block text-[15px] text-stone">{c.owner}</span>
                  <span className="block text-[19px] leading-snug text-ink group-hover:underline underline-offset-4 decoration-1">{c.framework}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
        <p className="mt-8 lab-note max-w-[46em]">
          {zh ? "左邊的對應直接取自規則檔，右邊每一份對照文件都公開在 repo 裡。這些對應是 ATR 自己標的，框架方沒有背書，請當參考，不要當成稽核證據。" : "The mappings on the left come from the rule file itself. Each crosswalk on the right is a public document in the repository. ATR wrote these crosswalks and the bodies named have not endorsed them. Use them as a reference, not as audit evidence."}{" "}
          <Link href={`${prefix}/errata`} className="underline underline-offset-4 decoration-1 hover:text-ink">{zh ? "看勘誤" : "See the errata"}</Link>
        </p>
      </HomeSection>

      {/* Three tools */}
      <HomeSection
        n={5}
        label={zh ? "三件工具" : "Three tools"}
        title={title(zh ? "認出攻擊，挑對測試，再拿出證據。" : "Spot the attack, pick the tests, prove it.")}
      >
        <ul className="lab-rule grid md:grid-cols-3 gap-x-10 lg:gap-x-16">
          {(["rules", "router", "eval"] as const).map((key, i) => {
            const tool = TOOLS[key];
            return (
              <li key={key} className="border-b border-fog md:border-b-0">
                <Draw className="h-full">
                <Link href={`${prefix}${tool.href}`} className="group flex flex-col h-full py-7 md:pt-8 md:pb-0">
                  <span className="block bg-ash px-5 py-6 mb-7 transition-colors group-hover:bg-brand-tint">
                    <ToolDrawing tool={key} />
                  </span>
                  <span className="text-[18px] text-navy" aria-hidden="true">{ROMAN[i]}</span>
                  <span className="mt-3 text-[28px] md:text-[34px] leading-[1.15] text-ink group-hover:underline underline-offset-[6px] decoration-1">{tool.name}</span>
                  <span className="mt-2 text-[15px] text-stone">{tool.state ? (zh ? tool.state.zh : tool.state.en) : tool.released ? (zh ? "已發布" : "Released") : zh ? "開發中" : "In development"}</span>
                  <p className="mt-5 text-[19px] leading-[1.5] text-ink">{pick(tool.line)}</p>
                  <p className="mt-2 lab-note flex-1">{pick(tool.body)}</p>
                </Link>
                </Draw>
              </li>
            );
          })}
        </ul>
      </HomeSection>

      {/* Where to start */}
      <HomeSection
        n={6}
        label={zh ? "怎麼採用" : "Adopting ATR"}
        title={title(zh ? "從哪裡開始，看你是誰。" : "Where you start depends on who you are.")}
      >
        <AdoptGuide locale={locale} />
        <p className="mt-8 lab-note max-w-[46em]">
          {zh ? "還沒想好從哪裡接，可以到 Slack 問寫規則的人，先填四題就能進。" : "If you are not sure where to begin, ask the people who write the rules on Slack. Four short questions get you in."}{" "}
          <Link href={`${prefix}${SLACK_PATH}`} className="text-ink underline underline-offset-4 decoration-1 decoration-stone hover:decoration-ink whitespace-nowrap">{zh ? "看 Slack 裡有什麼" : "What is in the Slack"}</Link>
        </p>
      </HomeSection>

      {/* Who maintains it: the statement on the left, the lab's own mark on the right */}
      <section className="lab-sec px-6 md:px-14">
        <div className="grid lg:grid-cols-[minmax(0,1fr)_minmax(0,440px)] gap-10 lg:gap-20 items-end">
          <div>
            <SectionLabel n={7}>{pick(LAB_HOME.label)}</SectionLabel>
            <h2 className="lab-h2">{title(pick(LAB_HOME.title))}</h2>
            <p className="lab-lede">
              {pick(LAB_HOME.body)}{" "}
              <Link href={`${prefix}/governance`} className="text-ink underline underline-offset-4 decoration-1 decoration-stone hover:decoration-ink whitespace-nowrap">{pick(LAB_HOME.governance)}</Link>
            </p>
          </div>
          <LabLink locale={locale} className="lab-panel flex items-center justify-center min-h-[200px] transition-colors hover:bg-brand-tint">
            {/* eslint-disable-next-line @next/next/no-img-element -- a static SVG; the export has no image optimiser */}
            <img src={LAB_LOGO} alt="Rho Security Lab" width={1562} height={448} className="w-full max-w-[330px] h-auto" />
          </LabLink>
        </div>
        <LabDoorList locale={locale} doors={LAB_HOME_DOORS} />
      </section>

      {/* Latest */}
      <section className="lab-sec px-6 md:px-14">
        <div className="flex items-end justify-between gap-6">
          <div>
            <SectionLabel n={8}>{zh ? "最新" : "Latest"}</SectionLabel>
            <h2 className="lab-h2">{zh ? "最近發生的事" : "Recent work"}</h2>
          </div>
          <Link href={`${prefix}/blog`} className="lab-link whitespace-nowrap">{zh ? "全部文章" : "All posts"}</Link>
        </div>
        <ul className="lab-rule">
          {latestRelease && (
            <LatestRow href={`${prefix}/changelog`} date={latestRelease.date} kind={zh ? "發版" : "Release"} title={zh ? `版本 ${latestRelease.version} 發布` : `Release ${latestRelease.version}`} />
          )}
          {latestPosts.map((post) => (
            <LatestRow key={post.slug} href={`${prefix}/blog/${post.slug}`} date={post.date} kind={zh ? "文章" : "Note"} title={pick(post.title)} />
          ))}
        </ul>
      </section>

      {/* Close: the second navy band, so the page ends as it began */}
      <section className="lab-band tone-navy mt-[clamp(88px,10vw,168px)]">
        <div className="px-6 md:px-14 py-[clamp(72px,8.5vw,144px)]">
          <p className="lab-h2 font-title !max-w-[19em] text-balance">
            {title(zh ? "規則公開，免費使用，不接受付費收錄。" : "The rules are public and free to use. No rule is accepted for payment.")}
          </p>
          <p className="mt-6 font-data text-[13px] text-stone">
            {zh ? "規格" : "Specification"} {specVersion} · {zh ? "論文 DOI" : "Paper DOI"} 10.5281/zenodo.19178002 · MIT
          </p>
          <div className="mt-10 flex flex-wrap items-center gap-x-8 gap-y-4">
            <Link href={`${prefix}/spec`} className="lab-act">{zh ? "讀規格全文" : "Read the specification"}</Link>
            <Link href={`${prefix}/contribute`} className="lab-link">{zh ? "寫一條規則" : "Write a rule"}</Link>
          </div>
        </div>
      </section>
    </>
    </Phrased>
  );
}

/** One entry in the record of recent work: date, kind, title. */
function LatestRow({ href, date, kind, title }: { href: string; date: string; kind: string; title: string }) {
  return (
    <Phrased>
    <li className="border-b border-fog">
      <Link href={href} className="group grid grid-cols-[110px_1fr] sm:grid-cols-[140px_100px_1fr] gap-x-6 gap-y-1 py-6 items-baseline">
        <span className="font-data text-[14px] text-stone tabular-nums">{date}</span>
        <span className="hidden sm:block text-[16px] text-stone">{kind}</span>
        <span className="text-[20px] md:text-[22px] leading-snug text-ink group-hover:underline underline-offset-[5px] decoration-1">{title}</span>
      </Link>
    </li>
    </Phrased>
  );
}
