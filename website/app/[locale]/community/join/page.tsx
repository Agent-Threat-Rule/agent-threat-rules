import Link from "next/link";
import type { Metadata } from "next";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { SectionHead } from "@/components/SectionHead";
import { SheetRow } from "@/components/Sheet";
import Phrased from "@/components/Phrased";
import { MAINTAINER_APPLICATION, SLACK_INTAKE_FORM } from "@/lib/community-links";
import { CONTEXT } from "@/lib/community-context";
import { CONTACTS } from "@/lib/legal";
import { LAB_NAME } from "@/lib/rho-lab";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return {
    ...pageMetadata({
      locale,
      path: "/community/join",
      title: locale === "zh" ? "加入社群" : "Join the community",
      description:
        locale === "zh"
          ? "以專家或貢獻者的身分加入 ATR 社群：誰適合、要做什麼、怎麼申請，以及你的資料怎麼處理。"
          : "Join the ATR community as an expert or a contributor: who it is for, what you do, how to apply, and how your data is handled.",
    }),
  };
}

const CONTACT = CONTACTS.general;
const APPLY_GITHUB = "https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new?template=join-community.yml";
const PRIVACY_UPDATED = "2026-12-01";

type B = { en: string; zh: string };

const ROWS: ReadonlyArray<{ label: B; expert: B; contributor: B }> = [
  {
    label: { en: "Who", zh: "誰" },
    expert: { en: "CISOs, heads of AI security, auditors, policy and insurance specialists who decide how agents are deployed or assessed.", zh: "決定 AI agent 怎麼部署、怎麼被評估的人，像 CISO、AI 安全主管、稽核、政策與保險專家。" },
    contributor: { en: "Practitioners: detection engineers, red-teamers, researchers, engine and integration developers.", zh: "動手做的人，像偵測工程師、紅隊、研究人員，還有寫引擎和整合的開發者。" },
  },
  {
    label: { en: "What you do", zh: "做什麼" },
    expert: { en: "Set the quarterly coverage priorities and review the framework crosswalks. The role is advisory, with no merge or veto rights.", zh: "排定每季該優先覆蓋什麼，審查框架對應。只提供建議，沒有合併權，也沒有否決權。" },
    contributor: { en: "Write, test and review rules; report evasions and false positives; join a working group.", zh: "寫規則、測規則、審規則，回報繞過和誤判，也可以加入工作組。" },
  },
  {
    label: { en: "Rights", zh: "權利" },
    expert: { en: "Open issues and pull requests like anyone. Merging is limited to maintainers with repository permission.", zh: "跟所有人一樣，可以提 issue 和 pull request。合併由有 repo 權限的維護者來做。" },
    contributor: { en: "Open issues and pull requests, as experts do. Contributors with a record of review work can apply to become maintainers.", zh: "跟專家一樣，可以提 issue 和 pull request。有審查紀錄的貢獻者可以申請成為維護者。" },
  },
  {
    label: { en: "Intake", zh: "申請時間" },
    expert: { en: "Rolling.", zh: "隨時。" },
    contributor: { en: "Rolling; listings are batched once a month.", zh: "隨時，名錄每月更新一次。" },
  },
];

const STEPS: ReadonlyArray<B> = [
  { en: "You apply through the GitHub form, or by email if you would rather apply privately. You do not need to apply to contribute: anyone can open issues and pull requests.", zh: "用 GitHub 表單申請，想私下申請就寄 email。要貢獻不必等申請通過，issue 和 pull request 隨時可以開。" },
  { en: "Adam Lin, the lead maintainer, reads every application and invites people personally.", zh: "每一份申請 Adam Lin 都會自己看，再親自邀請。" },
  { en: "Once you are invited, we draft your directory entry and you confirm it.", zh: "受邀之後，名錄上的文字我們先擬，你看過確認。" },
  { en: "Your merged work is recorded in the public community ledger under your GitHub name, and your tier follows from it.", zh: "你合併進來的貢獻，會用你的 GitHub 名稱記在公開的貢獻紀錄（社群帳本）上，你在社群裡的階別就照這份紀錄算。" },
];

// What the criteria are is stated once, on the governance page; this table links to it
// instead of repeating the numbers.
const MAINTAINER: ReadonlyArray<{ head: B; body: B; link?: { path: string; label: B } }> = [
  {
    head: { en: "Who can apply", zh: "誰可以申請" },
    body: {
      en: "Anyone whose merged work and reviews in the repository meet the candidate criteria. You also state your interests in public and turn on two-factor authentication.",
      zh: "在 repo 裡有合併過的貢獻、有審查紀錄，達到候選條件就可以申請。另外要公開自己的利益關係，帳號要開兩步驟驗證。",
    },
    link: { path: "/governance", label: { en: "Candidate criteria", zh: "候選條件" } },
  },
  {
    head: { en: "1. You apply", zh: "1. 提出申請" },
    body: { en: "Through the public form, or by email if you would rather apply privately.", zh: "用公開的表單，想私下申請就寄 email。" },
  },
  {
    head: { en: "2. A written reply", zh: "2. 書面回覆" },
    body: { en: "The current maintainers reply in writing within 30 days, with the reason if the answer is no.", zh: "現任維護者 30 天內書面回覆，沒通過會說明理由。" },
  },
  {
    head: { en: "3. Review permission first", zh: "3. 先給審查權限" },
    body: { en: "For three months you can review pull requests and cannot merge them.", zh: "前三個月可以審 pull request，不能合併。" },
  },
  {
    head: { en: "4. Merge permission", zh: "4. 合併權限" },
    body: { en: "After that, merge permission is granted. Adding a maintainer needs the approval of every current maintainer.", zh: "之後才給合併權限。新增維護者要現任維護者全體同意。" },
  },
];

const PRIVACY: ReadonlyArray<{ head: B; body: B }> = [
  {
    head: { en: "Who is responsible", zh: "誰負責" },
    body: {
      en: `Adam Lin, the lead maintainer of ATR, is responsible for the data you send with an application. The ATR Project is not a legal entity, so he is responsible personally. Contact: ${CONTACT}.`,
      zh: `你隨申請送出的資料，由 ATR 首席維護者 Adam Lin 負責。ATR Project 不是法人，所以由他個人負責。聯絡：${CONTACT}。`,
    },
  },
  {
    head: { en: "What is collected", zh: "收集什麼" },
    body: {
      en: "What you put in the application: your name, title, country, optional organization, GitHub or ORCID name, areas and problems you are interested in, your conflict-of-interest disclosure, your consent choices, and an optional photo. Email applications also include your email address.",
      zh: "你在申請裡填的內容：名字、職稱、國家、所屬單位（選填）、GitHub 或 ORCID 名稱、有興趣的領域與題目、利益揭露、你勾選的同意項目、照片（選填）。用 email 申請的，還有你的 email 地址。",
    },
  },
  {
    head: { en: "Why", zh: "用途" },
    body: {
      en: "To review your application, reply to you, assign work, list you in the directory if you agree, and record your contributions. Nothing else.",
      zh: "審閱申請、回覆你、指派工作、在你同意時列入名錄、記錄你的貢獻。不做別的用途。",
    },
  },
  {
    head: { en: "Where it is kept and who sees it", zh: "存在哪裡、誰看得到" },
    body: {
      en: "A GitHub application is a public issue. Answers to the Slack intake form are kept in Google Forms, in the maintainer's Google Workspace account. Email applications and member records are kept privately by the maintainer, not in any public repository. Only the maintainer, and maintainers he names to review applications, can see them. They are never sold and never shared with any company, including PANGUARD AI, INC., the maintainer's company.",
      zh: "用 GitHub 申請是一則公開的 issue。Slack 入群問卷的回覆存在 Google 表單裡，屬於維護者的 Google Workspace 帳號。email 申請與成員資料由維護者私下保存，不放在任何公開的 repository。只有 Adam Lin 和他指定來看申請的維護者看得到。絕不出售，也不提供給任何公司，包括維護者的公司 PANGUARD AI, INC.。",
    },
  },
  {
    head: { en: "How long", zh: "保存多久" },
    body: {
      en: "Applications that are not accepted are deleted within six months. Member records are kept while you are a member and deleted when you ask.",
      zh: "沒有通過的申請，六個月內刪除。成員資料在你是成員期間保存，你要求就刪除。",
    },
  },
  {
    head: { en: "Your choices", zh: "你可以要求" },
    body: {
      en: `Write to ${CONTACT} to see what we hold about you, correct it, have it deleted, or be removed from the directory. No reason needed; we reply within 30 days. Your organization is listed only if you allow it, and a listing is not an endorsement by your organization.`,
      zh: `寫信到 ${CONTACT}，可以查看我們保存了你哪些資料、更正、刪除，或從名錄移除。不需要說明理由，我們 30 天內回覆。所屬單位只有你同意才列。列了名，不代表那個單位背書。`,
    },
  },
  {
    head: { en: "What stays public", zh: "哪些會一直公開" },
    body: {
      en: "Issues, pull requests and commits on GitHub are public and stay in the project's history, and the community ledger records them under your GitHub name. Leaving the directory does not remove that history.",
      zh: "GitHub 上的 issue、pull request 和 commit 本來就公開，會一直留在專案歷史裡，社群帳本上也用你的 GitHub 名稱記著。從名錄移除，不會刪掉這些歷史。",
    },
  },
];

export default async function JoinPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const pick = (t: B) => (zh ? t.zh : t.en);

  return (
    <Phrased>
    <>
      <SheetRow>
      <div className="max-w-[972px] px-6 md:px-14 pt-24 pb-24">
      <div className="font-data text-[12px] uppercase tracking-[0.1em] text-stone mb-6">
        <Link href={`${prefix}/community`} className="hover:text-ink">{zh ? "社群" : "Community"}</Link> <span className="text-mist">/ {zh ? "加入" : "Join"}</span>
      </div>
      <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] font-medium text-ink text-balance">
        {zh ? "加入 ATR 社群" : "Join the ATR community"}
      </h1>
      <p className="mt-5 font-title text-[20px] md:text-[22px] leading-[1.6] text-ink max-w-[680px]">
        {pick(CONTEXT.seed)}{" "}
        <Link href={`${prefix}/community`} className="font-body text-[14px] text-blue hover:underline underline-offset-4 whitespace-nowrap">{zh ? "為什麼是現在" : "Why now"}</Link>
      </p>
      <p className="mt-5 text-[17px] leading-[1.6] text-graphite max-w-[620px] text-pretty">
        {zh
          ? "ATR 是開放的，正邁向開放標準。寫規則的人、用規則做決定的人，都可以加入，不用錢。"
          : "ATR is open and on its way to an open standard. People who write rules and people who make decisions with them can both join, and joining is free."}
      </p>

      <section className="mt-12" aria-labelledby="tiers-heading">
        <h2 id="tiers-heading" className="font-data text-[12px] uppercase tracking-[0.1em] text-stone mb-4">{zh ? "兩種身分" : "Two ways to take part"}</h2>
        <div className="border-t border-fog">
          <div className="hidden md:grid grid-cols-[100px_1fr_1fr] gap-4 py-3 border-b border-fog text-[14px] text-ink">
            <span />
            <span>{zh ? "專家" : "Expert"}</span>
            <span>{zh ? "貢獻者" : "Contributor"}</span>
          </div>
          {ROWS.map((row) => (
            <div key={row.label.en} className="grid md:grid-cols-[100px_1fr_1fr] gap-x-4 gap-y-3 py-5 md:py-4 border-b border-fog">
              <span className="font-data text-[12px] uppercase tracking-[0.08em] text-stone pt-0.5">{pick(row.label)}</span>
              <span className="text-[14px] leading-[1.6] text-graphite">
                <span className="md:hidden block text-[12px] text-stone mb-0.5">{zh ? "專家" : "Expert"}</span>
                {pick(row.expert)}
              </span>
              <span className="text-[14px] leading-[1.6] text-graphite">
                <span className="md:hidden block text-[12px] text-stone mb-0.5">{zh ? "貢獻者" : "Contributor"}</span>
                {pick(row.contributor)}
              </span>
            </div>
          ))}
        </div>
        <p className="mt-4 text-[13px] text-stone">
          {zh ? "維護者可以申請，條件和流程在下面。技術指導委員會（TSC）的席次照章程提名，不開放申請。" : "You can apply to become a maintainer; the criteria and the steps are below. Seats on the Technical Steering Committee follow the charter and are filled by nomination, not by application."}
        </p>
      </section>

      <section className="mt-14 border-t border-ink pt-6" aria-labelledby="apply-heading">
        <h2 id="apply-heading" className="font-data text-[12px] uppercase tracking-[0.1em] text-stone mb-4">{zh ? "申請" : "Apply"}</h2>
        <div className="flex flex-wrap gap-3">
          <a href={APPLY_GITHUB} className="inline-flex items-center px-5 py-2.5 bg-ink text-paper text-[14px] hover:opacity-90">
            {zh ? "用 GitHub 申請（公開）" : "Apply on GitHub (public)"}
          </a>
          <span className="inline-flex items-center px-5 py-2.5 border border-fog text-[14px] text-ink select-all">
            {CONTACT}
          </span>
        </div>
        <p className="mt-3 text-[13px] text-stone">
          {zh ? "想私下申請，寄信到上面的地址，內容照 GitHub 表單的欄位寫即可。申請前請先看下面「你的資料怎麼處理」。" : "To apply privately, email the address above with the same fields as the GitHub form. Please read how your data is handled, below, before you apply."}
        </p>
      </section>

      <section id="slack" className="mt-14 border-t border-ink pt-6 scroll-mt-24" aria-labelledby="slack-heading">
        <h2 id="slack-heading" className="font-data text-[12px] uppercase tracking-[0.1em] text-stone mb-4">{zh ? "只想先加入 Slack" : "Just joining the Slack"}</h2>
        <p className="text-[14px] leading-[1.6] text-graphite max-w-[620px]">
          {zh ? "不用申請列名。填入群問卷，最後一頁就是邀請連結。問卷是英文的，四題必填。" : "To join the Slack you do not need to apply for a listing. Fill in the intake form; its last page gives you the invite. Four questions are required."}
        </p>
        <div className="mt-4">
          <a href={SLACK_INTAKE_FORM} target="_blank" rel="noopener noreferrer" className="inline-flex items-center px-5 py-2.5 border border-ink text-[14px] text-ink hover:bg-white">
            {zh ? "填入群問卷" : "Open the intake form"}
          </a>
        </div>
      </section>

      <section id="maintainer" className="mt-14 scroll-mt-24">
        <SectionHead
          mark="§1"
          label={zh ? "維護者" : "Maintainers"}
          title={zh ? "申請成為維護者" : "Apply to become a maintainer"}
          body={zh ? "維護者負責審查和合併 pull request。我們希望做這件事的人更多，所以開放申請。" : "Maintainers review and merge pull requests. We want more people doing that work, which is why applications are open."}
        />
        <dl className="border-t border-fog">
          {MAINTAINER.map((row) => (
            <div key={row.head.en} className="grid md:grid-cols-[200px_1fr] gap-2 md:gap-6 py-4 border-b border-fog">
              <dt className="text-[14px] text-ink">{pick(row.head)}</dt>
              <dd className="text-[14px] leading-[1.6] text-graphite">
                {pick(row.body)}
                {row.link && (
                  <>
                    {" "}
                    <Link href={`${prefix}${row.link.path}`} className="text-blue hover:underline underline-offset-4">{pick(row.link.label)}</Link>
                  </>
                )}
              </dd>
            </div>
          ))}
        </dl>
        <div className="mt-5 flex flex-wrap gap-3">
          <a href={MAINTAINER_APPLICATION} className="inline-flex items-center px-5 py-2.5 bg-ink text-paper text-[14px] hover:opacity-90">
            {zh ? "申請成為維護者（公開）" : "Apply to become a maintainer (public)"}
          </a>
          <span className="inline-flex items-center px-5 py-2.5 border border-fog text-[14px] text-ink select-all">{CONTACT}</span>
        </div>
        <p className="mt-3 text-[13px] text-stone">
          {zh ? "想私下申請就寄信到上面的地址，內容照表單的欄位寫。" : "To apply privately, email the address above with the same fields as the form."}
        </p>
      </section>

      <p id="lab" className="mt-14 border-t border-ink pt-6 text-[14px] leading-[1.6] text-graphite max-w-[620px] scroll-mt-24">
        {zh ? `${LAB_NAME} 研究並維護 ATR，不在這兩種身分裡，有自己的網站。` : `${LAB_NAME} researches and maintains ATR. It is separate from these two roles and has its own website.`}{" "}
        <Link href={`${prefix}/lab`} className="text-blue hover:underline underline-offset-4">{zh ? `看 ${LAB_NAME}` : `See ${LAB_NAME}`}</Link>
      </p>

      <section className="mt-14">
        <SectionHead mark="§2" label={zh ? "接下來" : "What happens next"} title={zh ? "申請列名的四個步驟" : "The four steps of applying to be listed"} />
        <ol className="border-t border-fog">
          {STEPS.map((step, i) => (
            <li key={step.en} className="grid grid-cols-[40px_1fr] gap-3 py-4 border-b border-fog">
              <span className="font-data text-[12px] text-mist pt-0.5">{String(i + 1).padStart(2, "0")}</span>
              <span className="text-[14px] leading-[1.6] text-graphite">{pick(step)}</span>
            </li>
          ))}
        </ol>
      </section>

      <section className="mt-14">
        <SectionHead mark="§3" label={zh ? "你的資料" : "Your data"} title={zh ? "你的資料怎麼處理" : "How your data is handled"} />
        <dl className="border-t border-fog">
          {PRIVACY.map((p) => (
            <div key={p.head.en} className="grid md:grid-cols-[200px_1fr] gap-2 md:gap-6 py-4 border-b border-fog">
              <dt className="text-[14px] text-ink">{pick(p.head)}</dt>
              <dd className="text-[14px] leading-[1.6] text-graphite">{pick(p.body)}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-3 font-data text-[12px] text-stone">{zh ? `最後更新 ${PRIVACY_UPDATED}` : `Last updated ${PRIVACY_UPDATED}`}</p>
      </section>
      </div>
      </SheetRow>
    </>
    </Phrased>
  );
}
