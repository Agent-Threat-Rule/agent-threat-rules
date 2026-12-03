import type { Metadata } from "next";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { loadVersionLabels } from "@/lib/versions";
import { CONTACTS, LEGAL_DRAFT } from "@/lib/legal";
import { DocsShell, Callout } from "@/components/DocsShell";
import Phrased from "@/components/Phrased";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return {
    ...pageMetadata({
      locale,
      path: "/privacy",
      title: locale === "zh" ? "隱私說明" : "Privacy notice",
      description: locale === "zh" ? "這個網站收集什麼、不收集什麼，以及加入申請的資料怎麼處理。" : "What this site collects and does not collect, and how applications to join are handled.",
    }),
    ...(LEGAL_DRAFT ? { robots: { index: false, follow: true } } : {}),
  };
}

// The date of the last change to this notice (2026-12-01: one contact address
// for every page; 2026-11-30: the sections on applications to review a draft
// and on the Slack intake form).
// lib/legal.ts LEGAL_ADOPTED stays the date the Terms were adopted.
const PRIVACY_IN_EFFECT = "2026-12-01";
// The same address the join page (community/join) gives for data requests.
const DATA_CONTACT = CONTACTS.general;

type B = { en: string; zh: string };

const SECTIONS: ReadonlyArray<{ h: B; body: B }> = [
  {
    h: { en: "Who is responsible", zh: "誰負責" },
    body: {
      en: `Adam Lin, the maintainer of ATR, is responsible for this site and for the data described here. The ATR Project is not a legal entity, so he is responsible personally. Contact: ${DATA_CONTACT}.`,
      zh: `這個網站和這份說明提到的資料，由 ATR 首席維護者 Adam Lin 負責。ATR Project 不是法人，所以責任在他個人。聯絡信箱是 ${DATA_CONTACT}。`,
    },
  },
  {
    h: { en: "What the site itself collects", zh: "網站本身收集什麼" },
    body: {
      en: "The site is static. Its own code loads no analytics or advertising scripts and sets no cookies. It is served by Cloudflare Pages, which processes request data, such as IP addresses, to deliver the pages, under Cloudflare's own privacy policy.",
      zh: "這是一個靜態網站。網站自己的程式碼不載入分析或廣告腳本，也不設 cookie。頁面由 Cloudflare Pages 傳送，過程中 Cloudflare 會處理 IP 位址這類請求資料，適用的是 Cloudflare 自己的隱私政策。",
    },
  },
  {
    h: { en: "Content loaded from other services", zh: "從其他服務載入的內容" },
    body: {
      en: "Some pages show avatars and logos from GitHub (github.com, avatars.githubusercontent.com) and badges from img.shields.io. Your browser requests those images from those services directly.",
      zh: "有些頁面會顯示 GitHub（github.com、avatars.githubusercontent.com）的頭像和 logo，還有 img.shields.io 的徽章。這些圖片是你的瀏覽器直接向對方的伺服器要的。",
    },
  },
  {
    h: { en: "Applications to join", zh: "加入社群的申請" },
    body: {
      en: `How applicant data is handled is set out on the join page, under "How your data is handled" (last updated 2026-12-01); that notice governs applications. In short: an application through the GitHub form is a public issue on GitHub. An application by email is used only to reply and to draft your directory entry, and nothing is published until you confirm it. To have an application deleted or a listing removed, write to ${DATA_CONTACT}.`,
      zh: `申請資料怎麼處理，以入會頁「你的資料怎麼處理」那一節為準（最後更新 2026-12-01）。簡單說，用 GitHub 表單申請，內容會是 GitHub 上一則公開的 issue。用 email 申請，內容只用來回覆你、草擬你的名錄文字，你確認之前不會公開。想刪除申請或撤下列名，請寫信到 ${DATA_CONTACT}。`,
    },
  },
  {
    h: { en: "Applications to review a draft", zh: "申請審查方法草稿" },
    body: {
      en: `An application sent from the ATR Lab page goes by email, from your own mail program, to ATR's lead maintainer. It is used only to handle the application and to send you the draft. Applications that are not accepted are deleted within six months. An application through the GitHub form is a public issue on GitHub. Your name and organisation are published with your comments only if you agree. To have an application deleted, write to ${DATA_CONTACT}.`,
      zh: `從 ATR Lab 頁送出的申請，是用你自己的郵件程式寄 email 給 ATR 的首席維護者。內容只用來處理這份申請、把草稿寄給你。沒有通過的申請會在六個月內刪除。用 GitHub 表單申請的，內容會是 GitHub 上一則公開的 issue。你的姓名和單位，要你同意才會跟意見一起公開。想刪除申請，請寫信到 ${DATA_CONTACT}。`,
    },
  },
  {
    h: { en: "The Slack intake form", zh: "Slack 入群問卷" },
    body: {
      en: `Answers to the form you fill in to join the Slack workspace are kept in Google Forms, in the lead maintainer's Google Workspace account, and are used only to run the community. To have yours deleted, write to ${DATA_CONTACT}.`,
      zh: `加入 Slack 工作區時填的問卷，回覆存在 Google 表單，放在首席維護者的 Google Workspace 帳號底下，只用來經營社群。想刪除你的回覆，請寫信到 ${DATA_CONTACT}。`,
    },
  },
  {
    h: { en: "Email you send us", zh: "你寄來的 email" },
    body: {
      en: "Email to an agentthreatrule.org address is read by the maintainers and kept only as long as the conversation needs it.",
      zh: "寄到 agentthreatrule.org 信箱的信，維護者會看，事情處理完就不再留。",
    },
  },
  {
    h: { en: "Contact", zh: "聯絡" },
    body: { en: `Questions about this notice: ${DATA_CONTACT}.`, zh: `對這份說明有疑問，請寫信到 ${DATA_CONTACT}。` },
  },
];

export default async function PrivacyPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const pick = (t: B) => (zh ? t.zh : t.en);
  const versions = await loadVersionLabels();

  return (
    <Phrased>
    <DocsShell locale={locale} path="/privacy" eyebrow={zh ? "VIII. 說明與法律" : "VIII. Help and legal"} title={zh ? "隱私說明" : "Privacy notice"} generatedAt={versions.generatedAt}>
      {LEGAL_DRAFT && (
        <Callout label={zh ? "草稿" : "Draft"}>
          {zh ? "這份說明還是草稿，維護者核准後才生效。" : "This notice is a draft and takes effect only when the maintainers approve it."}
        </Callout>
      )}
      {!LEGAL_DRAFT && (
        <p className="mt-6 font-data text-[12px] text-stone">{zh ? `生效日 ${PRIVACY_IN_EFFECT}` : `In effect from ${PRIVACY_IN_EFFECT}`}</p>
      )}
      <div className="mt-8 max-w-[720px]">
        {SECTIONS.map((s) => (
          <section key={s.h.en} className="py-5 border-t border-fog">
            <h2 className="text-[17px] text-ink">{pick(s.h)}</h2>
            <p className="mt-2 text-[15px] leading-[1.75] text-graphite">{pick(s.body)}</p>
          </section>
        ))}
      </div>
    </DocsShell>
    </Phrased>
  );
}
