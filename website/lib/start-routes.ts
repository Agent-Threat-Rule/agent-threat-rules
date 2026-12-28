/** Reader routes for /start: one sentence and two links each. */

import { LAB_NAME, type LabPage } from "./rho-lab";

export type Bilingual = { en: string; zh: string };

export interface StartRoute {
  key: string;
  title: Bilingual;
  body: Bilingual;
  /** `href` is a path on this site. A link with `lab` set leads to that page of the lab's own site instead. */
  links: ReadonlyArray<{ href: string; label: Bilingual; lab?: LabPage }>;
}

// One sentence and two links per reader. Every link points at a page that
// already exists, here or on the lab's site; this page adds no content of its own.
export const START_ROUTES: ReadonlyArray<StartRoute> = [
  {
    key: "research",
    title: { en: "I want to review the methods or do research together", zh: "我要審查方法，或一起做研究" },
    body: {
      en: `${LAB_NAME} researches and maintains ATR. It works on how attacks on agents are detected, how exposure is measured and how expected loss is estimated, and its method drafts go to outside reviewers before they are settled. The lab has its own website.`,
      zh: `${LAB_NAME} 研究並維護 ATR，研究怎麼偵測對 agent 的攻擊、怎麼量曝險、怎麼估預期損失。方法定稿之前，會先請外面的人審。實驗室有自己的網站。`,
    },
    links: [
      { href: "/lab#review", lab: "/review", label: { en: "Review the method", zh: "審閱方法" } },
      { href: "/research", label: { en: "Published research", zh: "已發表的研究" } },
    ],
  },
  {
    key: "public-sector",
    title: { en: "I represent a government or standards body", zh: "我代表政府或標準組織" },
    body: {
      en: `The rules and the evaluation run inside your own borders, and the data stays there. Tests in your own language are worked out together with ${LAB_NAME}, whose site has a page for governments and standards bodies. The governance page says who decides what today.`,
      zh: `規則和評測在境內就能跑，資料留在境內。本國語言的題目，和 ${LAB_NAME} 一起研究怎麼寫，實驗室的網站有給政府與標準組織的一頁。現在誰決定什麼寫在治理頁。`,
    },
    links: [
      { href: "/lab#nations", lab: "/sovereign", label: { en: "Sovereign security", zh: "主權資安" } },
      { href: "/governance", label: { en: "Governance", zh: "治理" } },
    ],
  },
  {
    key: "integrate",
    title: { en: "I want to integrate ATR", zh: "我要整合 ATR" },
    body: {
      en: "Load the rules into your scanner, gateway or SIEM. The lane decides which maturity of rules runs: enforce runs stable rules only and is the one used for blocking, once you have run it on your own traffic; alert adds test rules, and hunt, the default, runs every effective rule.",
      zh: "把規則放進你的掃描器、閘道或 SIEM。跑哪些規則由車道決定。enforce 只跑 stable 規則，要攔截就用這條，打開前先在自己的流量上跑過。alert 多跑 test 規則。hunt 是預設，生效的規則全跑。",
    },
    links: [
      { href: "/integrate", label: { en: "Integration paths", zh: "整合方式" } },
      { href: "/rules", label: { en: "Rules by lane", zh: "依車道看規則" } },
    ],
  },
  {
    key: "contribute",
    title: { en: "I want to write a rule or report a false positive", zh: "我要寫規則或回報誤判" },
    body: {
      en: "Send a rule, a bypass or a false positive. Every rule goes through the same quality gates before it merges.",
      zh: "送一條規則、一個繞過手法，或一筆誤判都可以。每條規則合併前，都要過同一套品質閘。",
    },
    links: [
      { href: "/contribute", label: { en: "How to contribute", zh: "怎麼貢獻" } },
      { href: "/quality-standard", label: { en: "Quality standard", zh: "品質標準" } },
    ],
  },
  {
    key: "talk",
    title: { en: "I want to talk to the people working on this", zh: "我想和做這件事的人聊聊" },
    body: {
      en: "The Slack has recent attacks, a channel to post what you have seen, and the people who write the rules. Four short questions, then the invite link. GitHub Discussions needs no sign-up with us.",
      zh: "Slack 裡有最近的攻擊公告，有頻道可以貼你看到的樣本，寫規則的人也在。先填四題英文問卷，送出就拿到邀請連結。不想填，GitHub Discussions 直接就能發問。",
    },
    links: [
      { href: "/community#slack", label: { en: "What is in the Slack", zh: "Slack 裡有什麼" } },
      { href: "/community", label: { en: "Community", zh: "社群" } },
    ],
  },
  {
    key: "audit",
    title: { en: "I am doing procurement or an audit", zh: "我在做採購或稽核" },
    body: {
      en: "The auditor kit lists the questions to ask about a deployment and the evidence that answers each one. The mappings show how the rules line up with the frameworks you report against; ATR wrote them itself, so do not use them as audit evidence.",
      zh: "稽核工具包列了該問哪些問題、每一題要看什麼證據。框架對應講的是規則怎麼對到你要遵循的框架，這些對應是 ATR 自己標的，別當成稽核證據。",
    },
    links: [
      { href: "/docs/auditor-kit", label: { en: "Auditor kit", zh: "稽核工具包" } },
      { href: "/compliance", label: { en: "Framework mappings", zh: "框架對應" } },
    ],
  },
  {
    key: "cite",
    title: { en: "I want to cite ATR", zh: "我要引用 ATR" },
    body: {
      en: "Cite the specification by version and DOI. The version you cited stays reachable after the specification moves on.",
      zh: "引用規格時寫上版本和 DOI。規格之後再怎麼改，你引的那一版都還找得到。",
    },
    links: [
      { href: "/citations", label: { en: "Citation formats", zh: "引用格式" } },
      { href: "/spec", label: { en: "Specification", zh: "規格" } },
    ],
  },
  {
    key: "governance",
    title: { en: "I want to see how ATR is governed", zh: "我要看 ATR 怎麼治理" },
    body: {
      en: "Who maintains ATR and how a change gets merged. Also how mistakes get corrected, and how seats on the steering committee are filled.",
      zh: "誰在維護 ATR，改動怎麼合併。寫錯了怎麼更正，技術指導委員會的席次又怎麼產生。",
    },
    links: [
      { href: "/governance", label: { en: "Governance", zh: "治理" } },
      { href: "/charter", label: { en: "Charter", zh: "章程" } },
    ],
  },
];

