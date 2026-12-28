/* Rho Security Lab, as this site refers to it. The lab has its own website
 * (rhosecuritylab.org); this file is the one place on this site that holds
 * its name, its addresses, and the copy of the short page at /lab that hands
 * readers over. Statements about the lab follow the lab's own site. No
 * version number of a lab document is repeated here, so none can go stale. */

export type B = { en: string; zh: string };

/** Always written in full. */
export const LAB_NAME = "Rho Security Lab";
export const LAB_SITE = "https://rhosecuritylab.org";
export const LAB_SITE_LABEL = "rhosecuritylab.org";
export const LAB_LOGO = "/rho-security-lab-horizontal-black.svg";

/** Pages of the lab's site this site links to. */
export type LabPage = "" | "/review" | "/sovereign" | "/research" | "/about" | "/join";

/** Address of a page on the lab's site, in the reader's language. */
export function labUrl(locale: string, page: LabPage = ""): string {
  if (locale === "zh") return `${LAB_SITE}/zh${page === "" ? "/" : page}`;
  return `${LAB_SITE}${page}`;
}

/** The same address without the scheme, for showing as link text. */
export function labUrlLabel(locale: string, page: LabPage = ""): string {
  return labUrl(locale, page).replace(/^https:\/\//, "").replace(/\/$/, "");
}

export const LAB_META = {
  description: {
    en: "Rho Security Lab researches and maintains Agent Threat Rules (ATR). The lab has its own website, with its research directions, the method drafts open for review, and its work on sovereign security.",
    zh: "Rho Security Lab 研究並維護 Agent Threat Rules（ATR）。實驗室有自己的網站，研究方向、徵求審閱的方法草案與主權資安方向都在那裡。",
  },
} as const;

export const LAB_HERO = {
  kicker: { en: "Research and maintenance of ATR", zh: "ATR 的研究與維護" },
  title: { en: "The lab that researches and maintains ATR.", zh: "研究並維護 ATR 的實驗室。" },
  lead: {
    en: "Rho Security Lab studies the security of AI agents. It writes down the attacks seen against agents as rules, and it studies how an agent's risk should be measured and how the loss from a failure should be worked out. What it produces goes into Agent Threat Rules (ATR), which is public under the MIT licence and on its way to an open standard.",
    zh: "Rho Security Lab 研究 AI agent 的資安：把 agent 遇到的攻擊寫成規則，並研究這種風險該如何量測、事故的損失該如何估算。研究成果都放進 Agent Threat Rules（ATR）。ATR 以 MIT 授權公開，正邁向開放標準。",
  },
  moved: {
    en: "The lab has its own website. This page used to describe the lab's work; it now points you there.",
    zh: "實驗室已有獨立網站。這一頁原本介紹實驗室的工作，現在改為指引到那裡。",
  },
  go: { en: `Go to ${LAB_SITE_LABEL}`, zh: `前往 ${LAB_SITE_LABEL}` },
} as const;

export interface LabDoor {
  /** Also the anchor, so old links to /lab#review and /lab#nations still land on the right row. */
  id: string;
  page: LabPage;
  title: B;
  body: B;
}

export const LAB_DOORS_TEXT = {
  label: { en: "On the lab's site", zh: "實驗室的網站" },
  title: { en: "What you will find there.", zh: "那裡有什麼。" },
} as const;

export const LAB_DOORS: ReadonlyArray<LabDoor> = [
  {
    id: "review",
    page: "/review",
    title: { en: "Review the method", zh: "審閱方法" },
    body: {
      en: "Two method drafts are open for review. The evaluation method is a public draft. The expected-loss model is sent to actuaries and underwriters who ask to review it.",
      zh: "兩份方法草案徵求審閱。評測方法為公開草案；預期損失模型提供予申請審閱的精算師與核保人員。",
    },
  },
  {
    id: "nations",
    page: "/sovereign",
    title: { en: "Sovereign security", zh: "主權資安" },
    body: {
      en: "For governments, regulators, national laboratories and standards bodies. The rules and the evaluation run in your own environment, and taking part never requires handing over data.",
      zh: "給政府、監理機關、國家實驗室與標準組織。規則與評測在自己的環境中執行，參與不需要交出資料。",
    },
  },
  {
    id: "research",
    page: "/research",
    title: { en: "Research directions", zh: "研究方向" },
    body: {
      en: "The open research questions the lab is working on, and where each one stands.",
      zh: "實驗室正在處理的公開研究課題，以及每一項的現況。",
    },
  },
  {
    id: "about",
    page: "/about",
    title: { en: "About the lab", zh: "關於實驗室" },
    body: {
      en: "Its mission, what it holds itself to, and the people behind it.",
      zh: "使命、對自己的要求，以及團隊成員。",
    },
  },
  {
    id: "join",
    page: "/join",
    title: { en: "Take part", zh: "參與" },
    body: {
      en: "Become a member, join the Slack, or write to the lab.",
      zh: "成為成員、加入 Slack，或寫信給實驗室。",
    },
  },
];

export const LAB_HERE_TEXT = {
  label: { en: "On this site", zh: "留在這個網站" },
  title: { en: "The lab does the research. ATR is where the results live.", zh: "實驗室做研究，成果放進 ATR。" },
} as const;

/** Pages of this site that hold the results. Paths are below the locale prefix. */
export const LAB_HERE: ReadonlyArray<{ path: string; title: B; body: B }> = [
  {
    path: "/rules",
    title: { en: "Rules", zh: "規則" },
    body: { en: "Every rule, with its ID, its tests and its maturity.", zh: "每一條規則，附編號、測試與成熟度。" },
  },
  {
    path: "/spec",
    title: { en: "Specification", zh: "規格" },
    body: { en: "The rule format, and what an engine has to do with it.", zh: "規則的格式，以及引擎必須做到的事。" },
  },
  {
    path: "/research",
    title: { en: "Published research", zh: "已發表的研究" },
    body: { en: "Papers, benchmarks and scan results.", zh: "論文、benchmark 與掃描結果。" },
  },
  {
    path: "/eval",
    title: { en: "ATR Eval", zh: "ATR Eval" },
    body: { en: "The program that runs the evaluation method. Its source is public.", zh: "執行評測方法的程式，原始碼已公開。" },
  },
  {
    path: "/ecosystem",
    title: { en: "Adopters", zh: "採用者" },
    body: { en: "Projects that carry ATR, each with public evidence.", zh: "納入 ATR 的專案，每一筆都附公開證據。" },
  },
  {
    path: "/governance",
    title: { en: "Governance", zh: "治理" },
    body: { en: "Who maintains ATR, and how a change gets merged.", zh: "誰在維護 ATR，改動如何合併。" },
  },
];

/** The short section on the home page that says who maintains ATR. */
export const LAB_HOME = {
  label: { en: "Who maintains it", zh: "誰在維護" },
  title: { en: `${LAB_NAME} researches and maintains ATR.`, zh: `ATR 由 ${LAB_NAME} 研究並維護。` },
  body: {
    en: "The lab does the research, and ATR is where the results live. The lab has its own website. How a rule gets in, and who can merge it, is on the governance page of this site.",
    zh: "實驗室做研究，成果放進 ATR。實驗室有自己的網站。規則如何進來、誰能合併，寫在本站的治理頁。",
  },
  governance: { en: "Read the governance page", zh: "看治理頁" },
} as const;

/** The exits the home page shows: the lab itself, then the two rows of /lab that outside readers ask for. */
export const LAB_HOME_DOORS: ReadonlyArray<LabDoor> = [
  {
    id: "lab",
    page: "",
    title: { en: "The lab", zh: "實驗室" },
    body: {
      en: "Its mission, its research directions and the people behind it.",
      zh: "使命、研究方向與團隊成員。",
    },
  },
  ...LAB_DOORS.filter((door) => door.id === "review" || door.id === "nations"),
];

/** Sentences other pages of this site use when they mention the lab. */
export const LAB_MENTION = {
  /** What follows the lab's name, so a page can make the name itself the link. */
  roleAfterName: {
    en: " researches and maintains ATR, and has its own website.",
    zh: " 研究並維護 ATR，實驗室有自己的網站。",
  },
  merging: {
    en: "Who can review, merge and release is still as this page says.",
    zh: "誰能審查、合併與發版，仍照本頁。",
  },
  governed: {
    en: "Review and merging of rules follow the governance described below.",
    zh: "規則的審查與合併，照下面的治理規定。",
  },
  sovereign: {
    en: "The lab's work on sovereign security, for governments, regulators and standards bodies, is on its website too.",
    zh: "給政府、監理機關與標準組織的主權資安方向，也在實驗室的網站。",
  },
  research: {
    en: `The research is done by ${LAB_NAME}. Its research directions, and where each one stands, are on the lab's website.`,
    zh: `研究由 ${LAB_NAME} 進行。研究方向與各項現況，在實驗室的網站。`,
  },
  site: { en: `Go to ${LAB_SITE_LABEL}`, zh: `前往 ${LAB_SITE_LABEL}` },
  sovereignLink: { en: "Sovereign security", zh: "主權資安" },
  researchLink: { en: "Research directions at the lab", zh: "實驗室的研究方向" },
} as const;
