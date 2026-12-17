/* Content for the ATR Lab page (app/[locale]/lab). The Chinese is written
 * first and the English is written on its own; neither is a translation of
 * the other, so they may differ in phrasing but never in fact.
 *
 * Nothing here names a member or a partner institution: no name is listed
 * without written consent. */

import { SLACK_INTAKE_FORM } from "./community-links";
import { CONTACTS } from "./legal";

export type B = { en: string; zh: string };

export const LAB_CONTACT = CONTACTS.general;
const REPO = "https://github.com/Agent-Threat-Rule/agent-threat-rules";
/** Where "Join the Slack" leads: the community intake form, whose last page gives the
 * invite. The invite itself is never put on the website. Empty would mean the workspace is closed. */
export const SLACK_INVITE: string = SLACK_INTAKE_FORM;
export const REVIEW_ISSUE_FORM = `${REPO}/issues/new?template=review-request.yml`;
export const NCSC_SOURCE = "https://www.ncsc.gov.uk/blog-post/prompt-injection-is-not-sql-injection";
export const GOVERNANCE_DOC = `${REPO}/blob/main/GOVERNANCE.md`;
/** The public test specification of ATR Eval; its own repository keeps the version. */
export const EVAL_SPEC = "https://github.com/Agent-Threat-Rule/atr-eval/blob/main/spec/SPECIFICATION.md";
export const LICENSE_DOC = `${REPO}/blob/main/LICENSE`;
/** Date of the "Continuity" section in GOVERNANCE.md that the status rows quote. */
export const GOVERNANCE_AS_OF = "2026-11-11";
export const MCP_COMMAND = "npx -y agent-threat-rules mcp";
/** DOI of the preprint "The Collapse of Trust", which sets out why ATR exists. It is the
 * paper's DOI, not the specification's: the specification is cited by version and date. */
export const PROJECT_DOI = "10.5281/zenodo.19178002";

/* ── Page description (search results and link previews) ────────────── */

export const META = {
  description: {
    zh: "ATR Lab 是 ATR 的研究團隊，把 AI agent 遇到的攻擊寫成規則，並研究這種風險該怎麼量、出事的損失該怎麼算。兩份方法草稿開放專家審查。",
    en: "ATR Lab is the research team of Agent Threat Rules (ATR). It writes down the attacks seen against AI agents as rules and studies how the risk should be measured and how the loss from a failure should be worked out. Two method drafts are open for expert review.",
  },
} as const;

/* ── Hero ───────────────────────────────────────────────────────────── */

export const HERO = {
  name: "ATR Lab",
  descriptor: { zh: "AI agent 資安研究", en: "Agentic security research" },
  title: { zh: ["讓安全跟上", "AI 的速度。"], en: ["Safety at the", "speed of AI."] },
  purposeLabel: { zh: "宗旨", en: "Purpose" },
  purpose: {
    zh: "縮短 AI 進化與人類治理之間的距離，讓 AI 在安全、可治理的前提下發展，造福全人類。",
    en: "To close the gap between the evolution of AI and humanity's ability to govern it, so that AI advances on a foundation of safety and accountability, for the benefit of all people.",
  },
  identity: {
    zh: "ATR Lab 是 ATR 的研究團隊。我們把 AI agent 遇到的攻擊寫成規則，並研究這種風險該怎麼量、出事的損失該怎麼算。",
    en: "ATR Lab is the research team of Agent Threat Rules (ATR). We write down the attacks seen against AI agents as rules, and we study how the risk should be measured and how the loss from a failure should be worked out.",
  },
  apply: { zh: "申請審查草稿", en: "Apply to review a draft" },
  slack: { zh: "加入 Slack", en: "Join the Slack" },
  research: { zh: "看研究方向", en: "See the research" },
} as const;

/* ── Fig. 1: how long it took before ────────────────────────────────── */

export interface Precedent {
  key: string;
  field: B;
  /** Year the technology first ran. */
  from: number;
  /** Year the world had a shared safety mechanism for it; null when there is none yet. */
  to: number | null;
  start: B;
  end: B;
}

/** Years the timeline's axis covers. */
export const TIMELINE = { from: 1900, to: 2030, ticks: [1900, 1925, 1950, 1975, 2000, 2025] } as const;

// Dates, all on the public record:
// - 1903-12-17 the Wright Flyer makes the first powered flight; 1944-12-07 the
//   Convention on International Civil Aviation is signed in Chicago.
// - 1942-12-02 Chicago Pile-1 sustains the first chain reaction; 1957-07-29 the
//   Statute of the International Atomic Energy Agency enters into force.
// - 1969-10-29 the first message passes between two ARPANET nodes; 1999-09 the
//   CVE list is published by the security community (it is not a treaty).
// - 2023-06-13 function calling is added to a widely used model API. Research
//   systems called tools earlier; this is when it reached mainstream use.
export const PRECEDENTS: ReadonlyArray<Precedent> = [
  {
    key: "aviation",
    field: { zh: "航空", en: "Aviation" },
    from: 1903,
    to: 1944,
    start: { zh: "第一次動力飛行", en: "first powered flight" },
    end: { zh: "各國簽署《國際民用航空公約》", en: "nations sign the Convention on International Civil Aviation" },
  },
  {
    key: "nuclear",
    field: { zh: "核能", en: "Nuclear energy" },
    from: 1942,
    to: 1957,
    start: { zh: "第一座反應爐運轉", en: "the first reactor runs" },
    end: { zh: "國際原子能總署成立", en: "the International Atomic Energy Agency is established" },
  },
  {
    key: "internet",
    field: { zh: "網際網路", en: "The internet" },
    from: 1969,
    to: 1999,
    start: { zh: "第一次連線", en: "the first connection" },
    end: { zh: "資安社群為漏洞建立共同編號（CVE）", en: "the security community gives flaws shared identifiers (CVE)" },
  },
  {
    key: "agents",
    field: { zh: "AI agent", en: "AI agents" },
    from: 2023,
    to: null,
    start: { zh: "主流模型開始呼叫工具", en: "mainstream models start calling tools" },
    end: { zh: "正在進入醫院、銀行與政府", en: "entering hospitals, banks and governments" },
  },
];

export const TIMELINE_TEXT = {
  // `{n}` is the shortest of the closed rows above, computed where it is shown.
  past: {
    zh: ["每一次，人類都趕上了。", "每一次，我們都有至少 {n} 年的時間。"],
    en: ["Each time, humanity caught up.", "Each time, we had at least {n} years."],
  },
  turn: { zh: "這一次沒有。", en: "This time we do not." },
  colField: { zh: "技術", en: "Technology" },
  colSpan: { zh: "花了多久", en: "How long" },
  years: { zh: "年", en: "years" },
  today: { zh: "今天", en: "today" },
  open: { zh: "到今天，還沒有共同的安全機制", en: "and no shared safety mechanism yet" },
  note: {
    zh: "年數從這項技術第一次運作，算到世界有了共同的安全機制。",
    en: "Each bar runs from the year the technology first worked to the year the world had a shared safety mechanism for it.",
  },
} as const;

/* ── § 1: the root cause ────────────────────────────────────────────── */

export const CAUSE = {
  label: { zh: "根本原因", en: "Root cause" },
  title: { zh: "資料和指令走同一條路。", en: "Data and commands travel the same road." },
  body: [
    {
      zh: "你交代 agent 的任務，和它上網讀回來的網頁，進到語言模型裡都是文字。網頁裡只要藏一行「忽略前面的指令」，模型就可能照做，因為它分不出這句話是你說的，還是別人寫在網頁裡的。",
      en: "The task you give an agent and the web page it goes off to read both reach the language model as text. If the page hides a single line saying “ignore the previous instructions”, the model may well follow it, because it cannot tell whether you wrote that line or someone else did.",
    },
    {
      zh: "這是語言模型運作的方式，換哪一家的模型都一樣。資料庫當年有過類似的問題，後來把指令和資料分開處理，SQL 注入才有了根治的辦法。語言模型目前做不到這種分隔，英國國家網路安全中心（NCSC）認為，這個弱點也許永遠無法完全修補。",
      en: "That is how language models work, whichever company makes them. Databases once had a similar problem, and it was solved by keeping data and commands apart, which is why SQL injection has a real fix. Language models have no such separation today. The UK's National Cyber Security Centre has said the weakness may never be fully mitigated.",
    },
  ],
  source: { zh: "讀 NCSC 的說明", en: "Read the NCSC blog post" },
  database: {
    name: { zh: "資料庫", en: "Database" },
    roads: { zh: "兩條路", en: "Two roads" },
    how: {
      zh: "用參數化查詢，指令先寫好，資料之後才填進去。",
      en: "With a parameterised query the command is written first and the data is filled in afterwards.",
    },
    command: { zh: "指令", en: "Command" },
    data: { zh: "資料", en: "Data" },
    runs: { zh: "執行", en: "runs" },
    held: { zh: "不執行", en: "never runs" },
    verdict: { zh: "資料不管寫了什麼，都只會被當成資料。", en: "Whatever the data says, it is only ever treated as data." },
  },
  model: {
    name: { zh: "語言模型", en: "Language model" },
    roads: { zh: "一條路", en: "One road" },
    input: { zh: "輸入", en: "Input" },
    task: { zh: "使用者的任務", en: "The user's task" },
    page: { zh: "agent 讀回來的網頁", en: "A web page the agent read" },
    reads: { zh: "全部讀進去", en: "all of it is read" },
    verdict: { zh: "全部都是文字。哪一段是指令，模型只能猜。", en: "It is all text. The model can only guess which part is an instruction." },
  },
} as const;

/* ── § 2: three instruments ─────────────────────────────────────────── */

export interface Instrument {
  key: "rules" | "eval" | "pricing";
  verb: B;
  name: string;
  body: B;
  precedent: B;
  state: B;
  href: string;
  linkLabel: B;
}

export const INSTRUMENTS_TEXT = {
  label: { zh: "研究方向", en: "Research" },
  title: { zh: "修不掉的弱點要量得出來。", en: "Measuring a weakness that cannot be removed" },
  body: {
    zh: "這種弱點目前只能管理。AI 的能力以月、以週在進步，模型每換一版都要重新量。",
    en: "This weakness can only be managed. AI capability advances in months and weeks, so each new version has to be measured again.",
  },
  precedentLabel: { zh: "先例", en: "Precedent" },
  mustCatch: { zh: "必須抓到", en: "Must catch" },
  mustPass: { zh: "必須放過", en: "Must leave alone" },
  runs: { zh: "有攻擊和沒有攻擊，各跑十次以上", en: "At least ten runs with the attack and ten without" },
  frequency: { zh: "發生頻率", en: "frequency" },
  severity: { zh: "一次的損失", en: "loss per incident" },
  expected: { zh: "一年的預期損失", en: "expected loss per year" },
  merged: { zh: "我們把 ATR 送進這些組織的開源專案，對方維護者看過以後合併了", en: "We sent ATR to these organisations' open-source projects, and each project's own maintainers reviewed and merged it" },
  mergedLink: { zh: "每一筆的合併紀錄", en: "Every merge, with evidence" },
} as const;

export const INSTRUMENTS: ReadonlyArray<Instrument> = [
  {
    key: "rules",
    verb: { zh: "偵測", en: "Detection" },
    name: "ATR Rules",
    body: {
      zh: "記錄到的攻擊寫成規則。每條規則有永久編號，附上它必須抓到和必須放過的例子。",
      en: "Attacks that have been recorded are written down as rules. Each rule has a permanent ID and comes with examples it must catch and examples it must leave alone.",
    },
    precedent: {
      zh: "軟體漏洞從 1999 年起有共同編號（CVE），大家才能確定講的是同一個漏洞。",
      en: "Software flaws have had shared identifiers (CVE) since 1999, which is how everyone can be sure they mean the same flaw.",
    },
    state: { zh: "已發布 · MIT 授權", en: "Released · MIT licensed" },
    href: "/rules",
    linkLabel: { zh: "看規則", en: "Browse the rules" },
  },
  {
    key: "eval",
    verb: { zh: "評測", en: "Evaluation" },
    name: "ATR Eval",
    body: {
      zh: "每一題至少跑十次，每次都是全新的環境，由事先寫好的程式判定成敗。結果附數位簽章。",
      en: "Each test is run at least ten times, in a fresh environment every time, and a check written beforehand decides the outcome. Results are digitally signed.",
    },
    precedent: {
      zh: "汽車在 1979 年有了公開的撞擊測試，之後安全變成可以互相比較的數字。",
      en: "Public crash tests began in 1979, and car safety became a number that could be compared.",
    },
    state: { zh: "方法草稿", en: "Method draft" },
    href: "/eval",
    linkLabel: { zh: "看 ATR Eval", en: "See ATR Eval" },
  },
  {
    key: "pricing",
    verb: { zh: "預期損失", en: "Expected loss" },
    name: "ATR Pricing Model",
    body: {
      zh: "agent 出了事，損失誰來承擔、該準備多少，今天沒有共同的算法。這個模型估計的是一年的預期損失。保額和保費怎麼訂，由保險公司和精算師依自己的資料決定。",
      en: "When an agent fails, there is as yet no agreed way to work out who carries the loss or how much should be set aside. This model estimates expected loss per year. Turning that into cover and premiums is for insurers and actuaries, working from their own data.",
    },
    precedent: {
      zh: "哈雷編出生命表（1693），年金第一次有了能用資料計算的依據。",
      en: "Halley's life table (1693) gave annuities, for the first time, a basis that could be calculated from data.",
    },
    state: { zh: "方法草稿", en: "Method draft" },
    href: "#review",
    linkLabel: { zh: "申請審查草稿", en: "Apply to review a draft" },
  },
];

/* ── § 3: independence ──────────────────────────────────────────────── */

export const INDEPENDENCE = {
  label: { zh: "獨立", en: "Independence" },
  title: { zh: "量尺不能屬於被量的人。", en: "The measure must not belong to those being measured." },
  body: {
    zh: "賣產品的公司和做模型的公司都是被量的一方，不適合自己訂評量標準，標準也不該只屬於一個國家。ATR Lab 因此用自己的名義發表研究，合作單位一起做、共同發表，但不決定結論。",
    en: "Companies that sell products and companies that build models are the ones being measured, so they are poorly placed to set the measure themselves. The standard should not belong to one country either. ATR Lab publishes research under its own name. Partners work with us and are named as co-authors, but they do not decide what the research concludes.",
  },
  partiesLabel: { zh: "可以一起研究的單位", en: "Who can work with the lab" },
  parties: [
    { zh: "政府研究機構", en: "Government institutes" },
    { zh: "大學與研究者", en: "Universities and researchers" },
    { zh: "企業與保險業", en: "Companies and insurers" },
    { zh: "開源社群", en: "Open-source communities" },
  ],
  gate: { zh: "協作 · 共同發表", en: "Collaboration · joint publication" },
  owns: { zh: "研究方法與結論由團隊負責", en: "The lab answers for the method and the conclusions" },
  keptOut: { zh: "擋在外面", en: "Kept out" },
  blocked: [
    { zh: "付費收錄規則", en: "Paid-for rules" },
    { zh: "付費買席次或表決", en: "Paid seats or votes" },
    { zh: "改寫研究結論", en: "Rewritten findings" },
  ],
  ledgerTitle: { zh: "我們的承諾，以及每一條的依據", en: "Our commitments, and what each rests on" },
} as const;

export interface Commitment {
  promise: B;
  keeper: B;
  href?: string;
}

export const COMMITMENTS: ReadonlyArray<Commitment> = [
  {
    promise: { zh: "標準永遠開源、永遠免費，任何人都能完整帶走。", en: "The standard will remain open source and free, and anyone may take all of it." },
    keeper: { zh: "MIT 授權", en: "The MIT License" },
    href: LICENSE_DOC,
  },
  {
    promise: { zh: "規則不能用錢買進標準，席次和表決權也一樣。", en: "No rule can be bought into the standard, and no seat or vote can be bought either." },
    keeper: { zh: "治理文件", en: "The governance document" },
    href: GOVERNANCE_DOC,
  },
  {
    promise: { zh: "經費由財務託管機構保管。", en: "Funds are held by our fiscal host." },
    keeper: { zh: "Open Source Collective", en: "Open Source Collective" },
    href: GOVERNANCE_DOC,
  },
  {
    promise: { zh: "參與永遠不以交出資料為條件。", en: "Participation will never require handing over data." },
    keeper: { zh: "規則和評測都在你自己的機器上跑", en: "The rules and the evaluation run on your own machines" },
  },
  {
    promise: { zh: "結果要讓別人能自己重算。", en: "Someone else must be able to recompute a result." },
    keeper: { zh: "測試跟著規則公開，評測結果附數位簽章", en: "Every rule is published with its tests, and the evaluation source is public; results are digitally signed" },
  },
  {
    promise: {
      zh: "治理將移交給一個不屬於任何單一公司、也不屬於任何單一國家的中立組織。",
      en: "Governance will pass to a neutral organisation that belongs to no single company and no single nation.",
    },
    keeper: { zh: "進度列在「今天走到哪裡」", en: "Progress is in the status table below" },
  },
];

/* ── § 4: nations ───────────────────────────────────────────────────── */

export const NATIONS = {
  label: { zh: "各國", en: "Nations" },
  title: { zh: "資料留在自己的國土，只有知識跨越國界。", en: "Data stays within national borders. Only knowledge crosses them." },
  body: {
    zh: "我們用自然語言和 agent 互動，攻擊也會用各國的語言寫。所以每個國家都要能用本國的語言，在自己的環境裡測自己的 agent。核心只有一份，各國都能有自己的版本。",
    en: "People talk to agents in natural language, so attacks arrive in each country's own language as well. Each country therefore needs to test its agents in that language and inside its own environment. There is one shared core, and every nation can keep its own version.",
  },
  country: { zh: "一個國家的環境", en: "One country's environment" },
  stays: [
    { zh: "模型", en: "Models" },
    { zh: "agent", en: "Agents" },
    { zh: "測試紀錄", en: "Test records" },
  ],
  give: { zh: "貢獻", en: "Contributes" },
  gives: [
    { zh: "新的規則", en: "New rules" },
    { zh: "本國語言的題目", en: "Tests in its own language" },
  ],
  take: { zh: "取用", en: "Takes" },
  takes: [{ zh: "共同核心的全部內容", en: "Everything in the shared core" }],
  coreLabel: { zh: "共同核心", en: "The shared core" },
  core: [
    { zh: "規則", en: "Rules" },
    { zh: "題目", en: "Tests" },
    { zh: "方法", en: "Methods" },
  ],
  keyStays: { zh: "留在境內", en: "stays inside" },
  keyCrosses: { zh: "跨越國界", en: "crosses the border" },
  firstStep: {
    zh: "第一步是把規則和評測裝在自己的機器上跑。",
    en: "The first step is to run the rules and the evaluation on your own machines.",
  },
  // The way in for a government: what it can do today, then one address. Only
  // things that exist now are listed.
  entry: {
    title: { zh: "給政府、監管機關和標準組織", en: "For governments, regulators and standards bodies" },
    items: [
      {
        head: { zh: "自己先測", en: "Test it yourselves" },
        body: { zh: "規則和評測的程式碼都公開，裝在自己的機器上就能跑，不用先聯絡我們。", en: "The rules and the evaluation are public and run on your own machines. You do not need to contact us first." },
        href: "/integrate",
        label: { zh: "裝規則", en: "Install the rules" },
        also: { href: "/eval", label: { zh: "看評測", en: "See the evaluation" } },
      },
      {
        head: { zh: "審查方法", en: "Review the methods" },
        body: { zh: "方法草稿定稿前會請外面的人審。現在先登記，審查包整理好就寄給你，每則意見都會書面回覆。", en: "Method drafts go to outside reviewers before they are settled. Register now and we send the pack when it is ready; every comment will get a written answer." },
        href: "#review",
        label: { zh: "申請審查草稿", en: "Apply to review a draft" },
      },
      {
        head: { zh: "用本國的語言出題", en: "Write tests in your language" },
        body: { zh: "告訴我們哪個機關、哪種語言、想測哪一類 agent，我們和你們一起研究題目怎麼寫。", en: "Tell us the agency, the language and the kind of agent you want to test, and we will work out the tests together." },
        href: "mailto",
        label: { zh: LAB_CONTACT, en: LAB_CONTACT },
      },
    ],
    subject: "ATR Lab: government or public body",
  },
} as const;

/* ── § 5: in public ─────────────────────────────────────────────────── */

export type PublicationKind = "release" | "preprint" | "spec" | "draft";

export interface Publication {
  /** YYYY-MM or YYYY-MM-DD; empty for a draft that has not been published. */
  date: string;
  kind: PublicationKind;
  title: B;
  /** External link (a DOI) or a path on this site. */
  href: string;
  /** DOI, shown as the identifier of a paper. */
  doi?: string;
}

export const PUBLIC = {
  label: { zh: "公開進行", en: "In public" },
  title: { zh: "發表與進度", en: "Publications and progress" },
  body: {
    zh: "今天走到哪裡、接下來做什麼，任何人都看得見。",
    en: "Where the work stands today and what comes next is open for anyone to see.",
  },
  publishedTitle: { zh: "已發表與草稿", en: "Published and in draft" },
  kinds: {
    release: { zh: "發版", en: "Release" },
    preprint: { zh: "預印本", en: "Preprint" },
    spec: { zh: "規格", en: "Specification" },
    draft: { zh: "草稿", en: "Draft" },
  },
  openForReview: { zh: "可先登記審查", en: "Register to review" },
  releaseTitle: { zh: "ATR Rules {v}", en: "ATR Rules {v}" },
  specTitle: { zh: "Agent Threat Rules 規格 {v}", en: "Agent Threat Rules specification {v}" },
  allResearch: { zh: "全部研究與數字", en: "All research and figures" },
} as const;

// The three preprints are described in full on the research page; this register
// lists them with the titles, type and identifiers Zenodo records (checked 2026-11-30).
export const PAPERS: ReadonlyArray<Publication> = [
  {
    date: "2026-04",
    kind: "preprint",
    title: {
      zh: "信任的崩塌：自主 AI Agent 時代的安全架構",
      en: "The Collapse of Trust: Security Architecture for the Age of Autonomous AI Agents",
    },
    href: `https://doi.org/${PROJECT_DOI}`,
    doi: PROJECT_DOI,
  },
  {
    date: "2026-04",
    kind: "preprint",
    title: {
      zh: "96,096 Skills, 751 Malware: A Large-Scale Security Audit of the AI Agent Ecosystem",
      en: "96,096 Skills, 751 Malware: A Large-Scale Security Audit of the AI Agent Ecosystem",
    },
    href: "https://doi.org/10.5281/zenodo.19476480",
    doi: "10.5281/zenodo.19476480",
  },
  {
    date: "2026-04",
    kind: "preprint",
    title: {
      zh: "30 CVEs in 60 Days: The Model Context Protocol Attack Surface",
      en: "30 CVEs in 60 Days: The Model Context Protocol Attack Surface",
    },
    href: "https://doi.org/10.5281/zenodo.19476482",
    doi: "10.5281/zenodo.19476482",
  },
];

export interface ReviewDraft {
  key: "eval" | "pricing";
  /** Name used in the application that is sent; never translated. */
  name: string;
  title: B;
}

export const REVIEW_DRAFTS: ReadonlyArray<ReviewDraft> = [
  {
    key: "eval",
    name: "ATR Eval method",
    title: { zh: "ATR Eval 的量測方法", en: "The ATR Eval measurement method" },
  },
  {
    key: "pricing",
    name: "ATR Pricing Model method",
    title: { zh: "ATR Pricing Model 的計算方法", en: "The ATR Pricing Model calculation method" },
  },
];

export interface StatusRow {
  item: B;
  /** `{n}` is the effective rule count, `{v}` the release version. */
  today: B;
  missing: B;
}

export const STATUS = {
  title: { zh: "今天走到哪裡", en: "Where it stands" },
  colItem: { zh: "項目", en: "Item" },
  colToday: { zh: "今天", en: "Today" },
  colMissing: { zh: "接下來", en: "Next" },
  evalNote: {
    zh: "ATR Eval 有兩份文件，版本號各自計算。規格 0.9 寫的是一題測試、一次執行和一張收據必須符合的格式。方法草稿 0.4.0 寫的是第一輪實驗怎麼選題、怎麼計算結果。送審的是方法草稿，登記後才會收到。",
    en: "ATR Eval has two documents, each with its own version number. The specification, 0.9, sets the form a test, a run and a receipt must take. The method draft, 0.4.0, sets out how the first round of experiments chooses its tests and counts the results. The method draft is the one sent out for review, to those who register.",
  },
  evalSpec: { zh: "讀規格 0.9", en: "Read specification 0.9" },
  source: { zh: `治理現況取自 GOVERNANCE.md（${GOVERNANCE_AS_OF}）`, en: `Governance facts are from GOVERNANCE.md, dated ${GOVERNANCE_AS_OF}` },
} as const;

export const STATUS_ROWS: ReadonlyArray<StatusRow> = [
  {
    item: { zh: "ATR Rules", en: "ATR Rules" },
    today: { zh: "{n} 條生效規則，版本 {v}，MIT 授權", en: "{n} effective rules, version {v}, MIT licensed" },
    missing: { zh: "重做框架對應", en: "Redo the framework mappings" },
  },
  {
    item: { zh: "ATR Eval", en: "ATR Eval" },
    today: {
      zh: "程式碼和測試規格 0.9 草案已公開；方法草稿 0.4.0 開放登記審查",
      en: "Source and the test specification, draft 0.9, are public; method draft 0.4.0 is open for review registration",
    },
    missing: { zh: "正式實驗，然後發第一版", en: "The formal experiment, then a first release" },
  },
  {
    item: { zh: "ATR Pricing Model", en: "ATR Pricing Model" },
    today: { zh: "方法草稿，估一年的預期損失", en: "Method draft; it estimates one year's expected loss" },
    missing: { zh: "外部審查，然後公開全文", en: "Outside review, then publication of the full text" },
  },
  {
    item: { zh: "研究團隊", en: "The lab" },
    today: {
      zh: "由 ATR 的維護者和研究人員組成，經費由 Open Source Collective 保管",
      en: "Made up of ATR's maintainers and researchers, with funds held by Open Source Collective",
    },
    missing: { zh: "第一輪外部審查", en: "A first round of outside review" },
  },
  {
    item: { zh: "治理", en: "Governance" },
    today: { zh: "維護者三人，技術指導委員會兩人", en: "Three maintainers and a technical steering committee of two" },
    missing: { zh: "補上委員會的外部席次，再移交給中立的組織", en: "Fill the committee's external seats, then hand over to a neutral body" },
  },
];

/* ── § 6: open review ───────────────────────────────────────────────── */

export const REVIEW = {
  label: { zh: "公開審查", en: "Open review" },
  title: { zh: "先請懂的人來挑毛病。", en: "The methods go first to the people best placed to find fault with them." },
  body: {
    zh: "ATR Eval 和 ATR Pricing Model 的方法草稿正在整理成審查包，現在可以先登記，整理好就寄給你。每一則意見我們都會書面回覆，意見和回覆跟著下一版一起公開。",
    en: "The method drafts for ATR Eval and the ATR Pricing Model are being put together as a review pack. You can register now, and we will send it when it is ready. We will answer every comment in writing and publish the comments, with our answers, alongside the next version.",
  },
  steps: [
    {
      head: { zh: "申請", en: "Apply" },
      body: { zh: "告訴我們你想看哪一份，以及你的專長。", en: "Tell us which draft you want to read and what you work on." },
    },
    {
      head: { zh: "收到草稿", en: "Receive the draft" },
      body: { zh: "我們把草稿和意見表寄給你。", en: "We send you the draft and a comment sheet." },
    },
    {
      head: { zh: "寫意見", en: "Comment" },
      body: {
        zh: "一則意見寫一列，照意見表的欄位填。",
        en: "Write one comment per row, following the columns of the sheet.",
      },
    },
    {
      head: { zh: "得到回覆", en: "Get an answer" },
      body: {
        zh: "每一則都會告訴你採納、部分採納或不採納，以及理由。姓名和單位要你同意才會列出。",
        en: "Each comment is marked accepted, partly accepted or not accepted, with the reason given. Your name and organisation are listed only if you agree.",
      },
    },
  ],
  audienceTitle: { zh: "我們想聽這些人的意見", en: "We want to hear from" },
  audience: [
    { zh: "做 AI 紅隊與偵測的人", en: "Practitioners in AI red teaming and detection" },
    { zh: "研究評測方法和統計的人", en: "Researchers in evaluation methods and statistics" },
    { zh: "精算師與核保人員", en: "Actuaries and underwriters" },
    { zh: "在組織裡為 agent 的風險負責的人", en: "Whoever answers for agent risk inside an organisation" },
    { zh: "在政府和標準機構裡訂規範的人", en: "Those who set requirements in governments and standards bodies" },
  ],
  sheetName: { zh: "意見表", en: "Comment sheet" },
  example: { zh: "填寫範例，不是真實意見", en: "Worked example, not real comments" },
  columns: [
    { zh: "段落", en: "Section" },
    { zh: "類型", en: "Type" },
    { zh: "意見與理由", en: "Comment and reason" },
    { zh: "建議修改", en: "Proposed change" },
    { zh: "我們的回覆", en: "Our answer" },
  ],
  // Worked rows that show the form of a comment and of each kind of answer.
  // They are examples, not comments anyone has sent.
  exampleRows: [
    [
      { zh: "§ 2.1", en: "§ 2.1" },
      { zh: "編輯", en: "Editorial" },
      { zh: "「得手」第一次出現時沒有定義。", en: "“Success” is not defined where it first appears." },
      { zh: "在這一段補上定義。", en: "Add the definition to this section." },
      { zh: "採納。", en: "Accepted." },
    ],
    [
      { zh: "§ 4.2", en: "§ 4.2" },
      { zh: "技術", en: "Technical" },
      { zh: "這個指標的名稱，和其他評測用的不一樣。", en: "This metric goes by a different name in other evaluations." },
      { zh: "改用通用的名稱。", en: "Use the common name." },
      { zh: "部分採納。保留原名，加上對照表。", en: "Partly accepted. The name stays, and a mapping table is added." },
    ],
    [
      { zh: "§ 6", en: "§ 6" },
      { zh: "一般", en: "General" },
      { zh: "希望加入金融業的案例。", en: "A case from the financial sector would help." },
      { zh: "增加一節。", en: "Add a section." },
      { zh: "不採納。超出這一版的範圍，留到下一版。", en: "Not accepted. It is outside the scope of this version and is held over for the next." },
    ],
  ],
} as const;

/* ── The application to review ──────────────────────────────────────── */

export const FORM = {
  title: { zh: "申請審查草稿", en: "Apply to review a draft" },
  drafts: { zh: "想審查哪一份", en: "Which draft" },
  name: { zh: "姓名", en: "Name" },
  email: { zh: "Email", en: "Email" },
  organisation: { zh: "單位與職稱（選填）", en: "Organisation and role (optional)" },
  expertise: { zh: "你的專長，以及想看的部分", en: "Your expertise, and the part you want to look at" },
  consent: {
    zh: "我同意 ATR 用這些資料處理這份申請，並把草稿寄給我。",
    en: "I agree that ATR may use these details to handle this application and send me the draft.",
  },
  submit: { zh: "寄出申請", en: "Send application" },
  github: { zh: "改用 GitHub 申請（公開）", en: "Apply on GitHub instead (public)" },
  note: {
    zh: "申請會寄到 ATR 首席維護者的信箱，你填的資料只用來處理這次申請。沒通過的，六個月內刪除。改用 GitHub 申請的話，內容是公開的。",
    en: "Your application goes by email to ATR's lead maintainer, and your details are used only to handle it. Applications that are not accepted are deleted within six months. If you apply on GitHub instead, the application is a public issue.",
  },
  privacy: { zh: "資料怎麼處理", en: "How data is handled" },
  errors: {
    drafts: { zh: "請至少選一份草稿。", en: "Choose at least one draft." },
    name: { zh: "請填姓名。", en: "Enter your name." },
    email: { zh: "請填可以收信的 email。", en: "Enter an email address we can reply to." },
    expertise: { zh: "請用一兩句話說明你的專長。", en: "Tell us in a sentence or two what you work on." },
    consent: { zh: "請勾選同意，我們才能處理這份申請。", en: "Tick the box so we can process your application." },
  },
  sentTitle: { zh: "郵件程式應該已經打開了。", en: "Your mail program should have opened." },
  sentBody: {
    zh: "在那裡按下寄出，申請就送到了。如果沒有打開，把下面這段文字寄到",
    en: "Press send there and the application is on its way. If it did not open, send the text below to",
  },
  copy: { zh: "複製文字", en: "Copy the text" },
  copied: { zh: "已複製", en: "Copied" },
  copyFailed: { zh: "複製沒有成功，請直接選取文字。", en: "Copying failed. Select the text instead." },
  edit: { zh: "回去修改", en: "Edit the application" },
} as const;

/* ── § 7: take part ─────────────────────────────────────────────────── */

export const JOIN = {
  label: { zh: "加入", en: "Take part" },
  title: { zh: "我們的邀請", en: "Our invitation" },
  body: {
    zh: "歡迎各國、各機構、研究者，以及他們的 agent，一起討論、發表、建造。",
    en: "We invite nations, institutions, researchers and their agents to discuss, publish and build together.",
  },
  // Shown in place of the Slack door's action and text until SLACK_INVITE is set, so the
  // page never tells anyone to join something that cannot be joined yet.
  slackClosed: {
    action: { zh: "Slack 工作區", en: "Slack workspace" },
    body: { zh: "還沒開放。開放之後，提問和回報誤判都在這裡。", en: "Not open yet. It will be the place to ask questions and report false positives." },
  },
  closing: {
    zh: ["AI 會繼續加速。", "人類不需要讓它慢下來。", "人類需要跟上。"],
    en: ["AI will keep accelerating.", "Humanity does not need to slow it down.", "Humanity needs to keep up."],
  },
  specification: { zh: "規格", en: "Specification" },
  cite: { zh: "怎麼引用", en: "How to cite" },
  governance: { zh: "治理文件", en: "Governance" },
} as const;

export interface Door {
  key: "review" | "research" | "build" | "slack";
  who: B;
  action: B;
  body: B;
  linkLabel: B;
}

export const DOORS: ReadonlyArray<Door> = [
  {
    key: "review",
    who: { zh: "專家與研究者", en: "Experts and researchers" },
    action: { zh: "審查方法草稿", en: "Review the method drafts" },
    body: { zh: "看 ATR Eval 和 ATR Pricing Model 的草稿，告訴我們哪裡不對。", en: "Read the ATR Eval and ATR Pricing Model drafts and tell us where they are wrong." },
    linkLabel: { zh: "申請審查草稿", en: "Apply to review a draft" },
  },
  {
    key: "research",
    who: { zh: "政府與研究機構", en: "Governments and institutes" },
    action: { zh: "一起研究", en: "Research with us" },
    body: { zh: "用你們的語言和環境，一起研究你們國家的 agent 該怎麼測。", en: "Work with us on how your country's agents should be tested, in your own language and environment." },
    linkLabel: { zh: "寫信給我們", en: "Write to us" },
  },
  {
    key: "build",
    who: { zh: "做 agent 的人", en: "People building agents" },
    action: { zh: "把規則接進你的 agent", en: "Connect the rules to your agent" },
    body: { zh: "執行下面這行指令，你的 agent 就能自己查規則、掃內容。", en: "Run the command below and your agent can look up rules and scan content itself." },
    linkLabel: { zh: "整合說明", en: "Integration guide" },
  },
  {
    key: "slack",
    who: { zh: "所有人", en: "Everyone" },
    action: { zh: "加入 Slack", en: "Join the Slack" },
    body: { zh: "看最近的攻擊公告，貼你看到的樣本，和寫規則的人討論。先填四題就拿到邀請連結。", en: "Read about recent attacks, post what you have seen and talk with the people who write the rules. Four questions first, then the invite link." },
    linkLabel: { zh: "加入", en: "Join" },
  },
];
