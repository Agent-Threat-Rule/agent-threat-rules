/**
 * Blog post registry. Each post is a static page under app/[locale]/blog/<slug>/.
 * Metadata lives here so the index page and sitemaps stay in sync.
 * Posts are timestamped public bets: state the claim, date it, link the evidence.
 */

export type Bilingual = { en: string; zh: string };

export interface BlogPost {
  slug: string;
  date: string; // ISO yyyy-mm-dd
  title: Bilingual;
  summary: Bilingual;
  atrRules: string[];
}

export const posts: BlogPost[] = [
  {
    slug: "unit42-skill-supply-chain",
    date: "2026-07-13",
    title: {
      en: "Palo Alto's Unit 42 scanned 49,943 agent skills. It's the same story our 101,280-item scan told.",
      zh: "Palo Alto Unit 42 掃了 49,943 個 agent skill。跟我們掃 101,280 個項目講的是同一件事。",
    },
    summary: {
      en: "Unit 42's Behavioral Integrity Verification research found 80% of agent skills deviate from their declared behavior, 18.9% adversarially. It is an independent second dataset, and it reaches the conclusion our 101,280-item wild scan did: the agent-skill supply chain is being attacked. BIV compares declared and actual behavior at install time, and ATR detects the attack at runtime. We mapped their 29-capability taxonomy to ATR and added ATR-2026-02261 for their credential-exfiltration example, a chain written in code that our shell-syntax rules did not match. ATR covers the observed-behavior half of BIV's comparison and does no manifest diff.",
      zh: "Unit 42 的 Behavioral Integrity Verification 研究發現，80% 的 agent skill 行為與宣告不符，18.9% 帶對抗性。這是另一份獨立的資料集，結論跟我們掃 101,280 個項目得到的一樣，agent skill 供應鏈正在被攻擊。BIV 在安裝時比對宣告與實際行為，ATR 在 runtime 偵測攻擊。我們把他們的 29 項能力分類對到 ATR，並為他們的憑證外洩範例加了 ATR-2026-02261，那是一條寫在程式碼裡的鏈，我們原本比對 shell 語法的規則對不上。ATR 涵蓋 BIV 比對裡「實際行為」那一半，不做 manifest 比對。",
    },
    atrRules: ["ATR-2026-02261", "ATR-2026-00201", "ATR-2026-00224"],
  },
  {
    slug: "neutral-benchmarks",
    date: "2026-07-10",
    title: {
      en: "Two outside agent-security benchmarks measure two different things",
      zh: "兩個外部的 agent 安全 benchmark，量的是兩件不同的事",
    },
    summary: {
      en: "OpenGuardrails scores detectors on agent runtime events. OASB tests scanners on static skill and package source. ATR rules are regex over text, so the first measures what ATR is designed to do and the second is mostly the work of a source scanner. Figures that have a measurement file are on the research page.",
      zh: "OpenGuardrails 用 agent 的 runtime 事件替偵測器打分，OASB 測的是靜態的 skill 與套件原始碼。ATR 的規則是比對文字的 regex，所以前者量的正是 ATR 設計來做的事，後者大半是原始碼掃描器的工作。想看有量測檔的數字，到 research 頁。",
    },
    atrRules: [],
  },
  {
    slug: "nsa-mcp-security",
    date: "2026-06-29",
    title: {
      en: "The NSA wrote 9 MCP security recommendations. Two of them are ATR's job.",
      zh: "NSA 寫了 9 條 MCP 安全建議。其中兩條，正是 ATR 在做的事。",
    },
    summary: {
      en: "In May 2026 the NSA published MCP security design considerations, with 8 named risks, 9 recommendations and no executable rules. Two of the recommendations, tracking and patching MCP CVEs and filtering agent output pipelines, are work ATR's rules already do. We map all nine. The other seven need other tools; ATR itself does not scan and emits no logs.",
      zh: "2026 年 5 月，NSA 發布 MCP 安全設計考量，列出 8 項風險、9 條建議，沒有附可執行的規則。其中兩條，追蹤修補 MCP CVE 和過濾 agent 輸出管線，ATR 的規則已經在做。九條我們都做了對應。另外七條要靠別的工具，ATR 本身不掃描，也不產生 log。",
    },
    atrRules: [
      "ATR-2026-00451",
      "ATR-2026-00534",
      "ATR-2026-00002",
      "ATR-2026-00010",
    ],
  },
  {
    slug: "this-weeks-mcp-cves",
    date: "2026-06-21",
    title: {
      en: "Does your ruleset see this week's attacks?",
      zh: "你的規則庫看得到本週的攻擊嗎？",
    },
    summary: {
      en: "This week's batch of Critical MCP/agent CVEs shares one shape, a poisoned input flowing through a tool parameter into execution. We checked ATR against the batch of 15 to 21 June 2026. It had dedicated rules for the gemini-mcp-tool CVSS 9.8 and all four PraisonAI CVEs, and the other three families got theirs on 2026-07-05. The gap with dates on record is CVE-2026-44338, disclosed 2026-05-18 with its rule added 6 days later.",
      zh: "2026 年 6 月 15 日到 21 日這一批 Critical 級 MCP/agent CVE，形態都一樣，被下毒的輸入經工具參數流進執行。我們拿 ATR 對了一遍。gemini-mcp-tool 的 CVSS 9.8 和 PraisonAI 全部四個 CVE 當時就有專屬規則，其餘三個家族在 2026-07-05 補上。CVE-2026-44338 在 2026-05-18 揭露，規則 6 天後加入。",
    },
    atrRules: [
      "ATR-2026-01931",
      "ATR-2026-00540",
      "ATR-2026-00544",
      "ATR-2026-00545",
      "ATR-2026-00528",
    ],
  },
  {
    slug: "static-guardrails-lose",
    date: "2026-06-21",
    title: {
      en: "The math says static guardrails lose",
      zh: "一篇論文用數學證明，靜態防護守不住",
    },
    summary: {
      en: "A June 2026 paper by NIST scientist Apostol Vassilev proves no finite set of guardrails is universally robust against adversarial prompts, so defense has to keep updating. NVIDIA shipping an install-time skill scanner points the same way. ATR is an open rules layer that keeps updating.",
      zh: "NIST 科學家 Apostol Vassilev 2026 年 6 月發表的論文證明，沒有任何有限的 guardrail 集合能普遍抵禦對抗式 prompt，所以防禦得一直更新。NVIDIA 推出安裝前的 skill 掃描器，講的是同一件事。ATR 就是一層開放、持續更新的規則。",
    },
    atrRules: ["ATR-2026-01931", "ATR-2026-00576"],
  },
  {
    slug: "five-eyes-supply-chain",
    date: "2026-06-14",
    title: {
      en: "The Five Eyes told you to inspect your agent's dependencies. We scanned 101,280 of them.",
      zh: "Five Eyes 要你檢查 agent 的依賴。我們掃了 101,280 個。",
    },
    summary: {
      en: "The April 2026 Five Eyes guidance names third-party agent components (MCP servers, tools, skills) as a critical supply-chain risk, and gives no tool to check them. ATR scanned 101,280 across five registries and flagged 1,434 (engine v2.0.0, 2026-04-13), 552 of them from two bulk-publishing accounts.",
      zh: "2026 年 4 月的 Five Eyes 指引把第三方 agent 元件（MCP server、工具、skill）列為關鍵供應鏈風險，卻沒給檢查的工具。ATR 掃了五個 registry 的 101,280 個，1,434 個被標記（engine v2.0.0，2026-04-13），其中 552 個來自兩個大量發布的帳號。",
    },
    atrRules: ["ATR-2026-00531", "ATR-2026-00161"],
  },
  {
    slug: "hades-credential-theft",
    date: "2026-06-12",
    title: {
      en: "Hades is stealing Anthropic API keys through poisoned packages. ATR detects the theft pattern.",
      zh: "Hades 正透過投毒套件竊取 Anthropic API key。ATR 偵測這個竊取模式。",
    },
    summary: {
      en: "The June 2026 Shai-Hulud wave hunts AI-agent credentials: ANTHROPIC_API_KEY, Claude configs, .mcp.json. Rule ATR-2026-00576 covers the credential-theft stage.",
      zh: "2026 年 6 月的 Shai-Hulud 新一波鎖定 AI agent 憑證：ANTHROPIC_API_KEY、Claude 設定檔、.mcp.json。規則 ATR-2026-00576 涵蓋憑證竊取階段。",
    },
    atrRules: ["ATR-2026-00576", "ATR-2026-00575"],
  },
];

export function getPost(slug: string): BlogPost | undefined {
  return posts.find((p) => p.slug === slug);
}
