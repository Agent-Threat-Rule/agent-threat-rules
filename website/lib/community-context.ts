/* Why the community exists, and who is invited. Almost every sentence here is
 * taken from the Firmament declaration as finalised, in both languages; where
 * a sentence is ours it states only what the governance page already states. */

export const CONTEXT = {
  kicker: { zh: "社群", en: "Community" },
  title: { zh: "一個開放的全球工作社群", en: "An open global working community" },
  // Declaration, opening.
  premise: {
    zh: "人類每一次創造出改變文明的技術，都曾面對同一個問題：能力跑得比安全快。",
    en: "Every technology that changed civilization confronted humanity with the same problem: capability moved faster than safety.",
  },
  // Declaration, "This is not a proposal on paper" and "Our invitation".
  seed: {
    zh: "這一次，共同的標準還沒有。Agent Threat Rules 是一顆已經在運作的種子，接下來要做的，是讓它屬於全人類。各國、各機構、研究者，以及他們的 agent，在這裡一起討論、發表、建造。",
    en: "This time there is no shared standard yet. Agent Threat Rules is a seed that is already running. What comes next is making it belong to all of humanity. Nations, institutions, researchers, and their agents discuss, publish, and build here together.",
  },
  status: {
    zh: "ATR 今天還不是標準組織。治理現況和還缺什麼，寫在治理頁。",
    en: "ATR is not a standards body today. Where its governance stands, and what it still lacks, is on the governance page.",
  },
  lab: { zh: "研究在 ATR Lab 做", en: "The research is done in ATR Lab" },
} as const;

export const INVITATION = {
  label: { zh: "我們的邀請", en: "Our invitation" },
  title: { zh: "來一起訂這一次的標準", en: "Come and set the standard this time" },
  body: {
    zh: "ATR Eval 和 ATR Pricing Model 的方法還是草稿，正式實驗還沒跑。現在指出測量方法哪裡錯，比結果出來之後再改有用。每一則意見我們都會書面回覆，意見和回覆跟著下一版一起公開。",
    en: "The methods for ATR Eval and the ATR Pricing Model are still drafts, and the formal experiment has not been run. Pointing out now where the measurement is wrong is worth more than correcting it after the results are out. We will answer every comment in writing and publish the comments, with our answers, alongside the next version.",
  },
  // Declaration, "Our invitation", verbatim.
  to: [
    {
      who: { zh: "致各國政府與主權 AI 計畫", en: "To governments and national AI programs" },
      ask: { zh: "建立你們國家需要的 AI 安全層，並把你們學到的，分享給世界。", en: "Build the AI safety layer your nation needs, and share what you learn with the world." },
    },
    {
      who: { zh: "致各國資安應變中心與標準機構", en: "To national incident response teams and standards bodies" },
      ask: { zh: "以你們自己的名義發布本國的版本，加入全人類共同的語言。", en: "Publish your nation's version under your own name, and join a language that belongs to all of humanity." },
    },
    {
      who: { zh: "致研究機構與企業", en: "To research institutions and companies" },
      ask: { zh: "貢獻你們的語言、算力、在地知識，以及你們的 agent。", en: "Contribute your languages, your compute, your local knowledge, and your agents." },
    },
    {
      who: { zh: "致所有正在建造 AI 的人", en: "To everyone building AI" },
      ask: { zh: "你們建造的每一個系統，都應該從第一天起就被守護。", en: "Every system you build deserves to be protected from its first day." },
    },
  ],
  waysTitle: { zh: "現在可以做的", en: "What you can do now" },
  ways: [
    {
      what: { zh: "登記成為方法草稿的審查者", en: "Register to review the method drafts" },
      note: { zh: "審查包整理好就寄給你。", en: "We send the review pack when it is ready." },
      path: "/lab#review",
    },
    {
      what: { zh: "申請加入 ATR Lab", en: "Apply to join ATR Lab" },
      note: { zh: "和研究團隊一起做研究。加入條件還在訂。", en: "Do the research with the team. The research lead is still setting the conditions." },
      path: "/lab#join-lab",
    },
    {
      what: { zh: "技術指導委員會的外部席次", en: "The external seats on the Technical Steering Committee" },
      note: { zh: "兩個外部席次還空著，照章程提名。", en: "Two external seats are still unfilled, and are filled by nomination under the charter." },
      path: "/charter",
    },
  ],
} as const;

export const BUILDERS = {
  label: { zh: "來用和來做的人", en: "For people who use and build" },
} as const;

