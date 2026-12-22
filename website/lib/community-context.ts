/* Why the community exists, and who is invited. Almost every sentence here is
 * taken from the Firmament declaration as finalised, in both languages; where
 * a sentence is ours it states only what the governance page already states. */

import { LAB_NAME } from "./rho-lab";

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
    zh: "誰決定什麼、怎麼參與，寫在治理頁。",
    en: "Who decides what, and how to take part, is on the governance page.",
  },
  lab: { zh: `研究由 ${LAB_NAME} 進行`, en: `The research is done by ${LAB_NAME}` },
} as const;

export const INVITATION = {
  label: { zh: "我們的邀請", en: "Our invitation" },
  title: { zh: "來一起訂這一次的標準", en: "Come and set the standard this time" },
  body: {
    zh: `標準要由用它的人一起訂。技術指導委員會還有兩個外部席次空著，照章程提名。方法的研究和審閱由 ${LAB_NAME} 進行，實驗室有自己的網站。`,
    en: `A standard is set by the people who use it. The Technical Steering Committee still has two external seats unfilled, to be filled by nomination under the charter. Research on the methods, and the review of them, is done by ${LAB_NAME}, which has its own website.`,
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
  ways: [
    { what: { zh: "看章程與席次", en: "Read the charter and the seats" }, path: "/charter" },
    { what: { zh: `看 ${LAB_NAME}`, en: `See ${LAB_NAME}` }, path: "/lab" },
  ],
} as const;

export const BUILDERS = {
  label: { zh: "來用和來做的人", en: "For people who use and build" },
} as const;

