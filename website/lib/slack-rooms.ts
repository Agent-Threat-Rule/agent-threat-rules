/**
 * What a visitor finds in the Slack workspace, said before they fill in the
 * intake form. The channel names are the ones in the workspace; change both
 * together.
 */
export const SLACK_HINT = {
  zh: "先填四題，送出後就拿到邀請連結。問卷是英文的。",
  en: "Four short questions first. The invite link appears when you submit.",
} as const;

/** Where other pages send a visitor who wants the Slack: the part of the community page that says what is in it. */
export const SLACK_PATH = "/community#slack";

export const SLACK_ROOMS: ReadonlyArray<{ channel: string; what: { zh: string; en: string } }> = [
  { channel: "threat-bulletin", what: { zh: "看最近的攻擊公告，以及 ATR 有沒有對應的規則", en: "Read about recent attacks and whether a rule covers them" } },
  { channel: "threat-intake", what: { zh: "貼你看到的攻擊，問現有的規則抓不抓得到", en: "Post an attack you saw and ask whether a rule catches it" } },
  { channel: "rules", what: { zh: "談新規則、誤判和繞過", en: "Discuss new rules, false positives and bypasses" } },
  { channel: "wg-method", what: { zh: "談 agent 的風險該怎麼量", en: "Discuss how agent risk is measured" } },
  { channel: "wg-mappings", what: { zh: "談規則和各國法規、框架的對應", en: "Discuss how rules relate to regulations and frameworks" } },
  { channel: "wg-atomics", what: { zh: "談 ATR Eval 的題目怎麼出", en: "Discuss the tests in ATR Eval" } },
  { channel: "proposals", what: { zh: "提議開一個工作頻道，想一起做的人打勾", en: "Propose a working channel and tick the ones you would join" } },
];
