/* The four stages of taking part in the ATR community. The community page and
 * the join page use these names, and so do the intake form and the Slack
 * workspace, so nobody has to work out again which kind of person they are. */

type B = { en: string; zh: string };

export interface Stage {
  key: "visitor" | "member" | "contributor" | "maintainer";
  name: B;
  /** How you get in. */
  entry: B;
  /** What you do there. */
  work: B;
  /** Who decides. */
  decides: B;
  /** Where the stage is explained or applied for; a path below the locale prefix, or an anchor. */
  href: string;
}

export const STAGES: ReadonlyArray<Stage> = [
  {
    key: "visitor",
    name: { en: "Visitor", zh: "訪客" },
    entry: { en: "Nothing to apply for.", zh: "不用申請。" },
    work: { en: "Read the rules and this page.", zh: "讀規則和這一頁。" },
    decides: { en: "Nobody.", zh: "沒有人需要決定。" },
    href: "/rules",
  },
  {
    key: "member",
    name: { en: "Slack member", zh: "Slack 成員" },
    entry: { en: "Fill in the intake form. Its last page gives you the invite.", zh: "填入群問卷，最後一頁就是邀請連結。" },
    work: { en: "Do a first thing, such as reporting something flagged by mistake or submitting an attack sample.", zh: "先做一件事，例如回報一個誤判，或交一個攻擊樣本。" },
    decides: { en: "Nobody. The form is not screened.", zh: "不審核，填完就能進。" },
    href: "#start",
  },
  {
    key: "contributor",
    name: { en: "Contributor or expert", zh: "貢獻者或專家" },
    entry: { en: "Apply to be listed, on GitHub or by email.", zh: "申請列名，用 GitHub 或 email。" },
    work: { en: "Contributors write and review rules. Experts set priorities and review the crosswalks.", zh: "貢獻者寫規則、審規則。專家排優先順序、審框架對應。" },
    decides: { en: "The lead maintainer reads every application.", zh: "首席維護者看每一份申請。" },
    href: "/community/join",
  },
  {
    key: "maintainer",
    name: { en: "Maintainer", zh: "維護者" },
    entry: { en: "Apply once your merged work meets the criteria.", zh: "合併過的貢獻達到條件後提出申請。" },
    work: { en: "Review pull requests first; after three months, merge them too.", zh: "先審 pull request，三個月後才能合併。" },
    decides: { en: "Every current maintainer has to approve.", zh: "現任維護者全體同意。" },
    href: "/community/join#maintainer",
  },
];
