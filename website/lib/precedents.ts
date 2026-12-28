/* The precedents timeline shown on the community page: how long earlier
 * technologies took to get a shared safety mechanism. Dates are on the public
 * record; the sources are in the comment above PRECEDENTS. */

export type B = { en: string; zh: string };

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
