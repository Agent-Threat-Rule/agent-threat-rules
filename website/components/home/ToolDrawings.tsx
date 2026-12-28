import type { CSSProperties, ReactNode } from "react";

const order = (i: number) => ({ "--i": i }) as CSSProperties;
const INK = "var(--ink)";
const NAVY = "var(--navy)";
const HAIR = "var(--fog)";

function Frame({ children }: { children: ReactNode }) {
  return (
    <svg viewBox="0 0 320 170" className="block w-full h-auto" aria-hidden="true" focusable="false" fill="none" strokeLinecap="butt">
      {children}
    </svg>
  );
}

/** ATR Rules: lines of what an agent reads, one passage marked with the obelos. */
function RulesDrawing() {
  const lines = [[24, 226], [24, 268], [24, 188], [24, 250], [24, 140]];
  return (
    <Frame>
      {lines.map(([x1, x2], i) => (
        <line key={i} x1={x1} x2={x2} y1={34 + i * 26} y2={34 + i * 26} stroke={INK} strokeOpacity={i === 2 ? 0 : 0.34} strokeWidth="1.5" pathLength="1" data-d="line" style={order(i)} />
      ))}
      <g data-d="pop" style={order(6)}>
        <rect x="56" y="76" width="212" height="20" fill="var(--alert)" fillOpacity="0.18" />
        <line x1="64" x2="258" y1="86" y2="86" stroke="var(--alert-ink)" strokeWidth="1.5" />
      </g>
      {/* the obelos in the margin, and the rule it points to */}
      <line x1="24" x2="46" y1="86" y2="86" stroke={NAVY} strokeWidth="2.5" pathLength="1" data-d="line" style={order(8)} />
      <g data-d="fade" style={order(10)}>
        <rect x="204" y="124" width="92" height="24" stroke={NAVY} strokeWidth="1.5" />
        <line x1="216" x2="284" y1="136" y2="136" stroke={NAVY} strokeWidth="1.5" />
        <path d="M250 96 V124" stroke={NAVY} strokeWidth="1.5" />
      </g>
    </Frame>
  );
}

/** ATR Router: many tests on the left, the few that concern this agent on the right. */
function RouterDrawing() {
  const kept = new Set([2, 7, 9]);
  const cells = Array.from({ length: 12 }, (_, i) => ({ i, x: 26 + (i % 3) * 26, y: 28 + Math.floor(i / 3) * 30 }));
  const out = [50, 85, 120];
  return (
    <Frame>
      {cells.map((c) => (
        <rect key={c.i} x={c.x} y={c.y} width="14" height="14" stroke={INK} strokeOpacity={kept.has(c.i) ? 1 : 0.4} strokeWidth="1.5" fill={kept.has(c.i) ? INK : "none"} data-d="pop" style={order(c.i * 0.5)} />
      ))}
      <line x1="150" x2="150" y1="18" y2="152" stroke={HAIR} strokeWidth="1.5" pathLength="1" data-d="line" style={order(7)} />
      {[...kept].map((k, n) => {
        const c = cells[k];
        return <path key={k} d={`M${c.x + 14} ${c.y + 7} C 130 ${c.y + 7}, 170 ${out[n] + 9}, 236 ${out[n] + 9}`} stroke={NAVY} strokeWidth="1.5" pathLength="1" data-d="line" style={order(9 + n)} />;
      })}
      {out.map((y, n) => (
        <rect key={y} x="238" y={y} width="56" height="18" fill={NAVY} data-d="pop" style={order(13 + n)} />
      ))}
    </Frame>
  );
}

/** ATR Eval: one test run many times, the outcomes kept as a record. */
function EvalDrawing() {
  const hit = new Set([3, 11, 12, 20, 27, 31]);
  const runs = Array.from({ length: 36 }, (_, i) => ({ i, x: 26 + (i % 9) * 17, y: 30 + Math.floor(i / 9) * 22 }));
  return (
    <Frame>
      {runs.map((r) => (
        <rect key={r.i} x={r.x} y={r.y} width="9" height="9" fill={hit.has(r.i) ? NAVY : "none"} stroke={hit.has(r.i) ? NAVY : INK} strokeOpacity={hit.has(r.i) ? 1 : 0.4} strokeWidth="1.3" data-d="pop" style={order(r.i * 0.22)} />
      ))}
      <path d="M26 130 H170" stroke={INK} strokeWidth="1.5" pathLength="1" data-d="line" style={order(9)} />
      <path d="M180 76 H214" stroke={INK} strokeWidth="1.5" pathLength="1" data-d="line" style={order(11)} />
      <g data-d="fade" style={order(13)}>
        <rect x="216" y="28" width="78" height="104" stroke={INK} strokeWidth="1.5" />
        <line x1="228" x2="282" y1="48" y2="48" stroke={INK} strokeOpacity="0.4" strokeWidth="1.5" />
        <line x1="228" x2="270" y1="64" y2="64" stroke={INK} strokeOpacity="0.4" strokeWidth="1.5" />
        <line x1="228" x2="276" y1="80" y2="80" stroke={INK} strokeOpacity="0.4" strokeWidth="1.5" />
      </g>
      <path d="M228 112 C 236 98, 244 122, 252 108 S 268 100, 282 114" stroke={NAVY} strokeWidth="1.8" pathLength="1" data-d="line" style={order(16)} />
    </Frame>
  );
}

const DRAWINGS = { rules: RulesDrawing, router: RouterDrawing, eval: EvalDrawing } as const;

/** The drawing that stands for one of the three tools on the home page.
 *  Decoration: the sentence it illustrates is printed beside it. */
export function ToolDrawing({ tool }: { tool: keyof typeof DRAWINGS }) {
  const Drawing = DRAWINGS[tool];
  return <Drawing />;
}
