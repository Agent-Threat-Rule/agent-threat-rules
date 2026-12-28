import type { CSSProperties } from "react";
import { Draw } from "@/components/Draw";
import Phrased from "@/components/Phrased";

const DAY_MS = 24 * 60 * 60 * 1000;
const day = (iso: string) => Date.parse(`${iso}T00:00:00Z`) / DAY_MS;
const order = (i: number) => ({ "--i": i }) as CSSProperties;

export interface BirthMark {
  /** ISO date (UTC) of this step. */
  date: string;
  label: string;
}

/**
 * The days between a report and the release that carried its rule, drawn to
 * scale: one axis, one mark per step at its true date. The count on the left
 * is computed from the first and last mark.
 */
export function BirthTimeline({ marks, unit, caption }: { marks: ReadonlyArray<BirthMark>; unit: string; caption: string }) {
  const start = day(marks[0].date);
  // At least one day, so a single-day record still has a scale to sit on.
  const span = Math.max(1, day(marks[marks.length - 1].date) - start);
  const at = (iso: string) => ((day(iso) - start) / span) * 100;
  const anchor = (i: number) => (i === 0 ? "items-start text-left" : i === marks.length - 1 ? "items-end text-right -translate-x-full" : "items-center text-center -translate-x-1/2");

  return (
    <Phrased>
    <Draw className="lab-panel grid lg:grid-cols-[minmax(0,300px)_1fr] gap-x-16 gap-y-10 items-end">
      <div>
        <div className="font-title text-navy leading-[0.9] tracking-[-0.03em] text-[96px] md:text-[136px] tabular-nums" data-d="fade">
          {span}
          <span className="ml-3 text-[28px] md:text-[34px] tracking-normal">{unit}</span>
        </div>
        <p className="mt-4 lab-note max-w-[20em]" data-d="fade" style={order(1)}>{caption}</p>
      </div>
      <div className="relative h-[150px] md:h-[170px]" data-nophrase="">
        {/* the axis, and a tick for every day */}
        <span className="absolute left-0 right-0 top-[86px] h-[1.5px] bg-ink" data-d="grow" style={order(2)} aria-hidden="true" />
        {Array.from({ length: span + 1 }, (_, d) => (
          <span key={d} className="absolute top-[86px] h-[7px] w-px bg-ink/40" style={{ left: `${(d / span) * 100}%` }} aria-hidden="true" />
        ))}
        <ol>
          {marks.map((m, i) => {
            // On a phone the labels would run into each other, so a mark
            // between the two ends carries its label under the axis.
            const inner = i > 0 && i < marks.length - 1;
            return (
              <li key={`${m.date}-${m.label}`} className={`absolute top-0 flex flex-col ${anchor(i)}`} style={{ left: `${at(m.date)}%`, ...order(4 + i * 2) }} data-d="fade">
                <span className={`h-[62px] flex items-end text-[17px] md:text-[21px] leading-tight text-ink whitespace-nowrap ${inner ? "max-md:invisible" : ""}`}>{m.label}</span>
                <span className="mt-[18px] block w-[13px] h-[13px] bg-navy" aria-hidden="true" />
                <span className="mt-4 font-data text-[12.5px] md:text-[14px] text-stone tabular-nums whitespace-nowrap">
                  <span className="md:hidden" aria-hidden="true">{m.date.slice(5)}</span>
                  <span className="max-md:sr-only">{m.date}</span>
                </span>
                {inner && <span className="md:hidden mt-1 text-[17px] leading-tight text-ink whitespace-nowrap">{m.label}</span>}
              </li>
            );
          })}
        </ol>
      </div>
    </Draw>
    </Phrased>
  );
}
