import type { CSSProperties } from "react";
import Phrased from "@/components/Phrased";
import { Draw } from "@/components/Draw";
import { PRECEDENTS, TIMELINE, TIMELINE_TEXT, type B, type Precedent } from "@/lib/precedents";

const SPAN = TIMELINE.to - TIMELINE.from;
/** Position of a year along the axis, as a percentage of its width. */
const at = (year: number) => ((year - TIMELINE.from) / SPAN) * 100;

/** Years the quickest of the settled precedents took. */
const FASTEST = Math.min(...PRECEDENTS.flatMap((p) => (p.to === null ? [] : [p.to - p.from])));

const ROW = "grid grid-cols-[minmax(0,1fr)_auto] md:grid-cols-[minmax(250px,320px)_minmax(0,1fr)_170px] gap-x-8 gap-y-3 md:items-stretch items-center";
const order = (i: number) => ({ "--i": i }) as CSSProperties;

/** Faint vertical lines at every labelled year, shared by all rows. */
function Ticks() {
  return (
    <>
      {TIMELINE.ticks.map((year) => (
        <span key={year} className="absolute top-0 bottom-0 w-px bg-fog" style={{ left: `${at(year)}%` }} aria-hidden="true" />
      ))}
    </>
  );
}

function Bar({ from, to, open, i }: { from: number; to: number; open: boolean; i: number }) {
  return (
    <>
      <span className={`absolute top-1/2 -translate-y-1/2 h-2 ${open ? "bg-brand-ink" : "bg-ink"}`} style={{ left: `${at(from)}%`, width: `${at(to) - at(from)}%`, ...order(i * 4) }} data-d="grow" aria-hidden="true" />
      {/* No end yet: the line runs on, dashed, to the edge of the axis. */}
      {open && <span className="absolute top-1/2 right-0 border-t border-dashed border-brand-ink" style={{ left: `${at(to)}%`, ...order(i * 4 + 5) }} data-d="fade" aria-hidden="true" />}
    </>
  );
}

function Row({ p, zh, thisYear, i }: { p: Precedent; zh: boolean; thisYear: number; i: number }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  const open = p.to === null;
  const end = p.to ?? thisYear;
  const colour = open ? "text-brand-ink" : "text-ink";
  return (
    <Phrased>
    <li className={`${ROW} py-5 md:py-0 border-b border-fog`}>
      <div className="md:py-5 md:self-center">
        <div className={`font-title text-[24px] md:text-[28px] leading-tight ${colour}`}>{pick(p.field)}</div>
        <dl className="mt-2 grid grid-cols-[40px_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-[15px] leading-[1.55]">
          <dt className="font-data text-[13px] leading-[1.8] text-ink tabular-nums">{p.from}</dt>
          <dd className="text-stone">{pick(p.start)}</dd>
          <dt className="font-data text-[13px] leading-[1.8] text-ink tabular-nums">{open ? pick(TIMELINE_TEXT.today) : p.to}</dt>
          <dd className="text-stone">{pick(p.end)}</dd>
        </dl>
      </div>
      <div className="relative order-3 col-span-2 h-7 md:order-none md:col-span-1 md:h-full md:min-h-[112px]">
        <Ticks />
        <Bar from={p.from} to={end} open={open} i={i} />
      </div>
      <div className="order-2 md:order-none text-right self-start md:self-stretch md:flex md:flex-col md:justify-center md:border-l md:border-fog md:pl-4">
        <div className={`font-title text-[44px] md:text-[60px] leading-none tabular-nums ${colour}`} data-d="fade" style={order(i * 4 + 3)}>
          {end - p.from}
          <span className={`ml-1.5 font-body text-[15px] ${open ? "text-brand-ink" : "text-stone"}`}>{pick(TIMELINE_TEXT.years)}</span>
        </div>
        {open && <div className="hidden md:block mt-1.5 text-[14.5px] leading-snug text-brand-ink">{pick(TIMELINE_TEXT.open)}</div>}
      </div>
      {/* Phones: the note gets its own line, so the dates keep their column. */}
      {open && <div className="order-4 col-span-2 md:hidden text-[14.5px] leading-snug text-brand-ink text-right">{pick(TIMELINE_TEXT.open)}</div>}
    </li>
    </Phrased>
  );
}

/**
 * How long it took, each time, between a technology first running and the
 * world having a shared safety mechanism for it. All four rows share one time
 * axis, so the bars step to the right and the last one is a stub at the edge.
 * The bars draw once, when the figure scrolls into view; the dates are the
 * point. `caption={false}` leaves the three sentences above the axis to the
 * page (the home page says them in its own section heading).
 */
export function PrecedentTimeline({ locale, thisYear, caption = true }: { locale: string; thisYear: number; caption?: boolean }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  const past = (zh ? TIMELINE_TEXT.past.zh : TIMELINE_TEXT.past.en).map((line) => line.replace("{n}", String(FASTEST)));
  return (
    <Phrased>
    <Draw>
    <figure>
      {caption && <figcaption className="font-title text-[24px] md:text-[32px] leading-[1.4] text-ink">
        {/* The two sentences about the past share a line on a wide screen; the turn stands alone. */}
        <span className="block">
          {past.map((line, i) => (
            <span key={line} className="block md:inline">{i > 0 && !zh ? " " : ""}{line}</span>
          ))}
        </span>
        <span className="block text-brand-ink">{pick(TIMELINE_TEXT.turn)}</span>
      </figcaption>}
      <div className={`${caption ? "mt-7 " : ""}border-t-[1.5px] border-ink`}>
        <div className={`hidden md:grid ${ROW} border-b border-fog text-[14.5px] text-stone`}>
          <span className="py-2.5">{pick(TIMELINE_TEXT.colField)}</span>
          <div className="relative h-full" data-nophrase="">
            {TIMELINE.ticks.map((year, i) => (
              <span key={year} className={`absolute top-3 font-data text-[12.5px] tabular-nums ${i === 0 ? "" : "-translate-x-1/2"}`} style={{ left: `${at(year)}%` }}>
                {year}
              </span>
            ))}
          </div>
          <span className="py-2.5 text-right">{pick(TIMELINE_TEXT.colSpan)}</span>
        </div>
        {/* Phones: the same axis, with fewer labels, above the stacked rows. */}
        <div className="md:hidden relative h-7 border-b border-fog" data-nophrase="" aria-hidden="true">
          {TIMELINE.ticks.filter((_, i) => i % 2 === 0).map((year, i) => (
            <span key={year} className={`absolute top-2 font-data text-[11px] text-stone tabular-nums ${i === 0 ? "" : "-translate-x-1/2"}`} style={{ left: `${at(year)}%` }}>
              {year}
            </span>
          ))}
        </div>
        <ol>
          {PRECEDENTS.map((p, i) => (
            <Row key={p.key} p={p} zh={zh} thisYear={thisYear} i={i} />
          ))}
        </ol>
      </div>
      <p className="mt-4 text-[14.5px] leading-[1.6] text-stone max-w-[640px]">{pick(TIMELINE_TEXT.note)}</p>
    </figure>
    </Draw>
    </Phrased>
  );
}
