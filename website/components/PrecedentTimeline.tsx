import Phrased from "@/components/Phrased";
import { PRECEDENTS, TIMELINE, TIMELINE_TEXT, type B, type Precedent } from "@/lib/precedents";

const SPAN = TIMELINE.to - TIMELINE.from;
/** Position of a year along the axis, as a percentage of its width. */
const at = (year: number) => ((year - TIMELINE.from) / SPAN) * 100;

/** Years the quickest of the settled precedents took. */
const FASTEST = Math.min(...PRECEDENTS.flatMap((p) => (p.to === null ? [] : [p.to - p.from])));

const ROW = "grid grid-cols-[minmax(0,1fr)_auto] md:grid-cols-[250px_minmax(0,1fr)_150px] gap-x-8 gap-y-3 md:items-stretch items-center";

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

function Bar({ from, to, open }: { from: number; to: number; open: boolean }) {
  return (
    <>
      <span className={`absolute top-1/2 -translate-y-1/2 h-2 ${open ? "bg-brand-ink" : "bg-ink"}`} style={{ left: `${at(from)}%`, width: `${at(to) - at(from)}%` }} aria-hidden="true" />
      {/* No end yet: the line runs on, dashed, to the edge of the axis. */}
      {open && <span className="absolute top-1/2 right-0 border-t border-dashed border-brand-ink" style={{ left: `${at(to)}%` }} aria-hidden="true" />}
    </>
  );
}

function Row({ p, zh, thisYear }: { p: Precedent; zh: boolean; thisYear: number }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  const open = p.to === null;
  const end = p.to ?? thisYear;
  const colour = open ? "text-brand-ink" : "text-ink";
  return (
    <Phrased>
    <li className={`${ROW} py-5 md:py-0 border-b border-fog`}>
      <div className="md:py-5 md:self-center">
        <div className={`font-title text-[21px] leading-tight ${colour}`}>{pick(p.field)}</div>
        <dl className="mt-2 grid grid-cols-[40px_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-[13px] leading-[1.55]">
          <dt className="font-data text-[13px] text-ink tabular-nums">{p.from}</dt>
          <dd className="text-stone">{pick(p.start)}</dd>
          <dt className="font-data text-[13px] text-ink tabular-nums">{open ? pick(TIMELINE_TEXT.today) : p.to}</dt>
          <dd className="text-stone">{pick(p.end)}</dd>
        </dl>
      </div>
      <div className="relative order-3 col-span-2 h-7 md:order-none md:col-span-1 md:h-full md:min-h-[92px]">
        <Ticks />
        <Bar from={p.from} to={end} open={open} />
      </div>
      <div className="order-2 md:order-none text-right self-start md:self-stretch md:flex md:flex-col md:justify-center md:border-l md:border-fog md:pl-4">
        <div className={`font-title text-[40px] md:text-[46px] leading-none tabular-nums ${colour}`}>
          {end - p.from}
          <span className={`ml-1.5 font-body text-[13px] ${open ? "text-brand-ink" : "text-stone"}`}>{pick(TIMELINE_TEXT.years)}</span>
        </div>
        {open && <div className="hidden md:block mt-1.5 text-[13px] leading-snug text-brand-ink">{pick(TIMELINE_TEXT.open)}</div>}
      </div>
      {/* Phones: the note gets its own line, so the dates keep their column. */}
      {open && <div className="order-4 col-span-2 md:hidden text-[13px] leading-snug text-brand-ink text-right">{pick(TIMELINE_TEXT.open)}</div>}
    </li>
    </Phrased>
  );
}

/**
 * How long it took, each time, between a technology first running and the
 * world having a shared safety mechanism for it. All four rows share one time
 * axis, so the bars step to the right and the last one is a stub at the edge.
 * Static on purpose: the dates are the point.
 */
export function PrecedentTimeline({ locale, thisYear }: { locale: string; thisYear: number }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  const past = (zh ? TIMELINE_TEXT.past.zh : TIMELINE_TEXT.past.en).map((line) => line.replace("{n}", String(FASTEST)));
  return (
    <Phrased>
    <figure>
      <figcaption className="font-title text-[22px] md:text-[26px] leading-[1.45] text-ink">
        {/* The two sentences about the past share a line on a wide screen; the turn stands alone. */}
        <span className="block">
          {past.map((line, i) => (
            <span key={line} className="block md:inline">{i > 0 && !zh ? " " : ""}{line}</span>
          ))}
        </span>
        <span className="block text-brand-ink">{pick(TIMELINE_TEXT.turn)}</span>
      </figcaption>
      <div className="mt-7 border-t border-ink">
        <div className={`hidden md:grid ${ROW} border-b border-fog text-[13px] text-stone`}>
          <span className="py-2.5">{pick(TIMELINE_TEXT.colField)}</span>
          <div className="relative h-full" data-nophrase="">
            {TIMELINE.ticks.map((year, i) => (
              <span key={year} className={`absolute top-3 font-data text-[11px] tabular-nums ${i === 0 ? "" : "-translate-x-1/2"}`} style={{ left: `${at(year)}%` }}>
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
          {PRECEDENTS.map((p) => (
            <Row key={p.key} p={p} zh={zh} thisYear={thisYear} />
          ))}
        </ol>
      </div>
      <p className="mt-4 text-[13px] leading-[1.6] text-stone max-w-[640px]">{pick(TIMELINE_TEXT.note)}</p>
    </figure>
    </Phrased>
  );
}
