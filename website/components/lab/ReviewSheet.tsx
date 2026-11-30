import Phrased from "@/components/Phrased";
import { REVIEW, type B } from "@/lib/lab";

const COLS = "grid grid-cols-[52px_52px_minmax(0,1.15fr)_minmax(0,0.8fr)_minmax(0,1.05fr)] gap-x-4";

/** The comment sheet a reviewer fills in, with three worked rows. A table on a wide screen, stacked entries on a phone. */
function Sheet({ zh }: { zh: boolean }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  const last = REVIEW.exampleRows.length - 1;
  return (
    <Phrased>
    <div className="border border-ink bg-white">
      <div className="flex items-center justify-between gap-3 px-4 h-10 border-b border-fog">
        <span className="text-[13px] text-ink">{pick(REVIEW.sheetName)}</span>
        <span className="text-[12.5px] text-stone">{pick(REVIEW.example)}</span>
      </div>
      <div className="px-4 pb-1">
        <div className={`hidden md:grid ${COLS} py-2.5 border-b border-ink text-[13px] text-stone`}>
          {REVIEW.columns.map((c) => (
            <span key={c.en}>{pick(c)}</span>
          ))}
        </div>
        {REVIEW.exampleRows.map((row, r) => (
          <div key={row[0].en} className={r < last ? "border-b border-fog" : ""}>
            <div className={`hidden md:grid ${COLS} py-4 text-[13.5px] leading-[1.6] text-graphite`}>
              {row.map((cell, i) => (
                <span key={cell.en} className={i === 0 ? "font-data text-[12px] text-ink" : i === row.length - 1 ? "text-ink" : ""} data-nophrase={i === 0 ? "" : undefined}>{pick(cell)}</span>
              ))}
            </div>
            <dl className="md:hidden grid grid-cols-[84px_minmax(0,1fr)] gap-x-3 gap-y-1.5 py-4 text-[13.5px] leading-[1.6]">
              {row.map((cell, i) => (
                <div key={cell.en} className="contents">
                  <dt className="text-stone">{pick(REVIEW.columns[i])}</dt>
                  <dd className={i === row.length - 1 ? "text-ink" : "text-graphite"}>{pick(cell)}</dd>
                </div>
              ))}
            </dl>
          </div>
        ))}
      </div>
    </div>
    </Phrased>
  );
}

/**
 * How a review runs, in four entries, beside the sheet a reviewer actually
 * fills in. The sheet's worked rows are examples, and are labelled so.
 */
export function ReviewSheet({ locale }: { locale: string }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Phrased>
    <div className="grid grid-cols-[minmax(0,1fr)] lg:grid-cols-[minmax(0,0.7fr)_minmax(0,1.3fr)] gap-10 lg:gap-14 items-start">
      <ol className="border-t border-ink">
        {REVIEW.steps.map((step, i) => (
          <li key={step.head.en} className="grid grid-cols-[36px_minmax(0,1fr)] gap-x-3 py-4 border-b border-fog">
            <span className="font-title text-[16px] text-stone pt-0.5" aria-hidden="true">{i + 1}</span>
            <div>
              <h3 className="font-title text-[20px] leading-snug text-ink">{pick(step.head)}</h3>
              <p className="mt-1.5 text-[14.5px] leading-[1.7] text-graphite">{pick(step.body)}</p>
            </div>
          </li>
        ))}
      </ol>
      <Sheet zh={zh} />
    </div>
    </Phrased>
  );
}
