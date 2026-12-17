import Phrased from "@/components/Phrased";
import { EVAL_SPEC, GOVERNANCE_DOC, STATUS, STATUS_ROWS, type B } from "@/lib/lab";

const ROW = "grid md:grid-cols-[190px_minmax(0,1.3fr)_minmax(0,1fr)] gap-x-8 gap-y-1";

/**
 * The one place the page states its limits: what exists today and what is
 * still missing, row by row. Counts and the version are read at build time.
 */
export function StatusRegister({ locale, ruleCount, version }: { locale: string; ruleCount: number; version: string }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  const fill = (text: string) => text.replace("{n}", String(ruleCount)).replace("{v}", version);
  return (
    <Phrased>
    <div>
      <div className={`hidden md:grid ${ROW} py-2.5 border-t border-ink border-b border-fog text-[13px] text-stone`}>
        <span>{pick(STATUS.colItem)}</span>
        <span>{pick(STATUS.colToday)}</span>
        <span>{pick(STATUS.colMissing)}</span>
      </div>
      <dl className="border-t border-ink md:border-t-0">
        {STATUS_ROWS.map((row) => (
          <div key={row.item.en} className={`${ROW} py-4 border-b border-fog`}>
            <dt className="text-[16px] text-ink">{pick(row.item)}</dt>
            <dd className="text-[15px] leading-[1.65] text-graphite">{fill(pick(row.today))}</dd>
            <dd className="text-[15px] leading-[1.65] text-stone">
              <span className="md:hidden text-mist mr-2">{pick(STATUS.colMissing)}</span>
              {pick(row.missing)}
            </dd>
          </div>
        ))}
      </dl>
      <p className="mt-5 text-[14px] leading-[1.75] text-graphite max-w-[640px]">
        {pick(STATUS.evalNote)}{" "}
        <a href={EVAL_SPEC} className="underline underline-offset-4 decoration-ink/30 hover:decoration-ink hover:text-ink whitespace-nowrap" target="_blank" rel="noopener noreferrer">{pick(STATUS.evalSpec)}</a>
      </p>
      <p className="mt-4 text-[13px] text-stone">
        <a href={GOVERNANCE_DOC} className="underline underline-offset-4 decoration-ink/30 hover:decoration-ink hover:text-ink" target="_blank" rel="noopener noreferrer">{pick(STATUS.source)}</a>
      </p>
    </div>
    </Phrased>
  );
}
