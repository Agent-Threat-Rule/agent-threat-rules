import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { COMMITMENTS, INDEPENDENCE, type B } from "@/lib/lab";

function Stem() {
  return <span className="block mx-auto w-px h-7 bg-ink" aria-hidden="true" />;
}

/**
 * Who can work with the lab and what passes between them (above), and what
 * is stopped before it reaches the lab (below the heavy line).
 */
function Diagram({ zh }: { zh: boolean }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Phrased>
    <div>
      <div className="text-[13px] text-stone">{pick(INDEPENDENCE.partiesLabel)}</div>
      <ul className="mt-4 grid grid-cols-2 sm:grid-cols-4 border border-ink bg-white">
        {INDEPENDENCE.parties.map((party, i) => (
          <li key={party.en} className={`flex items-center justify-center min-h-[76px] px-3 py-3 text-center text-[14px] leading-snug text-ink border-fog ${i % 2 === 1 ? "border-l" : ""} ${i >= 2 ? "border-t sm:border-t-0" : ""} ${i === 2 ? "sm:border-l" : ""}`}>
            {pick(party)}
          </li>
        ))}
      </ul>
      <Stem />
      <div className="mx-auto w-fit border border-ink bg-white px-3.5 py-2 text-[13px] text-ink">{pick(INDEPENDENCE.gate)}</div>
      <Stem />
      <div className="border border-ink bg-white px-6 py-8 text-center">
        <div className="font-title text-[34px] leading-none text-ink" data-nophrase="">ATR Lab</div>
        <div className="mt-3.5 text-[14px] leading-[1.6] text-graphite">{pick(INDEPENDENCE.owns)}</div>
      </div>
      {/* The barrier: a heavy line, clear of the lab. Each arrow below pushes up and stops short of it. */}
      <div className="mt-7 flex items-center gap-3" aria-hidden="true">
        <span className="flex-1 h-[3px] bg-ink" />
        <span className="text-[13px] text-ink">{pick(INDEPENDENCE.keptOut)}</span>
        <span className="flex-1 h-[3px] bg-ink" />
      </div>
      <ul className="mt-2 grid grid-cols-3 gap-x-3" aria-label={pick(INDEPENDENCE.keptOut)}>
        {INDEPENDENCE.blocked.map((item) => (
          <li key={item.en} className="flex flex-col items-center text-center">
            <Sign name="diple" size={12} className="-rotate-90 text-ink" />
            <span className="block w-px h-6 -mt-1 bg-ink" aria-hidden="true" />
            <span className="mt-2.5 text-[14px] leading-snug text-graphite">{pick(item)}</span>
          </li>
        ))}
      </ul>
    </div>
    </Phrased>
  );
}

function Ledger({ zh }: { zh: boolean }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Phrased>
    <div>
      <div className="text-[13px] text-stone">{pick(INDEPENDENCE.ledgerTitle)}</div>
      <ol className="mt-4 border-t border-ink">
        {COMMITMENTS.map((c) => (
          <li key={c.promise.en} className="py-4 border-b border-fog">
            <div>
              <p className="text-[16px] leading-[1.6] text-ink">{pick(c.promise)}</p>
              <p className="mt-1 text-[13.5px] leading-[1.6] text-stone">
                {c.href ? (
                  <a href={c.href} className="underline underline-offset-4 decoration-ink/30 hover:decoration-ink hover:text-ink" target="_blank" rel="noopener noreferrer">{pick(c.keeper)}</a>
                ) : (
                  pick(c.keeper)
                )}
              </p>
            </div>
          </li>
        ))}
      </ol>
    </div>
    </Phrased>
  );
}

/**
 * Independence, shown twice: as a diagram of who may work with the lab and
 * what is stopped at the door, and as a ledger that pairs every commitment
 * with the document or mechanism that holds the lab to it.
 */
export function IndependenceFigure({ locale }: { locale: string }) {
  const zh = locale === "zh";
  return (
    <div className="grid lg:grid-cols-2 gap-12 lg:gap-16 items-start">
      <Diagram zh={zh} />
      <Ledger zh={zh} />
    </div>
  );
}
