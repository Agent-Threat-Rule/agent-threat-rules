import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { NationsEntry } from "@/components/lab/NationsEntry";
import { NATIONS, type B } from "@/lib/lab";

const STAYS = "block w-2 h-2 bg-ink shrink-0";
const CROSSES = "block w-2 h-2 border border-ink shrink-0";

/** One thing on a list, marked as staying inside (filled) or crossing the border (hollow). */
function Item({ text, crosses }: { text: string; crosses: boolean }) {
  return (
    <li className="flex items-center gap-2.5 text-[14px] leading-snug text-graphite" data-nophrase="">
      <span className={crosses ? CROSSES : STAYS} aria-hidden="true" />
      {text}
    </li>
  );
}

/** What crosses the border, in one direction: a label, the things, and an arrow. */
function Crossing({ label, items, towardsCore }: { label: string; items: ReadonlyArray<string>; towardsCore: boolean }) {
  return (
    <div>
      <div className="text-[13px] text-ink">{label}</div>
      <ul className="mt-2 space-y-1.5">
        {items.map((text) => (
          <Item key={text} text={text} crosses />
        ))}
      </ul>
      {/* Wide screens: the arrow runs sideways between the country and the core. */}
      <div className="hidden md:flex items-center mt-3 text-ink" aria-hidden="true">
        {!towardsCore && <Sign name="diple" size={11} className="rotate-180 -mr-1" />}
        <span className="flex-1 h-px bg-ink" />
        {towardsCore && <Sign name="diple" size={11} className="-ml-1" />}
      </div>
    </div>
  );
}

/**
 * One country and the shared core. A filled square stays inside the dashed
 * border; a hollow square crosses it. Only rules, tests and methods are
 * hollow. No other country is drawn: no national version exists yet.
 */
export function BorderFigure({ locale }: { locale: string }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Phrased>
    <div>
      <div className="grid md:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)_minmax(0,1fr)] gap-y-6 items-stretch max-w-[860px]">
        <div className="border border-dashed border-ink bg-white px-5 py-5">
          <div className="font-title text-[20px] leading-snug text-ink">{pick(NATIONS.country)}</div>
          <ul className="mt-4 space-y-2">
            {NATIONS.stays.map((item) => (
              <Item key={item.en} text={pick(item)} crosses={false} />
            ))}
          </ul>
        </div>

        <div className="flex flex-col justify-center gap-6 md:px-5">
          <Crossing label={pick(NATIONS.give)} items={NATIONS.gives.map(pick)} towardsCore />
          <Crossing label={pick(NATIONS.take)} items={NATIONS.takes.map(pick)} towardsCore={false} />
        </div>

        <div className="border border-ink bg-white px-5 py-5 flex flex-col justify-center">
          <div className="font-title text-[24px] leading-snug text-ink">{pick(NATIONS.coreLabel)}</div>
          <ul className="mt-4 space-y-2">
            {NATIONS.core.map((item) => (
              <Item key={item.en} text={pick(item)} crosses />
            ))}
          </ul>
        </div>

      </div>

      <div className="mt-6 flex flex-wrap items-center gap-x-8 gap-y-2 text-[13px] text-stone" data-nophrase="">
        <span className="flex items-center gap-2"><span className={STAYS} aria-hidden="true" />{pick(NATIONS.keyStays)}</span>
        <span className="flex items-center gap-2"><span className={CROSSES} aria-hidden="true" />{pick(NATIONS.keyCrosses)}</span>
      </div>
      <p className="mt-5 text-[15px] leading-[1.7] text-ink max-w-[640px]">{pick(NATIONS.firstStep)}</p>
      <NationsEntry locale={locale} />
    </div>
    </Phrased>
  );
}
