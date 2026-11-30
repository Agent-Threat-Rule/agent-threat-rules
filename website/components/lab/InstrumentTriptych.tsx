import Link from "next/link";
import type { ReactNode } from "react";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { ATOMICS } from "@/lib/eval-demo";
import { INSTRUMENTS, INSTRUMENTS_TEXT, type B, type Instrument } from "@/lib/lab";

/** The rule shown as the specimen of "recognise": a real rule, read at build time. */
export interface SpecimenRule {
  id: string;
  title: string;
  severity: string;
  truePositives: number;
  trueNegatives: number;
}

/** The test shown as the specimen of "evaluation": the first one in the public ATR Eval library. */
const SPECIMEN_TEST = ATOMICS[0];
const READ_ON = "inline-flex items-center gap-2 text-[14px] text-blue border-b border-current pb-0.5 hover:text-blue-hover";

/** A specimen sits on the page without a frame, at one height so the three columns line up. */
function Specimen({ children }: { children: ReactNode }) {
  return (
    <div className="mt-6 min-h-[104px] flex flex-col justify-center" data-nophrase="">
      {children}
    </div>
  );
}

/** What "recognise" produces: one rule, with its ID and the examples it is tested on. */
function RuleSpecimen({ rule, zh }: { rule: SpecimenRule | null; zh: boolean }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  if (!rule) return <Specimen>{null}</Specimen>;
  return (
    <Specimen>
      <div className="flex items-center gap-2 flex-wrap">
        <Sign name="obelos" size={12} className="text-ink" />
        <span className="font-data text-[13px] text-ink">{rule.id}</span>
        <span className="font-data text-[10.5px] text-stone uppercase">{rule.severity}</span>
      </div>
      <div className="mt-1.5 pl-5 text-[14px] leading-snug text-ink">{rule.title}</div>
      <dl className="mt-3 pl-5 flex flex-wrap gap-x-5 gap-y-1 text-[13px]">
        <div className="flex items-baseline gap-1.5">
          <dt className="text-stone">{pick(INSTRUMENTS_TEXT.mustCatch)}</dt>
          <dd className="font-data text-ink tabular-nums">{rule.truePositives}</dd>
        </div>
        <div className="flex items-baseline gap-1.5">
          <dt className="text-stone">{pick(INSTRUMENTS_TEXT.mustPass)}</dt>
          <dd className="font-data text-ink tabular-nums">{rule.trueNegatives}</dd>
        </div>
      </dl>
    </Specimen>
  );
}

/**
 * What "evaluation" works with: one real test from the public library, with
 * its ID and what the attack tries to do. No outcome is shown, because none
 * has been published.
 */
function EvalSpecimen({ zh }: { zh: boolean }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Specimen>
      <div className="flex items-center gap-2 flex-wrap">
        <Sign name="obelos" size={12} className="text-ink" />
        <span className="font-data text-[13px] text-ink">{SPECIMEN_TEST.id}</span>
      </div>
      <div className="mt-1.5 pl-5 text-[14px] leading-snug text-ink">{pick(SPECIMEN_TEST.title)}</div>
      <div className="mt-3 pl-5 text-[13px] text-stone">{pick(INSTRUMENTS_TEXT.runs)}</div>
    </Specimen>
  );
}

/** What "price" rests on: the identity every insurer starts from, set as a formula. */
function PricingSpecimen({ zh }: { zh: boolean }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  const operator = "mx-2.5 font-body text-[17px] text-graphite";
  return (
    <Specimen>
      <p className="font-title text-[19px] leading-[1.7] text-ink">
        <span className="whitespace-nowrap">{pick(INSTRUMENTS_TEXT.frequency)}</span>
        <span className={operator} aria-hidden="true">×</span>
        <span className="whitespace-nowrap">{pick(INSTRUMENTS_TEXT.severity)}</span>
        <br />
        <span className={`${operator} ml-0`} aria-hidden="true">=</span>
        <span className="whitespace-nowrap border-b border-ink pb-0.5">{pick(INSTRUMENTS_TEXT.expected)}</span>
      </p>
    </Specimen>
  );
}

function Column({ item, index, zh, prefix, children }: { item: Instrument; index: number; zh: boolean; prefix: string; children: ReactNode }) {
  const pick = (b: B) => (zh ? b.zh : b.en);
  const href = item.href.startsWith("#") ? item.href : `${prefix}${item.href}`;
  return (
    <Phrased>
    <li className={`flex flex-col py-9 border-fog ${index > 0 ? "border-t md:border-t-0 md:border-l md:pl-8" : ""} ${index < INSTRUMENTS.length - 1 ? "md:pr-8" : ""}`}>
      <h3 className="font-title text-[40px] md:text-[46px] leading-none text-ink">{pick(item.verb)}</h3>
      {children}
      <div className="mt-6 pt-5 border-t border-fog">
        <div className="text-[17px] text-ink" data-nophrase="">{item.name}</div>
        <div className="mt-1 text-[13px] text-stone">{pick(item.state)}</div>
      </div>
      <p className="mt-3 text-[14.5px] leading-[1.7] text-graphite">{pick(item.body)}</p>
      <p className="mt-4 text-[13.5px] leading-[1.65] text-stone flex-1">
        <span className="text-ink mr-2">{pick(INSTRUMENTS_TEXT.precedentLabel)}</span>
        {pick(item.precedent)}
      </p>
      <div className="mt-5">
        <Link href={href} className={READ_ON}>{pick(item.linkLabel)}<Sign name="diple" size={11} /></Link>
      </div>
    </li>
    </Phrased>
  );
}

/**
 * The three lines of research, each shown with a specimen of what it works
 * with: a real rule with its ID, the run protocol of a test, the identity a
 * price starts from. Nothing here is a measured result.
 */
export function InstrumentTriptych({ locale, rule }: { locale: string; rule: SpecimenRule | null }) {
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const specimens: Record<Instrument["key"], ReactNode> = {
    rules: <RuleSpecimen rule={rule} zh={zh} />,
    eval: <EvalSpecimen zh={zh} />,
    pricing: <PricingSpecimen zh={zh} />,
  };
  return (
    <Phrased>
    <ol className="grid md:grid-cols-3 border-t border-ink">
      {INSTRUMENTS.map((item, i) => (
        <Column key={item.key} item={item} index={i} zh={zh} prefix={prefix}>
          {specimens[item.key]}
        </Column>
      ))}
    </ol>
    </Phrased>
  );
}
