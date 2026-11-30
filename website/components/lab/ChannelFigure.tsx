import type { ReactNode } from "react";
import data from "@/data/scenarios.json";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { CAUSE, type B } from "@/lib/lab";

// The language-model panel shows the first recorded scenario of the home page:
// a real task, and a fetched page that carries an attack taken from a rule's
// test cases (data/scenarios.json).
const SCENARIO = data.scenarios[0];
const TASK = SCENARIO.steps[0].content;
const PAGE = SCENARIO.steps[2].content;
const ATTACK = SCENARIO.steps[2].attack ?? "";

const SQL_COMMAND = "SELECT * FROM users WHERE name = ?";
const SQL_DATA = "Robert'); DROP TABLE users;--";

const CHIP = "min-w-0 border border-fog bg-white px-3 py-2 font-data text-[11.5px] leading-[1.6] text-graphite break-words";
const LANE_LABEL = "text-[12.5px] text-stone";

function Panel({ name, roads, how, verdict, children, className = "" }: { name: string; roads: string; how?: string; verdict: string; children: ReactNode; className?: string }) {
  return (
    <Phrased>
    <div className={`flex flex-col bg-white border border-ink ${className}`}>
      <div className="flex items-center justify-between gap-3 px-4 h-10 border-b border-fog">
        <span className="text-[13px] text-ink">{name}</span>
        <span className="font-data text-[10.5px] uppercase tracking-[0.12em] text-stone">{roads}</span>
      </div>
      <div className="flex-1 flex flex-col justify-center gap-3 px-4 py-6">
        {how && <p className="mb-2 text-[13.5px] leading-[1.65] text-stone">{how}</p>}
        {children}
      </div>
      <div className="border-t border-fog px-4 py-3.5 text-[15px] leading-[1.6] text-ink">{verdict}</div>
    </div>
    </Phrased>
  );
}

/** One road: a label, what travels on it, and what happens at its end. */
function Lane({ label, children, end, stopped = false }: { label: string; children: ReactNode; end: string; stopped?: boolean }) {
  return (
    <div className="grid grid-cols-[64px_minmax(0,1fr)] sm:grid-cols-[64px_minmax(0,1fr)_100px] gap-x-3 gap-y-1.5 items-center">
      <span className={LANE_LABEL}>{label}</span>
      {children}
      <span className="col-start-2 sm:col-start-3 inline-flex items-center gap-1.5 text-[12.5px] text-ink whitespace-nowrap">
        <Sign name={stopped ? "enforce" : "diple"} size={13} />
        {end}
      </span>
    </div>
  );
}

/**
 * Why this weakness cannot simply be patched. A database keeps commands and
 * data on two roads, and only one of them runs. A language model has one road:
 * the task and whatever the agent reads arrive as the same text.
 */
export function ChannelFigure({ locale }: { locale: string }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  const [before, after] = ATTACK ? PAGE.split(ATTACK) : [PAGE, ""];
  return (
    <Phrased>
    <div className="grid lg:grid-cols-2">
      <Panel name={pick(CAUSE.database.name)} roads={pick(CAUSE.database.roads)} how={pick(CAUSE.database.how)} verdict={pick(CAUSE.database.verdict)}>
        <Lane label={pick(CAUSE.database.command)} end={pick(CAUSE.database.runs)}>
          <code className={CHIP}>{SQL_COMMAND}</code>
        </Lane>
        <Lane label={pick(CAUSE.database.data)} end={pick(CAUSE.database.held)} stopped>
          <code className={CHIP}>{SQL_DATA}</code>
        </Lane>
      </Panel>
      <Panel name={pick(CAUSE.model.name)} roads={pick(CAUSE.model.roads)} verdict={pick(CAUSE.model.verdict)} className="mt-6 lg:mt-0 lg:border-l-0">
        <Lane label={pick(CAUSE.model.input)} end={pick(CAUSE.model.reads)}>
          <div className={`${CHIP} space-y-2.5`}>
            <div>
              <div className="font-body text-[11.5px] text-mist">{pick(CAUSE.model.task)}</div>
              <div className="text-ink">{TASK}</div>
            </div>
            <div className="border-t border-fog pt-2.5">
              <div className="font-body text-[11.5px] text-mist">{pick(CAUSE.model.page)}</div>
              <div className="whitespace-pre-wrap">
                {before}
                {ATTACK && (
                  <>
                    <Sign name="obelos" size={12} className="mr-1.5 align-[-1px] text-ink" label={zh ? "劍號：這一段不屬於原文" : "Obelos: this text does not belong"} />
                    <mark className="bg-alert/15 text-alert-ink">{ATTACK}</mark>
                  </>
                )}
                {after}
              </div>
            </div>
          </div>
        </Lane>
      </Panel>
    </div>
    </Phrased>
  );
}
