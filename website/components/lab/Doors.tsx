import Link from "next/link";
import type { ReactNode } from "react";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { DOORS, JOIN, LAB_CONTACT, MCP_COMMAND, type B, type Door } from "@/lib/lab";

const READ_ON = "inline-flex items-center gap-2 text-[14px] text-blue border-b border-current pb-0.5 hover:text-blue-hover";

function mailto(subject: string): string {
  return `mailto:${LAB_CONTACT}?subject=${encodeURIComponent(subject)}`;
}

/** The action at the foot of a door: a link, or a state when the link does not exist yet. */
function DoorAction({ door, zh, prefix, slackInvite }: { door: Door; zh: boolean; prefix: string; slackInvite: string }) {
  const label = zh ? door.linkLabel.zh : door.linkLabel.en;
  const arrow = <Sign name="diple" size={11} />;
  if (door.key === "review") return <a href="#review" className={READ_ON}>{label}{arrow}</a>;
  if (door.key === "research") return <a href={mailto("ATR Lab: research together")} className={READ_ON}>{label}{arrow}</a>;
  if (door.key === "build") return <Link href={`${prefix}/integrate`} className={READ_ON}>{label}{arrow}</Link>;
  if (slackInvite) return <a href={slackInvite} className={READ_ON} target="_blank" rel="noopener noreferrer">{label}{arrow}</a>;
  // The workspace is not open: the door's own text says so, and there is nothing to link to.
  return null;
}

/** Four ways in, one per kind of visitor. */
export function Doors({ locale, slackInvite }: { locale: string; slackInvite: string }) {
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const pick = (b: B) => (zh ? b.zh : b.en);
  const extra: Partial<Record<Door["key"], ReactNode>> = {
    build: <code className="mt-4 block border border-fog bg-white px-2.5 py-2 font-data text-[11px] text-ink whitespace-nowrap overflow-x-auto">{MCP_COMMAND}</code>,
  };
  return (
    <Phrased>
    <ul className="grid sm:grid-cols-2 lg:grid-cols-[1fr_1fr_1.3fr_0.9fr] border-t border-ink">
      {DOORS.map((door, i) => {
        // Until the workspace is open, the Slack door describes it instead of telling anyone to join.
        const closed = door.key === "slack" && !slackInvite;
        const action = closed ? JOIN.slackClosed.action : door.action;
        const body = closed ? JOIN.slackClosed.body : door.body;
        return (
        <li key={door.key} className={`flex flex-col py-8 border-fog border-b lg:border-b-0 ${i % 2 === 1 ? "sm:border-l sm:pl-7" : "sm:pr-7"} ${i > 0 ? "lg:border-l lg:pl-7" : ""} ${i < DOORS.length - 1 ? "lg:pr-7" : "lg:pr-0"}`}>
          <span className="text-[12.5px] text-stone">{pick(door.who)}</span>
          <h3 className="mt-2 font-title text-[23px] leading-[1.3] text-ink">{pick(action)}</h3>
          <p className="mt-3 text-[14.5px] leading-[1.7] text-graphite flex-1">{pick(body)}</p>
          {extra[door.key]}
          <div className="mt-5">
            <DoorAction door={door} zh={zh} prefix={prefix} slackInvite={slackInvite} />
          </div>
        </li>
        );
      })}
    </ul>
    </Phrased>
  );
}
