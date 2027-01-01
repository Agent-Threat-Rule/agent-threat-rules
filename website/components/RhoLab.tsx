/* Links and lists that lead to Rho Security Lab's own website. Every address
 * comes from lib/rho-lab.ts, so a page never writes the lab's URL by hand. */
import type { ReactNode } from "react";
import { Sign } from "@/components/Sign";
import { labUrl, labUrlLabel, type LabDoor, type LabPage } from "@/lib/rho-lab";

const OUT = { target: "_blank", rel: "noopener noreferrer" } as const;

/** A link to a page of the lab's site, in the reader's language. */
export function LabLink({
  locale, page = "", className, children,
}: { locale: string; page?: LabPage; className?: string; children: ReactNode }) {
  return <a href={labUrl(locale, page)} {...OUT} className={className}>{children}</a>;
}

/** Rows that each lead to one page of the lab's site: title, one line, address. */
export function LabDoorList({
  locale, doors, anchors = false,
}: { locale: string; doors: ReadonlyArray<LabDoor>; anchors?: boolean }) {
  const zh = locale === "zh";
  return (
    <ul className="lab-rule">
      {doors.map((door) => (
        <li key={door.id} id={anchors ? door.id : undefined} className="scroll-mt-28 border-b border-fog">
          <a href={labUrl(locale, door.page)} {...OUT} className="group grid md:grid-cols-[300px_minmax(0,1fr)_auto] gap-x-10 gap-y-2 py-7 md:items-baseline">
            <span className="font-title text-[24px] md:text-[28px] leading-snug text-ink group-hover:underline underline-offset-[5px] decoration-1">{zh ? door.title.zh : door.title.en}</span>
            <span className="lab-note text-pretty">{zh ? door.body.zh : door.body.en}</span>
            <span className="font-data text-[13px] text-navy whitespace-nowrap inline-flex items-center gap-1.5" data-nophrase="">
              {labUrlLabel(locale, door.page)}<Sign name="diple" size={10} />
            </span>
          </a>
        </li>
      ))}
    </ul>
  );
}
