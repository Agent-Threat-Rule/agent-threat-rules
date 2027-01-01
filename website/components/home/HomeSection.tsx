import type { ReactNode } from "react";
import Phrased from "@/components/Phrased";

/**
 * One numbered section of the home page, set the way Rho Security Lab's site
 * sets a section: a navy label, a large statement, one line under it, then
 * the section's own block. Sections are parted by space, not by a frame.
 */
export function HomeSection({
  n, label, title, lede, children,
}: { n: number; label: string; title: ReactNode; lede?: ReactNode; children?: ReactNode }) {
  return (
    <Phrased>
      <section className="lab-sec px-6 md:px-14">
        <SectionLabel n={n}>{label}</SectionLabel>
        <h2 className="lab-h2">{title}</h2>
        {lede && <p className="lab-lede">{lede}</p>}
        {children}
      </section>
    </Phrased>
  );
}

/** The navy "§ 3 · label" line over a section's title. */
export function SectionLabel({ n, children }: { n: number; children: ReactNode }) {
  return (
    <p className="lab-kicker">
      <span className="mr-2.5 not-italic">§ {n}</span>
      {children}
    </p>
  );
}
