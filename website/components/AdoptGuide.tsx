import Link from "next/link";
import { AUDIENCES } from "@/lib/adopt-guide";
import Phrased from "@/components/Phrased";

/**
 * Who adopts ATR, set out as a register: one row per reader, with what they
 * run into, what to do, where it runs and the first step. Every row stays
 * visible, so nobody has to guess which tab is theirs.
 */
export function AdoptGuide({ locale }: { locale: string }) {
  const zh = locale === "zh";
  const pick = (t: { en: string; zh: string }) => (zh ? t.zh : t.en);
  const prefix = `/${locale}`;

  return (
    <Phrased>
    <ol className="lab-rule">
      {AUDIENCES.map((a) => (
        <li key={a.key} className="grid lg:grid-cols-[300px_1fr] gap-x-10 gap-y-2 py-8 border-b border-fog">
          <h3 className="font-title text-[26px] md:text-[30px] leading-[1.2] text-ink">{pick(a.who)}</h3>
          <div className="max-w-[760px]">
            <p className="text-[19px] leading-[1.55] text-ink text-pretty">{pick(a.need)}</p>
            <p className="mt-2.5 lab-note text-pretty">{pick(a.how)}</p>
            <div className="mt-3">
              <Link href={`${prefix}${a.first.href}`} className="lab-link">
                {pick(a.first.label)}
              </Link>
            </div>
          </div>
        </li>
      ))}
    </ol>
    </Phrased>
  );
}
