import Link from "next/link";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { LAB_CONTACT, NATIONS, type B } from "@/lib/lab";

const READ_ON = "inline-flex items-center gap-2 text-[14px] text-blue border-b border-current pb-0.5 hover:text-blue-hover";

/** Where an item leads: a section of this page, a page of the site, or a mail to the Lab. */
function target(href: string, prefix: string): string {
  if (href === "mailto") return `mailto:${LAB_CONTACT}?subject=${encodeURIComponent(NATIONS.entry.subject)}`;
  return href.startsWith("/") ? `${prefix}${href}` : href;
}

/** The way in for a government or public body: three things it can do, each with one link. */
export function NationsEntry({ locale }: { locale: string }) {
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Phrased>
    <div className="mt-14">
      <h3 className="font-title text-[24px] md:text-[28px] leading-[1.25] text-ink">{pick(NATIONS.entry.title)}</h3>
      <ul className="mt-6 grid md:grid-cols-3 border-t border-ink">
        {NATIONS.entry.items.map((item, i) => {
          const label = (
            <>
              {pick(item.label)}
              <Sign name="diple" size={11} />
            </>
          );
          const href = target(item.href, prefix);
          return (
            <li key={item.href} className={`flex flex-col py-6 border-fog border-b md:border-b-0 ${i > 0 ? "md:border-l md:pl-7" : ""} ${i < NATIONS.entry.items.length - 1 ? "md:pr-7" : ""}`}>
              <h4 className="text-[17px] leading-snug text-ink">{pick(item.head)}</h4>
              <p className="mt-2 text-[15px] leading-[1.7] text-graphite flex-1">{pick(item.body)}</p>
              <div className="mt-4 flex flex-wrap gap-x-6 gap-y-2">
                {item.href.startsWith("/") ? (
                  <Link href={href} className={READ_ON}>{label}</Link>
                ) : (
                  <a href={href} className={READ_ON}>{label}</a>
                )}
                {"also" in item && (
                  <Link href={target(item.also.href, prefix)} className={READ_ON}>
                    {pick(item.also.label)}
                    <Sign name="diple" size={11} />
                  </Link>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </div>
    </Phrased>
  );
}
