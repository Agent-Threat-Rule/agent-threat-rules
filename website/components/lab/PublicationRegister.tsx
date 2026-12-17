import Link from "next/link";
import Phrased from "@/components/Phrased";
import { PUBLIC, type B, type Publication } from "@/lib/lab";

const ROW = "grid grid-cols-[92px_minmax(0,1fr)] sm:grid-cols-[104px_84px_minmax(0,1fr)] md:grid-cols-[104px_84px_minmax(0,1fr)_230px] gap-x-4 gap-y-1 py-4 items-baseline";

/** The right-hand cell: a paper's DOI, or the state of a draft with the way to apply. */
function Identifier({ item, zh }: { item: Publication; zh: boolean }) {
  if (item.doi) return <span className="font-data text-[11.5px] text-stone break-all">DOI {item.doi}</span>;
  if (item.kind === "draft") {
    return (
      <span className="text-[13px] text-brand-ink">
        {zh ? PUBLIC.openForReview.zh : PUBLIC.openForReview.en}
      </span>
    );
  }
  return null;
}

/**
 * Everything published so far, and the two drafts under review, as one dated
 * register: newest first, each entry with its kind and its identifier.
 */
export function PublicationRegister({ locale, items }: { locale: string; items: ReadonlyArray<Publication> }) {
  const zh = locale === "zh";
  const pick = (b: B) => (zh ? b.zh : b.en);
  return (
    <Phrased>
    <ul className="border-t border-ink">
      {items.map((item) => {
        const external = item.href.startsWith("http");
        const title = <span className="text-[16px] leading-snug text-ink group-hover:underline underline-offset-4">{pick(item.title)}</span>;
        return (
          <li key={`${item.kind}-${item.title.en}`} className={`${ROW} border-b border-fog`}>
            <span className="font-data text-[12px] text-stone tabular-nums" data-nophrase="">{item.date}</span>
            <span className="hidden sm:block text-[13px] text-stone">{pick(PUBLIC.kinds[item.kind])}</span>
            {external ? (
              <a href={item.href} className="group" target="_blank" rel="noopener noreferrer">{title}</a>
            ) : (
              <Link href={item.href} className="group">{title}</Link>
            )}
            <span className="col-start-2 sm:col-start-3 md:col-start-auto md:text-right">
              <Identifier item={item} zh={zh} />
            </span>
          </li>
        );
      })}
    </ul>
    </Phrased>
  );
}
