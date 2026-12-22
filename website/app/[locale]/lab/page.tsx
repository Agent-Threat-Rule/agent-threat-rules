/* /lab: a short page that hands readers over to Rho Security Lab, the lab
 * that researches and maintains ATR. The lab has its own website, so this
 * page says who the lab is, what its relation to ATR is, and where to go.
 * The rows keep the anchors of the page this one replaced (#review, #nations,
 * #research), so old links still land on the matching exit. The earlier
 * long page is kept in website/retired/atr-lab-20261222/. */
import Link from "next/link";
import type { Metadata } from "next";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { clauses } from "@/lib/clauses";
import { SheetRow } from "@/components/Sheet";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import {
  LAB_DOORS, LAB_DOORS_TEXT, LAB_HERE, LAB_HERE_TEXT, LAB_HERO, LAB_LOGO, LAB_META, LAB_NAME, labUrl, labUrlLabel, type B,
} from "@/lib/rho-lab";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/lab",
    title: LAB_NAME,
    description: locale === "zh" ? LAB_META.description.zh : LAB_META.description.en,
  });
}

const KICKER = "text-[13px] text-stone";
const H2 = "text-[30px] md:text-[40px] leading-[1.18] tracking-[-0.01em] text-ink";
const SOLID = "inline-flex items-center gap-2.5 bg-ink text-paper px-5 py-3 text-[15px] hover:bg-black transition-colors";
const OUT = { target: "_blank", rel: "noopener noreferrer" } as const;

export default async function LabPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const pick = (t: B) => (zh ? t.zh : t.en);
  const title = (text: string) => (zh ? clauses(text) : text);

  return (
    <Phrased>
    <>
      {/* Who the lab is, and the way out */}
      <SheetRow>
        <div className="px-6 md:px-14 pt-12 md:pt-16 pb-14 md:pb-20">
          <a href={labUrl(locale)} {...OUT} className="inline-block" aria-label={LAB_NAME} data-nophrase="">
            <img src={LAB_LOGO} alt={LAB_NAME} width={1562} height={448} className="h-[52px] md:h-[64px] w-auto" />
          </a>
          <div className={`mt-10 ${KICKER}`}>{pick(LAB_HERO.kicker)}</div>
          <h1 className="mt-4 text-[36px] sm:text-[48px] lg:text-[56px] leading-[1.1] tracking-[-0.01em] text-ink max-w-[860px] text-balance">
            {title(pick(LAB_HERO.title))}
          </h1>
          <p className="mt-7 text-[16px] md:text-[17px] leading-[1.8] text-graphite max-w-[660px] text-pretty">{pick(LAB_HERO.lead)}</p>
          <p className="mt-4 text-[15px] leading-[1.8] text-stone max-w-[660px] text-pretty">{pick(LAB_HERO.moved)}</p>
          <div className="mt-9">
            <a href={labUrl(locale)} {...OUT} className={SOLID}>{pick(LAB_HERO.go)}<Sign name="diple" size={12} /></a>
          </div>
        </div>
      </SheetRow>

      {/* What is on the lab's site */}
      <SheetRow>
        <div className="px-6 md:px-14 py-16 md:py-20">
          <div className={KICKER}><span className="font-title text-ink mr-2" data-nophrase="">§ 1</span>{pick(LAB_DOORS_TEXT.label)}</div>
          <h2 className={`mt-4 ${H2}`}>{title(pick(LAB_DOORS_TEXT.title))}</h2>
          <ul className="mt-10 border-t border-ink">
            {LAB_DOORS.map((door) => (
              <li key={door.id} id={door.id} className="scroll-mt-28 border-b border-fog">
                <a href={labUrl(locale, door.page)} {...OUT} className="group grid md:grid-cols-[240px_minmax(0,1fr)_auto] gap-x-8 gap-y-2 py-6 md:items-baseline">
                  <span className="font-title text-[20px] md:text-[22px] leading-snug text-ink group-hover:underline underline-offset-4">{pick(door.title)}</span>
                  <span className="text-[15px] leading-[1.7] text-graphite text-pretty">{pick(door.body)}</span>
                  <span className="font-data text-[12px] text-blue whitespace-nowrap inline-flex items-center gap-1.5" data-nophrase="">
                    {labUrlLabel(locale, door.page)}<Sign name="diple" size={10} />
                  </span>
                </a>
              </li>
            ))}
          </ul>
        </div>
      </SheetRow>

      {/* What stays on this site */}
      <SheetRow>
        <div className="px-6 md:px-14 py-16 md:py-20">
          <div className={KICKER}><span className="font-title text-ink mr-2" data-nophrase="">§ 2</span>{pick(LAB_HERE_TEXT.label)}</div>
          <h2 className={`mt-4 ${H2} max-w-[820px]`}>{title(pick(LAB_HERE_TEXT.title))}</h2>
          <ul className="mt-10 grid sm:grid-cols-2 lg:grid-cols-3 gap-x-10 border-t border-ink">
            {LAB_HERE.map((item) => (
              <li key={item.path} className="border-b border-fog">
                <Link href={`${prefix}${item.path}`} className="group block py-5">
                  <span className="block text-[16px] text-ink group-hover:underline underline-offset-4">{pick(item.title)}</span>
                  <span className="mt-1 block text-[14px] leading-[1.65] text-graphite">{pick(item.body)}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </SheetRow>
    </>
    </Phrased>
  );
}
