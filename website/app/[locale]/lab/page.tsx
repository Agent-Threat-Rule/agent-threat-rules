/* ATR Lab: the research team of ATR, set out the way a foundation sets out
 * its work. Purpose and the precedents that took years; the root cause; the
 * three lines of research; independence; how countries take part; what has
 * been published and where things stand; the open review of the two method
 * drafts, with the application; and the ways in. Every section carries one
 * figure. Limits are stated once, under "Where it stands". No member and no
 * partner institution is named. */
import Link from "next/link";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { loadSiteStats } from "@/lib/stats";
import { getSpecMeta } from "@/lib/spec-meta";
import { loadAdopters, mergedOrganisations } from "@/lib/adopters";
import { loadChangelog } from "@/lib/changelog";
import { loadRuleDetail } from "@/lib/rules";
import { readCoreSpec, readPackageVersion } from "@/lib/versions";
import { clauses } from "@/lib/clauses";
import { SheetRow } from "@/components/Sheet";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { PrecedentTimeline } from "@/components/lab/PrecedentTimeline";
import { ChannelFigure } from "@/components/lab/ChannelFigure";
import { InstrumentTriptych, type SpecimenRule } from "@/components/lab/InstrumentTriptych";
import { IndependenceFigure } from "@/components/lab/IndependenceFigure";
import { BorderFigure } from "@/components/lab/BorderFigure";
import { PublicationRegister } from "@/components/lab/PublicationRegister";
import { StatusRegister } from "@/components/lab/StatusRegister";
import { ReviewSheet } from "@/components/lab/ReviewSheet";
import { JoinLab } from "@/components/lab/JoinLab";
import { Doors } from "@/components/lab/Doors";
import { LabMark } from "@/components/lab/LabMark";
import {
  CAUSE, FORM, HERO, INDEPENDENCE, INSTRUMENTS_TEXT, JOIN, META, NATIONS, NCSC_SOURCE, PAPERS, PROJECT_DOI, PUBLIC, REVIEW,
  LAB_JOIN, REVIEW_DRAFTS, SLACK_INVITE, STATUS, type B, type Publication,
} from "@/lib/lab";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/lab",
    title: "ATR Lab",
    description: locale === "zh" ? META.description.zh : META.description.en,
    image: { path: locale === "zh" ? "/og-lab-zh.png" : "/og-lab-en.png", alt: "ATR Lab" },
  });
}

/** The rule shown as the specimen of "recognise": the one the home page's first scenario matches. */
const SPECIMEN_RULE = "ATR-2026-00128";

const KICKER = "text-[13px] text-stone";
const H2 = "text-[30px] md:text-[40px] leading-[1.18] tracking-[-0.01em] text-ink";
const H3 = "font-title text-[24px] md:text-[28px] leading-[1.25] text-ink";
const LEAD = "text-[16px] md:text-[17px] leading-[1.8] text-graphite";
const READ_ON = "inline-flex items-center gap-2 text-[16px] text-blue border-b border-current pb-0.5 hover:text-blue-hover";
const SOLID = "inline-flex items-center gap-2.5 bg-ink text-paper px-5 py-3 text-[15px] hover:bg-black transition-colors";
const QUIET_LINK = "underline underline-offset-4 decoration-ink/30 hover:decoration-ink hover:text-ink";

function Kicker({ n, label }: { n: number; label: string }) {
  return (
    <Phrased>
    <div className={KICKER}>
      <span className="font-title text-ink mr-2" data-nophrase="">§ {n}</span>
      {label}
    </div>
    </Phrased>
  );
}

/** Keeps each English sentence of a title on its own line when the title has to wrap. */
function sentences(text: string): ReactNode {
  const parts = text.split(/(?<=\.)\s+/);
  if (parts.length < 2) return text;
  return parts.map((part, i) => (
    <span key={part} className="inline-block">
      {part}
      {i < parts.length - 1 ? "\u00a0" : ""}
    </span>
  ));
}

/** Section opening used by most rows: number, label, title, and a short lead. */
function Intro({ n, label, title, children }: { n: number; label: string; title: ReactNode; children?: ReactNode }) {
  return (
    <div>
      <Kicker n={n} label={label} />
      <h2 className={`mt-4 ${H2} max-w-[820px]`}>{title}</h2>
      {children && <p className={`mt-5 ${LEAD} max-w-[660px]`}>{children}</p>}
    </div>
  );
}

/** Everything published and the two drafts under review: dated entries newest first, then the drafts. */
function publications(prefix: string): ReadonlyArray<Publication> {
  const release = loadChangelog().find((e) => /^\d+\.\d+\.\d+/.test(e.version) && e.date);
  const spec = readCoreSpec();
  const fill = (b: B, v: string): B => ({ zh: b.zh.replace("{v}", v), en: b.en.replace("{v}", v) });
  const dated: ReadonlyArray<Publication> = [
    ...(release ? [{ date: release.date, kind: "release" as const, title: fill(PUBLIC.releaseTitle, release.version), href: `${prefix}/changelog` }] : []),
    { date: spec.date, kind: "spec" as const, title: fill(PUBLIC.specTitle, spec.version), href: `${prefix}/spec` },
    ...PAPERS,
  ];
  const drafts: ReadonlyArray<Publication> = REVIEW_DRAFTS.map((d) => ({ date: "", kind: "draft", title: d.title, href: "#review" }));
  return [...[...dated].sort((a, b) => b.date.localeCompare(a.date)), ...drafts];
}

export default async function LabPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const pick = (t: B) => (zh ? t.zh : t.en);
  const title = (text: string) => (zh ? clauses(text) : sentences(text));

  const stats = loadSiteStats();
  const version = readPackageVersion();
  const specVersion = getSpecMeta().specVersion;
  const orgs = mergedOrganisations(loadAdopters());
  const detail = loadRuleDetail(SPECIMEN_RULE);
  const rule: SpecimenRule | null = detail
    ? { id: detail.id, title: detail.title, severity: detail.severity, truePositives: detail.truePositives.length, trueNegatives: detail.trueNegatives.length }
    : null;
  const slackOpen = SLACK_INVITE !== "";
  const thisYear = new Date().getUTCFullYear();
  const heroTitle = zh ? HERO.title.zh : HERO.title.en;
  const closing = zh ? JOIN.closing.zh : JOIN.closing.en;

  const figures: ReadonlyArray<[string, string]> = [
    [String(stats.ruleCount), zh ? "生效規則" : "Effective rules"],
    [String(stats.categoryCount), zh ? "威脅類別" : "Threat categories"],
    [String(orgs.length), zh ? "合併過的組織" : "Organisations that merged it"],
    [String(REVIEW_DRAFTS.length), zh ? "待審查的方法草稿" : "Method drafts awaiting review"],
  ];

  return (
    <Phrased>
    <>
      {/* Purpose, and how long it took before */}
      <SheetRow>
        <div className="px-6 md:px-14 pt-12 md:pt-16 pb-12 md:pb-14">
          <div className="grid lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-10 lg:gap-16 items-start">
            <div>
              <div className="flex items-center gap-3.5 text-ink" data-nophrase="">
                <LabMark size={44} />
                <div>
                  <div className="font-title text-[24px] leading-none">{HERO.name}</div>
                  <div className="mt-1.5 text-[12.5px] text-stone">{pick(HERO.descriptor)}</div>
                </div>
              </div>
              <h1 className="mt-6 text-[42px] sm:text-[56px] lg:text-[64px] leading-[1.06] tracking-[-0.01em] text-ink">
                {heroTitle[0]}<br />{heroTitle[1]}
              </h1>
              <div className="mt-9 flex flex-wrap items-center gap-x-8 gap-y-4">
                <a href="#review" className={SOLID}>{pick(HERO.apply)}<Sign name="diple" size={12} /></a>
                {slackOpen ? (
                  <a href={SLACK_INVITE} className={READ_ON} target="_blank" rel="noopener noreferrer">{pick(HERO.slack)}<Sign name="diple" size={12} /></a>
                ) : (
                  <a href="#research" className={READ_ON}>{pick(HERO.research)}<Sign name="diple" size={12} /></a>
                )}
              </div>
            </div>
            <div className="max-w-[500px]">
              <div className={KICKER}>{pick(HERO.purposeLabel)}</div>
              <p className="mt-6 font-title text-[19px] md:text-[21px] leading-[1.65] text-ink">{title(pick(HERO.purpose))}</p>
              <p className="mt-5 text-[15px] leading-[1.8] text-graphite text-pretty">{pick(HERO.identity)}</p>
            </div>
          </div>
          <div className="mt-14 md:mt-16">
            <PrecedentTimeline locale={locale} thisYear={thisYear} />
          </div>
        </div>
        <dl className="flex flex-wrap gap-x-6 gap-y-2 border-t border-fog px-6 md:px-14 py-4 text-[13px]">
          {figures.map(([value, label]) => (
            <div key={label} className="flex items-baseline gap-1.5">
              <dt className="text-stone">{label}</dt>
              <dd className="font-data text-ink tabular-nums">{value}</dd>
            </div>
          ))}
        </dl>
      </SheetRow>

      {/* Root cause */}
      <SheetRow>
        <div className="px-6 md:px-14 py-20 md:py-24">
          <div className="grid lg:grid-cols-[1fr_1.15fr] gap-8 lg:gap-20">
            <div>
              <Kicker n={1} label={pick(CAUSE.label)} />
              <h2 className={`mt-4 ${H2}`}>{title(pick(CAUSE.title))}</h2>
            </div>
            <div className={`space-y-5 ${LEAD} max-w-[600px]`}>
              {CAUSE.body.map((paragraph) => (
                <p key={paragraph.en}>{pick(paragraph)}</p>
              ))}
              <p className="text-[14px]">
                <a href={NCSC_SOURCE} className={`text-ink ${QUIET_LINK}`} target="_blank" rel="noopener noreferrer">{pick(CAUSE.source)}</a>
              </p>
            </div>
          </div>
          <div className="mt-14">
            <ChannelFigure locale={locale} />
          </div>
        </div>
      </SheetRow>

      {/* Three lines of research, and who has merged the first of them */}
      <SheetRow id="research" className="scroll-mt-28">
        <div className="px-6 md:px-14 pt-20 md:pt-24 pb-12">
          <Intro n={2} label={pick(INSTRUMENTS_TEXT.label)} title={title(pick(INSTRUMENTS_TEXT.title))}>{pick(INSTRUMENTS_TEXT.body)}</Intro>
          <div className="mt-12">
            <InstrumentTriptych locale={locale} rule={rule} />
          </div>
        </div>
        <div className="border-t border-fog px-6 md:px-14 py-10" data-nophrase="">
          <div className="flex flex-wrap items-baseline justify-between gap-4">
            <div className={KICKER}>{pick(INSTRUMENTS_TEXT.merged)}</div>
            <Link href={`${prefix}/ecosystem`} className="text-[13px] text-ink hover:underline underline-offset-4">{pick(INSTRUMENTS_TEXT.mergedLink)} →</Link>
          </div>
          <ul className="mt-6 flex flex-wrap items-center gap-x-10 gap-y-4">
            {orgs.map((org) => (
              <li key={org} className="text-[19px] md:text-[21px] tracking-[-0.01em] text-ink/70 whitespace-nowrap">{org}</li>
            ))}
          </ul>
        </div>
      </SheetRow>

      {/* Independence */}
      <SheetRow>
        <div className="px-6 md:px-14 py-20 md:py-24">
          <Intro n={3} label={pick(INDEPENDENCE.label)} title={title(pick(INDEPENDENCE.title))}>{pick(INDEPENDENCE.body)}</Intro>
          <div className="mt-14">
            <IndependenceFigure locale={locale} />
          </div>
        </div>
      </SheetRow>

      {/* Nations */}
      <SheetRow>
        <div className="px-6 md:px-14 py-20 md:py-24">
          <Intro n={4} label={pick(NATIONS.label)} title={title(pick(NATIONS.title))}>{pick(NATIONS.body)}</Intro>
          <div className="mt-14">
            <BorderFigure locale={locale} />
          </div>
        </div>
      </SheetRow>

      {/* In public: what is published, and where it stands */}
      <SheetRow>
        <div className="px-6 md:px-14 py-20 md:py-24">
          <Intro n={5} label={pick(PUBLIC.label)} title={title(pick(PUBLIC.title))}>{pick(PUBLIC.body)}</Intro>
          <div className="mt-14 flex items-baseline justify-between gap-6">
            <h3 className={H3}>{pick(PUBLIC.publishedTitle)}</h3>
            <Link href={`${prefix}/research`} className="text-[13px] text-ink hover:underline underline-offset-4 whitespace-nowrap">{pick(PUBLIC.allResearch)} →</Link>
          </div>
          <div className="mt-5">
            <PublicationRegister locale={locale} items={publications(prefix)} />
          </div>
          <h3 className={`mt-16 ${H3}`}>{pick(STATUS.title)}</h3>
          <div className="mt-5">
            <StatusRegister locale={locale} ruleCount={stats.ruleCount} version={version} />
          </div>
        </div>
      </SheetRow>

      {/* Open review, and the application */}
      <SheetRow id="review" className="scroll-mt-28">
        <div className="px-6 md:px-14 py-20 md:py-24">
          <Intro n={6} label={pick(REVIEW.label)} title={title(pick(REVIEW.title))}>{pick(REVIEW.body)}</Intro>
          <div className="mt-14">
            <ReviewSheet locale={locale} />
          </div>
          <div className="mt-16 grid grid-cols-[minmax(0,1fr)] lg:grid-cols-[minmax(0,0.7fr)_minmax(0,1.3fr)] gap-10 lg:gap-14 items-start">
            <div>
              <h3 className={H3}>{pick(FORM.title)}</h3>
              <div className="mt-6 text-[13px] text-stone">{pick(REVIEW.audienceTitle)}</div>
              <ul className="mt-3 border-t border-fog">
                {REVIEW.audience.map((who) => (
                  <li key={who.en} className="py-2.5 border-b border-fog text-[14.5px] leading-[1.6] text-graphite">{pick(who)}</li>
                ))}
              </ul>
              <p className="mt-6 text-[13px] leading-[1.7] text-stone">
                {pick(FORM.note)}{" "}
                <Link href={`${prefix}/privacy`} className={QUIET_LINK}>{pick(FORM.privacy)}</Link>
              </p>
            </div>
            <div className="border border-ink bg-white px-5 md:px-8 py-7">
              <div className="text-[13px] text-stone">{pick(FORM.drafts)}</div>
              <ul className="mt-3 border-t border-fog">
                {REVIEW_DRAFTS.map((draft) => (
                  <li key={draft.key} className="py-3 border-b border-fog text-[16px] text-ink">{pick(draft.title)}</li>
                ))}
              </ul>
              <div className="mt-6">
                <a href={SLACK_INVITE} className={SOLID} target="_blank" rel="noopener noreferrer">{pick(FORM.register)}<Sign name="diple" size={12} /></a>
              </div>
            </div>
          </div>
        </div>
      </SheetRow>

      {/* Joining the Lab */}
      <SheetRow id="join-lab" className="scroll-mt-28">
        <div className="px-6 md:px-14 py-20 md:py-24">
          <Intro n={7} label={pick(LAB_JOIN.label)} title={title(pick(LAB_JOIN.title))}>{pick(LAB_JOIN.body)}</Intro>
          <div className="mt-12">
            <JoinLab locale={locale} />
          </div>
        </div>
      </SheetRow>

      {/* Ways in */}
      <SheetRow>
        <div className="px-6 md:px-14 pt-20 md:pt-24 pb-14">
          <Intro n={8} label={pick(JOIN.label)} title={title(pick(JOIN.title))}>{pick(JOIN.body)}</Intro>
          <div className="mt-12">
            <Doors locale={locale} slackInvite={SLACK_INVITE} />
          </div>
        </div>
      </SheetRow>

      {/* Close */}
      <SheetRow>
        <div className="px-6 md:px-14 py-20 md:py-28">
          <p className="font-title text-[30px] md:text-[44px] leading-[1.35] text-ink">
            {closing.map((line) => (
              <span key={line} className="block">{line}</span>
            ))}
          </p>
          <p className="mt-6 font-data text-[12px] text-stone" data-nophrase="">
            ATR Lab · {pick(JOIN.specification)} {specVersion} · <span className="whitespace-nowrap">DOI {PROJECT_DOI}</span> · MIT
          </p>
          <div className="mt-10 flex flex-wrap items-center gap-x-8 gap-y-4">
            <a href="#review" className={SOLID}>{pick(HERO.apply)}<Sign name="diple" size={12} /></a>
            <Link href={`${prefix}/governance`} className={READ_ON}>{pick(JOIN.governance)}<Sign name="diple" size={12} /></Link>
            <Link href={`${prefix}/citations`} className={READ_ON}>{pick(JOIN.cite)}<Sign name="diple" size={12} /></Link>
          </div>
        </div>
      </SheetRow>
    </>
    </Phrased>
  );
}
