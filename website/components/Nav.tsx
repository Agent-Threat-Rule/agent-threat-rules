"use client";

import { useState } from "react";
import { usePathname } from "next/navigation";
import Link from "next/link";
import type { Locale } from "@/lib/i18n";
import { NAV_GROUPS, pick } from "@/lib/site-nav";

export interface HeaderMeta {
  specVersion: string;
  npmLabel: string;
  npmVersion: string;
  updated: string;
}

/**
 * The site header: one ruled row, as on Rho Security Lab's site. The logo, the
 * six navigation groups (each opens its pages), the language switch and one
 * outlined action. The group you are in is marked by a short navy rule that
 * sits on the header's own bottom line. Below 1024px the groups fold into the
 * drawer the Menu button opens. The version labels live in the footer.
 */
export function Nav({ locale, meta }: { locale: Locale; meta: HeaderMeta }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const pathname = usePathname();
  const prefix = `/${locale}`;
  const zh = locale === "zh";
  const otherLocale = locale === "en" ? "zh" : "en";
  const isActive = (path: string) => pathname === `${prefix}${path}` || pathname.startsWith(`${prefix}${path}/`);
  // One active group: the one whose matching link path is longest, so a page
  // listed in two places marks the group with the exact link.
  const matchLength = (path: string) => (isActive(path) ? path.length : -1);
  const activeGroupKey = NAV_GROUPS.map((g) => ({ key: g.key, len: Math.max(...g.links.map((l) => matchLength(l.path))) }))
    .filter((g) => g.len >= 0)
    .sort((a, b) => b.len - a.len)[0]?.key;
  const otherHref = `/${otherLocale}${pathname.replace(/^\/(en|zh)/, "")}`;

  return (
    <>
      <header lang={zh ? "zh-Hant" : "en"} className="sticky top-0 z-50 bg-paper border-b border-fog">
        <div className="sheet flex items-stretch gap-6 xl:gap-9 h-[72px] px-6 md:px-14">
          <Link href={prefix} className="flex items-center mr-auto" aria-label={zh ? "ATR 首頁" : "ATR home"}>
            <img src="/atr-logo-ink.png" alt="Agent Threat Rules (ATR)" className="h-9 w-auto" />
          </Link>

          <nav className="hidden lg:flex items-stretch" aria-label={zh ? "主選單" : "Main"}>
            <ul className="flex items-stretch gap-6 xl:gap-9">
              {NAV_GROUPS.map((group) => {
                const active = group.key === activeGroupKey;
                return (
                  <li key={group.key} className="relative group flex">
                    <Link
                      href={`${prefix}${group.path}`}
                      className={`relative inline-flex items-center text-[16.5px] whitespace-nowrap transition-colors ${active ? "text-ink" : "text-stone hover:text-ink group-focus-within:text-ink"}`}
                      aria-haspopup="true"
                      aria-current={active ? "true" : undefined}
                    >
                      {pick(group.label, locale)}
                      <span
                        className={`absolute inset-x-0 -bottom-px h-[2px] bg-navy origin-left transition-transform duration-300 ${active ? "scale-x-100" : "scale-x-0 group-hover:scale-x-100 group-focus-within:scale-x-100"}`}
                        aria-hidden="true"
                      />
                    </Link>
                    <div className="invisible opacity-0 group-hover:visible group-hover:opacity-100 group-focus-within:visible group-focus-within:opacity-100 transition-opacity absolute top-full -left-5 min-w-[260px] bg-paper border border-fog border-t-ink py-3 z-50">
                      {group.links.map((link) => (
                        <Link
                          key={link.path}
                          href={`${prefix}${link.path}`}
                          className={`block px-5 py-2 text-[16px] leading-snug hover:bg-ash ${isActive(link.path) ? "text-ink" : "text-graphite"}`}
                        >
                          {pick(link.label, locale)}
                        </Link>
                      ))}
                    </div>
                  </li>
                );
              })}
            </ul>
          </nav>

          <div className="flex items-center self-center h-[38px] text-[15px]" role="group" aria-label={zh ? "語言" : "Language"}>
            <LangOption label="EN" lang="en" current={!zh} href={otherHref} className="pr-2.5 text-[14px] tracking-[0.06em]" />
            <LangOption label="中文" lang="zh-Hant" current={zh} href={otherHref} className="pl-2.5 border-l border-fog" />
          </div>

          <Link
            href={`${prefix}/spec`}
            className="hidden sm:inline-flex items-center self-center h-[38px] px-5 border border-ink text-[16px] text-ink whitespace-nowrap hover:bg-ink hover:text-paper transition-colors"
          >
            {zh ? "讀規格" : "Read the spec"}
          </Link>

          <button
            onClick={() => setMenuOpen(!menuOpen)}
            className="lg:hidden flex items-center gap-2.5 self-center h-[38px] text-[16px] text-ink"
            aria-expanded={menuOpen}
            aria-controls="mobile-nav-drawer"
          >
            <span className="relative block w-5 h-[9px]" aria-hidden="true">
              <span className="absolute inset-x-0 top-0 h-[1.5px] bg-ink" />
              <span className="absolute inset-x-0 bottom-0 h-[1.5px] bg-ink" />
            </span>
            {zh ? "選單" : "Menu"}
          </button>
        </div>
      </header>
      {menuOpen && (
        <div id="mobile-nav-drawer" role="dialog" aria-modal="true" aria-label={zh ? "主選單" : "Main menu"} className="fixed inset-0 z-[60] lg:hidden">
          <div className="absolute inset-0 bg-ink/20" onClick={() => setMenuOpen(false)} aria-hidden="true" />
          <div className="absolute top-0 right-0 w-80 max-w-full h-full overflow-y-auto bg-paper border-l border-fog px-6 pb-6">
            <div className="sticky top-0 -mx-6 mb-4 px-6 h-[72px] flex items-center justify-end bg-paper border-b border-fog">
              <button onClick={() => setMenuOpen(false)} className="text-[16px] text-ink underline underline-offset-4 decoration-stone">{zh ? "關閉" : "Close"}</button>
            </div>
            {NAV_GROUPS.map((group) => (
              <div key={group.key} className="mb-6">
                <div className="text-[15px] text-navy mb-2">{pick(group.label, locale)}</div>
                {group.links.map((link) => (
                  <Link key={link.path} href={`${prefix}${link.path}`} onClick={() => setMenuOpen(false)} className="block py-2.5 text-[17px] text-ink border-b border-fog">
                    {pick(link.label, locale)}
                  </Link>
                ))}
              </div>
            ))}
            <div className="font-data text-[12px] text-stone leading-relaxed">
              {zh ? "規格" : "Spec"} {meta.specVersion} · {meta.npmLabel} {meta.npmVersion} · {zh ? "更新" : "Updated"} {meta.updated}
            </div>
          </div>
        </div>
      )}
    </>
  );
}

/** One side of the language switch: text for the language in use, a link for the other. */
function LangOption({ label, lang, current, href, className }: { label: string; lang: string; current: boolean; href: string; className: string }) {
  const cls = `leading-none ${className}`;
  return current ? (
    <span lang={lang} aria-current="true" className={`${cls} text-ink`}>{label}</span>
  ) : (
    <Link href={href} lang={lang} hrefLang={lang} className={`${cls} text-stone hover:text-ink`}>{label}</Link>
  );
}
