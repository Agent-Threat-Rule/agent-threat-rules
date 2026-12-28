import type { Locale } from "@/lib/i18n";
import { locales } from "@/lib/i18n";
import { Nav } from "@/components/Nav";
import { Footer } from "@/components/Footer";
import { HtmlLang } from "@/components/HtmlLang";
import { getSpecMeta } from "@/lib/spec-meta";
import { loadVersionLabels } from "@/lib/versions";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export default async function LocaleLayout({
  children,
  params,
}: {
  children: React.ReactNode;
  params: Promise<{ locale: string }>;
}) {
  const { locale } = await params;
  const lang = (locales.includes(locale as Locale) ? locale : "en") as Locale;
  const versions = await loadVersionLabels();
  const meta = {
    specVersion: getSpecMeta().specVersion,
    npmLabel: versions.npmVerified ? "npm" : "package.json",
    npmVersion: versions.npm,
    updated: versions.generatedAt,
  };

  return (
    <>
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[100] focus:bg-ink focus:text-white focus:px-4 focus:py-2  focus:text-sm focus:font-semibold"
      >
        {lang === "zh" ? "跳到內容" : "Skip to content"}
      </a>
      <HtmlLang locale={lang} />
      <Nav locale={lang} meta={meta} />
      {/* Every page sits in the same column as the header and the footer. The
          language is set here as well as on <html> (HtmlLang sets that one
          after hydration), so :lang() rules hold in the first paint. */}
      <main id="main-content" lang={lang === "zh" ? "zh-Hant" : "en"} className="flex-1 w-full sheet">{children}</main>
      <Footer locale={lang} />
    </>
  );
}
