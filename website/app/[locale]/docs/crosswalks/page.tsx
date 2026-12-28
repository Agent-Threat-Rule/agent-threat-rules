import Link from "next/link";
import type { Metadata } from "next";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { loadVersionLabels } from "@/lib/versions";
import { loadCrosswalks } from "@/lib/crosswalks";
import { DocsShell, Callout } from "@/components/DocsShell";
import Phrased from "@/components/Phrased";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/docs/crosswalks",
    title: locale === "zh" ? "框架對應" : "Framework crosswalks",
    description:
      locale === "zh"
        ? "把 ATR 規則對到外部框架與指引的文件，由 ATR 維護者撰寫。框架方沒有背書，也不保證符合任何法規。"
        : "Documents that map ATR rules to outside frameworks and guidance. ATR wrote them. The framework owners have not endorsed them, and they are not a compliance guarantee.",
  });
}

export default async function CrosswalksIndexPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const versions = await loadVersionLabels();
  const docs = loadCrosswalks();
  const published = docs.filter((d) => d.published);

  return (
    <Phrased>
    <DocsShell
      locale={locale}
      path="/docs/crosswalks"
      eyebrow={zh ? "III. 框架對應" : "III. Crosswalks"}
      title={zh ? "框架對應" : "Framework crosswalks"}
      lead={
        zh
          ? "每份對應文件都是 ATR 維護者寫的，列出哪些規則對到框架裡的哪些條目。框架方沒有審過這些文件，拿來查對應可以，不能當成符合法規的依據。"
          : "ATR maintainers write each crosswalk. It says which rules answer which items in a framework. The framework owners have not reviewed or endorsed them, and a mapping is not evidence of compliance with any regulation."
      }
      generatedAt={versions.generatedAt}
    >
      <Callout label={zh ? "日期" : "Dates"}>
        {zh
          ? "每份文件第一行的規則數會自動更新。內文的數字和引用不會，停在文件自己標的版本和日期。表裡的「文件日期」是文件上寫的，「最後提交」是 repo 裡最後一次改它的日期。文件沒寫日期的，那一格是「—」。"
          : "The rule count in each document's first line is updated automatically. Counts and citations in the body are not, and stay at the version and date the document names. In the table, Document date is the date the document gives, and Last commit is when it was last changed in the repo. A dash means the document gives no date."}
      </Callout>

      <div className="mt-8 overflow-x-auto">
        <table className="table-stack w-full text-left border-t border-fog md:min-w-[620px]">
          <thead>
            <tr className="border-b border-fog font-data text-[12px] uppercase tracking-[0.08em] text-mist">
              <th className="py-2.5 pr-4 font-normal">{zh ? "框架" : "Framework"}</th>
              <th className="py-2.5 pr-4 font-normal">{zh ? "發布方" : "Owner"}</th>
              <th className="py-2.5 pr-4 font-normal">{zh ? "文件日期" : "Document date"}</th>
              <th className="py-2.5 font-normal">{zh ? "最後提交" : "Last commit"}</th>
            </tr>
          </thead>
          <tbody>
            {published.map((d) => (
              <tr key={d.slug} className="border-b border-fog align-top">
                <td className="py-3 pr-4 text-[14px]">
                  <Link href={`${prefix}/docs/crosswalks/${d.slug}`} className="text-blue hover:underline underline-offset-4">{d.framework}</Link>
                </td>
                <td className="py-3 pr-4 text-[13px] text-graphite">{d.owner}</td>
                <td className="py-3 pr-4 font-data text-[12px] text-stone">{d.declared?.replace(/^(Last updated|Version):\s*/i, "") ?? "—"}</td>
                <td className="py-3 font-data text-[12px] text-stone whitespace-nowrap">{d.committed ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </DocsShell>
    </Phrased>
  );
}
