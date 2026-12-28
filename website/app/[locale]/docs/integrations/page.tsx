import type { Metadata } from "next";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { loadVersionLabels } from "@/lib/versions";
import { COMPONENTS, LAYERS, loadMatrix } from "@/lib/integration-matrix";
import { adopterIntegrationText } from "@/lib/adopters-zh";
import { DocsShell, Callout } from "@/components/DocsShell";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";

const REPO = "https://github.com/Agent-Threat-Rule/agent-threat-rules";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/docs/integrations",
    title: locale === "zh" ? "整合對照表" : "Integrations matrix",
    description:
      locale === "zh"
        ? "ADOPTERS.md 裡每一筆用的是 ATR 的哪個元件、跑在哪一層，每一筆都附公開證據。"
        : "Each ADOPTERS.md entry, mapped to the ATR component it uses and the layer it runs in, with public evidence.",
  });
}

export default async function IntegrationsMatrixPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const pick = (t: { en: string; zh: string }) => (zh ? t.zh : t.en);
  const versions = await loadVersionLabels();
  const rows = loadMatrix();
  const byComponent = COMPONENTS.map((c) => ({ c, rows: rows.filter((r) => r.component === c.key) })).filter((g) => g.rows.length > 0);

  return (
    <Phrased>
    <DocsShell
      locale={locale}
      path="/docs/integrations"
      eyebrow={zh ? "IV. 實作" : "IV. Implement"}
      title={zh ? "整合對照表" : "Integrations matrix"}
      lead={
        zh
          ? "想知道別人把 ATR 接在哪裡，看這張表。ADOPTERS.md 裡的每一筆，用的是哪個元件、跑在哪一層，都照那一筆自己寫的來分。只在文件或清單裡提到 ATR 的另外放一類，沒講用哪個元件的就標「沒寫」。"
          : "Which ATR component each ADOPTERS.md entry uses, and the layer it runs in. The classification reads only that entry's own sentence. Entries in a project's docs, catalogue or list form their own group, and an entry whose sentence names no component is marked as not stated."
      }
      generatedAt={versions.generatedAt}
    >
      <Callout label={zh ? "中立" : "Neutral"}>
        {zh
          ? "每一筆都用同一套規則分，不排名也不推薦。表裡記的是 PR 合併當時的內容，現在的樣子以對方的 repo 為準。看到哪一筆寫錯，直接送 PR 改 ADOPTERS.md。"
          : "Every entry is classified by the same rules. No ranking, no recommendation. A merged pull request records what was merged at the time, and the project's repository shows the current state. To correct an entry, edit ADOPTERS.md."}
      </Callout>

      <section className="mt-12">
        <h2 className="text-[26px] md:text-[32px] text-ink">{zh ? "按元件看" : "By component"}</h2>
        <div className="mt-5 grid sm:grid-cols-2 lg:grid-cols-3 border-t border-l border-fog">
          {byComponent.map(({ c, rows: rs }) => (
            <a key={c.key} href={`#${c.key}`} className="p-5 border-r border-b border-fog bg-white/40 hover:bg-ash transition-colors">
              <div className="flex items-baseline justify-between gap-3">
                <span className="text-[16px] text-ink">{pick(c.label)}</span>
                <span className="font-data text-[18px] text-ink tabular-nums">{rs.length}</span>
              </div>
              <p className="mt-2 text-[15px] leading-[1.55] text-stone">{pick(c.note)}</p>
              {c.repoPath && <div className="mt-3 font-data text-[13px] text-mist">{c.repoPath}/</div>}
            </a>
          ))}
        </div>
      </section>

      {byComponent.map(({ c, rows: rs }) => (
        <section key={c.key} id={c.key} className="mt-14 scroll-mt-32">
          <div className="flex items-baseline justify-between gap-4 flex-wrap">
            <h2 className="text-[26px] md:text-[32px] text-ink">{pick(c.label)}</h2>
            {c.repoPath && (
              <a href={`${REPO}/tree/main/${c.repoPath}`} className="font-data text-[13px] text-blue hover:underline underline-offset-4" target="_blank" rel="noopener noreferrer">
                {c.repoPath}/<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
            )}
          </div>
          <div className="mt-4 overflow-x-auto">
            <table className="table-stack w-full text-left border-t border-fog md:min-w-[640px]">
              <thead>
                <tr className="border-b border-fog font-data text-[13px] uppercase tracking-[0.08em] text-mist">
                  <th className="py-2.5 pr-4 font-normal">{zh ? "專案" : "Project"}</th>
                  <th className="py-2.5 pr-4 font-normal">{zh ? "層級" : "Layer"}</th>
                  <th className="py-2.5 pr-4 font-normal">{zh ? "整合內容（譯自 ADOPTERS.md）" : "Integration (from ADOPTERS.md)"}</th>
                  <th className="py-2.5 font-normal text-right">{zh ? "證據" : "Evidence"}</th>
                </tr>
              </thead>
              <tbody>
                {rs.map((r) => (
                  <tr key={r.name + r.evidence} className="border-b border-fog align-top">
                    <td className="py-3 pr-4">
                      <div className="text-[16px] text-ink">{r.name}</div>
                      <div className="font-data text-[13px] text-stone mt-0.5">
                        tier {r.tier}{r.status === "in-review" ? (zh ? " · 審查中" : " · in review") : ""}
                      </div>
                    </td>
                    <td className="py-3 pr-4 text-[15px] text-graphite whitespace-nowrap">{pick(LAYERS[r.layer] ?? LAYERS.other)}</td>
                    <td className="py-3 pr-4 text-[15px] leading-[1.55] text-graphite">{adopterIntegrationText(r, locale)}</td>
                    <td className="py-3 text-right">
                      <a href={r.evidence} target="_blank" rel="noopener noreferrer" className="text-[13.5px] text-blue hover:underline underline-offset-4 whitespace-nowrap">{zh ? "證據" : "Evidence"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" /></a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ))}
    </DocsShell>
    </Phrased>
  );
}
