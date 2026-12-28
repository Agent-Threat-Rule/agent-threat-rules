import Link from "next/link";
import type { Metadata } from "next";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { loadVersionLabels } from "@/lib/versions";
import { getSpecMeta } from "@/lib/spec-meta";
import { loadSiteStats } from "@/lib/stats";
import { DOCS_SECTIONS, pick } from "@/lib/docs-nav";
import { DocsShell, Callout, GlanceTable } from "@/components/DocsShell";
import Phrased from "@/components/Phrased";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/docs",
    title: locale === "zh" ? "文件總覽" : "Documentation overview",
    description:
      locale === "zh"
        ? "ATR 的文件總覽，從規格、威脅類別、規則、框架對應，到實作、分類法、社群與治理。"
        : "The ATR documentation: specification, threat categories, rules, crosswalks, implementation, taxonomies, community and governance.",
  });
}

const SECTION_NOTES: Record<string, { en: string; zh: string }> = {
  standard: { en: "The normative text, how maturity and lanes work, and every change since release.", zh: "規範本文，成熟度和車道（lane）怎麼運作，還有發布以來的每次變更。" },
  categories: { en: "The ten threat categories. Each one lists its rules, their lanes and the crosswalks that come up most.", zh: "十個威脅類別。每一類列出它的規則、車道，和最常出現的框架對應。" },
  crosswalks: { en: "How rules map to OWASP, MITRE ATLAS, NIST AI RMF and regulation. ATR wrote these. They are not endorsements.", zh: "規則怎麼對到 OWASP、MITRE ATLAS、NIST AI RMF 和法規。這些對應是 ATR 自己標的，框架方沒有審過。" },
  implement: { en: "Engines, integrations, the conformance suite, and which part of ATR each adopter uses.", zh: "引擎、整合、符規測試套件，還有每個採用者用了 ATR 的哪一塊。" },
  evidence: { en: "What a deployment can show an auditor, and how the auditor checks it against public material.", zh: "用了 ATR 的單位能拿什麼給稽核員看，稽核員又怎麼用公開資料去驗。" },
  taxonomies: { en: "The ATD technique catalog and the public threat feed.", zh: "ATD（Agentic Threat Detection）技法目錄，和公開的威脅情資。" },
  help: { en: "Common questions, who to contact about what, the privacy notice and the terms.", zh: "常見問題、什麼事該找誰，還有隱私說明和使用條款。" },
  governance: { en: "Who maintains ATR, how decisions are made, how to contribute and how to cite.", zh: "誰維護 ATR、怎麼做決定、怎麼貢獻、怎麼引用。" },
};

export default async function DocsOverviewPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const versions = await loadVersionLabels();
  const spec = getSpecMeta();
  const stats = loadSiteStats();

  return (
    <Phrased>
    <DocsShell
      locale={locale}
      path="/docs"
      eyebrow={zh ? "I. 標準" : "I. Standard"}
      title={zh ? "文件總覽" : "Documentation overview"}
      lead={
        zh
          ? "ATR（Agent Threat Rules）是偵測 AI agent 攻擊的開放規則，正邁向開放標準。文件主要講三件事，規格怎麼寫、規則有哪些、引擎怎麼證明自己照規格做。"
          : "ATR (Agent Threat Rules) is a set of open rules for detecting threats to AI agents, on its way to an open standard. It has a specification and a versioned set of rules. It also has a test suite any engine can run to show it conforms."
      }
      generatedAt={versions.generatedAt}
    >
      <GlanceTable
        rows={[
          { label: zh ? "規格" : "Specification", value: <Link href={`${prefix}/spec`} className="text-blue hover:underline underline-offset-4">{spec.specVersion} · {spec.status}</Link> },
          { label: zh ? "規則" : "Rules", value: zh ? `${stats.ruleCount} 條` : `${stats.ruleCount}` },
          { label: zh ? "發布" : "Release", value: `${versions.npmVerified ? "npm" : "package.json"} ${versions.npm}` },
          { label: zh ? "識別碼" : "Identifiers", value: zh ? "ATR-YYYY-NNNNN，發布後不會改號" : "ATR-YYYY-NNNNN, never reassigned once published" },
          { label: zh ? "授權" : "License", value: "MIT" },
          { label: zh ? "治理" : "Governance", value: zh ? "三位維護者，Adam Lin 最後拍板" : "Three maintainers; Adam Lin makes the final call" },
        ]}
      />

      <div className="mt-8 flex flex-col gap-3">
        <Callout label={zh ? "狀態" : "Status"}>
          {zh
            ? "參考引擎是 TypeScript 寫的，發布在 npm。Python 引擎 pyatr 0.5.0 在 2026-11-04 發布，enforce、alert、hunt 三條車道都有。Go 引擎做到骨架和介面定義。"
            : "The reference engine is the TypeScript one on npm. The Python engine, pyatr 0.5.0, was released on 2026-11-04 with the enforce, alert and hunt lanes. The Go engine has a skeleton and an interface contract so far."}
        </Callout>
        <Callout label={zh ? "狀態" : "Status"}>
          {zh
            ? "符合規格（符規）的測試套件放在 repo 的 conformance/ 目錄。下一步是讓三個獨立的引擎把測試全部跑過，也就是套件 README 定義的 L2。"
            : "The conformance suite is in the repository under conformance/. The next goal is three independent engines passing L2, as the suite's README defines it."}
        </Callout>
      </div>

      <section className="mt-14">
        <h2 className="text-[26px] md:text-[32px] text-ink">{zh ? "文件結構" : "How the documentation is organized"}</h2>
        <div className="mt-5 grid sm:grid-cols-2 border-t border-l border-fog">
          {DOCS_SECTIONS.map((s) => (
            <Link key={s.key} href={`${prefix}${s.links[0].path}`} className="p-6 border-r border-b border-fog bg-white/40 hover:bg-ash transition-colors">
              <div className="font-data text-[13px] text-mist">{s.numeral}.</div>
              <div className="mt-1 text-[18px] text-ink">{pick(s.label, locale)}</div>
              <p className="mt-2 text-[15px] leading-[1.6] text-stone">{pick(SECTION_NOTES[s.key], locale)}</p>
              <div className="mt-3 font-data text-[13px] text-mist">{s.links.length} {zh ? "頁" : s.links.length === 1 ? "page" : "pages"}</div>
            </Link>
          ))}
        </div>
      </section>

      <section className="mt-14">
        <h2 className="text-[26px] md:text-[32px] text-ink">{zh ? "給機器讀的" : "For machines"}</h2>
        <ul className="mt-4 border-t border-fog">
          {[
            { href: "/llms.txt", label: "llms.txt", note: zh ? "給 AI agent 讀的全站索引" : "Site index for AI agents" },
            { href: "/rules/index.json", label: "rules/index.json", note: zh ? "每條規則，連同 maturity、車道和對應" : "Every rule with maturity, lanes and mappings" },
            { href: "/rules/index.csv", label: "rules/index.csv", note: zh ? "同一份資料的 CSV" : "The same data as CSV" },
          ].map((x) => (
            <li key={x.href} className="flex justify-between gap-4 py-3 border-b border-fog">
              <a href={x.href} className="font-data text-[14px] text-blue hover:underline underline-offset-4">{x.label}</a>
              <span className="text-[15px] text-stone">{x.note}</span>
            </li>
          ))}
        </ul>
      </section>
    </DocsShell>
    </Phrased>
  );
}
