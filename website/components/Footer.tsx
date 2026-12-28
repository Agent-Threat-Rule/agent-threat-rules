import Link from "next/link";
import type { Locale } from "@/lib/i18n";
import { loadSiteStats } from "@/lib/stats";
import { getSpecMeta } from "@/lib/spec-meta";
import { loadVersionLabels, NPM_PACKAGE_URL } from "@/lib/versions";
import { FOOTER_EXTRA, NAV_GROUPS, pick } from "@/lib/site-nav";
import Phrased from "@/components/Phrased";

const REPO = "https://github.com/Agent-Threat-Rule/agent-threat-rules";

/**
 * Site index footer: the same five groups as the header, plus pages kept out
 * of the header, plus contact. The bottom row carries the three version labels
 * and the rule counts with what each counts.
 */
export async function Footer({ locale }: { locale: Locale }) {
  const prefix = `/${locale}`;
  const zh = locale === "zh";
  const stats = loadSiteStats();
  const specVersion = getSpecMeta().specVersion;
  const versions = await loadVersionLabels();
  const linkClass = "text-[15.5px] leading-snug text-stone hover:text-ink transition-colors";

  return (
    <Phrased>
    <footer lang={zh ? "zh-Hant" : "en"} className="border-t border-fog">
      <div className="sheet px-6 md:px-14 pt-14 pb-10">
        <div className="lab-kicker !mb-10">{zh ? "網站索引" : "Site index"}</div>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-x-6 gap-y-10">
          {NAV_GROUPS.map((group) => (
            <div key={group.key}>
              <div className="text-[17px] text-ink mb-3.5">{pick(group.label, locale)}</div>
              <ul className="flex flex-col gap-2.5">
                {group.links.map((link) => (
                  <li key={link.path}>
                    <Link href={`${prefix}${link.path}`} className={linkClass}>
                      {pick(link.label, locale)}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          ))}
          <div>
            <div className="text-[17px] text-ink mb-3.5">{zh ? "更多" : "More"}</div>
            <ul className="flex flex-col gap-2">
              {FOOTER_EXTRA.map((link) => (
                <li key={link.path}>
                  <Link href={`${prefix}${link.path}`} className={linkClass}>
                    {pick(link.label, locale)}
                  </Link>
                </li>
              ))}
              <li><a href={REPO} className={linkClass}>GitHub</a></li>
              <li><a href={NPM_PACKAGE_URL} className={linkClass}>npm</a></li>
            </ul>
          </div>
        </div>

        <div className="mt-14 pt-7 border-t border-ink flex flex-col md:flex-row md:items-start gap-5 md:gap-12 text-[14.5px] text-stone">
          <img src="/atr-logo-ink.png" alt="ATR" className="h-9 w-auto self-start" />
          <div className="space-y-1.5">
            <div className="flex flex-wrap gap-x-4 gap-y-1">
              <Link href={`${prefix}/spec`} className="hover:text-ink">{zh ? "ATR 規格" : "ATR specification"} {specVersion}</Link>
              <a href={NPM_PACKAGE_URL} className="hover:text-ink">{versions.npmVerified ? "npm" : "package.json"} {versions.npm}</a>
              <Link href={`${prefix}/citations`} className="hover:text-ink">{zh ? "論文 DOI" : "Paper DOI"} 10.5281/zenodo.19178002</Link>
              <span>{zh ? "頁面產生於" : "Page generated"} {versions.generatedAt}</span>
            </div>
            <div className="flex flex-wrap gap-x-4 gap-y-1">
              <Link href={`${prefix}/rules`} className="hover:text-ink">{zh ? `${stats.ruleCount} 條生效規則` : `${stats.ruleCount} effective rules`}</Link>
              <span>{zh ? "MIT 授權 · 邁向開放標準" : "MIT licensed · toward an open standard"}</span>
              <a href="mailto:contact@agentthreatrule.org" className="hover:text-ink">contact@agentthreatrule.org</a>
            </div>
          </div>
        </div>
      </div>
    </footer>
    </Phrased>
  );
}
