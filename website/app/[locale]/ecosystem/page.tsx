import { Reveal } from "@/components/Reveal";
import { locales, type Locale } from "@/lib/i18n";
import {
  loadAdopters,
  loadAdoptersVerification,
  adoptionKind,
  prOpenedBy,
  kindLabel,
  kindDescription,
  adopterLogoUrl,
  LISTED_KINDS,
  type Adopter,
  type AdoptionKind,
  type ListedKind,
  type IntegrationType,
} from "@/lib/adopters";
import { COMPONENTS, loadMatrix } from "@/lib/integration-matrix";
import { adopterIntegrationText } from "@/lib/adopters-zh";
import {
  IntegrationTypeIcon,
  integrationTypeLabel,
  integrationTypeHint,
} from "@/components/IntegrationTypeIcon";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Phrased from "@/components/Phrased";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ locale: string }>;
}): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/ecosystem",
    title: "Ecosystem: where ATR has been merged",
    description:
      "Open-source projects whose maintainers merged pull requests from Agent Threat Rules (ATR), tools others built on ATR, and the docs and lists that name it. Every entry links to public evidence.",
  });
}

export default async function EcosystemPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const adopters = loadAdopters();
  const verification = loadAdoptersVerification();

  // The page lists what has landed: entries whose Status is "shipped".
  // In-review and planning entries stay tracked in ADOPTERS.md and are not listed.
  const everyEntry: Adopter[] = [
    ...adopters.tierS,
    ...adopters.tier1,
    ...adopters.tier2,
    ...adopters.tier3,
    ...adopters.tier4,
  ];

  // Sections go by what each entry is (lib/adopters.ts adoptionKind), not by
  // tier: a pull request merged into the other project, a tool in its author's
  // own repository, a listing in the project's docs. Empty sections are dropped.
  const allSections: Array<{ kind: ListedKind; entries: Adopter[] }> = LISTED_KINDS.map((kind) => ({
    kind,
    entries: everyEntry.filter((a) => adoptionKind(a) === kind),
  }));
  const sections = allSections.filter((s) => s.entries.length > 0);
  // Commercial is rendered after a separator so it reads as "vendors offering
  // hosted ATR" rather than one more section of the list above.
  const commercial: Adopter[] = everyEntry.filter((a) => adoptionKind(a) === "commercial");
  const shippedCount =
    sections.reduce((n, s) => n + s.entries.length, 0) + commercial.length;
  // Organisations whose own maintainer wrote the listed pull request, as
  // ADOPTERS.md states on those entries.
  const selfWritten = everyEntry
    .filter((a) => a.status === "shipped" && prOpenedBy(a) === "project")
    .map((a) => a.org);
  // Listings name ATR without using a component of it, and have their own
  // section below, so the component table leaves them out.
  const matrix = loadMatrix().filter((r) => r.status === "shipped" && r.component !== "listing");
  const byComponent = COMPONENTS.map((component) => ({
    component,
    names: matrix.filter((r) => r.component === component.key).map((r) => r.name),
  })).filter((g) => g.names.length > 0);
  const selfWrittenEn =
    selfWritten.length > 1
      ? `${selfWritten.slice(0, -1).join(", ")} and ${selfWritten[selfWritten.length - 1]}`
      : selfWritten.join("");

  return (
    <Phrased>
    <div className="pt-20 pb-16 px-6 md:px-14">
      {/* Header */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "生態系" : "Ecosystem"}
        </div>
      </Reveal>
      <Reveal delay={0.1}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] font-medium mb-5">
          {zh ? "ATR 進了哪些開源專案。" : "Where ATR has been merged."}
        </h1>
      </Reveal>
      <Reveal delay={0.2}>
        <p className="text-base text-stone mb-3 max-w-[640px]">
          {zh
            ? "Cisco、Microsoft、Gen Digital 的開源專案裡，現在都有 ATR 的東西，是那些專案自己的維護者看過以後收進去的。下面分三種。對方真的把 ATR 的東西收進自己專案的，排最前面。別人拿 ATR 做出來的工具其次。只在文件或清單裡提到的，放最後。每一筆都附公開的 pull request 或 repo 連結，點進去就能自己查。"
            : "Open-source projects at Cisco, Microsoft and Gen Digital now carry ATR work, merged by those projects' own maintainers. The entries below come in three kinds. First, the projects that took ATR rules, patterns, mappings or code into their own repository. Then the tools others built on ATR. Last, the docs and lists that name it. Every entry links to a public pull request or repository you can check yourself."}
        </p>
      </Reveal>
      <Reveal delay={0.22}>
        <p className="text-base text-stone mb-3 max-w-[640px]">
          {zh
            ? "清單整理自 ADOPTERS.md，每張卡片都標了 PR 是誰開的。"
            : "The list is drawn from ADOPTERS.md, and every card says who opened the pull request."}
          {selfWritten.length > 0 &&
            (zh
              ? `${selfWritten.join("、")} 這 ${selfWritten.length} 筆是對方維護者自己動手寫的。`
              : ` The ${selfWrittenEn} ${selfWritten.length > 1 ? "entries were" : "entry was"} written into the project's own repository by its own maintainer.`)}
          {zh
            ? "你的專案也用了 ATR 的話，送一個 PR 把它加進 ADOPTERS.md。格式對、附得出公開的證據連結，我們就合併。"
            : " If your project uses ATR, open a PR to add it to ADOPTERS.md. A PR that matches the schema and carries a verifiable evidence link gets merged."}
        </p>
      </Reveal>
      <Reveal delay={0.25}>
        <p className="font-data text-xs text-stone tracking-wide mb-5">
          {zh ? "下方列出" : "Listed below"}: <span className="text-ink font-bold">{shippedCount}</span> {zh ? "筆" : "entries"}
          {sections.map(({ kind, entries }) => (
            <span key={kind}>
              {" · "}
              {kindLabel(kind, locale)} {entries.length}
            </span>
          ))}
          {" · "}
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/ADOPTERS.md"
            target="_blank"
            rel="noopener noreferrer"
            className="hover:underline"
          >
            ADOPTERS.md →
          </a>
          {verification && (
            <>
              {" · "}
              <a
                href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/data/adopters-verification.json"
                target="_blank"
                rel="noopener noreferrer"
                className="text-green hover:underline"
                title={
                  zh
                    ? "scripts/verify-adopters.mjs 每週把每個證據連結拿去 GitHub 再查一次，shipped 的要是 MERGED，in-review 的要是 OPEN"
                    : "scripts/verify-adopters.mjs re-checks every evidence link against GitHub weekly: shipped must be MERGED, in-review must be OPEN"
                }
              >
                {zh
                  ? `${verification.verifiedAt} 把 ADOPTERS.md 全部 ${verification.total} 筆的證據連結拿去 GitHub 再查一次，${verification.ok}/${verification.total} 通過`
                  : `evidence for all ${verification.total} entries in ADOPTERS.md re-verified against GitHub ${verification.verifiedAt}: ${verification.ok}/${verification.total}`}
              </a>
            </>
          )}
        </p>
      </Reveal>

      {/* Integration-shape legend — the Type field decoded for engineers */}
      <Reveal delay={0.28}>
        <div className="grid grid-cols-2 md:grid-cols-3 gap-x-8 gap-y-3 mb-10 max-w-[820px]">
          {(
            [
              "engine",
              "rule-import",
              "category-subset",
              "adapter",
              "reference",
              "sidecar-proxy",
            ] as IntegrationType[]
          ).map((ty) => (
            <div key={ty} className="flex items-start gap-2">
              <IntegrationTypeIcon
                type={ty}
                size={14}
                className="text-stone mt-[3px] shrink-0"
              />
              <div>
                <span className="font-data text-[12px] text-ink">
                  {integrationTypeLabel(ty, locale)}
                </span>
                <span className="block text-[12px] text-stone leading-snug">
                  {integrationTypeHint(ty, locale)}
                </span>
              </div>
            </div>
          ))}
        </div>
      </Reveal>

      {/* Which part of ATR each listed project uses (lib/integration-matrix.ts). */}
      <section id="components" className="mb-12 scroll-mt-28">
        <Reveal>
          <div className="text-[13px] text-stone mb-1">{zh ? "接的是 ATR 的哪一塊" : "Which part of ATR they use"}</div>
        </Reveal>
        <Reveal delay={0.05}>
          <dl className="mt-4 border-t border-ink">
            {byComponent.map(({ component, names }) => (
              <div key={component.key} className="grid md:grid-cols-[240px_minmax(0,1fr)] gap-x-8 gap-y-1 py-4 border-b border-fog">
                <dt>
                  <div className="text-[16px] leading-snug text-ink">{zh ? component.label.zh : component.label.en}</div>
                  {component.repoPath && (
                    <a href={`https://github.com/Agent-Threat-Rule/agent-threat-rules/tree/main/${component.repoPath}`} target="_blank" rel="noopener noreferrer" className="font-data text-[12px] text-stone hover:text-ink hover:underline">
                      {component.repoPath}/
                    </a>
                  )}
                </dt>
                <dd className="max-w-[640px]">
                  <p className="text-[15px] leading-[1.7] text-graphite">{zh ? component.note.zh : component.note.en}</p>
                  <p className="mt-1 text-[14px] leading-[1.7] text-ink">{names.join(zh ? "、" : ", ")}</p>
                </dd>
              </div>
            ))}
          </dl>
        </Reveal>
      </section>

      {/* One section per kind of entry: merged, independent tools, listings */}
      {sections.map(({ kind, entries }) => (
        <section key={kind} className="mb-12">
          <Reveal>
            <div className="text-[13px] text-stone mb-1">
              {kindLabel(kind, locale)} ({entries.length})
            </div>
          </Reveal>
          <Reveal delay={0.05}>
            <p className="text-sm text-stone mb-5 max-w-[680px]">
              {kindDescription(kind, locale)}
            </p>
          </Reveal>
          {entries.length === 0 ? (
            <Reveal delay={0.1}>
              <div className="border border-dashed border-fog px-5 py-6 text-sm text-stone">
                {zh
                  ? "這一類還沒有紀錄，歡迎把你的專案加進來"
                  : "Nothing in this section yet. Add yours:"}{" "}
                <a
                  href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/ADOPTERS.md"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-blue hover:underline"
                >
                  ADOPTERS.md
                </a>
              </div>
            </Reveal>
          ) : (
            <Reveal delay={0.1}>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-fog">
                {entries.map((a) => (
                  <article key={a.name} className="bg-paper p-6 md:p-7 min-w-0">
                    <div className="flex items-start gap-3 mb-3">
                      {adopterLogoUrl(a) && (
                        <img
                          src={adopterLogoUrl(a)}
                          alt=""
                          width={28}
                          height={28}
                          loading="lazy"
                          referrerPolicy="no-referrer"
                          className="ring-1 ring-fog shrink-0"
                        />
                      )}
                      <h2 className="font-display text-base font-semibold text-ink flex-1 min-w-0 break-words">
                        <BreakableName name={a.name} />
                      </h2>
                      <StatusBadge kind={adoptionKind(a)} zh={zh} />
                    </div>
                    <p className="text-[13px] leading-[1.7] text-stone mb-3">
                      {a.org}
                      {a.since && (
                        <>
                          {" · "}
                          {zh ? "自" : "since"} {a.since}
                        </>
                      )}
                      {" · "}
                      <span
                        className="text-ink/70 inline-flex items-center gap-1 align-middle"
                        title={integrationTypeHint(a.type, locale)}
                      >
                        <IntegrationTypeIcon type={a.type} size={12} className="shrink-0" />
                        {integrationTypeLabel(a.type, locale)}
                      </span>
                      {prOpenedBy(a) && (
                        <>
                          {" · "}
                          <span className="text-ink/70 normal-case">
                            {prOpenedBy(a) === "atr"
                              ? zh ? "PR 由 ATR 維護者開出" : "PR opened by the ATR maintainer"
                              : zh ? "PR 由對方維護者開出" : "PR opened by the project's own maintainer"}
                          </span>
                        </>
                      )}
                      {verification?.okByName[a.name] && (
                        <>
                          {" · "}
                          <span
                            className="text-green normal-case"
                            title={
                              zh
                                ? "上次自動檢查時，這個連結在 GitHub 上的狀態跟這裡寫的一樣"
                                : "On the last automated re-check, the GitHub state of this evidence matched the declared status"
                            }
                          >
                            {zh
                              ? `連結查過 ${verification.verifiedAt}`
                              : `verified ${verification.verifiedAt}`}
                          </span>
                        </>
                      )}
                    </p>
                    <p className="text-[15px] text-graphite leading-[1.7] mb-4">
                      {adopterIntegrationText(a, locale)}
                    </p>
                    {a.categories && a.categories.length > 0 && (
                      <p className="font-data text-[12px] text-stone mb-2">
                        {zh ? "類別：" : "Categories:"}{" "}
                        {a.categories.map((c) => (
                          <span key={c} className="text-ink mr-2">
                            {c}
                          </span>
                        ))}
                      </p>
                    )}
                    <a
                      href={a.evidence}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="font-data text-xs text-blue hover:underline"
                    >
                      {zh ? "證據連結 →" : "Evidence →"}
                    </a>
                  </article>
                ))}
              </div>
            </Reveal>
          )}
        </section>
      ))}

      {/* Tier 4 — commercial implementations, visually separated */}
      {commercial.length > 0 && (
        <section className="border-t border-fog pt-10 mt-4 mb-12">
          <Reveal>
            <div className="text-[13px] text-stone mb-1">
              {kindLabel("commercial", locale)} ({commercial.length})
            </div>
          </Reveal>
          <Reveal delay={0.05}>
            <p className="text-sm text-stone mb-5 max-w-[680px]">
              {kindDescription("commercial", locale)}
            </p>
          </Reveal>
          <Reveal delay={0.1}>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-px bg-fog">
              {commercial.map((a) => (
                <article key={a.name} className="bg-paper p-6 md:p-7 min-w-0">
                  <div className="flex items-start gap-3 mb-3">
                    {adopterLogoUrl(a) && (
                      <img
                        src={adopterLogoUrl(a)}
                        alt=""
                        width={28}
                        height={28}
                        loading="lazy"
                        referrerPolicy="no-referrer"
                        className="ring-1 ring-fog shrink-0"
                      />
                    )}
                    <h2 className="font-display text-base font-semibold text-ink flex-1 min-w-0 break-words">
                      {a.name}
                    </h2>
                    <StatusBadge kind={adoptionKind(a)} zh={zh} />
                  </div>
                  <p className="text-[13px] leading-[1.7] text-stone mb-3">
                    {a.org}
                  </p>
                  <p className="text-sm text-stone leading-relaxed mb-3">{adopterIntegrationText(a, locale)}</p>
                  <a
                    href={a.evidence}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-data text-xs text-blue hover:underline"
                  >
                    {zh ? "前往 →" : "Visit →"}
                  </a>
                </article>
              ))}
            </div>
          </Reveal>
        </section>
      )}

      {/* How an engine declares conformance: the full procedure is on the conformance page. */}
      <Reveal>
        <div id="self-certify" className="mt-12 border-t border-ink pt-6 scroll-mt-28">
          <h3 className="font-title text-[22px] text-ink">{zh ? "你的引擎要宣告符合規格" : "Declaring that your engine conforms"}</h3>
          <p className="mt-3 text-[15px] leading-[1.75] text-graphite max-w-[640px]">
            {zh
              ? "先在自己的機器上跑完符規測試套件，再送 PR 到 ADOPTERS.md，寫上規格版本、整合日期、公開的證據連結和你宣告的等級。不用送審，也不收費。"
              : "Run the conformance suite on your own machine, then open a pull request against ADOPTERS.md with the spec version, the integration date, a public evidence link and the level you declare. There is no review board and no fee."}{" "}
            <a href={`/${locale}/conformance`} className="text-blue hover:underline">{zh ? "看等級和測試套件" : "The levels and the suite"}</a>
          </p>
        </div>
      </Reveal>

      {/* Two-path CTA — Integration Request issue (in-flight) or ADOPTERS PR (public) */}
      <Reveal>
        <div className="mt-12 border border-fog px-6 py-6 grid grid-cols-1 md:grid-cols-2 gap-6">
          <div>
            <div className="text-[13px] text-stone mb-2">
              {zh ? "正在規劃整合" : "Planning an integration"}
            </div>
            <h3 className="font-display text-base font-semibold text-ink mb-2">
              {zh ? "開一個 Integration Request issue" : "Open an Integration Request issue"}
            </h3>
            <p className="text-sm text-stone mb-3 leading-relaxed">
              {zh
                ? "還在想怎麼接的話走這條。可以請維護者帶你讀 spec、看你的設計、給你那個語言的範例，或先聊聊整合要怎麼做。七天內會回。"
                : "Take this path if you want a spec walkthrough, a design review, sample code for your language, or a conversation about the shape of your integration. Maintainers respond within seven days. "}
            </p>
            <a
              href="https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new?template=integration-request.yml"
              target="_blank"
              rel="noopener noreferrer"
              className="font-data text-xs text-blue hover:underline"
            >
              {zh ? "開 issue →" : "Open issue →"}
            </a>
          </div>
          <div>
            <div className="text-[13px] text-stone mb-2">
              {zh ? "已經公開" : "Already public"}
            </div>
            <h3 className="font-display text-base font-semibold text-ink mb-2">
              {zh ? "提 PR 加進 ADOPTERS.md" : "Open a PR against ADOPTERS.md"}
            </h3>
            <p className="text-sm text-stone mb-3 leading-relaxed">
              {zh
                ? "整合已經公開、別人查得到，就直接送 PR。格式對、附上證據連結，我們就合併。"
                : "If your integration is public and verifiable, take this path. An entry that matches the schema and carries a verifiable evidence link gets merged."}
            </p>
            <a
              href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/ADOPTERS.md"
              target="_blank"
              rel="noopener noreferrer"
              className="font-data text-xs text-blue hover:underline"
            >
              ADOPTERS.md →
            </a>
          </div>
        </div>
      </Reveal>

      {/* Badge */}
      <Reveal>
        <div className="mt-10 mb-3">
          <div className="text-[13px] text-stone mb-2">
            {zh ? "徽章" : "Badge"}
          </div>
          <p className="text-sm text-stone mb-3 max-w-[480px]">
            {zh
              ? "你的專案已經內建 ATR 了嗎？把這個徽章放進 README，用你專案的人就知道，你的偵測跟的是一套有版本、誰都能審的公開標準。"
              : "Does your project ship ATR? Add this badge to your README. It tells downstream users that your detections track a versioned standard that peers can review."}
          </p>
        </div>
      </Reveal>
      <Reveal delay={0.05}>
        <div className="border border-fog p-5">
          <div className="mb-3">
            <img
              src="https://img.shields.io/badge/ATR-Integrated-2563EB?style=flat&logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA0MCAzNiIgZmlsbD0id2hpdGUiPjxwYXRoIGQ9Ik0yMCAwTDQwIDM2SDMwTDIwIDE4TDEwIDM2SDBMMjAgMFoiLz48L3N2Zz4=&logoColor=white"
              alt="ATR Integrated"
              className="h-6"
            />
          </div>
          <div className="font-data text-xs text-stone mb-1">Markdown:</div>
          <div className="bg-ash border border-fog px-4 py-3 font-data text-xs text-ink overflow-x-auto">
            [![ATR Integrated](https://img.shields.io/badge/ATR-Integrated-2563EB?style=flat)](https://agentthreatrule.org/ecosystem)
          </div>
        </div>
      </Reveal>
    </div>
    </Phrased>
  );
}

/** A repository name may break after its slash or a hyphen, never inside a word. */
function BreakableName({ name }: { name: string }) {
  return (
    <>
      {name.split(/(?<=[/-])/).map((part, i) => (
        <span key={i}>{i > 0 && <wbr />}{part}</span>
      ))}
    </>
  );
}

function StatusBadge({ kind, zh }: { kind: AdoptionKind; zh: boolean }) {
  const LIVE = "font-data text-[12px] text-green bg-green/10 px-2 py-0.5 mt-1 shrink-0 whitespace-nowrap";
  const PENDING = "font-data text-[12px] text-stone bg-fog/40 px-2 py-0.5 mt-1 shrink-0 whitespace-nowrap";
  const badges: Record<AdoptionKind, { en: string; zh: string; className: string }> = {
    merged: { en: "merged", zh: "已合併", className: LIVE },
    independent: { en: "published", zh: "已發布", className: LIVE },
    listed: { en: "listed", zh: "已收錄", className: LIVE },
    commercial: { en: "available", zh: "已推出", className: LIVE },
    "in-review": { en: "in review", zh: "審查中", className: PENDING },
    planning: { en: "planning", zh: "規劃中", className: PENDING },
  };
  const b = badges[kind];
  return <span className={b.className}>{zh ? b.zh : b.en}</span>;
}
