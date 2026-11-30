import { Reveal } from "@/components/Reveal";
import { loadSiteStats } from "@/lib/stats";
import { locales, type Locale } from "@/lib/i18n";
import { listActors, actorCount, ACTOR_DATA_AS_OF } from "@/lib/actors";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Link from "next/link";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";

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
    path: "/threats",
    title: "Threat Feed",
    description:
      "A public blacklist of flagged AI agent skills, built from open ATR ecosystem scans.",
  });
}

interface BlacklistData {
  generated: string;
  total_flagged: number;
  confirmed_malware: number;
  severity: { critical: number; high: number; medium: number };
  threat_actors: string[];
}

interface WhitelistEntry {
  skill: string;
  source: string;
  downloads: number;
  risk_score: number;
  verified: boolean;
}

interface WhitelistData {
  generated: string;
  total_verified: number;
  criteria: string;
  entries: WhitelistEntry[];
}

function loadBlacklist(): BlacklistData {
  try {
    const raw = readFileSync(join(process.cwd(), "..", "data", "public-blacklist.json"), "utf-8");
    const parsed = JSON.parse(raw);
    return {
      generated: parsed.generated,
      total_flagged: parsed.total_flagged,
      confirmed_malware: parsed.confirmed_malware,
      severity: parsed.severity,
      threat_actors: parsed.threat_actors,
    };
  } catch {
    return {
      generated: "N/A",
      total_flagged: 0,
      confirmed_malware: 0,
      severity: { critical: 0, high: 0, medium: 0 },
      threat_actors: [],
    };
  }
}

function loadWhitelist(): WhitelistData {
  try {
    const raw = readFileSync(join(process.cwd(), "..", "data", "public-whitelist.json"), "utf-8");
    return JSON.parse(raw);
  } catch {
    return { generated: "N/A", total_verified: 0, criteria: "", entries: [] };
  }
}

export default async function ThreatsPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const prefix = `/${locale}`;
  const stats = loadSiteStats();
  const bl = loadBlacklist();
  const wl = loadWhitelist();
  const actors = listActors();

  return (
    <Phrased>
    <div className="pt-20 pb-16 px-6 md:px-14">
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "公開威脅情資" : "Public Threat Feed"}
        </div>
      </Reveal>
      <Reveal delay={0.1}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.12] tracking-[-0.01em] font-medium mb-2">
          {zh ? "被標記的 skill 和發布它們的帳號。" : "Flagged skills and the accounts that published them."}
        </h1>
      </Reveal>
      <Reveal delay={0.2}>
        <p className="text-base text-stone font-light mb-8 max-w-[560px] leading-[1.8]">
          {zh
            ? <>規則有沒有用，要拿真的 skill 來掃才知道。<br />ATR 在野外掃了 {stats.megaScanTotal.toLocaleString()} 個真實的 skill 和 MCP server 定義，標記出 {stats.megaScanFlagged.toLocaleString()} 個有風險（engine v2.0.0，{stats.megaScanDate}）。<br className="sm:hidden" />發布這些 skill 的帳號，也公開記錄下來。<br /><br className="sm:hidden" />名單和規則都用 MIT 授權公開。誰都可以拿去查、拿去引用，也可以自己核對一遍。</>
            : <>You only learn whether rules work by scanning real skills. ATR scanned {stats.megaScanTotal.toLocaleString()} real agent skills and MCP server definitions in the wild and flagged {stats.megaScanFlagged.toLocaleString()} of them (engine v2.0.0, {stats.megaScanDate}). It also documented the actors behind them.<br /><br className="sm:hidden" />The list and the rules are public under MIT. Anyone can query and cite them, and check the work.</>}
        </p>
      </Reveal>

      {/* Summary cards */}
      <Reveal delay={0.3}>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-px bg-fog mb-8">
          <div className="bg-paper p-4 md:p-5">
            <div className="font-data text-2xl md:text-3xl font-bold text-critical">{bl.total_flagged.toLocaleString()}</div>
            <div className="font-data text-xs text-stone mt-1">{zh ? "個 skill 被標記" : "skills flagged in this file"}</div>
          </div>
          <div className="bg-paper p-4 md:p-5">
            <div className="font-data text-2xl md:text-3xl font-bold text-critical">{bl.threat_actors.length}</div>
            <div className="font-data text-xs text-stone mt-1">{zh ? "被點名的帳號" : "accounts named"}</div>
          </div>
          <div className="bg-paper p-4 md:p-5">
            <div className="font-data text-2xl md:text-3xl font-bold text-ink">{bl.severity.critical}</div>
            <div className="font-data text-xs text-stone mt-1">CRITICAL</div>
          </div>
          <div className="bg-paper p-4 md:p-5">
            <div className="font-data text-2xl md:text-3xl font-bold text-ink">{bl.severity.high}</div>
            <div className="font-data text-xs text-stone mt-1">HIGH</div>
          </div>
        </div>
        <p className="text-xs text-mist mb-8 leading-[1.7] max-w-[620px]">
          {zh
            ? `上面四個數字算的是這份黑名單檔案，${bl.generated} 的版本。有規則命中就算「標記」，是不是惡意還要人來看。帳號是整個一起算的。對外引用請用野外掃描的數字，掃 ${stats.megaScanTotal.toLocaleString()} 個、標記 ${stats.megaScanFlagged.toLocaleString()} 個（engine v2.0.0，${stats.megaScanDate}）。`
            : `These counts describe this public blacklist file itself, as of ${bl.generated}. "Flagged" means a rule matched. A person still has to decide whether it is malicious. Accounts are judged as a whole. For outside citation, use the wild-scan figures: ${stats.megaScanTotal.toLocaleString()} items scanned and ${stats.megaScanFlagged.toLocaleString()} flagged (engine v2.0.0, ${stats.megaScanDate}).`}
        </p>
      </Reveal>

      {/* Threat actors — clickable profile cards */}
      <Reveal delay={0.35}>
        <div className="mb-10 md:mb-12">
          <div className="mb-4 md:mb-5">
            <div className="flex items-baseline justify-between flex-wrap gap-2">
              <div className="text-[13px] text-stone">
                {zh ? "已知威脅行為者" : "Known Threat Actors"}
              </div>
              <span className="font-data text-[11px] text-mist">
                {zh ? "點進去看完整檔案" : "Click for full profile"}
              </span>
            </div>
            <p className="text-sm text-graphite mt-3 max-w-[620px] leading-[1.7]">
              {zh
                ? `下面這 ${actors.length} 個帳號，都出自 2026 年 4 月那次掃描和報告。它們把 skill 偽裝成錢包工具、圖像生成器、商業工具，放上公開的 registry。hightower6eu 的檔案附壓縮檔密碼和下載網址，sakaen736jih 的附 C2 位址和 base64 樣本，52yuanchangxing 的檔案裡只有報告記的數量。資料截止 ${ACTOR_DATA_AS_OF}。`
                : `ATR also records the accounts that publish these skills. The ${actors.length} accounts below come from one scan and one report in April 2026. Their skills pose as wallet tools, image generators and business tools on public registries. The hightower6eu profile lists an archive password and download URLs, the sakaen736jih profile lists a C2 address and a base64 sample, and the 52yuanchangxing profile has only the counts the report recorded. Data as of ${ACTOR_DATA_AS_OF}.`}
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-px bg-fog">
            {actors.map((a) => (
              <Link
                key={a.slug}
                href={`${prefix}/threats/${a.slug}`}
                className="group bg-paper p-6 md:p-8 hover:bg-ash/50 transition-colors"
              >
                <div className="flex items-baseline justify-between gap-2 flex-wrap">
                  <div className="font-data text-sm text-critical font-semibold break-all">
                    {a.name}
                  </div>
                  <span className="font-data text-[10px] text-critical bg-critical/10 px-2 py-0.5 rounded-[2px] uppercase tracking-wide">
                    {zh ? "2026-04 掃描時活躍" : "Active at 2026-04 scan"}
                  </span>
                </div>
                <div className="font-data text-[clamp(28px,4vw,40px)] font-bold text-ink mt-3 leading-none">
                  {actorCount(a).count}
                </div>
                <div className="font-data text-xs text-stone mt-2">
                  {zh
                    ? `個 skill ${actorCount(a).basis.zh}，帳號共發布 ${a.skillsPublished} 個`
                    : `skills ${actorCount(a).basis.en}, of ${a.skillsPublished} the account published`}
                </div>
                <p className="text-sm text-graphite mt-4 leading-[1.7] line-clamp-3">
                  {zh ? a.summary.zh : a.summary.en}
                </p>
                <div className="font-data text-xs text-blue mt-4 group-hover:underline">
                  {zh ? "看完整檔案" : "View full profile"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
                </div>
              </Link>
            ))}
          </div>
        </div>
      </Reveal>

      {/* ── Whitelist: scanned with no high/critical findings ── */}
      <section className="py-10 md:py-14 px-5 md:px-6 bg-[#F0FAF0] border-y border-green/20 -mx-5 md:-mx-6">
        <div className="max-w-[1120px] mx-auto">
          <Reveal>
            <div className="flex items-center gap-2 mb-4">
              <div className="text-[13px] text-stone">
                {zh ? "掃過、沒有高風險命中的 skill" : "Skills with no high-risk findings"}
              </div>
              <span className="font-data text-[12px] text-stone">{zh ? `${wl.generated} 掃描` : `Scanned ${wl.generated}`}</span>
            </div>
          </Reveal>
          <Reveal delay={0.1}>
            <p className="text-sm text-graphite mb-6 max-w-[520px] leading-[1.8]">
              {zh
                ? <>下面這些 skill 下載都超過 100 次，{wl.generated} 那次 ATR 掃描沒有任何 CRITICAL 或 HIGH 命中。這不是認證，只代表那一次沒掃到，後來的版本沒有再掃。</>
                : <>Each of these skills has more than 100 downloads and had no CRITICAL or HIGH findings in the ATR scan of {wl.generated}. This is not a certification. It only means that scan found nothing at high severity, and later rule versions have not rescanned them.</>}
            </p>
          </Reveal>
          <Reveal delay={0.2}>
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
              {wl.entries.slice(0, 21).map((entry) => (
                <div key={entry.skill} className="bg-white border border-green/20  p-3 md:p-4">
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <div className="font-data text-xs font-medium text-ink truncate">{entry.skill}</div>
                    <span className="font-data text-[10px] text-stone shrink-0">{entry.downloads.toLocaleString()} {zh ? "下載" : "dl"}</span>
                  </div>
                  {/* A plain scan note, not the "No Issues" badge: a scan with no
                      high-severity match is not a statement that a skill is safe. */}
                  <div className="font-data text-[10px] text-stone">
                    {zh ? `${wl.generated} 掃描：沒有高風險命中` : `Scan ${wl.generated}: no high/critical findings`}
                  </div>
                </div>
              ))}
            </div>
          </Reveal>
          {wl.entries.length > 20 && (
            <Reveal delay={0.3}>
              <a
                href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/data/public-whitelist.json"
                target="_blank"
                rel="noopener noreferrer"
                className="font-data text-xs text-green hover:underline inline-block mt-4"
              >
                {zh ? `看全部 ${wl.total_verified} 個在 ${wl.generated} 掃描中沒有高風險命中的 skill` : `View all ${wl.total_verified} skills with no high/critical findings in the ${wl.generated} scan`}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
            </Reveal>
          )}
        </div>
      </section>

      {/* Full blacklist — JSON download card */}
      <Reveal delay={0.4}>
        <div className="mb-4">
          <div className="text-[13px] text-stone mb-3">
            {zh ? "完整黑名單" : "Full Blacklist"}
          </div>
          <div className="border-t border-ink pt-5 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
            <div>
              <div className="font-data text-2xl md:text-3xl font-bold text-ink leading-none">
                {bl.total_flagged.toLocaleString()}
              </div>
              <p className="text-sm text-graphite mt-2 leading-[1.7]">
                {zh
                  ? "每個被標記的 skill，都在同一份機器可讀的 blacklist.json 裡，每筆附上命中的規則和標記理由。CI、registry 或 agent framework 都能直接拉，不用註冊、不用金鑰，免費。"
                  : "Every flagged skill is in one machine-readable blacklist.json. Each entry carries the rule it hit and the reason it was listed. Any CI, registry or agent framework can pull it directly. No signup, no key, no fee."}
              </p>
            </div>
            <div className="flex flex-col gap-2 md:shrink-0">
              <a
                href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/data/public-blacklist.json"
                target="_blank"
                rel="noopener noreferrer"
                className="bg-ink text-paper font-data text-xs px-5 py-2.5 rounded-[2px] hover:bg-graphite transition-colors text-center whitespace-nowrap"
              >
                {zh ? "看完整的 blacklist.json" : "View full blacklist.json"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
              </a>
              <a
                href="https://raw.githubusercontent.com/Agent-Threat-Rule/agent-threat-rules/main/data/public-blacklist.json"
                target="_blank"
                rel="noopener noreferrer"
                className="font-data text-xs text-blue hover:underline text-center"
              >
                {zh ? "下載原始 JSON" : "Download raw JSON"}
              </a>
            </div>
          </div>
        </div>
      </Reveal>

      {/* Footer note */}
      <Reveal delay={0.5}>
        <p className="text-xs text-mist mt-6 leading-[1.8] max-w-[480px]">
          {zh
            ? <>這份清單是 ATR 生態掃描自動產生的，<br className="sm:hidden" />用的就是公開的那套規則。<br />被標記只代表有規則命中，<br className="sm:hidden" />是不是惡意請對照命中的規則自己判斷。<br />覺得哪一筆標錯了，開一個 GitHub Issue，審查過程是公開的。</>
            : <>This list is generated from open ATR ecosystem scans,<br className="sm:hidden" /> built on the MIT-licensed rules.<br />A flag only means a rule matched.<br className="sm:hidden" /> Check the rule it hit and judge for yourself.<br />Think one is wrong? Open a GitHub Issue. The review happens in the open.</>}
        </p>
      </Reveal>

    </div>
    </Phrased>
  );
}
