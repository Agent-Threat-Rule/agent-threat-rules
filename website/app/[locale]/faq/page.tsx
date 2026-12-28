import Link from "next/link";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { locales, type Locale } from "@/lib/i18n";
import { pageMetadata } from "@/lib/seo";
import { loadVersionLabels } from "@/lib/versions";
import { loadSiteStats } from "@/lib/stats";
import { CONTACTS, REPO_URL } from "@/lib/legal";
import { SLACK_PATH } from "@/lib/slack-rooms";
import { DocsShell } from "@/components/DocsShell";
import Phrased from "@/components/Phrased";
import { LabLink } from "@/components/RhoLab";
import { LAB_MENTION, LAB_NAME } from "@/lib/rho-lab";

export function generateStaticParams() {
  return locales.map((locale) => ({ locale }));
}

export async function generateMetadata({ params }: { params: Promise<{ locale: string }> }): Promise<Metadata> {
  const { locale } = await params;
  return pageMetadata({
    locale,
    path: "/faq",
    title: locale === "zh" ? "常見問題" : "Frequently asked questions",
    description:
      locale === "zh"
        ? "ATR 是什麼、要不要錢、誰維護、認不認證、車道與規則數怎麼算、怎麼回報問題。"
        : "What ATR is, what it costs, who maintains it, what it certifies, how lanes and rule counts work, and how to report a problem.",
  });
}

const a = "text-blue hover:underline underline-offset-4";

export default async function FaqPage({ params }: { params: Promise<{ locale: string }> }) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";
  const p = `/${locale}`;
  const versions = await loadVersionLabels();
  const stats = loadSiteStats();

  const items: ReadonlyArray<{ q: string; a: ReactNode }> = [
    {
      q: zh ? "ATR 是什麼？" : "What is ATR?",
      a: zh
        ? <>一套開放的偵測規則，用來抓出對 AI agent 的攻擊，目標是成為開放標準。有一份<Link href={`${p}/spec`} className={a}>規格</Link>，有一組帶版本的 YAML 規則，也有一套公開的測試，引擎跑過就知道自己合不合規格。</>
        : <>Open detection rules for AI agent threats, on their way to an open standard: a <Link href={`${p}/spec`} className={a}>specification</Link>, a versioned set of YAML rules, and a test suite any engine can use to show it conforms.</>,
    },
    {
      q: zh ? "要錢嗎？" : "Does it cost anything?",
      a: zh
        ? <>不用錢。規則和規格都是 MIT 授權，誰都能拿去用、拿去實作、拿去改。付錢改不了任何一條規則的判定。</>
        : <>No. The rules and the specification are MIT licensed, so anyone may use, implement and modify them. Paying does not change the verdict of any rule.</>,
    },
    {
      q: zh ? "誰在維護？" : "Who maintains it?",
      a: zh
        ? <>三個人。發起人 Adam Lin 最後拍板，另外兩位也審查和合併。技術指導委員會（TSC）目前兩位。誰決定什麼，寫在<Link href={`${p}/governance`} className={a}>治理</Link>和<Link href={`${p}/charter`} className={a}>章程</Link>。<LabLink locale={locale} className={a}>{LAB_NAME}</LabLink>{LAB_MENTION.roleAfterName.zh}</>
        : <>Three people. Adam Lin, who started the project, makes the final call, and the other two also review and merge. The Technical Steering Committee has two members today. The <Link href={`${p}/governance`} className={a}>governance</Link> page and the <Link href={`${p}/charter`} className={a}>charter</Link> say who decides what. <LabLink locale={locale} className={a}>{LAB_NAME}</LabLink>{LAB_MENTION.roleAfterName.en}</>,
    },
    {
      q: zh ? "ATR 會認證產品或組織嗎？" : "Does ATR certify products or organizations?",
      a: zh
        ? <>不會。ATR 不稽核，也不認證任何組織或它們的部署。引擎合不合規格，是引擎自己拿公開的<Link href={`${p}/conformance`} className={a}>測試套件</Link>跑過之後宣告的，叫 L1 符合規格（符規）自我宣告。那不是 ATR 發的認證，跟會員資格也沒有關係。稽核員可以用<Link href={`${p}/docs/auditor-kit`} className={a}>稽核員工具包</Link>自己驗。</>
        : <>No. ATR does not audit or certify organizations or their deployments. Engines self-declare conformance against the public <Link href={`${p}/conformance`} className={a}>test suite</Link>. This is called a self-declared L1 conformance. ATR issues no certificate for it, and membership has no bearing on it. Auditors can verify a deployment themselves with the <Link href={`${p}/docs/auditor-kit`} className={a}>auditor kit</Link>.</>,
    },
    {
      q: zh ? "車道（lane）是什麼？" : "What is a lane?",
      a: zh
        ? <><p>車道決定哪些成熟度的規則可以觸發。enforce 只跑 maturity 為 stable 的規則，要開阻擋就用這條，打開前先在自己的流量上跑過。alert 跑 stable 和 test。hunt 跑全部生效的規則，也是預設。</p><p className="mt-3">引擎和 Claude Code hook 的阻擋預設是關的。Mastra、OpenShell、NemoClaw 轉接器則預設會擋 high 和 critical 的命中。</p></>
        : <><p>A lane decides which rule maturities may fire. Enforce runs maturity stable only, and it is the lane to run with blocking on, after you have run it on your own traffic. Alert runs stable and test. Hunt runs every effective rule and is the default.</p><p className="mt-3">Blocking is off by default in the engine and the Claude Code hook. The Mastra, OpenShell and NemoClaw adapters block high and critical matches by default.</p></>,
    },
    {
      q: zh ? "規則一共有幾條？" : "How many rules are there?",
      a: zh
        ? <>生效的規則有 {stats.ruleCount} 條，也就是至少有一個車道會載入。main 上另外有 {stats.ruleInertCount} 個 status 是 draft 或 deprecated 的檔，哪個車道都不會載入，所以規則檔一共 {stats.ruleFileCount} 個。</>
        : <>{stats.ruleCount} rules are effective, meaning at least one lane loads them. main also holds {stats.ruleInertCount} files whose status is draft or deprecated, which no lane loads, so there are {stats.ruleFileCount} rule files in all.</>,
    },
    {
      q: zh ? "要引用哪個版本？" : "Which version should I cite?",
      a: zh
        ? <>引用規格就用規格版本，引用軟體就用 npm 版本。格式見<Link href={`${p}/citations`} className={a}>引用</Link>頁面。</>
        : <>Cite the specification version for the specification, and the npm version for the software. Formats are on the <Link href={`${p}/citations`} className={a}>citation page</Link>.</>,
    },
    {
      q: zh ? "ATR 跟 OWASP、MITRE 有關係嗎？" : "Is ATR affiliated with OWASP or MITRE?",
      a: zh
        ? <>沒有隸屬關係。<Link href={`${p}/docs/crosswalks`} className={a}>框架對應</Link>是 ATR 自己寫的文件，框架方沒有審查或背書。</>
        : <>No. The <Link href={`${p}/docs/crosswalks`} className={a}>crosswalks</Link> are ATR&apos;s own documents; the framework owners have not reviewed or endorsed them.</>,
    },
    {
      q: zh ? "ATR 會把我的資料送出去嗎？" : "Does ATR send my data anywhere?",
      a: zh
        ? <>不會。參考引擎在你自己的程式裡跑規則，預設不對外回報，也沒有內建的接收端點。要回報得你自己打開，自己指定送去哪。</>
        : <>No. The reference engine runs the rules inside your own process. Reporting to an outside service is off by default and has no built-in endpoint. Turning it on takes an explicit flag and a receiver you choose.</>,
    },
    {
      q: zh ? "發現安全漏洞怎麼回報？" : "How do I report a security vulnerability?",
      a: zh
        ? <>請私下回報，不要開公開 issue。可以用 GitHub 的 private vulnerability reporting，也可以寫信到 {CONTACTS.security}。流程見 <a href={`${REPO_URL}/blob/main/SECURITY.md`} className={a}>SECURITY.md</a>。</>
        : <>Privately: through GitHub private vulnerability reporting, or by email to {CONTACTS.security}. Do not open a public issue. The process is in <a href={`${REPO_URL}/blob/main/SECURITY.md`} className={a}>SECURITY.md</a>.</>,
    },
    {
      q: zh ? "誤判或繞過怎麼回報？" : "How do I report a false positive or a bypass?",
      a: zh
        ? <>用 GitHub 的 <a href={`${REPO_URL}/issues/new?template=false-positive.yml`} className={a}>誤判表單</a>或<a href={`${REPO_URL}/issues/new?template=evasion-report.yml`} className={a}>繞過表單</a>。</>
        : <>With the GitHub <a href={`${REPO_URL}/issues/new?template=false-positive.yml`} className={a}>false-positive form</a> or the <a href={`${REPO_URL}/issues/new?template=evasion-report.yml`} className={a}>evasion form</a>.</>,
    },
    {
      q: zh ? "怎麼加入？" : "How do I join?",
      a: zh
        ? <>到<a href={`/${locale}/community/join`} className={a}>入會頁</a>申請，加入免費。名錄只列本人同意公開的人。想貢獻不用先申請，誰都可以直接開 issue 和 pull request。</>
        : <>Apply on the <a href={`/${locale}/community/join`} className={a}>join page</a>. Joining is free, and the directory lists only people who agreed to be listed. You do not need to apply to contribute: anyone can open issues and pull requests.</>,
    },
    {
      q: zh ? "Slack 怎麼進？裡面有什麼？" : "How do I get into the Slack, and what is in it?",
      a: zh
        ? <>填四題問卷，送出那一頁就是邀請連結，不審核。問卷是英文的。裡面有最近的攻擊公告、貼樣本的頻道，也能和寫規則的人討論，各頻道的用途寫在<Link href={`${p}${SLACK_PATH}`} className={a}>社群頁</Link>。不用 Slack 也能參與，在 GitHub 就可以。</>
        : <>Answer a form of four questions. The page after you submit has the invite, and nobody screens it. Inside are recent attacks, a channel for posting samples, and the people who write the rules. The <Link href={`${p}${SLACK_PATH}`} className={a}>community page</Link> says what each channel is for. You can also take part on GitHub alone.</>,
    },
  ];

  return (
    <Phrased>
    <DocsShell
      locale={locale}
      path="/faq"
      eyebrow={zh ? "VIII. 說明與法律" : "VIII. Help and legal"}
      title={zh ? "常見問題" : "Frequently asked questions"}
      generatedAt={versions.generatedAt}
    >
      <dl className="border-t border-fog">
        {items.map((it, i) => (
          <div key={it.q} className="py-6 border-b border-fog grid md:grid-cols-[48px_1fr] gap-3">
            <span className="font-data text-[12px] text-mist">{String(i + 1).padStart(2, "0")}</span>
            <div>
              <dt className="text-[17px] text-ink">{it.q}</dt>
              <dd className="mt-2 text-[15px] leading-[1.7] text-graphite max-w-[700px]">{it.a}</dd>
            </div>
          </div>
        ))}
      </dl>
    </DocsShell>
    </Phrased>
  );
}
