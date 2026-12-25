import { Reveal } from "@/components/Reveal";
import { locales, type Locale } from "@/lib/i18n";
import type { Metadata } from "next";
import { pageMetadata } from "@/lib/seo";
import Link from "next/link";
import Phrased from "@/components/Phrased";
import { Sign } from "@/components/Sign";
import { LabLink } from "@/components/RhoLab";
import { LAB_MENTION, LAB_NAME } from "@/lib/rho-lab";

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
    path: "/governance",
    title: "Governance",
    description:
      "How ATR is governed: who maintains it, how rules merge, what happens if the lead maintainer steps away, and the lead maintainer's conflict-of-interest disclosure.",
  });
}

export default async function GovernancePage({
  params,
}: {
  params: Promise<{ locale: string }>;
}) {
  const { locale: raw } = await params;
  const locale = (locales.includes(raw as Locale) ? raw : "en") as Locale;
  const zh = locale === "zh";

  return (
    <Phrased>
    <div className="pt-20 pb-20 px-6 md:px-14 max-w-[972px]">
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "治理" : "Governance"}
        </div>
      </Reveal>
      <Reveal delay={0.05}>
        <h1 className="text-[32px] md:text-[48px] leading-[1.15] tracking-[-0.01em] font-medium text-ink mb-5">
          {zh ? "ATR 怎麼治理，都寫在公開紀錄裡。" : "Governance is on the public record."}
        </h1>
      </Reveal>
      <Reveal delay={0.1}>
        <p className="text-base text-stone max-w-[640px] leading-[1.8] mb-12">
          {zh
            ? "誰在維護、規則怎麼進來、spec 怎麼改、首席維護者有什麼利益衝突，全部寫在這一頁，也都能在 GitHub 上查。ATR 以 MIT 授權公開，正邁向開放標準，不隸屬任何公司。"
            : "This page says who maintains ATR, how a rule gets in, how the spec changes and what conflicts the lead maintainer has. All of it can be checked on GitHub. ATR is MIT-licensed and on its way to an open standard, and no company owns it."}
        </p>
      </Reveal>

      {/* Current maintainers */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "現任維護者" : "Current maintainers"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-6">
          {zh ? "負責規則品質、PR 審查和發版。" : "Responsible for rule quality, PR review and releases."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink mb-12">
          <div className="py-6 border-b border-fog">
            <div className="flex flex-col md:flex-row md:items-start md:gap-8">
              <div className="md:w-48 flex-shrink-0 mb-4 md:mb-0">
                <div className="font-display text-base font-bold text-ink">Adam Lin</div>
                <div className="font-data text-xs text-stone mt-1">林冠辛</div>
                <div className="font-data text-xs text-stone mt-2">Lead Maintainer</div>
              </div>
              <div>
                <p className="text-sm text-graphite leading-[1.7] mb-3">
                  {zh
                    ? "ATR 的發起人，也是最後拍板的人。規則品質門檻（RFC-001）是他定的，對外聯繫和外部整合的審查也由他負責。GitHub：eeee2345（Adamthereal）。"
                    : "Founder and lead maintainer of ATR. Owns the RFC-001 quality bar, community outreach and the review of ecosystem integrations. GitHub: eeee2345 (Adamthereal)."}
                </p>
                <a
                  href="mailto:adam@agentthreatrule.org"
                  className="font-data text-xs text-blue hover:underline"
                >
                  adam@agentthreatrule.org
                </a>
              </div>
            </div>
          </div>
          <div className="py-6 border-b border-fog">
            <p className="text-sm text-stone leading-[1.7]">
              {zh
                ? "現在有三個人在維護。Adam Lin 之外的兩位，也能在 GitHub 上審查和合併 PR。發版和安全通報由 Adam Lin 負責，每一項決定最後也由他拍板。技術指導委員會（TSC）目前兩位，都是維護者，章程另外留了產業和社群兩個外部席次。ATR 不是法人，經費放在財務託管機構 Open Source Collective。"
                : "Three people maintain ATR. Besides Adam Lin, two others can review and merge pull requests on GitHub. Adam Lin handles releases and security reports, and he makes the final call on every decision. The Technical Steering Committee has two members today, both maintainers, and its charter also provides for an industry seat and a community seat. ATR is not a legal entity, and its funds are held by its fiscal host, Open Source Collective."}
            </p>
          </div>
          <div className="py-6 border-b border-fog">
            <p className="text-sm text-stone leading-[1.7]">
              <LabLink locale={locale} className="text-blue hover:underline">{LAB_NAME}</LabLink>
              {zh ? LAB_MENTION.roleAfterName.zh : LAB_MENTION.roleAfterName.en}{zh ? "" : " "}
              {zh ? LAB_MENTION.merging.zh : LAB_MENTION.merging.en}
            </p>
          </div>
        </div>
      </Reveal>

      {/* Merge policy */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "合併政策" : "Merge policy"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "每條規則要過六道關，才能合併。" : "Six gates before any rule merges."}
        </h2>
      </Reveal>
      <Reveal delay={0.05}>
        <p className="text-sm text-graphite leading-[1.7] max-w-[640px] mb-5">
          {zh
            ? "第 5 道是人工審查，其餘五道由機器執行，每一道都在公開的 CI log 留下紀錄。一條規則為什麼通過、為什麼被擋，誰都看得到。品質除了靠維護者的眼光，也靠誰都能重跑的測試。"
            : "Gate 5 is a human review. Machines enforce the other five, and each leaves a trace in a public CI log. Anyone can see why a rule passed or why it was blocked. Quality rests on a maintainer's judgment and on tests anyone can re-run."}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink mb-12">
          {[
            {
              gate: zh ? "1 · 語法驗證" : "1 · Schema validation",
              desc: zh
                ? "YAML schema 合法，regex 有效且沒有 ReDoS，至少 1 個 TP 和 1 個 TN。"
                : "A valid YAML schema, a valid regex with no ReDoS, and at least 1 TP and 1 TN.",
            },
            {
              gate: zh ? "2 · RFC-001 品質門檻" : "2 · RFC-001 quality gate",
              desc: zh
                ? "規則進哪一條偵測車道（lane）由成熟度決定，信心分數是升級時看的條件之一。分數看的是精確度、野外驗證、覆蓋深度，以及已知的繞過手法有沒有寫下來。分數不夠的規則永遠不會升到 enforce，但仍可以用 advisory 的形式存在。門檻是一條公開的公式，誰都能拿來重算。"
                : "Maturity decides which detection lane a rule enters, and the confidence score is one condition for promotion. It weighs precision, in-the-wild validation, coverage depth and documented evasions. A rule below the bar is never promoted to enforce, though it may still exist as advisory. The threshold is a published formula that anyone can recompute.",
            },
            {
              gate: zh ? "3 · 良性語料 0 FP" : "3 · Benign corpus 0 FP",
              desc: zh
                ? "每個 PR 都會跑良性語料閘，新規則在上面一筆誤報都不能有。這是合併時的最低門檻。發布之後，誤報率要拿更大的良性語料、一條車道一條車道量。"
                : "A new rule must record zero false positives on the benign corpus gate that runs on every PR. That is the floor at merge time. After release, false-positive rates are to be measured per lane on a larger benign corpus.",
            },
            {
              gate: zh ? "4 · 跨規則衝突檢查" : "4 · Cross-rule conflict check",
              desc: zh
                ? "同一個輸入，新規則不能跟現有規則給出互相矛盾的結果。"
                : "On the same input, a new rule must not conflict with existing rules.",
            },
            {
              gate: zh ? "5 · 人工審查" : "5 · Human review",
              desc: zh
                ? "維護者審 regex 的形狀、test case 的覆蓋，還有來源文件。現在要升到 Stable 的規則，來源必須經過人工審查。"
                : "A maintainer reviews the regex shape, test-case coverage and source citation. A rule promoted to stable today must have provenance that a human has reviewed.",
            },
            {
              gate: zh ? "6 · PR 規範" : "6 · PR compliance",
              desc: zh
                ? "每個 PR 最多 10 條新規則。test_cases 必須同時有 true_positives 和 true_negatives。"
                : "At most 10 new rules per PR. test_cases must include both true_positives and true_negatives.",
            },
          ].map((item) => (
            <div key={item.gate} className="py-4 border-b border-fog">
              <div className="text-[13px] text-stone mb-2">{item.gate}</div>
              <p className="text-sm text-graphite leading-[1.7]">{item.desc}</p>
            </div>
          ))}
        </div>
      </Reveal>

      {/* Decision-making */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "決策流程" : "Decision-making"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "改什麼，就過什麼樣的關。" : "Different changes have different bars."}
        </h2>
      </Reveal>
      <Reveal delay={0.05}>
        <p className="text-sm text-graphite leading-[1.7] max-w-[640px] mb-5">
          {zh
            ? "規則錯了，可以撤下，也可以修正。spec 是每一個符合規格（符規）的引擎都依賴的契約，要改，就得讓所有實作者都看得到，也來得及反應。門檻多高，看這個改動會牽動多少人。"
            : "A wrong rule can be deprecated or revised. The spec is the contract every conforming engine relies on, so a change to it has to reach every implementer with time to react. The more people a change affects, the higher the bar."}
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink mb-12">
          {[
            {
              kind: zh ? "新增規則" : "Add a rule",
              quorum: zh
                ? "1 位維護者核可，加上自動安全閘通過"
                : "1 maintainer approval + automated safety-gate pass",
              detail: zh
                ? "規則 PR 要過上面那六道關，其中人工審查那一道，一位維護者看過就算數。不用兩個人核可，因為規則好不好，前面的安全閘已經測過了。"
                : "Rule PRs go through the six gates above. For the human-review gate, one maintainer's review is enough. A second reviewer is not required, because the automated gates have already tested the rule.",
            },
            {
              kind: zh ? "修改 spec（SPEC.md）" : "Spec amendment (SPEC.md)",
              quorum: zh
                ? "先開 RFC issue，公開徵求意見 14 天（複雜提案延長到 30 天），再由 2 位維護者核可"
                : "RFC issue first + 14-day public comment window (30 days for complex proposals) + 2 maintainer approvals",
              detail: zh
                ? "spec 是所有相容引擎之間的契約。要改 spec，先開 issue 提 RFC，公開徵求意見 14 天（複雜的提案延長到 30 天），讓每個實作者都看得到，之後才收 PR。兩位核可，指的是 Adam Lin 加上另一位維護者。TSC 三席（維護者一席，加上產業和社群兩個外部席次）到齊之後，改成三席裡兩席同意，一樣要公開徵求意見 14 天。"
                : "The spec is the contract between all conforming engines. Any spec change starts as an RFC issue with a 14-day public comment window (30 days for complex proposals), so every implementer sees it. Only then is the PR accepted. The two approvals are the lead maintainer's and one other maintainer's. Once all three seats on the Technical Steering Committee (TSC) are filled (the maintainer seat plus the industry and community seats), the bar becomes two of the three seats, with the same 14-day public comment window.",
            },
            {
              kind: zh ? "破壞性變更（SemVer 主版號）" : "Breaking change (SemVer major bump)",
              quorum: zh
                ? "走修改 spec 的流程，加上 30 天前公告，以及一筆 CHANGELOG 紀錄"
                : "Spec-amendment process + 30-day advance notice + CHANGELOG entry",
              detail: zh
                ? "會破壞 rule schema、engine API，或改變既有 rule_id 語意的改動，都算破壞性變更。要提前 30 天在 GOVERNANCE.md 標題、CHANGELOG 公告，並通知 @adopters，讓上游採用者有時間因應。"
                : "Any change that breaks the rule schema, the engine API or the meaning of an existing rule_id is breaking. Notice goes out 30 days ahead through GOVERNANCE.md, the CHANGELOG and an @adopters notification, so upstream adopters have time to react.",
            },
            {
              kind: zh ? "新增或撤換維護者" : "Add or remove a maintainer",
              quorum: zh
                ? "所有現任維護者核可，加上受邀者書面同意"
                : "All current maintainers approve + the invited person agrees in writing",
              detail: zh
                ? "新增要所有現任維護者核可。撤換要三分之二同意。現在還是發起人最後拍板的階段，這一條先不適用。"
                : "Adding a maintainer needs every current maintainer's approval. Removal needs a two-thirds majority. That rule does not apply while the founder still makes the final call.",
            },
            {
              kind: zh ? "把規則標為 deprecated" : "Deprecate a rule",
              quorum: zh
                ? "1 位維護者核可，用 PR 把 status 改成 deprecated"
                : "1 maintainer approval, through a PR that sets status: deprecated",
              detail: zh
                ? "deprecated 的規則留在規則庫裡，標上 status: deprecated，並用 replaced_by 指向接替它的規則。哪個車道都不再載入它。編號永遠不會重複使用，舊報告和舊告警裡的編號，一直查得到原本那條規則。"
                : "A deprecated rule stays in the corpus with status: deprecated and a replaced_by field pointing to its successor. No lane loads it any more. Its ID is never reused, so an ID in an old report or alert always traces back to the original rule.",
            },
          ].map((row) => (
            <div key={row.kind} className="py-5 border-b border-fog">
              <div className="grid grid-cols-1 md:grid-cols-[200px_1fr] gap-3 md:gap-6">
                <div>
                  <div className="font-display text-sm font-semibold text-ink">{row.kind}</div>
                </div>
                <div>
                  <div className="text-[13px] text-stone mb-2">
                    {row.quorum}
                  </div>
                  <p className="text-sm text-graphite leading-[1.7]">{row.detail}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </Reveal>

      {/* Working group */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "工作小組" : "Working group"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "三個實作者開口，就開始固定開會。" : "When three implementers ask, regular meetings start."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-6 mb-12 text-sm text-graphite leading-[1.7]">
          <p className="mb-3">
            {zh
              ? "現在所有討論都在 GitHub Issues 和 PR 上進行，公開、不用約時間，也都留下紀錄。OASIS CTI、OpenTelemetry SIG、OWASP 工作小組那種固定會議，ATR 等有人需要再開。"
              : "Every discussion happens asynchronously and in the open, on the record in GitHub Issues and PRs. Scheduled meetings of the kind OASIS CTI, the OpenTelemetry SIGs and OWASP working groups hold will start when implementers ask for them."}
          </p>
          <p className="mb-3">
            {zh
              ? "什麼時候開，看需求。你如果手上有實際在做的整合、想把 spec 往某個方向推，或代表一個實作者，想在標準化過程裡有固定的發言管道，就開一個標題以 [WG-proposal] 開頭的 issue。只要有 3 個以上彼此獨立的實作者提出同樣的需求，維護者就會開始每兩週一次的工作小組會議。條件就寫在這裡，誰都可以拿來用。"
              : "When it starts depends on demand. If you have integration work under way, want to push the spec in a particular direction, or represent an implementer that wants a structured voice in the process, open an issue whose title starts with [WG-proposal]. When three or more independent implementers ask for the same thing, the maintainers will schedule a recurring working-group meeting every two weeks. The trigger is written here, and anyone may invoke it."}
          </p>
        </div>
      </Reveal>

      {/* Become a maintainer */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "想成為維護者" : "Become a maintainer"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "我們在找維護者。" : "We are looking for maintainers."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-6 mb-12 text-sm text-graphite leading-[1.7]">
          <p className="mb-3">
            {zh
              ? "我們希望有更多維護者來分擔審查、發版和決定。"
              : "We want more maintainers to share review, releases and decisions."}
          </p>
          <p className="mb-3 font-semibold text-ink">
            {zh ? "候選條件：" : "Candidate criteria:"}
          </p>
          <ul className="list-disc pl-6 mb-3 space-y-1">
            <li>
              {zh
                ? "過去六個月內，在 ATR repo 合併過至少三個有實質內容的 PR（新規則、schema 修正、引擎改進，或文件的實質改寫）"
                : "At least three substantive PRs merged in the ATR repo in the past six months (new rules, schema fixes, engine improvements, or substantive documentation rewrites)"}
            </li>
            <li>
              {zh
                ? "熟悉 SPEC.md，能解釋其中的符規條款"
                : "Knows SPEC.md well enough to explain its conformance clauses"}
            </li>
            <li>
              {zh
                ? "能配合非同步審查。不用即時回，但你負責審的 PR，平均要在 7 天內給第一次回覆"
                : "Can review asynchronously. You do not need to reply in real time, but the PRs you review should get a first response within 7 days on average"}
            </li>
            <li>
              {zh
                ? "在公開場合（GitHub、issue 留言、研討會）代表 ATR 時，語氣保持中立，不暗示任何商業利益"
                : "Keeps a neutral tone when representing ATR in public (GitHub, issue comments, conferences), and does not imply any commercial interest"}
            </li>
          </ul>
          <p>
            {zh ? "申請方式：" : "How to apply: "}
            <a href="https://github.com/Agent-Threat-Rule/agent-threat-rules/issues/new?template=maintainer-application.yml" className="text-blue hover:underline">
              {zh ? "用公開的申請表單" : "use the public application form"}
            </a>
            {zh ? "，或寄信到 " : ", or write to "}
            <a
              href="mailto:contact@agentthreatrule.org?subject=ATR%20maintainer%20application"
              className="text-blue hover:underline"
            >
              contact@agentthreatrule.org
            </a>
            {zh
              ? "，主旨寫「ATR maintainer application」。信裡附上你最近的 PR 連結，以及你想負責哪一塊（rules / spec / engine / documentation）。"
              : " with the subject 'ATR maintainer application'. Include links to your recent PRs and the area you want to take on (rules / spec / engine / documentation)."}
          </p>
        </div>
      </Reveal>

      {/* Succession plan */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "延續" : "Continuity"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "已經發布的東西，不會因為一個人不在就消失。" : "What is published does not disappear when one person is away."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-6 mb-12">
          <div className="space-y-4 text-sm text-graphite leading-[1.7]">
            <p>
              {zh
                ? "規則、引擎、規格和測試定義都是 MIT 授權，全部公開。已經發布的套件版本照樣裝得起來，誰都可以 fork 之後接著做。依賴 ATR 的組織，建議自己留一份完整的 repo，連同用到的測試題庫和驗證金鑰。"
                : "The rules, engine, specifications and test definitions are MIT-licensed and public, and published package versions remain installable. Anyone may continue the work from a fork. Organizations that depend on ATR are encouraged to keep their own complete copy of the repository and of any test bank and verification keys they rely on."}
            </p>
            <p>
              {zh
                ? "Adam Lin 不在的時候，另外兩位維護者照樣在 repo 裡審查和合併。接手的人需要知道的操作細節，記在 HANDOVER.md。發版和安全通報信箱怎麼交接，看 "
                : "When Adam Lin is away, the other two maintainers keep reviewing and merging in the repository. HANDOVER.md records the operational knowledge a successor would need. How releases and the security contact are handed over is covered in "}
              <a
                href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/GOVERNANCE.md#continuity"
                target="_blank"
                rel="noopener noreferrer"
                className="text-blue hover:underline"
              >
                {zh ? "GOVERNANCE.md 的 Continuity 一節" : "the Continuity section of GOVERNANCE.md"}
              </a>
              {zh ? "。" : "."}
            </p>
            <p>
              {zh
                ? "往後的路線圖有兩步。先把 TSC 擴為五席，加上學術與研究席次和政府與標準組織席次，目標是 2027 年第一季。再把 ATR Spec v1.0 送進標準組織，候選是 IETF 的 Internet-Draft 或 OASIS Technical Committee。"
                : "The roadmap from here has two steps. The TSC expands to five seats, adding an academic and research seat and a government and standards-body seat, with a target of the first quarter of 2027. After that, ATR Spec v1.0 is submitted to a standards body, as an IETF Internet-Draft or an OASIS Technical Committee contribution."}
            </p>
          </div>
        </div>
      </Reveal>

      {/* Conflict of interest */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "利益衝突揭露" : "Conflict-of-interest disclosure"}
        </div>
        <h2 className="font-display text-xl font-medium tracking-[-0.5px] mb-4">
          {zh ? "為什麼要揭露。" : "Why this disclosure exists."}
        </h2>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-6 mb-12">
          <div className="space-y-4 text-sm text-graphite leading-[1.7]">
            <p className="text-ink">
              {zh
                ? "利益揭露：維護者創辦並控制 PANGUARD AI, INC.，這家公司販售以 ATR 為基礎的 agent 資安產品。"
                : "Interests: the maintainer founded and controls PANGUARD AI, INC., which sells AI agent security products built on ATR."}
            </p>
            <p>
              {zh
                ? "ATR（Agent Threat Rules）以 MIT 授權公開，在 Agent-Threat-Rule 這個 GitHub 組織底下維護。這件事我們直接寫出來。維護者確實有利益，所以 ATR 把決策過程公開，讓任何人都能檢查這些利益有沒有影響決定。"
                : "ATR (Agent Threat Rules) is MIT-licensed and maintained under the Agent-Threat-Rule GitHub organization. We state the interest above plainly. The lead maintainer has interests, so the decision process is open and anyone can check whether they bent a decision."}
            </p>
            <p>
              {zh
                ? "界線很簡單，ATR 的規則、CHANGELOG、benchmark 資料和文件，都不能被任何商業利益左右。issue 和 PR 審查誰都能參加，這家公司的競爭對手也一樣。他們可以提規則、審 PR，也可以把整套標準 fork 走。GOVERNANCE.md 在 GitHub 上公開，誰都能查。"
                : "The boundary: ATR's rules, CHANGELOG, benchmark data and documentation must not be distorted by any commercial interest. ATR's issue tracker and PR review are open to everyone, including competitors of that company. They may propose rules, review pull requests and fork the entire standard. GOVERNANCE.md is public on GitHub for anyone to audit."}
            </p>
            <p>
              {zh
                ? "如果你看到有人越過這條界線，請在 GitHub 開 issue，或寫信到 contact@agentthreatrule.org。"
                : "If you see this boundary being crossed, open an issue on GitHub or email contact@agentthreatrule.org."}
            </p>
          </div>
        </div>
      </Reveal>

      {/* Contribution rights */}
      <Reveal>
        <div className="text-[13px] text-stone mb-3">
          {zh ? "貢獻者權利" : "Contributor rights"}
        </div>
      </Reveal>
      <Reveal delay={0.1}>
        <div className="border-t border-ink pt-6 mb-12 text-sm text-graphite leading-[1.7]">
          <p className="mb-3">
            {zh
              ? "所有貢獻都以 MIT 授權發布。你的攻擊研究還是你的，想怎麼用都可以。ATR 只收裡面的偵測規則。"
              : "All contributions are published under the MIT license. Your attack research stays yours, to use any way you like. ATR takes only the detection rules from it."}
          </p>
          <p>
            {zh
              ? "貢獻者的名字寫在規則的 author 欄位。"
              : "A contributor's name goes in the rule's author field."}
          </p>
        </div>
      </Reveal>

      {/* Links */}
      <Reveal>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/GOVERNANCE.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs text-blue hover:underline"
          >
            {zh ? "在 GitHub 查看 GOVERNANCE.md" : "View GOVERNANCE.md on GitHub"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/CODE_OF_CONDUCT.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs text-blue hover:underline"
          >
            {zh ? "行為準則" : "Code of Conduct"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/SECURITY.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs text-blue hover:underline"
          >
            {zh ? "安全揭露政策" : "Security policy"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
          <a
            href="https://github.com/Agent-Threat-Rule/agent-threat-rules/blob/main/CONTRIBUTORS.md"
            target="_blank"
            rel="noopener noreferrer"
            className="font-data text-xs text-blue hover:underline"
          >
            {zh ? "貢獻者名單" : "Contributors list"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </a>
          <Link href={`/${locale}/about`} className="font-data text-xs text-blue hover:underline">
            {zh ? "關於 ATR" : "About ATR"}<Sign name="diple" size={10} className="ml-1.5 align-[-1px]" />
          </Link>
        </div>
      </Reveal>
    </div>
    </Phrased>
  );
}
