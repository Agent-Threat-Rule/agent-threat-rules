# Open Collective page: proposed text

Status: draft for the maintainer. Not published.
Live page read: 2026-12-19, <https://opencollective.com/agent-threat-rules>
(public page and public API, not signed in).

Nothing in this repository changes the live page. Its admin edits it by
hand. This file holds the text proposed for each field, so the page says
the same thing as the repository.

Sources for every statement below: `SUPPORT.md`, `README.md` section 15,
`GOVERNANCE.md`, `ADOPTERS.md`, `data/stats.json`.

---

## What this draft changes on the live page

1. Removes the statement that ATR is in production at named companies and
   organizations, and the list of merged pull requests presented as
   "who already ships ATR". Replaced by a pointer to `ADOPTERS.md`.
2. Removes the rule count and the recall figure. Both are out of date,
   and a hand-edited page cannot stay in step with the repository.
3. Removes the statement that a NIST path was accepted. See the
   correction in `STANDARDIZATION-STATUS.md`.
4. Removes the wild-scan malware count. That figure is frozen; see
   `docs/research/wild-scan-drift.md`.
5. Removes the 30-day download figure. The repository holds no record
   for it.
6. Removes sponsor-logo placement on a commercial website from the Silver
   and Gold tiers, and the link to that website from the page body.
7. Removes the contract-backed partner section, with its price range and
   its response-time commitment.
8. Removes the word "nonprofit" from the invoicing sentence.
9. Removes "this is the #1 risk every enterprise sponsor calls out" and
   "the cadence your engineering teams have come to depend on". The
   collective has no sponsors yet.
10. Removes the statement that the review pipeline is open source. The
    text now names only what is in this repository.
11. Adds what sponsorship does not buy, from `GOVERNANCE.md`.
12. Adds the interests statement that `README.md` carries.
13. The fiscal host's EIN on the live page differs from the one in
    `SUPPORT.md` and `README.md`. This draft uses the repository's value.
    **To confirm (maintainer):** check it against the fiscal host's own
    page before pasting.

The update post dated 2026-05-23 repeats items 1 to 5, 7 and 10. It needs
the same edit, or to be unpublished. See the last section.

---

## Field: short description

> MIT-licensed detection rules for attacks on AI agents. An open project,
> fiscally hosted by Open Source Collective.

## Field: tags

Keep as they are: `open source`, `agent-security`, `prompt-injection`.

## Field: about (long description)

> Agent Threat Rules (ATR) is an open, MIT-licensed set of detection
> rules for attacks on AI agents: prompt injection, tool and skill
> poisoning, credential and context exfiltration, and related threats.
> The rules, the rule format and the engine that runs them are public at
> github.com/Agent-Threat-Rule/agent-threat-rules.
>
> ATR is a project. It is not a company and it is not a standards body.
> It is maintained by one lead maintainer in Taiwan, with community
> contributors.
>
> ### Current state
>
> Rule counts, releases and measurements change often, so this page does
> not repeat them. The current figures are in the repository:
> `data/stats.json` for the rule count, README section 8 for measurements
> and their limits, and `LIMITATIONS.md` for what the rules do not detect.
>
> ### Who uses ATR
>
> `ADOPTERS.md` in the repository lists the projects that have merged ATR
> rules or mappings, each with a link to the evidence. A merged pull
> request in an open-source repository is not an endorsement by the
> organization behind it, and this page does not claim one.
>
> ### What sponsorship funds
>
> Maintenance: reviewing new attack reports and CVEs, writing and testing
> rules, and keeping CI and the npm and PyPI packages running. Today one
> maintainer does this work.
>
> ### Funding goals
>
> - $2,000 a month: CI, npm and PyPI distribution, the domain, and a
>   minimum stipend for the maintainer.
> - $8,000 a month: a second maintainer, so the project no longer depends
>   on one person.
> - $25,000 a month: quarterly threat-research releases, covering
>   CVE-to-detection work, an adversarial test corpus and public
>   benchmarks.
>
> These are goals. They are not commitments tied to a date.
>
> ### How money is handled
>
> ATR is not a legal entity. Funds are held by the fiscal host, Open
> Source Collective, Inc., a 501(c)(6) organization (EIN 82-2037583).
> Every contribution and every payout appears in the public ledger on
> this page. Invoices and receipts are issued by Open Source Collective.
>
> ### What sponsorship does not buy
>
> Sponsorship does not carry a vote on technical or governance decisions,
> on which rules are accepted, or on rule ID assignment. It does not buy
> a review, an approval or an endorsement of any product.
>
> ### Recognition
>
> Every sponsor is listed in the CONTRIBUTORS file in the repository,
> unless they prefer not to be. Sponsors who give $1,000 or more can ask
> for an acknowledgment in the repository README.
>
> ### Organizations
>
> An organization that wants to sponsor at a level not listed here can
> arrange it through Open Source Collective. Write to
> adam@agentthreatrule.org.
>
> ### Interests
>
> ATR's lead maintainer founded and controls PANGUARD AI, INC., which
> sells AI agent security products built on ATR. See GOVERNANCE.md in the
> repository.
>
> ### License
>
> The rule corpus, the detection engine and the benchmark methodology are
> MIT licensed and will stay that way. Sponsorship pays for maintenance.
> The rules stay free to use.

## Field: tiers

Amounts are unchanged. Only the descriptions change.

| Tier | Amount | Proposed description |
|---|---|---|
| Backer | from $5 a month | Supports ATR maintenance. Listed in the CONTRIBUTORS file in the repository unless you ask not to be. |
| Friend | $25 a month | For people who use ATR day to day. Same listing as Backer. |
| Bronze | $200 a month | For teams that rely on ATR in development. Same listing as Backer. |
| Silver | $1,000 a month | For organizations that run ATR. Same listing as Backer, and an acknowledgment in the repository README if you want one. |
| Gold | $5,000 a month | For organizations that depend on ATR. Same recognition as Silver. |

**To confirm (maintainer):** the live tiers also promise a supporter
badge in a chat workspace (Friend), a logo in the repository README at
$200 (Bronze), a quarterly call (Silver), and a monthly call and chat
access (Gold). `SUPPORT.md` documents none of these and puts README
acknowledgment at $1,000, so they are left out here. Each one is a
promise the maintainer has to keep; add back only the ones that will be
kept, and put them in `SUPPORT.md` first.

## The update post dated 2026-05-23

Title on the live page: "ATR is now accepting financial sponsors — here's
exactly what changes when we hit $8K/month".

Its body repeats the statements this draft removes. Two options:

- Unpublish it. The about text above already carries the funding goals.
- Or replace its body with:

> ATR accepts sponsorship through Open Source Collective. The funding
> goals, how money is handled and what sponsorship does not buy are on
> the collective's main page. An earlier version of this post gave
> adoption, rule-count, recall and download figures and a standards-body
> statement that the project has since corrected or withdrawn; the
> current figures are in the repository.
