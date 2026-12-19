# ATR Standardization Status

**Last updated:** 2026-12-19 (previous revision: 2026-05-25, corrected 2026-10-16)
**Read this if you saw the `governance/`, `spec/atr-*.md`, `legal/`,
`certification/`, or `engines/` directories and want to know what they are.**

> **Draft revision.** Statements marked **TO CONFIRM (maintainer)** record
> only what this repository shows. The repository does not record the
> current state of those items, so the maintainer has to confirm each one
> before this revision is merged.

---

## 30-second answer

In May 2026 ATR published a set of draft documents that describe what a
formal standards layer could look like: a governance charter, format
specifications, legal policies and engine interface contracts. All of it
is **proposal-stage**. None of it has been ratified, and none of it is
operating governance.

**No standards organization has reviewed, approved or endorsed ATR or any
of these documents.** ATR is a project-maintained rule corpus and a set of
draft specifications.

**The proposed layer has not changed how you integrate with ATR.** The
rule YAML files, the `spec/atr-schema.yaml` rule format, the TypeScript
engine and the `agent-threat-rules` npm package are what they were before
these documents were added. The package has had its own releases since
then (v2.1.3 in May 2026, v4.3.1 now). Version 4.0.0 (2026-08-22)
contains breaking changes that are unrelated to the proposed layer; they
are listed in [CHANGELOG.md](CHANGELOG.md).

---

## Status matrix

Rule counts are a dated snapshot. The current figures are always in
[`data/stats.json`](data/stats.json).

| Layer | Artifact | Status | What this means for you |
|---|---|---|---|
| **Rule corpus** | `rules/*` (2026-12-19: 849 rule files, 841 effective, 8 inert) | **STABLE — PUBLISHED** | Unchanged by the proposed layer. The canonical source. |
| **Rule format** | `spec/atr-schema.yaml` | **STABLE — PUBLISHED** | Unchanged by the proposed layer. Rule YAML files parse against this. |
| **TS engine** | `src/`, npm `agent-threat-rules` v4.3.1 | **STABLE — PUBLISHED** | Not changed by the proposed layer. See CHANGELOG.md for the breaking changes in 4.0.0. |
| **Python engine** | `python/` (`pyatr` v0.5.0, on PyPI) | **PUBLISHED — NO CONFORMANCE CLAIM** | A pattern-matching (Layer 1) engine that bundles the rule set. It is separate from the `engines/python/` interface contract below and makes no formal conformance claim. |
| **Existing integrations** | The projects listed in [ADOPTERS.md](ADOPTERS.md) | **UNAFFECTED BY THE PROPOSED LAYER** | ADOPTERS.md is the source of truth, with the evidence for each entry. This file does not keep a second list. |
| **Existing governance** | `GOVERNANCE.md` v1.1, `docs/BDFL-charter.md` | **CURRENT OPERATING MODEL** | The governance in effect. GOVERNANCE.md records (2026-11-11) that the TSC has two members, both ATR maintainers, that the external seats are not filled, and that `TSC-CHARTER.md` is still a draft. |
| **Existing threat model** | `THREAT-MODEL.md` | **CURRENT** | Operational threat model (what ATR rules detect). |
| **Specification** | `SPEC.md`, `spec/atr-method-v1.1.md` | **DRAFT** | Both state "Status: Draft" in their own headers. `ATR-SPEC-v1.md` is superseded by `SPEC.md`. |
| **Governance proposal** | `governance/CHARTER.md` v2.0 | **PROPOSED — NOT RATIFIED** | A proposal for comment. The 9-seat TSC it describes does not exist. No seats filled. No elections held. |
| **Standard threat model** | `governance/STANDARD-THREAT-MODEL.md` | **PROPOSED** | Companion to the charter proposal. Describes attacks against the standard itself. |
| **Event format spec** | `spec/atr-event-v1.0.md` | **PROPOSED** | Target event format. **The engine does not emit this format.** Do not migrate SIEM ingestion to it. |
| **Language detection spec** | `spec/atr-language-detection-v1.0.md` | **PROPOSED** | Target algorithm. The engine uses per-rule logic. |
| **Profile spec** | `spec/atr-profile-v1.0.md` | **PROPOSED** | Target profile format. No profile resolver ships. |
| **Correlation spec** | `spec/atr-correlation-v1.0.md` | **PROPOSED** | Target multi-event format. No correlation rules in the canonical corpus. Its join keys are defined by the observation spec below, which is also unratified, so correlation is not evaluable until both land. |
| **Observation spec** | `spec/atr-observation-v1.0.md` | **PROPOSED** | Target *input* format (the engine's `AgentEvent` shape is unchanged). Defines the correlation join keys, an `outcome` enum that is not collapsible to a boolean, and a machine-readable coverage declaration. The engine does not ingest this format. |
| **Category registry** | `spec/category-registry/v1.0.yaml` | **PROPOSED (draft)** | Documents the 10 categories in use and reserved namespaces. |
| **JSON Schemas** | `spec/schema/*.json` | **PROPOSED** | Validation schemas matching the proposed spec prose. |
| **Conformance test suite** | `conformance/v1.0/` | **PUBLISHED — NO VERIFIED IMPLEMENTATIONS** | The suite referenced by `SPEC.md` §12: 103 true-positive, 103 true-negative and 20 edge fixtures, with a reference runner. Its registry lists no verified implementation. |
| **Conformance corpus (proposed layer)** | `spec/conformance/` | **PROPOSED — ONE FIXTURE, UNSIGNED** | The corpus for the proposed event format. The structure is documented; `baseline/` holds a manifest and one fixture, and nothing is signed. No engine claims conformance against it. |
| **DCO requirement** | `legal/CLA.md` | **PROPOSED — NOT ENFORCED** | No CI check enforces `Signed-off-by:` lines. Contributors do not need to backfill them. The v1.1 model applies. |
| **Trademark policy** | `legal/trademark-policy.md` | **PROPOSED — NO REGISTERED MARK** | The ATR name and logo are not registered trademarks. **TO CONFIRM (maintainer):** whether any application has been filed. `TRADEMARK.md` says registration is pending; this repository holds no filing record. |
| **Jurisdiction notes** | `legal/jurisdiction-notes.md` | **PRELIMINARY — NOT LEGAL ADVICE** | Maintainer-authored survey of open questions for counsel. |
| **Trust-mark program draft** | `certification/program-guide.md` | **NOT OFFERED** | ATR does not operate a trust-mark or product-review program. No product holds any designation under this draft, and no audit lab is engaged. Do not describe a product with it. **TO CONFIRM (maintainer):** whether the draft is withdrawn or kept as a proposal. |
| **Interface contract: Python** | `engines/python/` | **INTERFACE CONTRACT ONLY** | A README and an interface contract. No code. |
| **Interface contract: Go** | `engines/go/` | **INTERFACE CONTRACT ONLY** | Same. No Go engine ships. |
| **Interface contract: TypeScript** | `engines/typescript/` | **INTERFACE CONTRACT ONLY** | The `src/` engine is the de-facto TS reference. This directory documents its interface. |
| **Sub-range example** | `sovereign/TW/` | **BOOTSTRAP EXAMPLE** | One rule, issued on 2026-05-25 under the maintainer's own attestation. No national authority has adopted or attested it. The canonical engine does not load it. |

---

## Why these documents were added

The drafts were written in 2026-Q2 to prepare a hosting proposal for a
standards organization. Such a proposal needs governance, a threat model,
a specification, an IPR policy and a conformance approach documented up
front. The proposal document is in the repository as
[`governance/oasis-proposal-2026-05-26.md`](governance/oasis-proposal-2026-05-26.md).
It carries an erratum (2026-09-22, extended 2026-10-16) that withdraws
several figures and statements it originally contained. Read the erratum
before quoting anything from it.

**TO CONFIRM (maintainer):** the state of that proposal. Its header says
it was sent to the OASIS project administrator on 2026-05-26. This
repository records no reply and no later step. OASIS has not approved
hosting, and nothing here should be read as OASIS reviewing or endorsing
ATR.

> **Correction (2026-10-16).** An earlier version of this page listed a
> third pressure, a "NIST CAISI dialogue (OSCAL Path 1)" in which CAISI's
> feedback had asked for a formal spec layer. That was inaccurate: NIST
> CAISI has not reviewed or commented on ATR's specification. The NIST
> exchange relevant here was with NIST's OSCAL maintainers, about example
> AI RMF profiles: an issue in usnistgov/OSCAL (#2234), then
> [usnistgov/oscal-content#338](https://github.com/usnistgov/oscal-content/pull/338) (a rework of #333).
> In June NIST asked that #338 wait for NIST's own AI RMF catalog; NIST
> added that catalog to its develop branch in July, and #338 was reworked
> against it in August. It is open, awaits NIST review, concerns OSCAL
> content rather than ATR's rule format, and is not a NIST endorsement.

> **Correction (2026-12-19).** The previous revision of this page:
>
> - gave the rule count as 777 effective rules in 784 files and the npm
>   version as v2.1.3. Both were seven months out of date.
> - named a certification mark and a product certification program
>   several times, as a proposal with launch targets. ATR does not offer
>   such a program. See the matrix row above.
> - listed "IETF Internet-Draft submitted" as a 2026-Q3 step. No
>   Internet-Draft has been submitted to the IETF. A draft text is kept
>   in `spec/internet-drafts/`; it has not been posted to the IETF
>   datatracker (checked 2026-12-19).
> - described the conformance corpus as scaffolding only. See the two
>   conformance rows above for what exists now.
> - gave a second reason for the drafts, about procurement
>   questionnaires from large companies. The repository holds no record
>   that supports it, and it has been removed.
> - listed a notification email to the maintainers of merged
>   integrations as a step of the comment window. The repository holds
>   no record that it was sent, and the statement has been removed.
> - listed integrations by name. One of the names is not in ADOPTERS.md.
>   The list is replaced by a pointer to ADOPTERS.md.

Everything in the proposed layer stays PROPOSED because the conditions
for ratifying it have not been met:

- The 9-seat TSC in the proposed charter cannot be ratified before it
  has been reviewed, and the current three-seat TSC has no external
  member yet (GOVERNANCE.md, Roadmap).
- No trademark is registered.
- No engine can claim formal conformance until a signed reference result
  is published. Nothing is signed today.

---

## What this means for your specific situation

### If you maintain an integration of ATR

- The proposed layer does not change your integration. For changes in
  the package itself, read CHANGELOG.md.
- If you want to weigh in on the proposed governance, see
  `governance/CHARTER.md`. It describes 2 vendor seats out of 9. No seat
  has been offered or filled.
- If v2.0 is ever ratified, this file and the GitHub releases will say
  so. Integration interfaces will not change silently.

### If you ship a product that uses ATR rules

- "Uses ATR rules" is the correct description.
- ATR does not review or approve products, and no mark exists that says
  it has. Do not describe a product as reviewed, approved or certified
  by ATR.
- A technical conformance claim against `SPEC.md` has a defined path:
  the suite in `conformance/v1.0/` and its registry. The registry is
  empty.

### If you are a national authority or a national CERT

- The proposed sub-range mechanism (`ATR-XX-YYYY-NNNNN`) is documented
  in `spec/atr-event-v1.0.md` and `governance/CHARTER.md` §8.2.
- The proposed liaison seats (2 of 9) are described in
  `governance/CHARTER.md` §3.
- Both are PROPOSED. No sub-range has been issued to a national
  authority and no invitation has been sent. `sovereign/TW/` is a
  maintainer-attested example, not an adoption by any authority.
- To take part in reviewing the proposal, contact
  adam@agentthreatrule.org.

### If you are a regulator or a standards organization

- `spec/atr-profile-v1.0.md` names profiles for the EU AI Act
  (Article 50), NIST AI RMF (MEASURE) and ISO/IEC 42001 (Annex A) as
  targets. Their rule lists are marked TBD in that file.
- No regulatory mapping is claimed by the proposed layer. The crosswalk
  documents under `docs/` are maintainer-authored and carry their own
  status in their headers.
- The NIST OSCAL pull request described in the correction above is open
  and awaiting NIST review. It is not a NIST endorsement.

### If you are a researcher or a red-team contributor

- Your contributions continue under the current model. The proposed
  DCO (`legal/CLA.md`) is not enforced. You do not need `Signed-off-by:`
  lines on past commits.
- If you want to weigh in on the proposed governance, see
  `governance/CHARTER.md`. It describes 3 contributor seats out of 9,
  to be elected by qualifying contributors. No election has been held.

---

## What has happened since May 2026

| Date | Event | Where to check |
|---|---|---|
| 2026-05-16 | Conformance test suite v1.0 published with its fixtures. | `conformance/v1.0/` |
| 2026-05-25 | The proposed layer was published as PROPOSED. | git history of `governance/`, `spec/`, `legal/` |
| 2026-05-26 | Date on the hosting proposal document. | `governance/oasis-proposal-2026-05-26.md` |
| 2026-06-25 | The 30-day comment window this file announced ended. Nothing was ratified as a result. No issue carries the `standardization` label. | GitHub issues |
| 2026-07-29 | Observation spec added as PROPOSED. | `spec/atr-observation-v1.0.md` |
| 2026-09-22 | Erratum added to the hosting proposal document. | same file |
| 2026-10-16 | NIST statements corrected in this file and elsewhere. | the correction above |
| 2026-11-11 | GOVERNANCE.md records that the external TSC seats are not filled and that the Q3 2026 target was missed. | `GOVERNANCE.md`, Roadmap |

## What has not happened

The previous revision gave target dates for the items below. None of
them has happened, and this file no longer gives dates for them.

- No standards organization hosts ATR.
- No Internet-Draft has been submitted.
- No TSC election has been held. The v2.0 charter is not ratified.
- No trademark is registered.
- No product review or trust-mark program has been launched.
- No sub-range has been issued to a national authority.
- No engine is listed in the conformance registry.

Forward targets are kept in one place: the Roadmap section of
[GOVERNANCE.md](GOVERNANCE.md). If a target there moves, that file is
the one that changes.

---

## Questions or concerns

- **Open an issue:** github.com/Agent-Threat-Rule/agent-threat-rules/issues
  with the label `standardization`.
- **Email the maintainer:** adam@agentthreatrule.org

---

## What this file is NOT

- It is **not** a press release.
- It is **not** a claim that ATR is an OASIS, NIST, IETF or ISO
  standard, or that any of those organizations has reviewed or endorsed
  it. None has.
- It is **not** authorization to use the ATR name or logo beyond what
  [TRADEMARK.md](TRADEMARK.md) permits.
- It is **not** legal advice.
- It is **not** a commitment to any ratification date.

It is a status document for transparency.
