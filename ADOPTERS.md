# ADOPTERS

Projects and organizations that have integrated Agent Threat Rules (ATR) into
public, ongoing work. Every entry points at public evidence, and a weekly job
re-checks each evidence link against GitHub and writes the result to
[data/adopters-verification.json](./data/adopters-verification.json).

How the entries got here, so the list is not read as more than it is:

- Most entries were recorded by the ATR maintainer from that evidence. Unless
  an entry says otherwise, its evidence pull request was opened by the ATR
  maintainer. For a `shipped` entry the project's own maintainers reviewed and
  merged it; for an `in-review` entry they have not yet.
- Where the project's own maintainers wrote the change, the entry says so
  (as of 2026-11-17: IBM AI Atlas Nexus, NVIDIA NeMo Agent Toolkit and
  xlabs-club/awesome-x-ops).
- Some entries were added by the adopters themselves, by pull request to this
  file, and those entries say so too (as of 2026-11-17: atr-to-yaral in
  [#603](https://github.com/Agent-Threat-Rule/agent-threat-rules/pull/603)
  and prompt-protection in
  [#571](https://github.com/Agent-Threat-Rule/agent-threat-rules/pull/571)).
  That is the route the template below describes, and it is open to anyone.

A merged pull request shows that a project's maintainers accepted a change.
It does not by itself show whether, or how, that project's users run ATR;
each entry's Integration line says what was merged. Entries are grouped by
adoption tier. The maintainers reserve the right to move an entry between
tiers if its public status changes (e.g. a project is archived) — entries are
not removed without notice.

Entries the maintainers add themselves cite public evidence: a merged pull
request, or a file in the project's own repository. An entry of the second
kind says what that repository shows. It does not mean the project has
declared anything here, and the project can ask for it to be changed or
removed by opening an issue or a PR.

To add yourself, open a PR using the
[`adopter` PR template](./.github/PULL_REQUEST_TEMPLATE/adopter.md). The
maintainers do not pre-approve adoption — your PR becomes the record.

## Why this file exists

ADOPTERS.md is the **machine-readable source of truth** consumed by
`agentthreatrule.org/ecosystem` and by downstream tooling that wants to know
which projects ship ATR. The website renders this file directly; the file is
not a marketing artefact and must not contain marketing copy.

Each entry follows a fixed structure (see Schema below) so the website can
parse it without ambiguity.

---

## Schema

Each entry, regardless of tier, follows:

```markdown
### Project Name
- **Org**: organisation (or "Independent")
- **Type**: one of [engine | rule-import | category-subset | adapter | reference | sidecar-proxy | other]
- **Integration**: one-sentence description of what the integration is
- **Evidence**: link to the merged PR / public announcement / docs page
- **Since**: YYYY-MM-DD (date of public adoption)
- **Status**: one of [shipped | in-review | planning]
- **Categories** (optional): comma-separated list of ATR categories the
  project consumes (e.g. `prompt-injection`, `tool-poisoning`)
```

The website parser reads the four required fields. Optional fields may be
added but parsers ignore unknown keys.

---

## Tier S — Standards bodies & frameworks

Adopters whose adoption is itself a public-good interoperability artefact
(taxonomies, catalogues, profiles, schemas published by neutral bodies).

### MISP / CIRCL
- **Org**: CIRCL (Computer Incident Response Center Luxembourg)
- **Type**: reference
- **Integration**: ATR rule-ID taxonomy + threat-intel galaxy merged into MISP's core distribution
- **Evidence**: <https://github.com/MISP/misp-taxonomies/pull/323> and <https://github.com/MISP/misp-galaxy/pull/1207>
- **Since**: 2026-05-10
- **Status**: shipped
- **Still-present**: agent-threat-rules/machinetag.json contains "Agent Threat Rules"

### OWASP Agent Security Regression Harness
- **Org**: OWASP Foundation
- **Type**: category-subset
- **Integration**: Four ATR-derived regression scenarios contributed to the harness (goal hijack, MCP trust boundary, prompt injection, sensitive-data disclosure). Contributed by the ATR maintainer and merged by the project
- **Evidence**: <https://github.com/OWASP/agent-security-regression-harness/pull/74>
- **Since**: 2026-05-11
- **Status**: shipped

### OpenTelemetry — semantic-conventions-genai
- **Org**: CNCF / OpenTelemetry GenAI SIG
- **Type**: reference
- **Integration**: Proposal for `agent.threat.detection.*` semantic-convention attributes (which ATR populates on agent spans) is in review
- **Evidence**: <https://github.com/open-telemetry/semantic-conventions-genai/pull/165>
- **Since**: 2026-05-17
- **Status**: in-review

### FINOS Common Cloud Controls
- **Org**: FINOS (Fintech Open Source Foundation, a Linux Foundation project)
- **Type**: reference
- **Integration**: ATR guideline-mappings merged into the Common Cloud Controls catalogue (CN01/CN02/CN04/CN06) with Gemara MappingReference entries
- **Evidence**: <https://github.com/finos/common-cloud-controls/pull/986>
- **Since**: 2026-07-02
- **Status**: shipped
- **Still-present**: catalogs/ai-ml/gen-ai/metadata.yaml contains "id: agent-threat-rules"

### FINOS AI Governance Framework
- **Org**: FINOS (Fintech Open Source Foundation, a Linux Foundation project)
- **Type**: reference
- **Integration**: ATR rule mapping across the framework's agent risks and mitigations: an ATR reference data file, plus `atr_references` on the risk and mitigation pages the rules apply to. Contributed by the ATR maintainer and merged by project maintainer ColinEberhardt, who also merged a later correction from ATR
- **Evidence**: <https://github.com/finos/ai-governance-framework/pull/304> and <https://github.com/finos/ai-governance-framework/pull/414>
- **Since**: 2026-07-17
- **Still-present**: docs/_data/references/atr.yml contains "Agent Threat Rules"
- **Status**: shipped

---

### Gemara
- **Org**: Gemara project (OSPS / interoperability)
- **Type**: reference
- **Integration**: ATR detection categories mapped onto Gemara capability-catalog format; the example directory under `examples/ai-agent/` is the project's only worked example. Contributed by ATR, merged by Gemara maintainer jpower432
- **Evidence**: <https://github.com/gemaraproj/gemara/pull/428>
- **Since**: 2026-07-21
- **Still-present**: examples/ai-agent/atr-categories-to-capabilities-mapping.yaml contains "ATR"
- **Status**: shipped

### IBM AI Atlas Nexus
- **Org**: IBM
- **Type**: reference
- **Integration**: IBM's AI risk knowledge graph lists Agent Threat Rules as an external reference and as a recommended action ("Use Agent Threat Rules as a supplementary shareable detection layer") in its OWASP Agentic Skills Top 10 linkages. Written and merged by IBM maintainer ingelise — ATR did not open this PR
- **Evidence**: <https://github.com/IBM/ai-atlas-nexus/pull/318>
- **Since**: 2026-11-06
- **Still-present**: src/ai_atlas_nexus/data/knowledge_graph/owasp_ast10_references_data.yaml contains "owasp-ast10-ref-agent-threat-rules"
- **Status**: shipped

## Tier 1 — Production deployments

Adopters who ship ATR in a publicly-available customer-facing product or
internal-but-public tooling. Listed when the adopter has confirmed the
deployment publicly (merged PR, public docs, conference talk, etc.).

### Gen Digital Sage
- **Org**: Gen Digital (Norton / Avast / LifeLock parent)
- **Type**: rule-import
- **Integration**: ATR-derived agent-layer threat patterns contributed to the Sage agentic-AI risk-scoring layer
- **Evidence**: <https://github.com/gendigitalinc/sage/pull/33>
- **Since**: 2026-05-11
- **Status**: shipped
- **Still-present**: threats/agent-layer.yaml contains "ATR (Agent Threat Rules)"

## Tier 2 — Open-source tooling & SDK integrations

Open-source developer tools, frameworks, and SDKs that have integrated ATR.
Listed when the integration code has been merged or released.

### AG2 (AutoGen)
- **Org**: AG2 (ag2ai)
- **Type**: adapter
- **Integration**: `ATRGuardrail` contrib capability that scans tool output and LLM input against the ATR ruleset via the `pyatr` engine; contributed to the ag2-classic framework by the ATR maintainer, who agreed to maintain it, and reviewed, amended and merged by AG2 maintainer marklysze
- **Evidence**: <https://github.com/ag2ai/ag2-classic/pull/108> and <https://github.com/ag2ai/ag2-classic/blob/main/autogen/agentchat/contrib/capabilities/atr_guardrail.py>
- **Since**: 2026-07-02
- **Still-present**: autogen/agentchat/contrib/capabilities/atr_guardrail.py contains "Agent Threat Rules"
- **Status**: shipped

### BerriAI LiteLLM
- **Org**: BerriAI
- **Type**: sidecar-proxy
- **Integration**: ATR guardrail integration as a LiteLLM proxy callback; scans LLM input + output against the rule corpus at the proxy layer
- **Evidence**: <https://github.com/BerriAI/litellm/pull/28050>
- **Since**: 2026-05-16
- **Status**: in-review

### Promptfoo
- **Org**: Promptfoo
- **Type**: rule-import
- **Integration**: MCP red-team output scanning consumes ATR rules to flag adversarial responses in evaluation runs
- **Evidence**: <https://github.com/promptfoo/promptfoo/pull/8529>
- **Since**: 2026-04-08
- **Status**: in-review

### SigmaHQ
- **Org**: SigmaHQ
- **Type**: adapter
- **Integration**: Cross-listing in the Sigma tools directory; agent-threat-rules listed as a sibling detection-rule format
- **Evidence**: <https://github.com/SigmaHQ/sigma/pull/6015>
- **Since**: 2026-05-09
- **Status**: shipped
- **Still-present**: README.md contains "Agent-Threat-Rule/agent-threat-rules"

### Microsoft PyRIT
- **Org**: Microsoft
- **Type**: rule-import
- **Integration**: ATR adversarial-payload dataset loader merged into PyRIT (PR #1715, merged 2026-05-27 by maintainer Roman Lutz). An AgentThreatRulesScorer was merged in PR #2624 (2026-09-24). Both the dataset loader and the scorer ship in PyRIT v1.2.0 (released 2026-11-13)
- **Evidence**: <https://github.com/microsoft/PyRIT/pull/1715>, <https://github.com/microsoft/PyRIT/pull/2624>
- **Since**: 2026-05-27
- **Status**: shipped
- **Still-present**: pyrit/datasets/seed_datasets/remote/agent_threat_rules_dataset.py contains "Agent Threat Rules"

### Microsoft Agent Governance Toolkit
- **Org**: Microsoft
- **Type**: adapter
- **Integration**: Example directories in the AGT repository: examples/acs-atr-annotator (an ACS annotator adapter) and examples/atr-import (compiles ATR YAML into ACS manifests and Rego bundles). Contributed by the ATR maintainer and merged by an AGT maintainer; AGT maintainers have since updated these examples in their own refactors (2026-07, 2026-09)
- **Evidence**: <https://github.com/microsoft/agent-governance-toolkit/pull/3025> (and #2308)
- **Since**: 2026-05-18
- **Still-present**: examples/acs-atr-annotator/README.md contains "Agent Threat Rules"
- **Status**: shipped

### Microsoft Agent Framework
- **Org**: Microsoft
- **Type**: adapter
- **Integration**: Python sample `atr_validation_middleware.py` in the Agent Framework repository: a deterministic action-boundary validation middleware that checks a tool call's arguments with the `pyatr` engine before the tool runs and stops the call on a high- or critical-severity match. Contributed by the ATR maintainer and merged by Agent Framework maintainer eavanvalkenburg
- **Evidence**: <https://github.com/microsoft/agent-framework/pull/6528> and <https://github.com/microsoft/agent-framework/pull/9433>
- **Since**: 2026-07-08
- **Still-present**: python/samples/02-agents/middleware/atr_validation_middleware.py contains "Agent Threat Rules"
- **Status**: shipped

### Cisco AI Defense
- **Org**: Cisco
- **Type**: rule-import
- **Integration**: ATR rule pack merged into the open-source cisco-ai-defense/skill-scanner repository as an optional signature pack, enabled with `--rule-packs atr` and outside that scanner's core release gate. This describes that repository, not any Cisco product. As of 2026-12-13 the pack is on main
- **Evidence**: <https://github.com/cisco-ai-defense/skill-scanner/pull/99> (and predecessor PoC #79)
- **Since**: 2026-04-22
- **Status**: shipped
- **Still-present**: skill_scanner/data/packs/atr/pack.yaml contains "name: atr"

### Cisco AI BOM
- **Org**: Cisco
- **Type**: adapter
- **Integration**: `security_enrichment.py` uses pyatr to tag detected skill, prompt, agent and MCP components with MITRE ATLAS technique IDs
- **Evidence**: <https://github.com/cisco-ai-defense/aibom/pull/53>
- **Since**: 2026-07-08
- **Still-present**: aibom/src/aibom/security_enrichment.py contains "pyatr"
- **Status**: shipped

### Google ADK
- **Org**: Google
- **Type**: adapter
- **Integration**: ATR guardrail plugin documented in Google's official ADK integration catalogue, live at adk.dev/integrations/atr-guardrail/. Contributed by ATR, merged by Google maintainer koverholt
- **Evidence**: <https://github.com/google/adk-docs/pull/1850>
- **Since**: 2026-06-24
- **Still-present**: docs/integrations/atr-guardrail.md contains "Agent Threat Rules"
- **Status**: shipped

### Cisco mcp-scanner
- **Org**: Cisco
- **Type**: rule-import
- **Integration**: ATR-derived tool_shadowing YARA rule contributed to the Cisco mcp-scanner detection set
- **Evidence**: <https://github.com/cisco-ai-defense/mcp-scanner/pull/194>
- **Since**: 2026-06-16
- **Status**: in-review

### Splunk security_content
- **Org**: Splunk
- **Type**: rule-import
- **Integration**: Three ATR-derived MCP detections contributed to the Splunk Suspicious MCP Activity analytic story
- **Evidence**: <https://github.com/splunk/security_content/pull/4128>
- **Since**: 2026-06-16
- **Status**: in-review

### rulezet (CIRCL)
- **Org**: CIRCL (rulezet rule-management platform)
- **Type**: adapter
- **Integration**: `atr_format.py` importer/converter mirroring the existing `sigma_format` module (24 unit tests) — ATR rules are manageable as a first-class format in rulezet. A later PR added `atr_driver.py` to the rule tester, which validates an ATR rule and runs it against sample input with the `pyatr` engine. Both contributed by the ATR maintainer and merged by rulezet maintainer ecrou-exact
- **Evidence**: <https://github.com/rulezet/rulezet-core/pull/50> and <https://github.com/rulezet/rulezet-core/pull/59>
- **Since**: 2026-06-18
- **Still-present**: app/features/rule_tester/drivers/atr_driver.py contains "pyatr"
- **Status**: shipped

### NVIDIA NeMo Guardrails
- **Org**: NVIDIA
- **Type**: rule-import
- **Integration**: Agent Threat Rules detection rail for the NeMo Guardrails library
- **Evidence**: <https://github.com/NVIDIA-NeMo/Guardrails/pull/2251>
- **Since**: 2026-06-04
- **Status**: in-review

### atr-to-yaral
- **Org**: Ajay Nyayapathi
- **Type**: adapter
- **Integration**: Converts ATR YAML rules into YARA-L 2.0 rules for Google SecOps (Chronicle), including a real RE2 compile-check gate, Unicode-escape translation, and canary testing against each rule's own test cases. Written by its author in their own repository — ATR did not write it; the author added this entry in Agent-Threat-Rule/agent-threat-rules#603
- **Evidence**: <https://github.com/ajaynyayapathi/ATR-to-Yara-L-Converter/blob/main/atr-to-yaral/README.md>
- **Since**: 2026-09-12
- **Status**: shipped
- **Still-present**: atr-to-yaral/README.md contains "Agent Threat Rules"

---

### prompt-protection
- **Org**: Independent
- **Type**: adapter
- **Integration**: `prompt-protection/atr` compiles ATR rule packs into the library's own scoring engine and emits the spec ScanResult shape, honouring scan-target, agent-source, status and maturity-lane filtering; conditions it cannot express faithfully are skipped with a reason rather than approximated. Written by the library's author — ATR did not write it; the author added this entry in Agent-Threat-Rule/agent-threat-rules#571
- **Evidence**: <https://github.com/mughalhere/prompt-protection/blob/main/docs/ATR.md>
- **Since**: 2026-09-15
- **Status**: shipped
- **Still-present**: docs/ATR.md contains "Agent Threat Rules"
- **Categories**: prompt-injection, tool-poisoning, context-exfiltration, agent-manipulation, privilege-escalation, excessive-autonomy, data-poisoning, model-abuse, skill-compromise

### Tencent AI-Infra-Guard
- **Org**: Tencent Zhuque Lab
- **Type**: category-subset
- **Integration**: MCP threat-detection prompt templates covering ATR attack classes, contributed by the ATR maintainer and merged by an AI-Infra-Guard maintainer into the scanner's `data/mcp/` ruleset in its own `prompt_template` schema, with `ATR (Agent Threat Rules)` as the author of each added file
- **Evidence**: <https://github.com/Tencent/AI-Infra-Guard/pull/422> and <https://github.com/Tencent/AI-Infra-Guard/pull/469>
- **Since**: 2026-06-23
- **Still-present**: data/mcp/mcp_credential_exfiltration.yaml contains "Agent Threat Rules"
- **Status**: shipped

### Dify plugin marketplace
- **Org**: LangGenius (Dify)
- **Type**: adapter
- **Integration**: Agent Threat Rules tool plugin package merged into langgenius/dify-plugins, the repository behind the Dify Marketplace. Its `scan` tool runs text through the `pyatr` engine locally and returns the matched rule IDs. Contributed by the ATR maintainer and merged by dify-plugins maintainer crazywoola
- **Evidence**: <https://github.com/langgenius/dify-plugins/pull/2584>
- **Since**: 2026-06-22
- **Still-present**: agent-threat-rules/agent-threat-rules/agent-threat-rules-0.1.0.difypkg contains "provider/agent_threat_rules.yaml"
- **Status**: shipped

### Semgrep community rules
- **Org**: Semgrep
- **Type**: rule-import
- **Integration**: ATR-derived Semgrep rules that scan SKILL.md skill manifests and MCP tool definitions, merged into the `ai/ai-best-practices` directory of the Semgrep community rules repository; each rule's references link to ATR. Contributed by the ATR maintainer
- **Evidence**: <https://github.com/semgrep/semgrep-rules/pull/3842>
- **Since**: 2026-07-23
- **Still-present**: ai/ai-best-practices/skill-md-prompt-injection/skill-md-prompt-injection.yaml contains "agent-threat-rules"
- **Status**: shipped

### ANOLISA
- **Org**: Agentic OS
- **Type**: rule-import
- **Integration**: ATR rule packs vendored into the prompt scanner of ANOLISA's `agent-sec-core` security component, with an `UPSTREAM.toml` that records the ATR tag and commit the packs were synced from and the reason for every rule left out. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/agentic-os-org/ANOLISA/blob/main/src/agent-sec-core/agent-sec-cli/crates/prompt-scanner/rules/atr/UPSTREAM.toml>
- **Since**: 2026-08-14
- **Still-present**: src/agent-sec-core/agent-sec-cli/crates/prompt-scanner/rules/atr/UPSTREAM.toml contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### Netzilo AIDR Sigma rules
- **Org**: Netzilo
- **Type**: rule-import
- **Integration**: ATR rules run through Netzilo's own converter to Sigma and imported into the open rule library for its AIDR engine as the `ai_agent_atr_*` rule files, each naming the ATR rule it was adapted from. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/netzilo/aidr-sigma/blob/main/ai_agent/ai_agent_atr_acronym_based_identity_override_jailbreak.yml>
- **Since**: 2026-08-23
- **Still-present**: ai_agent/ai_agent_atr_acronym_based_identity_override_jailbreak.yml contains "Adapted from Agent Threat Rules"
- **Status**: shipped

### Stroq
- **Org**: Independent
- **Type**: rule-import
- **Integration**: An ATR rule pack vendored under `rules/atr/` for the local hooks that guard AI coding agent sessions, each rule put through Stroq's own benign-corpus and regex-performance gates before it ships; Stroq's own rules are written in the ATR format. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/AGGIB/Stroq/blob/main/rules/atr/README.md>
- **Since**: 2026-09-03
- **Still-present**: rules/atr/README.md contains "agent-threat-rules"
- **Status**: shipped

### AgentShield sigma-ai
- **Org**: AgentShield
- **Type**: adapter
- **Integration**: Sigma processing pipeline `pipelines/atr-agent-events.yml`, a converter from the Sigma rules ATR's exporter produces to the `agent_events` log source and field names of AgentShield's own rules, with tests built on reduced ATR exports. Built by the project's maintainer, following an issue ATR opened in the project's tracker
- **Evidence**: <https://github.com/agentshield-ai/sigma-ai/blob/main/pipelines/atr-agent-events.yml>
- **Since**: 2026-07-13
- **Still-present**: pipelines/atr-agent-events.yml contains "generate-sigma.py"
- **Status**: shipped

### InnerWarden
- **Org**: InnerWarden
- **Type**: rule-import
- **Integration**: Runtime guardrail that screens shell commands and MCP tool calls before they run, with a YAML rule pack under `rules/atr/` derived from ATR; the repository carries ATR's MIT notice, and the same organisation publishes a Rust loader and matcher for ATR YAML (`InnerWarden/atr`). Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/InnerWarden/inner-warden/blob/main/NOTICE>
- **Since**: 2026-07-23
- **Still-present**: NOTICE contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### GuardBee MCP
- **Org**: GuardBee
- **Type**: adapter
- **Integration**: `@guardbee/mcp-threat-rules`, an MCP bridge to ATR in the GuardBee monorepo that depends on the `agent-threat-rules` package rather than forking it. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/GuardBee/guardbee-mcp/blob/main/packages/threat-rules/README.md>
- **Since**: 2026-10-06
- **Still-present**: packages/threat-rules/README.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### Cordon
- **Org**: Cordon
- **Type**: rule-import
- **Integration**: Supply-chain scanner that reads the instruction files, skills, MCP server configs and hooks a repository hands an AI agent against its own rules and the ATR rule corpus, brought in by `scripts/build/import_atr.py`. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/cordonscan/cordon/blob/main/README.md>
- **Since**: 2026-10-02
- **Still-present**: README.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### Aperion Shield
- **Org**: AperionAI
- **Type**: rule-import
- **Integration**: ATR community rule pack `config/shieldset-atr.yaml`: a subset of ATR translated into Shield's own rule format and loaded with `--rules-extra`, for its local guardrail on AI coding agent tool calls. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/AperionAI/shield/blob/main/config/shieldset-atr.yaml>
- **Since**: 2026-06-11
- **Still-present**: README.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### AgentArmor OSS
- **Org**: Independent
- **Type**: rule-import
- **Integration**: The ATR rule corpus built into AgentArmor, switched on by default, with enable/disable and a severity threshold set from its dashboard; the README credits the ATR corpus and its licence. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/vikrantwaghmode/agentarmor-oss/blob/main/README.md>
- **Since**: 2026-06-02
- **Still-present**: README.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### agent-audit
- **Org**: Independent
- **Type**: rule-import
- **Integration**: Forensic auditor for local AI coding agents that ships an ATR rule pack under `rule_packs/atr/` and runs it as the `atr` tool of its project scan. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/scadastrangelove/agent-audit/blob/main/README.md>
- **Since**: 2026-04-28
- **Still-present**: README.md contains "ATR (Agent Threat Rules)"
- **Status**: shipped

### agent-defs
- **Org**: Independent
- **Type**: rule-import
- **Integration**: Python package of agent-security rule definitions whose shipped bundle is built from the ATR rule corpus, pinned by commit in `sources.lock` and scored against outside benchmarks before a rule is admitted to a lane. Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/yzhao062/agent-defs/blob/main/sources.lock>
- **Since**: 2026-09-05
- **Still-present**: sources.lock contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### tomofound
- **Org**: Independent
- **Type**: rule-import
- **Integration**: Security scan skill for plugins, connectors and skills that downloads a pinned copy of the ATR rule corpus and uses it as a regex pre-filter (`server/atr_catalog.py`). Built by the project's own maintainers; ATR did not contribute it
- **Evidence**: <https://github.com/rotoyang/tomofound/blob/main/server/atr_catalog.py>
- **Since**: 2026-06-19
- **Still-present**: README.md contains "Agent Threat Rules"
- **Status**: shipped

## Tier 3 — Documentation references & awesome-lists

Adopters who reference ATR in public catalogues, awesome-lists, or
documentation indices. Lower-effort inclusion but useful for ecosystem
discoverability.

### killertcell428/aigis
- **Org**: Aigis (independent)
- **Type**: reference
- **Integration**: Aigis↔ATR crosswalk — maps Aigis detection patterns to ATR rule IDs through the shared MITRE ATLAS technique axis, with a two-direction ATLAS coverage-gap analysis; merged into the Aigis repo
- **Evidence**: <https://github.com/killertcell428/aigis/pull/154>
- **Since**: 2026-07-07
- **Still-present**: docs/compliance/ATR_CROSSWALK.md contains "agent-threat-rules"
- **Status**: shipped

### ottosulin/awesome-ai-security
- **Org**: Otto Sulin (independent)
- **Type**: reference
- **Integration**: ATR listed in the MCP Security section
- **Evidence**: <https://github.com/ottosulin/awesome-ai-security/pull/192>
- **Since**: 2026-05-20
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### CryptoAILab/Awesome-LM-SSP
- **Org**: CryptoAILab (independent)
- **Type**: reference
- **Integration**: ATR listed in the LLM safety & security awesome-list
- **Evidence**: <https://github.com/CryptoAILab/Awesome-LM-SSP/pull/108>
- **Since**: 2026-04-02
- **Still-present**: collection/toolkit.md contains "agent-threat-rules"
- **Status**: shipped

### precize/Agentic-AI-Top10-Vulnerability
- **Org**: precize (third-party community repo; NOT an OWASP Foundation publication)
- **Type**: reference
- **Integration**: ATR detection mapping across the agentic-AI vulnerability categories in a third-party catalogue
- **Evidence**: <https://github.com/precize/Agentic-AI-Top10-Vulnerability/pull/14>
- **Since**: 2026-03-30
- **Still-present**: ATR-DETECTION-MAPPING.md contains "agent-threat-rules"
- **Status**: shipped

### wearetyomsmnv/Awesome-LLM-agent-Security
- **Org**: wearetyomsmnv (independent)
- **Type**: reference
- **Integration**: ATR listed in the LLM-agent security tooling awesome-list
- **Evidence**: <https://github.com/wearetyomsmnv/Awesome-LLM-agent-Security/pull/6>
- **Since**: 2026-04-08
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### nibzard/awesome-agentic-patterns
- **Org**: nibzard (independent)
- **Type**: reference
- **Integration**: "Deterministic Threat Rule Scanning" pattern accepted, referencing ATR
- **Evidence**: <https://github.com/nibzard/awesome-agentic-patterns/pull/58>
- **Since**: 2026-04-09
- **Still-present**: patterns/deterministic-threat-rule-scanning.md contains "agent-threat-rules"
- **Status**: shipped

### OWASP Agentic Skills Top 10
- **Org**: OWASP
- **Type**: reference
- **Integration**: ATR-to-AST crosswalk and the wild-scan dataset accepted as external references; both PRs merged by project lead kenhuangus
- **Evidence**: <https://github.com/OWASP/www-project-agentic-skills-top-10/pull/48>
- **Since**: 2026-07-09
- **Status**: shipped
- **Still-present**: threat-intelligence.md contains "Agent-Threat-Rule/agent-threat-rules"

### AMD GAIA
- **Org**: AMD
- **Type**: reference
- **Integration**: Official GAIA integrations doc — guarding the Lemonade model endpoint with an offline ATR input/output guard (prompt-injection detection pattern)
- **Evidence**: <https://github.com/amd/gaia/pull/1809>
- **Since**: 2026-06-24
- **Status**: shipped
- **Still-present**: docs/integrations/guard-proxy.mdx contains "Agent Threat Rules"

### ProjectRecon/awesome-ai-agents-security
- **Org**: ProjectRecon (independent)
- **Type**: reference
- **Integration**: ATR listed in the Static Analysis & Linters section
- **Evidence**: <https://github.com/ProjectRecon/awesome-ai-agents-security/pull/17>
- **Since**: 2026-06-12
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### raphabot/awesome-cybersecurity-agentic-ai
- **Org**: raphabot (independent)
- **Type**: reference
- **Integration**: ATR listed in the Tools section
- **Evidence**: <https://github.com/raphabot/awesome-cybersecurity-agentic-ai/pull/24>
- **Since**: 2026-06-28
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### cckuailong/awesome-gpt-security
- **Org**: cckuailong (independent)
- **Type**: reference
- **Integration**: ATR listed in the Detecting section
- **Evidence**: <https://github.com/cckuailong/awesome-gpt-security/pull/39>
- **Since**: 2026-05-11
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### Joe-B-Security/awesome-prompt-injection
- **Org**: Joe-B-Security (independent)
- **Type**: reference
- **Integration**: ATR listed in the Tools section
- **Evidence**: <https://github.com/Joe-B-Security/awesome-prompt-injection/pull/45>
- **Since**: 2026-06-02
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### infosecB/awesome-detection-engineering
- **Org**: infosecB (independent)
- **Type**: reference
- **Integration**: ATR listed in the Detection Content & Signatures section
- **Evidence**: <https://github.com/infosecB/awesome-detection-engineering/pull/32>
- **Since**: 2026-07-11
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### muellerberndt/awesome-ai-security
- **Org**: muellerberndt (independent)
- **Type**: reference
- **Integration**: ATR listed in the Benchmarks & Standards section
- **Evidence**: <https://github.com/muellerberndt/awesome-ai-security/pull/19>
- **Since**: 2026-09-23
- **Still-present**: README.md contains "agent-threat-rules"
- **Status**: shipped

### LangChain documentation
- **Org**: LangChain
- **Type**: reference
- **Integration**: ATR Guardrail listed in the community middleware table of LangChain's Python integrations documentation, live at docs.langchain.com/oss/python/integrations/middleware. Contributed by the ATR maintainer and merged by LangChain maintainer npentrel
- **Evidence**: <https://github.com/langchain-ai/docs/pull/4818>
- **Since**: 2026-07-30
- **Still-present**: src/snippets/oss/python-middleware-downloads.mdx contains "ATR Guardrail"
- **Status**: shipped

### NVIDIA NeMo Agent Toolkit
- **Org**: NVIDIA
- **Type**: reference
- **Integration**: NVIDIA's own README lists `NeMo-Agent-Toolkit-ATR` alongside the Tavily and Redis plugins under the Public Plugin API for Third-Party Tools. Written and merged by NVIDIA maintainer bbednarski9 — ATR did not open this PR. NVIDIA announced the toolkit's end of life on 2026-12-08 and archived the repository; the README still carries the listing
- **Evidence**: <https://github.com/NVIDIA/NeMo-Agent-Toolkit/pull/2039>
- **Since**: 2026-06-10
- **Still-present**: README.md contains "NeMo-Agent-Toolkit-ATR"
- **Status**: shipped

### RugSnare
- **Org**: Independent
- **Type**: reference
- **Integration**: `docs/ATR-MAPPING.md` maps RugSnare's advisory signals to the ATR rules that cover the same technique, and each signal carries an `atr` field so findings from both tools can be correlated; the repository also publishes labeled `tools/list` fixtures for cross-validation with ATR. Written by the project's own maintainer
- **Evidence**: <https://github.com/Paraphern/rugsnare/blob/main/docs/ATR-MAPPING.md>
- **Since**: 2026-10-11
- **Still-present**: docs/ATR-MAPPING.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### scadastrangelove/awesome-ai-security-tools
- **Org**: Independent
- **Type**: reference
- **Integration**: ATR listed in the Frameworks, Rule Standards & Benchmarks section. Added by the list's own maintainer; ATR did not send a PR
- **Evidence**: <https://github.com/scadastrangelove/awesome-ai-security-tools/blob/main/README.md>
- **Since**: 2026-05-27
- **Still-present**: README.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### InfosecHouse
- **Org**: Infosec House
- **Type**: reference
- **Integration**: ATR listed in the Agent, MCP & Supply-Chain Security group of the catalogue's AI category. Added by the catalogue's own maintainer; ATR did not send a PR
- **Evidence**: <https://github.com/InfosecHouse/InfosecHouse/blob/main/data/categories/ai.json>
- **Since**: 2026-10-23
- **Still-present**: data/categories/ai.json contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### 7WaySecurity/ai_osint
- **Org**: 7WaySecurity
- **Type**: reference
- **Integration**: ATR listed in the tools catalogue of this AI OSINT collection, whose Sigma rules page also carries rules written after ATR and linking to it. Added by the collection's own maintainer; ATR did not send a PR
- **Evidence**: <https://github.com/7WaySecurity/ai_osint/blob/main/tools/TOOLS.md>
- **Since**: 2026-06-18
- **Still-present**: tools/TOOLS.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### nocomplexity/SecurityArchitecture
- **Org**: Independent
- **Type**: reference
- **Integration**: ATR listed on the Standards page of the Open Security Reference Architecture. Added by the project's own maintainer; ATR did not send a PR
- **Evidence**: <https://github.com/nocomplexity/SecurityArchitecture/blob/master/generatedfiles/standards.md>
- **Since**: 2026-09-02
- **Still-present**: generatedfiles/standards.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### skyvanguard/awesome-ai-pentesting
- **Org**: Independent
- **Type**: reference
- **Integration**: ATR listed in the Blue Team & Defensive AI section. Added by the list's own maintainer; ATR did not send a PR
- **Evidence**: <https://github.com/skyvanguard/awesome-ai-pentesting/blob/main/README.md>
- **Since**: 2026-09-28
- **Still-present**: README.md contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

### frangelbarrera/Awesome-Hacking-with-AI
- **Org**: Independent
- **Type**: reference
- **Integration**: ATR listed in the guide's README and in its resource catalogue. Added by the guide's own maintainer; ATR did not send a PR
- **Evidence**: <https://github.com/frangelbarrera/Awesome-Hacking-with-AI/blob/main/docs/resource-catalog.json>
- **Since**: 2026-08-28
- **Still-present**: docs/resource-catalog.json contains "Agent-Threat-Rule/agent-threat-rules"
- **Status**: shipped

---

## Tier 4 — Commercial implementations

Vendors offering commercial support, hosted engines, or enterprise SLAs
around ATR. Listed when the vendor has confirmed publicly that they ship
ATR as a product feature.

*Vendors wishing to be listed here must contact `contact@agentthreatrule.org`
with evidence that ATR is a documented product feature in their public
docs.*

---

## Notes on current entries

What happened after the merge, for entries that are still listed above.

- **Cisco AI Defense** — on 2026-11-02 a skill-scanner maintainer said the pack will most likely be removed because of its false-positive rate (skill-scanner PR #289, closed 2026-11-05). The pack was on main when this was last checked, 2026-12-13.
- **NVIDIA NeMo Agent Toolkit** — NVIDIA announced the toolkit's end of life on 2026-12-08 and archived the repository. The README on its default branch still lists the ATR plugin. Moved from Tier 1 to Tier 3 on 2026-12-13.
- **Microsoft PyRIT** — an earlier AgentThreatRulesScorer was merged in PR #1893 (2026-08-17) and reverted the next day by PR #2410. The version now in PyRIT, PR #2624, adds no new dependency.
- **OWASP Agent Security Regression Harness** — the four scenario files carry no ATR attribution upstream. They are a contribution to the harness, and the harness does not cite ATR.

## Removed entries

If an adopter is moved out of an active tier due to project archival, removal
of ATR support, a closed/unmerged PR, or unverifiable evidence, the entry is
noted here with the reason and the original "Since" date preserved.

- **IBM mcp-context-forge** (was Tier 2 · since 2026-05-09) — evidence PR IBM/mcp-context-forge#4109 was closed without merge. Removed 2026-06-14.
- **Portkey AI Gateway** (was Tier 2 · since 2026-05-16) — evidence PR Portkey-AI/gateway#1652 was closed without merge. Removed 2026-06-14.
- **Semgrep** (was Tier 2 · since 2026-05-10) — no merged PR or verifiable evidence link could be located, so this entry was removed 2026-06-14. ATR-derived rules were merged afterwards in semgrep/semgrep-rules#3842 (2026-07-23), and Semgrep community rules is listed again under Tier 2 from that evidence.
- **Puliczek/awesome-mcp-security** (was Tier 3 · since 2026-04-21) — ATR is not present in the project README; listing could not be verified. Removed 2026-06-14.
- **aaif-goose (block/goose)** (was Tier 2 · since 2026-05-19) — evidence PR aaif-goose/goose#9304 is goose's generic PreToolUse denial hook; the PR body does not reference ATR, so it is not an ATR-specific integration. Removed 2026-06-16.
- **Google ADK** (was Tier 2 · since 2026-06-16) — the samples PR google/adk-python#6130 was closed without merge, so this entry was removed 2026-07-05. The docs integration landed separately in google/adk-docs#1850 and Google ADK is listed again under Tier 2 from that evidence.
- **NVIDIA garak** (was Tier 2 · since 2026-05-20) — evidence PR NVIDIA/garak#1676 was closed without merge on 2026-08-04, withdrawn by its author after four months in changes-requested. Removed 2026-08-23.
- **OpenAI Guardrails** (was Tier 2 · since 2026-06-16) — evidence PR openai/openai-guardrails-python#77 was closed without merge by an OpenAI maintainer on 2026-08-18, who recommended a separately maintained integration instead. Removed 2026-08-23.
- **TalEliyahu/Awesome-AI-Security** (was Tier 3 · since 2026-04-10) — the listing was merged but is no longer present in the project README; it was removed upstream some time before 2026-05-09. Removed 2026-08-23.
- **Microsoft Agent Governance Toolkit** (was Tier 1 · since 2026-04-26) — the rule-pack YAML that evidence PR microsoft/agent-governance-toolkit#1277 added under examples/atr-community-rules was removed upstream on 2026-07-30 in AGT's v4-removal refactor (microsoft/agent-governance-toolkit#3451), and the weekly sync workflow for that directory is pinned to an old ATR release and opens no sync PRs. Removed from Tier 1 2026-10-15; the merged example directories (microsoft/agent-governance-toolkit#2308 and #3025) are listed under Tier 2 from that evidence.
- **Cisco AI Defense** (was Tier 1 · since 2026-04-22) — the ATR rule pack in cisco-ai-defense/skill-scanner is an optional signature pack, enabled with `--rule-packs atr` and outside that scanner's core release gate, and on 2026-11-02 and 2026-11-05 its maintainers said they will most likely remove it because of its false-positive rate (cisco-ai-defense/skill-scanner#289). Removed from Tier 1 2026-11-17; the entry is listed under Tier 2 for as long as the pack remains in the repository.
- **Cisco a2a-scanner** (was Tier 2 · since 2026-06-26) — evidence PR cisco-ai-defense/a2a-scanner#14 was withdrawn and closed by its ATR author on 2026-10-14 after no maintainer response. Removed 2026-10-15.
- **e2b-dev/awesome-ai-agents** (was Tier 3 · since 2026-05-16) — evidence PR e2b-dev/awesome-ai-agents#959 was withdrawn and closed by its ATR author on 2026-10-15 after no maintainer response. Removed 2026-10-15.
- **e2b-dev/awesome-ai-sdks** (was Tier 3 · since 2026-05-16) — evidence PR e2b-dev/awesome-ai-sdks#194 was withdrawn and closed by its ATR author on 2026-10-15 after no maintainer response. Removed 2026-10-15.
- **NIST AI RMF — community OSCAL catalog** (was Tier S · since 2026-05-10) — not an adoption. ATR self-published a community OSCAL catalog of the AI RMF and offered AI RMF profile examples to NIST's OSCAL content repository (usnistgov/oscal-content#338), which is open and awaiting NIST review. Listing it under standards bodies read as NIST involvement, which it is not. Removed 2026-10-16.
- **Microsoft Agent Framework** (was Tier 2 · since 2026-06-16) — the microsoft/agent-framework repository, including evidence PR microsoft/agent-framework#6528, returned 404 on 2026-11-24, so this entry was removed that day. The repository, the PR and the sample file were reachable again when checked on 2026-12-13, and Microsoft Agent Framework is listed again under Tier 2.
- **xlabs-club/awesome-x-ops** (was Tier 3 · since 2026-08-17) — the xlabs-club organisation and the evidence commit return 404 as of 2026-11-24, so the listing can no longer be verified. Removed 2026-11-24.
