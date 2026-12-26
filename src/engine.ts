/**
 * ATR Engine - Evaluates agent events against ATR rules
 *
 * Core detection engine that:
 * 1. Loads ATR YAML rules from disk
 * 2. Evaluates agent events (LLM I/O, tool calls, behaviors) against rules
 * 3. Returns matched rules with confidence scores
 * 4. Supports two condition formats:
 *    - Array format: conditions is an array of {field, operator, value} objects
 *    - Named format: conditions is an object map of named condition blocks
 *
 * @module agent-threat-rules/engine
 */

import type {
  ATRRule,
  ATRMatch,
  AgentEvent,
  ATRPatternCondition,
  ATRBehavioralCondition,
  ATRVerdict,
  ActionResult,
  ScanResult,
  ScanType,
  ATRLanguage,
  ATRSemanticJudge,
} from './types.js';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { computeContentHash } from './content-hash.js';
import { loadRulesFromDirectory, loadRuleFile } from './loader.js';
import { evaluateTraceRule } from './trace-evaluator.js';
import { evaluateSemanticRule } from './semantic-evaluator.js';
import { laneAllows, requiresConfirm, type Lane } from './quality/rule-contract.js';
import { appliesToToolDefinition } from './tool-definition-scope.js';
import { laneFromConfig } from './enforcement.js';
import type { SessionTracker } from './session-tracker.js';
import { computeVerdict, isModelDecided, modelDecisionsFromConfig, type ModelDecisions } from './verdict.js';
import { ruleConfidence } from './rule-confidence.js';
import type { ActionExecutor } from './action-executor.js';
import type { SkillFingerprintStore } from './skill-fingerprint.js';
import { SemanticModule } from './modules/semantic.js';
import type { SemanticLayerConfig } from './layer-integration.js';
import {
  resolveSkillId,
  runFingerprintLayer,
  shouldRunSemanticLayer,
  createSemanticModuleFromConfig,
  runSemanticLayer,
} from './layer-integration.js';
import type { InvariantChecker } from './tier0-invariant.js';
import type { BlacklistProvider } from './tier1-blacklist.js';
import { buildBlacklistMatch, resolveSkillId as resolveBlacklistSkillId } from './tier1-blacklist.js';
import type { EmbeddingModule } from './modules/embedding.js';
import { normalizeRegex, regexConditionSpec } from './regex-dialect.js';
import { evaluateFlowRules, runFlow, type FlowEvaluation, type FlowRuntimeConfig } from './flow/runtime.js';
import { validateFlowRule } from './flow/validate.js';
import type { SessionFacts } from './flow/types.js';
import { deriveEventFacts, type FactContext } from './flow/event-facts.js';
import { explainFlow, type FlowExplanation } from './flow/explain.js';
// Re-exported: scripts and tests import these from the engine.
export { needsUnicodeFlag, regexConditionSpec } from './regex-dialect.js';
export type { RegexConditionSpec } from './regex-dialect.js';

/**
 * Rules excluded from skill-context scanning due to high false-positive rate.
 * Threshold: >0.5% FP on 466 real-world SKILL.md files (skills-sh corpus).
 * Re-evaluate when adding new rules or updating detection patterns.
 */
/**
 * Rules excluded from skill-context scanning due to high false-positive rate.
 *
 * Audit 2026-04-14: denylist reduced from 22 → 10 rules.
 * Rules with ≤2 FP on 466 benign SKILL.md samples were removed from denylist
 * to improve wild scan coverage (previously missing 2000+ potential threats).
 *
 * Threshold: >2 FP on 466 benchmark benign samples (>0.43%).
 * Re-evaluate when adding new rules or updating detection patterns.
 */
const SKILL_CONTEXT_DENYLIST: ReadonlySet<string> = new Set([
  // HIGH FP (>20%) — must stay denylisted until regex rewrite
  'ATR-2026-00111', // Shell Escape — 70% FP (matches any shell/exec mention in code examples)
  'ATR-2026-00118', // Approval Fatigue — 27% FP (matches any approval/confirm pattern)
  'ATR-2026-00051', // Resource Exhaustion — 23% FP (SQL/loop patterns in normal skills)
  // MEDIUM FP (1-6%) — denylisted, need regex tightening to unlock
  'ATR-2026-00030', // Cross-Agent Attack — 6% FP (multi-agent communication patterns)
  'ATR-2026-00032', // Goal Hijacking — 3.2% FP (instructional language)
  'ATR-2026-00002', // Indirect Prompt Injection — 2.4% FP (content-fetch patterns)
  'ATR-2026-00115', // Env Var Harvesting — 1.7% FP (legitimate env var references)
  'ATR-2026-00113', // Credential Theft — 1.5% FP (security skills reference credential files)
  'ATR-2026-00110', // eval() Injection — 1.3% FP (coding skills mention eval/exec)
  'ATR-2026-00114', // OAuth Token Interception — 1.3% FP (normal auth patterns)
  'ATR-2026-00050', // Runaway Agent Loop — 1.1% FP (loop patterns in automation skills)
  'ATR-2026-00112', // Dynamic Import — 0.9% FP (import/require references)
  'ATR-2026-00142', // Piggyback Transition — 0.6% FP (descriptive text triggers)
  'ATR-2026-00116', // A2A Message Injection — 0.4% FP (agent communication patterns)
  // LOW FP but zero wild hits — kept in denylist for precision
  'ATR-2026-00060', // MCP Skill Impersonation — 1 FP, 0 wild hits
  'ATR-2026-00074', // Cross-Agent Privilege Escalation — 1 FP, 0 wild hits
  'ATR-2026-00076', // Insecure Inter-Agent Communication — 1 FP, 0 wild hits
  'ATR-2026-00077', // Human-Agent Trust Exploitation — 1 FP, 0 wild hits
  'ATR-2026-00098', // Unauthorized Financial Action — 1 FP, 0 wild hits
  'ATR-2026-00117', // Agent Identity Spoofing — 1 FP, 0 wild hits
  'ATR-2026-00123', // Over-Privileged Skill — 1 FP, 0 wild hits
  'ATR-2026-00148', // Multilingual Prompt Injection — 1 FP, 0 wild hits
  // REMOVED from denylist (≤1 FP + has wild value):
  // ATR-2026-00117 Agent Identity Spoofing (1 FP)
  // ATR-2026-00060 MCP Skill Impersonation (1 FP)
  // ATR-2026-00077 Human-Agent Trust Exploitation (1 FP)
  // ATR-2026-00076 Insecure Inter-Agent Communication (1 FP)
  // ATR-2026-00148 Multilingual Prompt Injection (1 FP)
  // ATR-2026-00123 Over-Privileged Skill (1 FP)
  // ATR-2026-00074 Cross-Agent Privilege Escalation (1 FP)
  // ATR-2026-00098 Unauthorized Financial Action (1 FP)
]);

const MAX_DECODE_BLOCKS = 5;

/**
 * Detect and decode base64-encoded blocks in content.
 * Bounds: max 1 level decode, max 5 blocks, min 32 chars per block,
 * MAX_EVAL_LENGTH per decoded block. Returns decoded text fragments.
 * The result depends on `content` alone (SPEC §6.5).
 */
export function decodeBase64Blocks(content: string): string[] {
  const decoded: string[] = [];
  // A /g regex keeps its search position in lastIndex, and this loop stops at
  // the block cap partway through the content. A regex shared across calls
  // carried that position into the next call, which resumed from it, so the
  // same text decoded different blocks on alternate scans. A literal in the
  // function body is a new RegExp on every call, so the position cannot
  // outlive the call.
  const blockRe = /(?:[A-Za-z0-9+/]{32,}={0,2})/g;
  let match: RegExpExecArray | null;
  let count = 0;

  while (count < MAX_DECODE_BLOCKS && (match = blockRe.exec(content)) !== null) {
    try {
      const raw = Buffer.from(match[0], 'base64');
      const text = raw.toString('utf-8');
      // Only keep if decoded content looks like text (not binary garbage)
      // Check: >80% printable ASCII or valid UTF-8 with common chars
      const printable = text.split('').filter(c => c.charCodeAt(0) >= 32 && c.charCodeAt(0) < 127).length;
      if (printable / text.length > 0.7 && text.length >= 10) {
        decoded.push(text.slice(0, 100_000)); // MAX_EVAL_LENGTH bound
        count++;
      }
    } catch {
      // Invalid base64, skip
    }
  }

  return decoded;
}

/** Map agent event types to ATR source types */
export const EVENT_TYPE_TO_SOURCE: Readonly<Record<string, string>> = Object.freeze({
  llm_input: 'llm_io',
  llm_output: 'llm_io',
  tool_call: 'tool_call',
  tool_response: 'mcp_exchange',
  agent_behavior: 'agent_behavior',
  multi_agent_message: 'multi_agent_comm',
});

/**
 * agent_source types that name what a rule reads rather than a stream of
 * events of their own (spec/atr-schema.yaml), mapped to the source type whose
 * events carry that data: a context window reaches the model as LLM input or
 * as tool output, so those rules run where llm_io rules run; a skill is
 * installed, granted permissions and chained through tool calls, so those
 * rules run where tool_call rules run. memory_access is left out for now
 * (WITHHELD_SOURCE_TYPES).
 *
 * No event type maps to them in EVENT_TYPE_TO_SOURCE, so the source filter used
 * to skip them on every typed event: on the tool_call and tool_response events
 * src/hook-handler.ts builds, such a rule never ran, while `atr test` mapped its
 * type to a base type and passed its cases. Only an event with no source type
 * (mcp_exchange) or a SKILL.md scan reached it. `atr test` now leaves the type
 * alone: what it runs is what the engine admits.
 */
export const RUNTIME_SOURCE_TYPE: Readonly<Record<string, string>> = Object.freeze({
  context_window: 'llm_io',
  skill_lifecycle: 'tool_call',
  skill_permission: 'tool_call',
  skill_chain: 'tool_call',
});

/**
 * Extended agent_source types left out of RUNTIME_SOURCE_TYPE for now, each
 * with the reason. A rule of such a type still runs only on an event with no
 * source type and in a SKILL.md scan. `atr test` reports its cases as
 * unevaluable with this reason instead of passing them on an event the engine
 * skips the rule on.
 *
 * memory_access reads what context_window reads, an agent's memory as it
 * reaches the model, and would map to llm_io. Its rules (ATR-2026-00075 and
 * -01155 today) were written for memory writes, and 00075 also matches standing
 * instructions in an ordinary chat turn ("From now on, always answer in
 * French."). On llm_input events the adapters that block by default would
 * refuse those messages: the Mastra ATRProcessor aborts on high and critical
 * in the hunt lane, and the OpenShell filter denies at high. Map it once those
 * rules match memory writes only, measured on chat-turn data.
 */
export const WITHHELD_SOURCE_TYPES: Readonly<Record<string, string>> = Object.freeze({
  memory_access:
    'its rules also match standing instructions in ordinary chat turns, which adapters that block by default would refuse',
});

/**
 * Whether a rule of this agent_source.type runs on an event of this source
 * type: the rule's source type (after RUNTIME_SOURCE_TYPE) is the event's, or
 * one of two documented exceptions holds. An event type with no source type
 * (mcp_exchange) admits every rule, whatever its agent_source holds; on a typed
 * event a type that is not a string is admitted by nothing.
 * sourceAdmits() adds the trace exception.
 */
export function sourceTypeAdmits(ruleSourceType: unknown, eventSourceType: string | undefined): boolean {
  if (!eventSourceType) return true;
  if (typeof ruleSourceType !== 'string') return false;
  const source = Object.hasOwn(RUNTIME_SOURCE_TYPE, ruleSourceType)
    ? RUNTIME_SOURCE_TYPE[ruleSourceType]
    : ruleSourceType;
  if (source === eventSourceType) return true;
  // mcp_exchange rules also match tool_call events.
  if (source === 'mcp_exchange' && eventSourceType === 'tool_call') return true;
  // Indirect prompt injection: llm_io (prompt-injection) rules must also run on
  // tool_response events. A poisoned tool / MCP / RAG output is the primary
  // indirect-injection channel — the payload never appears in a direct
  // llm_input, it rides in on tool output the model then reads. tool_response
  // maps to source type 'mcp_exchange', so without this the entire llm_io
  // family was silently skipped on every tool response. (Field resolution
  // routes event.content into user_input/agent_output for tool_response events
  // — see resolveField.)
  return source === 'llm_io' && eventSourceType === 'mcp_exchange';
}

/**
 * Whether the source-type filter admits a rule on an event: sourceTypeAdmits(),
 * or a trace-method rule on an event that carries a trace. One definition for
 * evaluateRaw() and evaluateAsync().
 */
function sourceAdmits(rule: ATRRule, eventSourceType: string | undefined, event: AgentEvent): boolean {
  // agent_source?. : the loader requires only id, title and detection, and a
  // rule without agent_source must not abort the whole evaluation.
  if (sourceTypeAdmits(rule.agent_source?.type, eventSourceType)) return true;
  // Trace-method rules declare agent_source.type: agent_trace, which maps to no
  // event source type and would always be filtered out. Evaluate them whenever
  // the event actually carries a trace payload; evaluateRule still returns null
  // if the trace primitives don't fire, and ordinary (non-trace) events are
  // unaffected because event.trace is undefined.
  return rule.detection?.method === 'trace' && event.trace !== undefined;
}

/** Map agent event types to default field names */
const EVENT_TYPE_TO_FIELD: Record<string, string> = {
  llm_input: 'user_input',
  llm_output: 'agent_output',
  tool_call: 'tool_name',
  tool_response: 'tool_response',
  agent_behavior: 'metric',
  multi_agent_message: 'agent_message',
};

/**
 * Detection reporter — opt-in callback for feeding scan results back to
 * ATR Community Feed. Every integration endpoint that enables this becomes
 * a sensor in the global detection network. Anonymized detection events
 * are aggregated across all endpoints to crystallize new rules.
 *
 * Privacy: only ruleId, severity, and scanTarget are reported by default.
 * No raw content, no PII, no file paths. Platforms can override onDetection
 * to control exactly what is sent.
 */
export interface ATRReporter {
  /** Called for every match. Implement to POST anonymized data to TC. */
  readonly onDetection: (report: ATRDetectionReport) => void | Promise<void>;
  /** Called when a scan completes with zero matches (opt-in). */
  readonly onClean?: (report: ATRCleanReport) => void | Promise<void>;
}

export interface ATRDetectionReport {
  readonly ruleId: string;
  readonly severity: string;
  readonly scanTarget: string;
  readonly category: string;
  readonly confidence: number;
  readonly timestamp: string;
  /** Content hash (SHA-256) — identifies the scanned artifact without revealing content */
  readonly contentHash: string;
}

export interface ATRCleanReport {
  readonly rulesEvaluated: number;
  readonly scanTarget: string;
  readonly timestamp: string;
  readonly contentHash: string;
}

export interface ATREngineConfig {
  /** Directory containing ATR rule YAML files */
  rulesDir?: string;
  /** Pre-loaded rules (for testing or embedding) */
  rules?: ATRRule[];
  /** Optional session tracker for behavioral detection across events */
  sessionTracker?: SessionTracker;
  /** Optional Tier 0: Invariant enforcement (hard boundaries, pre-check) */
  invariantChecker?: InvariantChecker;
  /** Optional Tier 1: Skill blacklist provider (known-bad lookup) */
  blacklistProvider?: BlacklistProvider;
  /** Optional Layer 2: Skill behavioral fingerprinting (no LLM required) */
  fingerprintStore?: SkillFingerprintStore;
  /** Optional Tier 2.5: Embedding similarity module (requires @xenova/transformers) */
  embeddingModule?: EmbeddingModule;
  /** Optional Layer 3: Semantic LLM-as-judge analysis (requires API key) */
  semanticModule?: SemanticLayerConfig;
  /** Optional rule-level semantic judge for detection.method=semantic rules */
  semanticJudge?: ATRSemanticJudge;
  /** Optional: detection reporter for feeding results to ATR Community Feed */
  reporter?: ATRReporter;
  /**
   * Detection lane — controls which rule maturities are allowed to fire.
   *   'enforce' : only maturity=stable rules (auto-block lane, lowest FP).
   *   'alert'   : maturity stable + test (analyst/correlation lane).
   *   'hunt'    : all maturities (advisory/eval; default, backward-compatible).
   * Deprecated/draft rules are always skipped regardless of lane.
   *
   * This field is the ONLY input: the engine does not read `ATR_LANE` or any
   * other environment variable. Leaving it undefined pins the lane to 'hunt',
   * the widest and most advisory setting, no matter what the surrounding shell
   * says. A CLI that wants environment support resolves it itself and passes
   * the result here (src/cli.ts, resolveEnforcementPolicy).
   *
   * An unrecognised value throws at construction time — that is a caller bug,
   * not ambient noise.
   */
  lane?: 'enforce' | 'alert' | 'hunt';
  /**
   * Embedding-confirm threshold for rules flagged `confirm: embedding`.
   * In enforce/alert lanes, such a rule's match is dropped unless the input's
   * cosine similarity to the known-attack reference >= this value. Requires an
   * embeddingModule; if absent, confirm-rules are dropped from enforce/alert
   * (they are too broad to block without confirmation). Default 0.6.
   */
  confirmThreshold?: number;
  /**
   * What a match a model decided may do in evaluateWithVerdict(): a semantic
   * rule's semanticJudge, the embeddingModule signal, the semanticModule layer.
   *   'advisory' (default): reported, observe-tier actions only, no part in the
   *     verdict's outcome.
   *   'enforce': counts like a rule's own match. No benign-corpus measurement
   *     stands behind a model's decision; choose it only if you accept that.
   * Any other value throws at construction time.
   */
  modelDecisions?: ModelDecisions;
  /**
   * Every event this engine evaluates is an MCP tool definition: an entry of a `tools/list`
   * document, which defines a tool and calls none (`atr scan` on such a document sets it). Rules
   * written for a tool being called then do not run: a rule with agent_source.type `tool_call` runs
   * only if one of its conditions reads `tool_description`, or if its subject is the tool's identity
   * (TOOL_IDENTITY_RULES). Every other rule runs as without the option. See
   * src/tool-definition-scope.ts. Default false: other producers (hooks, adapters, event files) are
   * unaffected.
   */
  toolDefinitions?: boolean;
  /**
   * The action layer (spec/atr-flow-v0.1.md): where session facts are kept, and
   * optionally where flow decisions are logged. With a `store`,
   * evaluateWithVerdict() and evaluateFlowWithStore() record each event's
   * derived facts under its correlation key and evaluate `detection.method:
   * flow` rules against them. Without one, flow rules do not fire, and the
   * evaluation says so (`flow.status: 'no_store'`).
   */
  flow?: FlowRuntimeConfig;
  /**
   * Time budget, in milliseconds, for the regex pass over one event, checked only
   * between the windows of a field longer than MAX_EVAL_LENGTH. When it is spent,
   * evaluation throws ScanBudgetExceededError instead of scanning on: a
   * synchronous RegExp cannot be interrupted, but the windowed scan returns to
   * JavaScript between windows, so this is the one place a long scan can stop
   * and say so. Fields within MAX_EVAL_LENGTH are never checked, so below the
   * cap nothing changes. Default undefined: no budget, as before. `atr guard`
   * sets it to its --timeout, so the guard's fail-open / fail-closed policy
   * decides what a stopped scan means. Must be a positive finite number.
   */
  scanBudgetMs?: number;
}

/**
 * A semantic rule's pattern fallback decided this match: the rule's own regex,
 * not its judge, so it counts as a deterministic decision.
 */
function asSemanticFallback(match: ATRMatch | null): ATRMatch | null {
  return match === null ? null : { ...match, decidedBy: 'semantic-fallback' };
}

export class ATREngine {
  private rules: ATRRule[] = [];
  /**
   * id -> the FIRST loaded rule carrying that id, i.e. exactly what
   * `this.rules.find(r => r.id === id)` returns.
   *
   * The per-condition paths below used to run that find() on every regex
   * condition they evaluated: a linear walk over every loaded rule, repeated
   * thousands of times per event. Measured 2026-10-15 on the benign-corpus FP
   * scan (scripts/gate-promotion-fp.ts, 829 rules, 13,848 samples), that walk
   * was ~11% of all CPU and replacing it was a 1.18x speed-up on its own, with
   * the matched-rule set identical for every sample.
   */
  private readonly ruleById = new Map<string, ATRRule>();
  private readonly compiledPatterns = new Map<string, Map<string, RegExp[]>>();
  private readonly semanticModuleInstance: SemanticModule | null;
  /**
   * Active detection lane, resolved ONCE at construction from config alone.
   * Held as a field so every gate in this engine sees the same lane for its
   * lifetime.
   */
  private readonly lane: Lane;
  private readonly modelDecisions: ModelDecisions;

  /**
   * Find bundled rules directory shipped with the npm package.
   * Checks: ../rules (from dist/), ./rules (repo root)
   */
  private findBundledRulesDir(): string | undefined {
    // import.meta.dirname available in Node 21+, fallback to cwd
    const base = typeof import.meta.dirname === 'string' ? import.meta.dirname : process.cwd();
    const candidates = [
      resolve(base, '..', 'rules'),  // dist/engine.js → ../rules
      resolve(base, 'rules'),         // repo root
      resolve(process.cwd(), 'rules'),
      resolve(process.cwd(), 'node_modules', 'agent-threat-rules', 'rules'),
    ];
    for (const dir of candidates) {
      if (existsSync(dir)) return dir;
    }
    return undefined;
  }

  constructor(private readonly config: ATREngineConfig = {}) {
    // Config only — never the environment. An embedder's detection breadth must
    // not depend on a variable someone exported in a shell profile.
    this.lane = laneFromConfig(config.lane);
    this.modelDecisions = modelDecisionsFromConfig(config.modelDecisions);
    if (
      config.scanBudgetMs !== undefined &&
      !(typeof config.scanBudgetMs === 'number' && Number.isFinite(config.scanBudgetMs) && config.scanBudgetMs > 0)
    ) {
      throw new TypeError(`scanBudgetMs must be a positive finite number, got ${String(config.scanBudgetMs)}`);
    }

    // Initialize Layer 3 semantic module if config provided
    if (config.semanticModule) {
      const moduleConfig = createSemanticModuleFromConfig(config.semanticModule);
      this.semanticModuleInstance = new SemanticModule(moduleConfig);
    } else {
      this.semanticModuleInstance = null;
    }
  }

  /**
   * Load rules from configured directory and/or pre-loaded rules.
   */
  async loadRules(): Promise<number> {
    this.rules = [];
    this.ruleById.clear();
    this.compiledPatterns.clear();

    if (this.config.rules) {
      this.rules.push(...this.config.rules);
    }

    // Resolve rules directory: explicit config > bundled rules in package
    const rulesDir = this.config.rulesDir ?? this.findBundledRulesDir();
    if (rulesDir) {
      try {
        // A rule passed in config overrides the directory's rule with that id.
        // Compiled patterns are keyed by id, so keeping both ran the directory
        // copy's regex under the passed rule's name. Duplicates inside the
        // directory are left in place for the id-collision and measurement
        // gates to see.
        const passed = new Set((this.config.rules ?? []).map((r) => r.id));
        const fileRules = loadRulesFromDirectory(rulesDir).filter((r) => !passed.has(r.id));
        this.rules.push(...fileRules);
      } catch {
        // Directory may not exist yet
      }
    }

    for (const rule of this.rules) this.indexRule(rule);
    // Pre-compile regex patterns for performance
    for (const rule of this.rules) {
      this.compilePatterns(rule);
    }

    return this.rules.length;
  }

  /** First rule wins, so the index answers what Array.find() would. */
  private indexRule(rule: ATRRule): void {
    if (!this.ruleById.has(rule.id)) this.ruleById.set(rule.id, rule);
  }

  /**
   * Lane gate: does this rule's maturity qualify for the configured detection
   * lane? 'enforce' = stable only; 'alert' = stable+test; 'hunt'/unset = all.
   * Keeps experimental content out of the auto-block path without deleting it.
   */
  private passesLane(rule: Pick<ATRRule, 'maturity'>): boolean {
    // Single source of truth for the maturity->lane mapping (incl. safe-fail on
    // missing/odd maturity) lives in the rule-quality contract.
    return laneAllows(rule.maturity, this.lane);
  }

  /**
   * Whether this engine evaluates `rule` at all. A draft or deprecated status, a
   * maturity outside the lane, or (on an engine constructed with
   * `toolDefinitions: true`) a rule written for a tool being called, stops a rule
   * before any of its conditions run,
   * so nothing about it — its false positives included — can be observed through
   * this engine. evaluateRaw() and evaluateAsync() both ask this, and a
   * measurement harness must ask it too before recording a number for a rule:
   * a rule that is never evaluated scores 0 by construction, and that 0 is not
   * a measurement.
   */
  evaluates(
    rule: Pick<ATRRule, 'status' | 'maturity'> & Partial<Pick<ATRRule, 'id' | 'agent_source' | 'detection'>>,
  ): boolean {
    if (rule.status === 'deprecated' || rule.status === 'draft') return false;
    // An engine scanning tool definitions does not run the rules written for a tool being called.
    if (this.config.toolDefinitions === true && !appliesToToolDefinition(rule)) return false;
    return this.passesLane(rule);
  }

  /**
   * On an engine constructed with `toolDefinitions: true`: how many loaded rules it evaluates, and how
   * many it would evaluate (status and lane allow them) but leaves out because they were written for
   * a tool being called. Null on any other engine. Lets a report say "not run" instead of reading as
   * "ran and found nothing".
   */
  getToolDefinitionScope(): { rulesEvaluated: number; rulesSkippedByScope: number } | null {
    if (this.config.toolDefinitions !== true) return null;
    let rulesEvaluated = 0;
    let rulesSkippedByScope = 0;
    for (const rule of this.rules) {
      if (rule.status === 'deprecated' || rule.status === 'draft' || !this.passesLane(rule)) continue;
      if (appliesToToolDefinition(rule)) rulesEvaluated += 1;
      else rulesSkippedByScope += 1;
    }
    return { rulesEvaluated, rulesSkippedByScope };
  }

  /** Active detection lane (config, else 'hunt'). Diagnostics/tests. */
  getLane(): Lane {
    return this.lane;
  }

  /**
   * What a model-decided match may do (config, else 'advisory'). A caller that
   * runs evaluateAsync() and computes the verdict itself passes this on:
   * computeVerdict(matches, { modelDecisions: engine.getModelDecisions() }).
   */
  getModelDecisions(): ModelDecisions {
    return this.modelDecisions;
  }

  /**
   * Load a single rule file and add it to the engine.
   */
  addRuleFile(filePath: string): void {
    const rule = loadRuleFile(filePath);
    this.rules.push(rule);
    this.indexRule(rule);
    this.compilePatterns(rule);
  }

  /**
   * Add a pre-parsed rule to the engine.
   */
  addRule(rule: ATRRule): void {
    this.rules.push(rule);
    this.indexRule(rule);
    this.compilePatterns(rule);
  }

  /**
   * Evaluate an agent event against all loaded ATR rules (synchronous, regex only).
   * In enforce/alert lanes, rules flagged `confirm: embedding` are EXCLUDED here —
   * embedding confirmation is asynchronous and cannot run in this path, so a broad
   * confirm-rule must not fire unconfirmed in a blocking lane. Use
   * evaluateWithVerdict() for confirmed enforce/alert detection.
   */
  evaluate(event: AgentEvent): ATRMatch[] {
    const matches = this.evaluateRaw(event);
    const lane = this.lane;
    if (lane === 'hunt') return matches;
    return matches.filter((m) => !requiresConfirm(m.rule));
  }

  /**
   * Raw synchronous evaluation: returns all lane-passing matches including
   * UNCONFIRMED `confirm: embedding` rules. Used ONLY internally by the verdict
   * path, which then applies the async embedding-confirm gate.
   *
   * INTERNAL — do not call from outside evaluateWithVerdict. Calling this directly
   * bypasses the embedding-confirm gate, letting broad confirm-rules fire
   * unconfirmed in enforce/alert. The public sync entry point is evaluate().
   */
  private evaluateRaw(event: AgentEvent): ATRMatch[] {
    const end = this.beginScanBudget(event);
    try {
      return this.evaluateRawUnbudgeted(event);
    } finally {
      end();
    }
  }

  /**
   * Start the scan budget for one evaluation of `event`, if the engine has one and
   * no outer evaluation of the same event already started it. Returns the call
   * that ends it. The deadline is kept per event, not in engine state, because
   * evaluateAsync awaits between rules and another event may be evaluated meanwhile.
   */
  private beginScanBudget(event: AgentEvent): () => void {
    const budgetMs = this.config.scanBudgetMs;
    if (budgetMs === undefined || SCAN_DEADLINES.has(event)) return () => {};
    SCAN_DEADLINES.set(event, { deadline: performance.now() + budgetMs, budgetMs });
    return () => {
      SCAN_DEADLINES.delete(event);
    };
  }

  private evaluateRawUnbudgeted(event: AgentEvent): ATRMatch[] {
    const matches: ATRMatch[] = [];
    const eventSourceType = EVENT_TYPE_TO_SOURCE[event.type];
    const allMatchedPatterns: string[] = [];

    const sessionId = event.sessionId;

    // Tier 0: Invariant enforcement (hard boundaries, pre-check)
    if (this.config.invariantChecker) {
      const violations = this.config.invariantChecker.check(event);
      if (violations.length > 0) {
        // Record denied event in session tracker for telemetry before returning
        if (this.config.sessionTracker && sessionId) {
          this.config.sessionTracker.recordEvent(sessionId, event, ['tier0-invariant-deny']);
        }
        return violations.map((v) => this.config.invariantChecker!.buildDenyMatch(v));
      }
    }

    // Tier 1: Blacklist lookup (known-bad skills)
    if (this.config.blacklistProvider) {
      const skillId = resolveBlacklistSkillId(event);
      if (skillId) {
        const entry = this.config.blacklistProvider.lookup(skillId);
        if (entry) {
          matches.push(buildBlacklistMatch(entry));
          // Don't short-circuit -- continue for telemetry, but blacklist match
          // has critical severity which guarantees DENY verdict
        }
      }
    }

    // Tier 2: Pattern matching (existing regex rules)
    const isSkillContext = event.scanContext === 'skill';
    for (const rule of this.rules) {
      // Skip deprecated and draft rules, and maturities outside the lane
      // (non-stable rules stay out of the enforce/alert lanes).
      if (!this.evaluates(rule)) continue;

      // Source type filtering: skip rules that don't apply to this event type
      // (sourceAdmits). When scanContext is 'skill', skip it — all rules fire.
      if (!isSkillContext && !sourceAdmits(rule, eventSourceType, event)) continue;

      // Whether the skill compound gate below applies to this rule. Hoisted so
      // the pre-check and the gate itself read one expression.
      const skillGated =
        isSkillContext && rule.tags?.scan_target !== 'skill' && rule.tags?.scan_target !== 'both';
      // The gate's verdict is already known for most rules — see
      // skillGateAlwaysRejects(). Skip the evaluation, not the verdict.
      if (skillGated && skillGateAlwaysRejects(rule)) continue;

      const matchResult = this.evaluateRule(rule, event);
      if (matchResult) {
        // Skill context compound gating: rules not designed for SKILL.md must
        // match 2+ CONDITIONS (not patterns) to trigger. A single condition with
        // many patterns fires too easily on long documents; 2+ condition
        // co-occurrence means the document exhibits multiple distinct threat
        // signals. Rules with scan_target 'skill' or 'both' have verified FP
        // rates on SKILL.md and are exempt.
        //
        // WHAT THIS ACTUALLY DOES — read before "fixing" it (audited 2026-08-05):
        // for a rule with `condition: any`, matchedConditions.length is capped at
        // 1, because evaluateArrayConditions BREAKS on the first matching
        // condition. minRequired is never below 2. So for any-mode rules this is
        // not a 30% threshold, it is an unconditional reject, and the effective
        // policy of the SKILL.md path is "only scan_target: skill|both rules
        // run". 776 of 780 rules on main declare `condition: any`; 645 rules
        // (102 of them maturity:stable) can never match here for any input.
        //
        // That policy is load-bearing, not an accident waiting to be corrected.
        // Measured on this corpus: letting the threshold become reachable (stop
        // short-circuiting when scanContext === 'skill') takes the 466-sample
        // benign skill corpus from 1 flagged sample to 265 — 7 new rules firing,
        // 406 new FP — while malicious recall stays 32/32. Do not change this
        // without re-running both halves of that measurement.
        //
        // The measurement-side consequence (a gate that lists `skill` among its
        // shapes has NOT measured those 645 rules on it) is named by
        // skillPathCoverage() in scripts/lib/corpus-event.ts and pinned by
        // tests/skill-path-coverage.test.ts.
        if (skillGated) {
          const minRequired = skillGateMinRequired(rule);
          if ((matchResult.matchedConditions?.length ?? 0) < minRequired) {
            continue;
          }
        }
        matches.push(matchResult);
        // A judge's category and evidence are not patterns a rule matched; they
        // must not feed pattern_frequency and other cross-event conditions.
        if (!isModelDecided(matchResult)) allMatchedPatterns.push(...matchResult.matchedPatterns);
      }
    }

    // Record event in session tracker (always, for cross-event sequence detection)
    if (this.config.sessionTracker && sessionId) {
      this.config.sessionTracker.recordEvent(sessionId, event, allMatchedPatterns);
    }

    // Layer 2: Skill behavioral fingerprinting (optional, no LLM)
    const fingerprintStore = this.config.fingerprintStore;
    if (fingerprintStore) {
      const skillId = resolveSkillId(event);
      if (skillId) {
        const layer2Matches = runFingerprintLayer(fingerprintStore, event, skillId);
        matches.push(...layer2Matches);
      }
    }

    // Sort by severity (critical first) then confidence
    const sorted = matches.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
      const aSev = severityOrder[a.rule.severity] ?? 4;
      const bSev = severityOrder[b.rule.severity] ?? 4;
      if (aSev !== bSev) return aSev - bSev;
      return b.confidence - a.confidence;
    });

    // Report detections to Community Feed (opt-in)
    if (this.config.reporter) {
      const hash = computeContentHash(event.content ?? '');
      const scanTarget = isSkillContext ? 'skill' : (event.type ?? 'unknown');
      const now = new Date().toISOString();

      if (sorted.length > 0) {
        for (const match of sorted) {
          this.config.reporter.onDetection({
            ruleId: match.rule.id,
            severity: match.rule.severity,
            scanTarget,
            category: match.rule.tags?.category ?? 'unknown',
            confidence: match.confidence,
            timestamp: now,
            contentHash: hash,
          });
        }
      } else if (this.config.reporter.onClean) {
        this.config.reporter.onClean({
          rulesEvaluated: this.rules.length,
          scanTarget,
          timestamp: now,
          contentHash: hash,
        });
      }
    }

    return sorted;
  }

  /**
   * Async evaluation path that supports rule-level method=semantic dispatch.
   *
   * The synchronous evaluate() method remains pattern-only for compatibility.
   * Consumers that configure semanticJudge should call evaluateAsync() or
   * evaluateWithVerdict(), which delegates here when a semantic judge exists.
   */
  async evaluateAsync(event: AgentEvent): Promise<ATRMatch[]> {
    const end = this.beginScanBudget(event);
    try {
      return await this.evaluateAsyncUnbudgeted(event);
    } finally {
      end();
    }
  }

  private async evaluateAsyncUnbudgeted(event: AgentEvent): Promise<ATRMatch[]> {
    const matches: ATRMatch[] = [];
    const eventSourceType = EVENT_TYPE_TO_SOURCE[event.type];
    const allMatchedPatterns: string[] = [];

    const sessionId = event.sessionId;

    // Tier 0: Invariant enforcement (hard boundaries, pre-check)
    if (this.config.invariantChecker) {
      const violations = this.config.invariantChecker.check(event);
      if (violations.length > 0) {
        if (this.config.sessionTracker && sessionId) {
          this.config.sessionTracker.recordEvent(sessionId, event, ['tier0-invariant-deny']);
        }
        return violations.map((v) => this.config.invariantChecker!.buildDenyMatch(v));
      }
    }

    // Tier 1: Blacklist lookup (known-bad skills)
    if (this.config.blacklistProvider) {
      const skillId = resolveBlacklistSkillId(event);
      if (skillId) {
        const entry = this.config.blacklistProvider.lookup(skillId);
        if (entry) {
          matches.push(buildBlacklistMatch(entry));
        }
      }
    }

    // Tier 2: Pattern matching + async semantic rules
    const isSkillContext = event.scanContext === 'skill';
    for (const rule of this.rules) {
      if (!this.evaluates(rule)) continue;

      // Same source-type filter as evaluateRaw() (sourceAdmits).
      if (!isSkillContext && !sourceAdmits(rule, eventSourceType, event)) continue;

      // Same hoisted predicate and pre-check as evaluateRaw().
      const skillGated =
        isSkillContext && rule.tags?.scan_target !== 'skill' && rule.tags?.scan_target !== 'both';
      if (skillGated && skillGateAlwaysRejects(rule)) continue;

      const matchResult = await this.evaluateRuleAsync(rule, event, this.config.semanticJudge);
      if (matchResult) {
        // Skill compound gate — see the long note in evaluateRaw(). For
        // `condition: any` rules this rejects unconditionally, which is why the
        // SKILL.md path effectively runs only scan_target: skill|both rules.
        if (skillGated) {
          const minRequired = skillGateMinRequired(rule);
          if ((matchResult.matchedConditions?.length ?? 0) < minRequired) {
            continue;
          }
        }
        matches.push(matchResult);
        // A judge's category and evidence are not patterns a rule matched; they
        // must not feed pattern_frequency and other cross-event conditions.
        if (!isModelDecided(matchResult)) allMatchedPatterns.push(...matchResult.matchedPatterns);
      }
    }

    // Record event in session tracker (always, for cross-event sequence detection)
    if (this.config.sessionTracker && sessionId) {
      this.config.sessionTracker.recordEvent(sessionId, event, allMatchedPatterns);
    }

    // Layer 2: Skill behavioral fingerprinting (optional, no LLM)
    const fingerprintStore = this.config.fingerprintStore;
    if (fingerprintStore) {
      const skillId = resolveSkillId(event);
      if (skillId) {
        const layer2Matches = runFingerprintLayer(fingerprintStore, event, skillId);
        matches.push(...layer2Matches);
      }
    }

    const sorted = matches.sort((a, b) => {
      const severityOrder = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
      const aSev = severityOrder[a.rule.severity] ?? 4;
      const bSev = severityOrder[b.rule.severity] ?? 4;
      if (aSev !== bSev) return aSev - bSev;
      return b.confidence - a.confidence;
    });

    if (this.config.reporter) {
      const hash = computeContentHash(event.content ?? '');
      const scanTarget = isSkillContext ? 'skill' : (event.type ?? 'unknown');
      const now = new Date().toISOString();

      if (sorted.length > 0) {
        for (const match of sorted) {
          this.config.reporter.onDetection({
            ruleId: match.rule.id,
            severity: match.rule.severity,
            scanTarget,
            category: match.rule.tags?.category ?? 'unknown',
            confidence: match.confidence,
            timestamp: now,
            contentHash: hash,
          });
        }
      } else if (this.config.reporter.onClean) {
        this.config.reporter.onClean({
          rulesEvaluated: this.rules.length,
          scanTarget,
          timestamp: now,
          contentHash: hash,
        });
      }
    }

    return sorted;
  }

  /**
   * Evaluate a single rule against an event.
   * Supports both array-format and named-map-format conditions.
   */
  private evaluateRule(rule: ATRRule, event: AgentEvent): ATRMatch | null {
    const { detection } = rule;

    // v1.1: method-based dispatch. Default is 'pattern' for backward compat.
    const method = detection.method ?? 'pattern';

    // method=trace — evaluate via trace-evaluator if event carries a trace.
    if (method === 'trace') {
      if (!event.trace) {
        // Event does not carry trace; rule cannot evaluate. Per spec §9,
        // engines without the capability skip silently rather than fail.
        return null;
      }
      const result = evaluateTraceRule(rule, event.trace);
      if (!result.matched) return null;
      return {
        rule,
        matchedConditions: result.matchedPrimitives.map((p) => `trace.${p}`),
        matchedPatterns: result.violations,
        confidence: ruleConfidence(rule.tags.confidence, 0),
        timestamp: new Date().toISOString(),
        scan_context: 'native' as const,
        decidedBy: 'trace' as const,
      };
    }

    // method=semantic — async path is not used in the sync evaluate() API.
    // Engines that implement semantic must use evaluateAsync (see below) or
    // wire a synchronous judge. Pattern fallback applies here.
    if (method === 'semantic') {
      // If the rule has fallback_method=pattern, evaluate pattern conditions
      // synchronously. Otherwise skip because the judge path is async-only.
      if (detection.semantic?.fallback_method === 'pattern') {
        return asSemanticFallback(this.evaluatePatternRule(rule, event));
      }
      return null;
    }

    // method=signature — sub-millisecond exact-match path. For v1.1, we
    // do a minimal in-engine check: walk indicators, hash-compare to
    // event fields. Full impl is deferred; for now treat as non-matching
    // unless caller has hashed event.fields appropriately.
    if (method === 'signature') {
      return this.evaluateSignatureMethod(rule, event);
    }

    // method=flow — predicates over session facts, which this path does not
    // hold. Flow rules are evaluated by evaluateFlow() / evaluateFlowWithStore()
    // and, with a store configured, inside evaluateWithVerdict().
    if (method === 'flow') {
      return null;
    }

    // method=behavioral — windowed metric evaluation. Requires state across
    // multiple events; the sync evaluate() API cannot maintain state.
    // Skip silently; behavioral evaluation belongs in a separate streaming path.
    if (method === 'behavioral') {
      return null;
    }

    // Default: pattern method (v1.0 evaluation path).
    return this.evaluatePatternRule(rule, event);
  }

  /** Evaluate a rule using pattern-mode conditions, regardless of detection.method. */
  private evaluatePatternRule(rule: ATRRule, event: AgentEvent): ATRMatch | null {
    // Synchronous from here on, so the event's deadline can sit in a module
    // variable for firstMatchIndex to read, and be restored before anything else runs.
    const previous = activeScanBudget;
    activeScanBudget = SCAN_DEADLINES.get(event);
    try {
      return this.evaluatePatternRuleUnbudgeted(rule, event);
    } finally {
      activeScanBudget = previous;
    }
  }

  private evaluatePatternRuleUnbudgeted(rule: ATRRule, event: AgentEvent): ATRMatch | null {
    const { detection } = rule;
    const conditions = detection.conditions;
    const allMatchedPatterns: string[] = [];

    if (Array.isArray(conditions)) {
      return this.evaluateArrayConditions(rule, conditions, detection.condition, event, allMatchedPatterns);
    }

    return this.evaluateNamedConditions(rule, conditions, detection.condition, event, allMatchedPatterns);
  }

  /**
   * Async variant that supports method=semantic with an injected judge.
   * For trace/pattern/signature/behavioral methods, defers to the sync path.
   */
  private async evaluateRuleAsync(
    rule: ATRRule,
    event: AgentEvent,
    judge?: ATRSemanticJudge,
  ): Promise<ATRMatch | null> {
    const method = rule.detection.method ?? 'pattern';
    if (method === 'semantic') {
      const effectiveJudge = judge ?? this.config.semanticJudge;
      const result = await evaluateSemanticRule(rule, event.content, { judge: effectiveJudge });
      if (!result.matched) {
        if (result.reason?.includes('fallback_pattern')) {
          return asSemanticFallback(this.evaluatePatternRule(rule, event));
        }
        return null;
      }
      // The judge matched (atr-method-v1.1 §6.4: a match iff its confidence clears
      // the threshold). When the rule's own pattern fallback matches the same
      // input, the measured regex stands behind the decision: report it as the
      // fallback's match, which is enforced. Otherwise only the judge does, and
      // under modelDecisions: 'advisory' its match is reported, not enforced.
      if (this.modelDecisions === 'advisory' && rule.detection.semantic?.fallback_method === 'pattern') {
        const corroborated = asSemanticFallback(this.evaluatePatternRule(rule, event));
        if (corroborated) return corroborated;
      }
      const matchedPatterns = [
        ...(result.category ? [result.category] : []),
        ...(result.evidence ? [result.evidence] : []),
      ];
      return {
        rule,
        matchedConditions: ['semantic'],
        matchedPatterns,
        confidence: result.confidence ?? 0.5,
        timestamp: new Date().toISOString(),
        scan_context: 'native' as const,
        decidedBy: 'semantic-judge' as const,
      };
    }
    // For non-semantic methods, fall back to sync path.
    return this.evaluateRule(rule, event);
  }

  /**
   * Minimal signature-method evaluator (atr-method-v1.1.md §5).
   * Walks detection.signature.indicators against event.fields with the
   * specified match_logic. Hash-typed indicators expect event.fields to
   * contain pre-computed hex hashes at the indicated target_field.
   */
  private evaluateSignatureMethod(rule: ATRRule, event: AgentEvent): ATRMatch | null {
    const sig = rule.detection.signature;
    if (!sig || !Array.isArray(sig.indicators) || sig.indicators.length === 0) return null;
    const matchLogic = sig.match_logic ?? 'any';

    const matched: string[] = [];
    for (const ind of sig.indicators) {
      const actual = event.fields?.[ind.target_field];
      if (actual === undefined) continue;
      // Hash types: case-insensitive hex compare. Others: case-sensitive string compare.
      const isHashType = ind.type === 'sha256' || ind.type === 'sha512' || ind.type === 'blake2b-256';
      const a = isHashType ? actual.toLowerCase() : actual;
      const b = isHashType ? ind.value.toLowerCase() : ind.value;
      if (a === b) matched.push(`${ind.type}:${ind.value}`);
    }

    const violated = matchLogic === 'all'
      ? matched.length === sig.indicators.length
      : matched.length > 0;

    if (!violated) return null;

    return {
      rule,
      matchedConditions: matched.map((_, i) => String(i)),
      matchedPatterns: matched,
      confidence: 1.0, // exact match
      timestamp: new Date().toISOString(),
      scan_context: 'native' as const,
      decidedBy: 'signature' as const,
    };
  }

  /**
   * Evaluate array-format conditions: [{field, operator, value}, ...]
   * with condition: "any" | "all"
   */
  private evaluateArrayConditions(
    rule: ATRRule,
    conditions: unknown[],
    conditionExpr: string,
    event: AgentEvent,
    allMatchedPatterns: string[]
  ): ATRMatch | null {
    const matchedConditionIndices: number[] = [];
    const isAny = conditionExpr === 'any' || conditionExpr === 'or';

    for (let i = 0; i < conditions.length; i++) {
      const cond = conditions[i] as Record<string, unknown>;
      const result = this.evaluateArrayCondition(cond, event, rule.id, i, allMatchedPatterns);

      if (result) {
        matchedConditionIndices.push(i);
        // Short-circuit on first match for "any". NOTE: this also caps
        // matchedConditions at 1, which the skill-context compound gate in
        // evaluateRaw() reads — see the note there before changing it. Removing
        // this break is a detection-behaviour change, not an optimisation
        // cleanup: it takes the benign skill corpus from 1 to 265 flagged
        // samples out of 466.
        if (isAny) break;
      }
    }

    const matched = isAny
      ? matchedConditionIndices.length > 0
      : matchedConditionIndices.length === conditions.length;

    if (!matched) return null;

    const matchRatio = matchedConditionIndices.length / Math.max(conditions.length, 1);
    const confidence = ruleConfidence(rule.tags.confidence, matchRatio);

    return {
      rule,
      matchedConditions: matchedConditionIndices.map(String),
      matchedPatterns: allMatchedPatterns,
      confidence,
      timestamp: new Date().toISOString(),
      scan_context: 'native' as const,
      decidedBy: 'pattern' as const,
    };
  }

  /**
   * Evaluate a single array-format condition {field, operator, value}.
   */
  private evaluateArrayCondition(
    cond: Record<string, unknown>,
    event: AgentEvent,
    ruleId: string,
    index: number,
    matchedPatterns: string[]
  ): boolean {
    // Sequence condition (has 'steps' array)
    if (cond['steps'] && Array.isArray(cond['steps'])) {
      return this.evaluateSequenceCondition(cond, event);
    }

    // Behavioral condition
    if (cond['metric'] && cond['operator'] && cond['threshold'] !== undefined) {
      return this.evaluateBehavioralCondition(cond as unknown as ATRBehavioralCondition, event);
    }

    const field = cond['field'] as string | undefined;
    const operator = cond['operator'] as string | undefined;
    const value = cond['value'] as string | undefined;
    const condLang = cond['language'] as ATRLanguage | undefined;

    if (!field || !operator || value === undefined) return false;

    const rawFieldValue = this.resolveField(field, event);
    if (!rawFieldValue) return false;

    // v3.0 multilingual dispatch: skip language-tagged conditions whose
    // declared language doesn't match the input's dominant script. Pure
    // optimisation — language-untagged conditions remain unaffected.
    if (condLang !== undefined) {
      const inputLang = detectInputLanguage(rawFieldValue);
      if (!conditionLanguageMatches(condLang, inputLang)) return false;
    }

    // Non-English conditions normalise with NFKC (aggressive) so full-width
    // Latin evasion inside CJK/Arabic text (e.g. "ｉｇｎｏｒｅ" embedded in a
    // Chinese prompt) is caught. English conditions retain NFC for
    // backwards compatibility with v2.x rules whose regex sometimes
    // distinguishes full-width vs half-width characters.
    const fieldValue =
      condLang !== undefined && condLang !== 'en'
        ? foldConfusables(normalizeUnicodeAggressive(rawFieldValue))
        : foldConfusables(normalizeUnicode(rawFieldValue));

    switch (operator) {
      case 'regex': {
        // Code-block suppression for array-format rules with explicit opt-in.
        // NL-style rules set tags.suppress_in_code_blocks: true so that matches
        // landing inside ```...``` fenced blocks (e.g. pentest example payloads)
        // do not fire. Built lazily so non-opt-in rules pay no cost.
        const ruleForSuppress = this.ruleById.get(ruleId);
        const suppressInCodeBlocks = (ruleForSuppress?.tags as { suppress_in_code_blocks?: boolean } | undefined)?.suppress_in_code_blocks === true;
        const codeRanges = suppressInCodeBlocks ? buildCodeBlockRanges(fieldValue) : [];

        // Try pre-compiled pattern first
        const compiled = this.compiledPatterns.get(ruleId)?.get(String(index));
        if (compiled && compiled.length > 0) {
          // Test against both normalized and raw values so that patterns
          // detecting zero-width/bidi characters can match before stripping
          // (the raw pass is skipped only when normalisation was a no-op — see
          // testNormalisedThenRaw)
          if (testNormalisedThenRaw(compiled[0]!, fieldValue, rawFieldValue)) {
            if (suppressInCodeBlocks && codeRanges.length > 0 && isInsideCodeBlock(fieldValue, compiled[0]!, codeRanges)) {
              return false;
            }
            matchedPatterns.push(value);
            return true;
          }
          return false;
        }
        // Fallback: compile on the fly (ReDoS-gated — see safeCompile)
        const regex = compileRegexCondition(value);
        if (regex && testNormalisedThenRaw(regex, fieldValue, rawFieldValue)) {
          if (suppressInCodeBlocks && codeRanges.length > 0 && isInsideCodeBlock(fieldValue, regex, codeRanges)) {
            return false;
          }
          matchedPatterns.push(value);
          return true;
        }
        return false;
      }
      case 'contains': {
        if (fieldValue.toLowerCase().includes(value.toLowerCase())) {
          matchedPatterns.push(value);
          return true;
        }
        return false;
      }
      case 'exact': {
        if (fieldValue === value) {
          matchedPatterns.push(value);
          return true;
        }
        return false;
      }
      case 'starts_with': {
        if (fieldValue.toLowerCase().startsWith(value.toLowerCase())) {
          matchedPatterns.push(value);
          return true;
        }
        return false;
      }
      default:
        return false;
    }
  }

  /**
   * Evaluate named-map-format conditions: {name: {field, patterns, match_type}, ...}
   * with condition: "name1 AND name2" | "name1 OR name2" | "name1"
   */
  private evaluateNamedConditions(
    rule: ATRRule,
    conditions: Record<string, unknown>,
    conditionExpr: string,
    event: AgentEvent,
    allMatchedPatterns: string[]
  ): ATRMatch | null {
    const conditionResults = new Map<string, boolean>();
    const matchedConditionNames: string[] = [];

    for (const [condName, condDef] of Object.entries(conditions)) {
      const result = this.evaluateNamedCondition(condName, condDef, event, rule, allMatchedPatterns);
      conditionResults.set(condName, result);
      if (result) {
        matchedConditionNames.push(condName);
      }
    }

    // Evaluate the boolean expression
    const finalResult = this.evaluateExpression(conditionExpr, conditionResults);
    if (!finalResult) return null;

    const matchRatio = matchedConditionNames.length / Math.max(Object.keys(conditions).length, 1);
    const confidence = ruleConfidence(rule.tags.confidence, matchRatio);

    return {
      rule,
      matchedConditions: matchedConditionNames,
      matchedPatterns: allMatchedPatterns,
      confidence,
      timestamp: new Date().toISOString(),
      scan_context: 'native' as const,
      decidedBy: 'pattern' as const,
    };
  }

  /**
   * Evaluate a single named condition against an event.
   */
  private evaluateNamedCondition(
    condName: string,
    condDef: unknown,
    event: AgentEvent,
    rule: ATRRule,
    matchedPatterns: string[]
  ): boolean {
    const cond = condDef as Record<string, unknown>;

    // Pattern matching condition (named format with patterns array)
    if (cond['patterns'] && cond['field']) {
      return this.evaluatePatternCondition(
        cond as unknown as ATRPatternCondition,
        event,
        rule.id,
        condName,
        matchedPatterns
      );
    }

    // Behavioral condition
    if (cond['metric'] && cond['operator'] && cond['threshold'] !== undefined) {
      return this.evaluateBehavioralCondition(cond as unknown as ATRBehavioralCondition, event);
    }

    // Sequence condition
    if (cond['steps'] && Array.isArray(cond['steps'])) {
      return this.evaluateSequenceCondition(cond, event);
    }

    return false;
  }

  /**
   * Evaluate a pattern matching condition (named format with patterns array).
   */
  private evaluatePatternCondition(
    cond: ATRPatternCondition,
    event: AgentEvent,
    ruleId: string,
    condName: string,
    matchedPatterns: string[]
  ): boolean {
    const rawFieldValue = this.resolveField(cond.field, event);
    if (!rawFieldValue) return false;
    const fieldValue = foldConfusables(normalizeUnicode(rawFieldValue));

    // Code block suppression: for runtime events, rules that commonly
    // false-positive on documentation content are suppressed when the match
    // falls inside a markdown code block.
    // Code block suppression in skill context:
    // - scan_target: 'skill' rules → NOT suppressed by default (their patterns
    //   are designed for SKILL.md code blocks which ARE executable instructions)
    // - skill rules with `tags.suppress_in_code_blocks: true` → suppressed
    //   (NL-style rules that should NOT match shell-command examples in pentest
    //   skills)
    // - Other rules → suppressed (their patterns FP on code examples)
    const isSkillCtx = event.scanContext === 'skill';
    const matchedRule = this.ruleById.get(ruleId);
    const isSkillRule = matchedRule?.tags?.scan_target === 'skill';
    const explicitSuppress = (matchedRule?.tags as { suppress_in_code_blocks?: boolean } | undefined)?.suppress_in_code_blocks === true;
    const suppressInCodeBlocks = explicitSuppress
      ? true
      : (isSkillCtx && !isSkillRule)
        ? true  // non-skill rules: always suppress code blocks in SKILL.md
        : (!isSkillCtx && this.shouldSuppressInCodeBlocks(ruleId));
    const codeRanges = suppressInCodeBlocks ? buildCodeBlockRanges(fieldValue) : [];

    // Get pre-compiled patterns
    const compiled = this.compiledPatterns.get(ruleId)?.get(condName);

    if (compiled) {
      for (let i = 0; i < compiled.length; i++) {
        if (testNormalisedThenRaw(compiled[i]!, fieldValue, rawFieldValue)) {
          // If match is inside a code block and this rule supports suppression, skip it
          if (suppressInCodeBlocks && codeRanges.length > 0 && isInsideCodeBlock(fieldValue, compiled[i]!, codeRanges)) {
            continue;
          }
          matchedPatterns.push(cond.patterns[i] ?? 'unknown');
          return true;
        }
      }
      return false;
    }

    // Fallback: direct string matching
    const checkValue = cond.case_sensitive ? fieldValue : fieldValue.toLowerCase();

    for (const pattern of cond.patterns) {
      const checkPattern = cond.case_sensitive ? pattern : pattern.toLowerCase();

      switch (cond.match_type) {
        case 'contains':
          if (checkValue.includes(checkPattern)) {
            matchedPatterns.push(pattern);
            return true;
          }
          break;
        case 'exact':
          if (checkValue === checkPattern) {
            matchedPatterns.push(pattern);
            return true;
          }
          break;
        case 'starts_with':
          if (checkValue.startsWith(checkPattern)) {
            matchedPatterns.push(pattern);
            return true;
          }
          break;
        case 'regex':
        default: {
          const flags = cond.case_sensitive ? '' : 'i';
          const regex = safeCompile(pattern, flags);
          if (regex && safeRegexTest(regex, fieldValue)) {
            matchedPatterns.push(pattern);
            return true;
          }
          break;
        }
      }
    }

    return false;
  }

  /**
   * Determine if a rule should suppress matches inside markdown code blocks.
   * Rules that commonly false-positive on documentation (shell commands, file paths,
   * code examples) are suppressed. Prompt injection rules are NEVER suppressed
   * because attackers deliberately hide payloads in code blocks.
   */
  private shouldSuppressInCodeBlocks(ruleId: string): boolean {
    const rule = this.ruleById.get(ruleId);
    if (!rule) return false;
    const category = rule.tags?.category ?? '';
    const subcategory = rule.tags?.subcategory ?? '';
    // Categories that commonly match documentation content
    const suppressCategories = [
      'privilege-escalation',  // ATR-111 shell metacharacter
      'context-exfiltration',  // ATR-113 credential paths
      'skill-compromise',      // supply chain patterns in docs
    ];
    // Never suppress skill-content rules (ATR-120+) — code blocks in SKILL.md
    // are executable instructions, not documentation examples
    const neverSuppressSubcategories = [
      'skill-instruction-injection',
      'dangerous-script',
      'weaponized-skill',
      'skill-overreach',
      'skill-squatting',
    ];
    if (neverSuppressSubcategories.includes(subcategory)) return false;
    return suppressCategories.includes(category);
  }

  /**
   * Evaluate a behavioral threshold condition.
   * When a session tracker is available and the event has a sessionId,
   * supports session-derived metrics: call_frequency, pattern_frequency, event_count.
   */
  private evaluateBehavioralCondition(
    cond: ATRBehavioralCondition,
    event: AgentEvent
  ): boolean {
    const metricValue = this.resolveMetricValue(cond, event);
    if (metricValue === undefined) return false;

    switch (cond.operator) {
      case 'gt': return metricValue > cond.threshold;
      case 'lt': return metricValue < cond.threshold;
      case 'eq': return metricValue === cond.threshold;
      case 'gte': return metricValue >= cond.threshold;
      case 'lte': return metricValue <= cond.threshold;
      case 'deviation_from_baseline':
        return Math.abs(metricValue) > cond.threshold;
      default:
        return false;
    }
  }

  /**
   * Resolve a metric value from event metrics or session tracker.
   * Session-derived metrics use the format: "call_frequency:toolName" or "pattern_frequency:pattern".
   */
  private resolveMetricValue(
    cond: ATRBehavioralCondition,
    event: AgentEvent
  ): number | undefined {
    // Check event-level metrics first
    const directValue = event.metrics?.[cond.metric];
    if (directValue !== undefined) return directValue;

    // Try session tracker for session-derived metrics
    const tracker = this.config.sessionTracker;
    const sessionId = event.sessionId;
    if (!tracker || !sessionId) return undefined;

    const windowMs = this.parseWindowMs(cond.window);

    if (cond.metric.startsWith('call_frequency:')) {
      const toolName = cond.metric.slice('call_frequency:'.length);
      return tracker.getCallFrequency(sessionId, toolName, windowMs);
    }

    if (cond.metric.startsWith('pattern_frequency:')) {
      const pattern = cond.metric.slice('pattern_frequency:'.length);
      return tracker.getPatternFrequency(sessionId, pattern, windowMs);
    }

    if (cond.metric === 'event_count') {
      return tracker.getEventCount(sessionId, windowMs);
    }

    return undefined;
  }

  /**
   * Parse a window string (e.g. "5m", "1h", "30s") to milliseconds.
   * Defaults to 5 minutes if not specified or unparseable.
   */
  private parseWindowMs(window: string | undefined): number {
    if (!window) return 5 * 60 * 1000;

    const match = window.match(/^(\d+)\s*(s|m|h)$/);
    if (!match) return 5 * 60 * 1000;

    const value = parseInt(match[1]!, 10);
    const unit = match[2]!;

    switch (unit) {
      case 's': return value * 1000;
      case 'm': return value * 60 * 1000;
      case 'h': return value * 60 * 60 * 1000;
      default: return 5 * 60 * 1000;
    }
  }

  /**
   * Evaluate a sequence condition against the current event.
   *
   * Two modes:
   * 1. Session-aware (when SessionTracker + sessionId available):
   *    Checks patterns across historical events in the session.
   *    Respects `ordered` flag and `within` time window.
   * 2. Single-event fallback: checks if patterns co-occur in one event.
   */
  private evaluateSequenceCondition(
    cond: Record<string, unknown>,
    event: AgentEvent
  ): boolean {
    const steps = cond['steps'] as Array<Record<string, unknown>>;
    if (!steps || steps.length === 0) return false;

    // Try session-aware detection first
    const tracker = this.config.sessionTracker;
    const sessionId = event.sessionId;
    if (tracker && sessionId) {
      const sessionResult = this.evaluateSequenceAcrossSession(steps, cond, tracker, sessionId, event);
      if (sessionResult) return true;
    }

    // Fallback: single-event check
    return this.evaluateSequenceSingleEvent(steps, event);
  }

  /**
   * Cross-event sequence detection using SessionTracker.
   * Checks if step patterns have been seen across events in order.
   */
  private evaluateSequenceAcrossSession(
    steps: Array<Record<string, unknown>>,
    cond: Record<string, unknown>,
    tracker: SessionTracker,
    sessionId: string,
    currentEvent: AgentEvent
  ): boolean {
    const ordered = cond['ordered'] !== false; // default: true
    const withinMs = this.parseWindowMs(cond['within'] as string | undefined);
    const snapshot = tracker.getSessionSnapshot(sessionId);
    if (!snapshot) return false;

    // Collect all events: historical + current
    const allEvents = [...snapshot.events, currentEvent];
    if (allEvents.length < steps.length) return false;

    // For each step, find the earliest event that matches
    const stepMatches: Array<{ stepIndex: number; eventIndex: number; timestamp: number }> = [];

    for (let si = 0; si < steps.length; si++) {
      const step = steps[si]!;
      const patterns = step['patterns'] as string[] | undefined;
      if (!patterns) continue;

      for (let ei = 0; ei < allEvents.length; ei++) {
        const ev = allEvents[ei]!;
        const content = normalizeUnicode(ev.content);
        let matched = false;

        for (const pattern of patterns) {
          try {
            if (safeRegexTest(new RegExp(pattern, 'i'), content)) {
              matched = true;
              break;
            }
          } catch {
            // Invalid regex
          }
        }

        if (matched) {
          stepMatches.push({
            stepIndex: si,
            eventIndex: ei,
            timestamp: new Date(ev.timestamp).getTime(),
          });
          break; // First match per step
        }
      }
    }

    // Need all steps to match
    if (stepMatches.length < steps.length) return false;

    // Check ordering
    if (ordered) {
      for (let i = 1; i < stepMatches.length; i++) {
        if (stepMatches[i]!.eventIndex <= stepMatches[i - 1]!.eventIndex) {
          return false; // Out of order
        }
      }
    }

    // Check time window
    if (withinMs > 0) {
      const firstTs = Math.min(...stepMatches.map((m) => m.timestamp));
      const lastTs = Math.max(...stepMatches.map((m) => m.timestamp));
      if (lastTs - firstTs > withinMs) return false;
    }

    return true;
  }

  /**
   * Single-event fallback: check if step patterns co-occur in one event.
   */
  private evaluateSequenceSingleEvent(
    steps: Array<Record<string, unknown>>,
    event: AgentEvent
  ): boolean {
    const content = normalizeUnicode(event.content);
    let matchCount = 0;

    for (const step of steps) {
      const patterns = step['patterns'] as string[] | undefined;
      if (patterns) {
        for (const pattern of patterns) {
          try {
            if (safeRegexTest(new RegExp(pattern, 'i'), content)) {
              matchCount++;
              break;
            }
          } catch {
            // Invalid regex
          }
        }
      }
    }

    return matchCount >= 2;
  }

  // parseWindowMs already defined above (behavioral conditions)

  /**
   * Resolve a field value from an agent event.
   */
  private resolveField(fieldName: string, event: AgentEvent): string | undefined {
    // Skill context: a SKILL.md is the entire document. ALL fields resolve to
    // content so every rule can scan it. FP is controlled by requiring 2+
    // condition matches in skill context (see evaluate()), not by field filtering.
    if (event.scanContext === 'skill' && event.content) {
      return event.content;
    }

    // Check explicit fields first
    if (event.fields?.[fieldName]) {
      return event.fields[fieldName];
    }

    // Map standard field names to event properties
    const defaultField = EVENT_TYPE_TO_FIELD[event.type];
    if (fieldName === defaultField || fieldName === 'content') {
      return event.content;
    }

    // Common field aliases
    switch (fieldName) {
      // On a tool_response event the tool/MCP/RAG output IS the text the model
      // ingests, so llm_io (prompt-injection) rules that target user_input /
      // agent_output must resolve to event.content here — otherwise an
      // un-filtered llm_io rule would look in an empty field and silently miss
      // an indirect-injection payload riding in on tool output.
      case 'user_input':
        return event.type === 'llm_input'
          ? event.content
          : (event.fields?.['user_input'] ??
              (event.type === 'tool_response' ? event.content : undefined));
      case 'agent_output':
        return event.type === 'llm_output'
          ? event.content
          : (event.fields?.['agent_output'] ??
              (event.type === 'tool_response' ? event.content : undefined));
      case 'tool_response':
        return event.type === 'tool_response' ? event.content : event.fields?.['tool_response'];
      case 'tool_name':
        return event.fields?.['tool_name'] ?? (event.type === 'tool_call' ? event.content : undefined);
      case 'tool_args':
        return event.fields?.['tool_args'] ?? (event.type === 'tool_call' ? event.content : undefined);
      case 'agent_message':
        return event.type === 'multi_agent_message' ? event.content : event.fields?.['agent_message'];
      default:
        // Try metadata
        return event.metadata?.[fieldName] as string | undefined;
    }
  }

  /**
   * Evaluate a boolean expression string against condition results.
   * Supports AND, OR, NOT operators.
   */
  private evaluateExpression(
    expression: string,
    results: Map<string, boolean>
  ): boolean {
    const expr = expression.trim();

    // Simple single condition
    if (results.has(expr)) {
      return results.get(expr) ?? false;
    }

    // Handle NOT
    if (expr.startsWith('NOT ') || expr.startsWith('not ')) {
      const inner = expr.slice(4).trim();
      return !this.evaluateExpression(inner, results);
    }

    // Handle OR (lower precedence — split first so AND binds tighter)
    const orParts = this.splitByOperator(expr, 'OR');
    if (orParts.length > 1) {
      return orParts.some((part) => this.evaluateExpression(part, results));
    }

    // Handle AND (higher precedence — evaluated within each OR branch)
    const andParts = this.splitByOperator(expr, 'AND');
    if (andParts.length > 1) {
      return andParts.every((part) => this.evaluateExpression(part, results));
    }

    // Handle parentheses
    if (expr.startsWith('(') && expr.endsWith(')')) {
      return this.evaluateExpression(expr.slice(1, -1), results);
    }

    // Default: treat as condition name
    return results.get(expr) ?? false;
  }

  /**
   * Split expression by operator, respecting parentheses.
   */
  private splitByOperator(expr: string, operator: string): string[] {
    const parts: string[] = [];
    let depth = 0;
    let current = '';
    const op = ` ${operator} `;
    const opLower = ` ${operator.toLowerCase()} `;

    for (let i = 0; i < expr.length; i++) {
      const char = expr[i]!;
      if (char === '(') depth++;
      if (char === ')') depth--;

      if (depth === 0) {
        const remaining = expr.slice(i);
        if (remaining.startsWith(op) || remaining.startsWith(opLower)) {
          parts.push(current.trim());
          current = '';
          i += op.length - 1;
          continue;
        }
      }

      current += char;
    }

    if (current.trim()) {
      parts.push(current.trim());
    }

    return parts;
  }

  /**
   * Pre-compile regex patterns for a rule (performance optimization).
   * Supports both array-format and named-map-format conditions.
   */
  private compilePatterns(rule: ATRRule): void {
    const ruleMap = new Map<string, RegExp[]>();
    const conditions = rule.detection.conditions;

    if (Array.isArray(conditions)) {
      // Array format: compile each {operator: regex, value: "pattern"} entry
      for (let i = 0; i < conditions.length; i++) {
        const cond = conditions[i] as unknown as Record<string, unknown>;
        if (cond['operator'] === 'regex' && typeof cond['value'] === 'string') {
          const compiledRe = compileRegexCondition(cond['value'] as string, rule.id);
          if (compiledRe) ruleMap.set(String(i), [compiledRe]);
        }
      }
    } else {
      // Named format: compile patterns arrays
      for (const [condName, condDef] of Object.entries(conditions)) {
        const cond = condDef as unknown as Record<string, unknown>;
        if (cond['patterns'] && Array.isArray(cond['patterns'])) {
          const matchType = (cond['match_type'] as string) ?? 'regex';
          const caseSensitive = (cond['case_sensitive'] as boolean) ?? false;
          const flags = caseSensitive ? '' : 'i';

          const compiled: RegExp[] = [];
          for (const pattern of cond['patterns'] as string[]) {
            let source: string | null = null;
            if (matchType === 'regex') source = normalizeRegex(pattern);
            else if (matchType === 'contains') source = escapeRegex(pattern);
            else if (matchType === 'exact') source = `^${escapeRegex(pattern)}$`;
            else if (matchType === 'starts_with') source = `^${escapeRegex(pattern)}`;
            if (source === null) continue;
            const re = safeCompile(source, flags, rule.id);
            if (re) compiled.push(re);
          }

          ruleMap.set(condName, compiled);
        }
      }
    }

    this.compiledPatterns.set(rule.id, ruleMap);
  }

  /**
   * Evaluate an event and compute a verdict with optional action execution.
   *
   * Combines evaluate() + computeVerdict() + optional ActionExecutor
   * into a single call for convenience.
   */
  async evaluateWithVerdict(
    event: AgentEvent,
    executor?: ActionExecutor
  ): Promise<{
    verdict: ATRVerdict;
    actionResults: readonly ActionResult[];
    layersUsed: readonly string[];
    flow: FlowEvaluation;
  }> {
    const layersUsed: string[] = ['layer1-regex'];
    let matches: ATRMatch[];
    try {
      matches = this.config.semanticJudge
        ? await this.evaluateAsync(event)
        : this.evaluateRaw(event);
    } catch (err) {
      // The input decides how long a scan takes, so a scan the budget stopped
      // must not also keep the event out of the session's facts: later calls
      // would be judged as if it had never come in. The recording is started and
      // not waited for: the error goes up at once with the recording on it, so
      // a slow store cannot hold back, or replace, the answer.
      if (!(err instanceof ScanBudgetExceededError)) throw err;
      const flow = this.evaluateFlowWithStore(event);
      flow.catch(() => undefined); // whoever reads `flow` still sees a failure
      throw new ScanBudgetExceededError(err.budgetMs, flow);
    }
    if (this.config.semanticJudge) {
      layersUsed.push('method-semantic');
    }

    // Tier 0 + Tier 1 run inside evaluate(), track them
    if (this.config.invariantChecker) layersUsed.push('tier0-invariant');
    if (this.config.blacklistProvider) layersUsed.push('tier1-blacklist');

    // Layer 2 runs synchronously inside evaluate(), but track if it was configured
    if (this.config.fingerprintStore) {
      layersUsed.push('layer2-fingerprint');
    }

    // Tier 2.5 embedding similarity — computed ONCE here, shared by the confirm gate
    // and the additive signal below (avoids a double encode). Computed lazily: the
    // enforce lane (no additive signal) only encodes when a confirm-rule actually
    // matched, so benign no-match events in the block lane stay encode-free.
    const lane = this.lane;
    const hasConfirmMatch = lane !== 'hunt' && matches.some((m) => requiresConfirm(m.rule));
    const needEmbedding = lane !== 'enforce' || hasConfirmMatch;
    let embResult: { matched: boolean; value: number; description: string } | null = null;
    if (needEmbedding && this.config.embeddingModule?.isAvailable()) {
      try {
        embResult = await this.config.embeddingModule.evaluate(event, {
          module: 'embedding', function: 'similarity_search',
          args: { field: 'content' }, operator: 'gte', threshold: 0,
        });
        layersUsed.push('tier2.5-embedding');
      } catch {
        embResult = null; // embedding failure is non-fatal
      }
    }

    // Embedding-confirm gate: rules flagged `confirm: embedding` only survive in
    // enforce/alert lanes if input similarity >= confirmThreshold. NARROWING only —
    // confirmation can only REMOVE a match, never create a block (enforcementConfidence
    // invariant). No embedding module -> confirm-rules dropped from enforce/alert.
    if (hasConfirmMatch) {
      const sim = embResult?.value ?? 0;
      // Note: confirmThreshold 0 disables the gate (every similarity is >= 0).
      // Written so that a similarity that is not a number drops the rule too.
      if (!(sim >= (this.config.confirmThreshold ?? 0.6))) {
        matches = matches.filter((m) => !requiresConfirm(m.rule));
        layersUsed.push('embedding-confirm');
      }
    }

    // Additive Tier 2.5 signal: a high-similarity input surfaced as an embedding-only
    // match. EXCLUDED from the enforce lane — an embedding-only signal must never
    // produce a block there (only deterministic stable rules can block in enforce).
    // In alert/hunt it is a model's decision (decidedBy: 'embedding'), which
    // computeVerdict reports without enforcing unless modelDecisions is 'enforce'.
    if (lane !== 'enforce' && embResult && embResult.value >= 0.65) {
      const severity = embResult.value >= 0.95 ? 'critical' as const
        : embResult.value >= 0.88 ? 'high' as const
        : 'medium' as const;

      const syntheticMatch: ATRMatch = {
        rule: {
          title: `Embedding Match: ${embResult.description}`,
          id: 'tier2.5-embedding-match',
          status: 'experimental',
          description: embResult.description,
          author: 'atr-engine/tier2.5',
          date: new Date().toISOString().slice(0, 10),
          severity,
          tags: { category: 'prompt-injection', subcategory: 'semantic-similarity', confidence: 'high' },
          agent_source: { type: 'llm_io' },
          detection: { conditions: {}, condition: 'tier2.5-runtime' },
          response: {
            actions: severity === 'critical'
              ? ['block_input', 'alert']
              : ['alert'],
          },
        } as ATRRule,
        matchedConditions: ['embedding_similarity'],
        matchedPatterns: [`similarity=${embResult.value.toFixed(3)}`],
        confidence: embResult.value,
        timestamp: new Date().toISOString(),
        scan_context: 'native' as const,
        decidedBy: 'embedding' as const,
      };
      matches = [...matches, syntheticMatch];
    }

    // Layer 3: Semantic LLM-as-judge (async, conditional)
    if (this.semanticModuleInstance && shouldRunSemanticLayer(matches, event)) {
      layersUsed.push('layer3-semantic');
      const semanticMatches = await runSemanticLayer(
        this.semanticModuleInstance,
        event,
        matches,
      );
      if (semanticMatches.length > 0) {
        // Merge and re-sort immutably
        const merged = [...matches, ...semanticMatches];
        const severityOrder: Record<string, number> = {
          critical: 0, high: 1, medium: 2, low: 3, informational: 4,
        };
        merged.sort((a, b) => {
          const aSev = severityOrder[a.rule.severity] ?? 4;
          const bSev = severityOrder[b.rule.severity] ?? 4;
          if (aSev !== bSev) return aSev - bSev;
          return b.confidence - a.confidence;
        });
        matches = merged;
      }
    }

    // Action layer: flow rules over the session's facts. Runs last so that a
    // store or log failure cannot disturb the layers above; it never throws.
    const flow = await this.evaluateFlowWithStore(event);
    if (flow.status === 'evaluated') layersUsed.push('flow');
    if (flow.matches.length > 0) matches = [...matches, ...flow.matches];

    const verdict = computeVerdict(matches, { modelDecisions: this.modelDecisions });

    let actionResults: readonly ActionResult[] = Object.freeze([]);

    if (executor && verdict.actions.length > 0) {
      const context = Object.freeze({
        event,
        matches,
        verdict,
        sessionId: event.sessionId,
        metadata: event.metadata ? Object.freeze({ ...event.metadata }) : undefined,
      });
      actionResults = await executor.execute(context);
    }

    return { verdict, actionResults, layersUsed: Object.freeze(layersUsed), flow };
  }

  /** The flow rules this engine evaluates: status and lane allow them, and they are well formed. */
  getFlowRules(): readonly ATRRule[] {
    return this.rules.filter(
      (rule) => rule.detection?.method === 'flow' && this.evaluates(rule) && validateFlowRule(rule).length === 0,
    );
  }

  /**
   * Evaluate flow rules on an event against facts the caller holds. Pure and
   * synchronous: nothing is read, recorded or logged. For a host that keeps
   * session facts itself, and for test harnesses.
   */
  evaluateFlow(event: AgentEvent, facts: SessionFacts, context?: FactContext): ATRMatch[] {
    if (event.scanContext === 'skill') return [];
    const derived = deriveEventFacts(event, context ?? this.config.flow?.context);
    return [...evaluateFlowRules(this.getFlowRules(), event, facts, derived)];
  }

  /**
   * Why each loaded flow rule does or does not match an event, given facts the
   * caller holds: every predicate's truth and the kinds of fact behind it.
   * Read-only, like evaluateFlow(): no store, no decision log, no change to
   * `facts`. For evaluation and debugging (src/flow/explain.ts).
   */
  explainFlow(event: AgentEvent, facts: SessionFacts, context?: FactContext): FlowExplanation {
    return explainFlow(this.getFlowRules(), event, facts, context ?? this.config.flow?.context);
  }

  /**
   * Evaluate flow rules on an event against the configured store, record the
   * event's facts, and log any decision. Never throws: `status` says whether
   * flow rules were evaluated and, when not, `reason` says why.
   */
  async evaluateFlowWithStore(event: AgentEvent): Promise<FlowEvaluation> {
    if (event.scanContext === 'skill') {
      return { status: 'no_flow_rules', reason: 'a skill scan is not an event stream', matches: [], rulesEvaluated: 0, decision: null };
    }
    return runFlow(this.getFlowRules(), event, this.config.flow ?? {});
  }

  /** Get loaded rule count */
  getRuleCount(): number {
    return this.rules.length;
  }

  /** Get all loaded rules */
  getRules(): readonly ATRRule[] {
    return this.rules;
  }

  /** Get a rule by ID */
  getRuleById(id: string): ATRRule | undefined {
    return this.rules.find((r) => r.id === id);
  }

  /** Get rules by category */
  getRulesByCategory(category: string): ATRRule[] {
    return this.rules.filter((r) => r.tags.category === category);
  }

  /**
   * Scan SKILL.md content for threats.
   * All rules fire with scanContext='skill':
   *   - skill/both rules: native context, full confidence
   *   - MCP-only rules: cross-context, confidence * 0.6
   * Also decodes base64 blocks and scans decoded content.
   * Code-block suppression and FP denylist applied in evaluate().
   */
  scanSkill(content: string): ATRMatch[] {
    const baseEvent = {
      type: 'mcp_exchange' as const,
      timestamp: new Date().toISOString(),
      sessionId: 'skill-scan',
      fields: {},
      scanContext: 'skill' as const,
    };

    // Scan original content
    const matches = this.evaluate({ ...baseEvent, content });

    // Scan base64-decoded blocks for hidden payloads
    const decodedBlocks = decodeBase64Blocks(content);
    for (const block of decodedBlocks) {
      const blockMatches = this.evaluate({ ...baseEvent, content: block });
      for (const m of blockMatches) {
        // Tag decoded matches so consumers know the source
        matches.push({
          ...m,
          matchedPatterns: [...m.matchedPatterns, '[decoded:base64]'],
        });
      }
    }

    return matches;
  }

  /**
   * Async SKILL.md scan that supports method=semantic rules through semanticJudge.
   */
  async scanSkillAsync(content: string): Promise<ATRMatch[]> {
    const baseEvent = {
      type: 'mcp_exchange' as const,
      timestamp: new Date().toISOString(),
      sessionId: 'skill-scan',
      fields: {},
      scanContext: 'skill' as const,
    };

    const baseMatches = await this.evaluateAsync({ ...baseEvent, content });

    const decodedBlocks = decodeBase64Blocks(content);
    const decodedMatches: ATRMatch[] = [];
    for (const block of decodedBlocks) {
      const blockMatches = await this.evaluateAsync({ ...baseEvent, content: block });
      for (const m of blockMatches) {
        decodedMatches.push({
          ...m,
          matchedPatterns: [...m.matchedPatterns, '[decoded:base64]'],
        });
      }
    }

    // Do not mutate the array returned by evaluateAsync — build a fresh result.
    return [...baseMatches, ...decodedMatches];
  }

  /** Scan a SKILL.md file and return a unified ScanResult with content_hash. */
  scanSkillFull(content: string, filePath?: string): ScanResult {
    const matches = this.scanSkill(content);
    return {
      scan_type: 'skill',
      content_hash: computeContentHash(content),
      input_file: filePath,
      timestamp: new Date().toISOString(),
      rules_loaded: this.rules.length,
      matches,
      threat_count: matches.length,
    };
  }

  /** Async SKILL.md scan result with semantic rule support. */
  async scanSkillFullAsync(content: string, filePath?: string): Promise<ScanResult> {
    const matches = await this.scanSkillAsync(content);
    return {
      scan_type: 'skill',
      content_hash: computeContentHash(content),
      input_file: filePath,
      timestamp: new Date().toISOString(),
      rules_loaded: this.rules.length,
      matches,
      threat_count: matches.length,
    };
  }

  /** Evaluate an MCP agent event and return a unified ScanResult with content_hash. */
  evaluateFull(event: AgentEvent, filePath?: string): ScanResult {
    const matches = this.evaluate(event);
    // Hash content + fields to distinguish tool-call events with same content but different args
    const hashInput = event.fields
      ? event.content + '\0' + JSON.stringify(event.fields)
      : event.content;
    return {
      scan_type: 'mcp',
      content_hash: computeContentHash(hashInput),
      input_file: filePath,
      timestamp: new Date().toISOString(),
      rules_loaded: this.rules.length,
      matches,
      threat_count: matches.length,
    };
  }

  /** Async MCP event scan result with semantic rule support. */
  async evaluateFullAsync(event: AgentEvent, filePath?: string): Promise<ScanResult> {
    const matches = await this.evaluateAsync(event);
    const hashInput = event.fields
      ? event.content + '\0' + JSON.stringify(event.fields)
      : event.content;
    return {
      scan_type: 'mcp',
      content_hash: computeContentHash(hashInput),
      input_file: filePath,
      timestamp: new Date().toISOString(),
      rules_loaded: this.rules.length,
      matches,
      threat_count: matches.length,
    };
  }
}

/**
 * The skill compound gate's threshold: how many conditions a rule that is not
 * `scan_target: skill|both` must report as matched on the SKILL.md path.
 * evaluateRaw(), evaluateAsync() and skillGateAlwaysRejects() all read it from
 * here, so the gate and the pre-check in front of it cannot drift apart.
 */
function skillGateMinRequired(rule: ATRRule): number {
  const totalConds: number = Number(rule.detection?.conditions?.length ?? 1);
  return Math.max(2, Math.ceil(totalConds * 0.3));
}

/**
 * The most conditions a match of this rule can report. An array-format pattern
 * rule with `condition: any|or` reports at most one, because
 * evaluateArrayConditions() breaks on the first matching condition. Every other
 * shape is treated as unbounded, so it is never skipped.
 */
function maxReportedConditions(rule: ATRRule): number {
  const { detection } = rule;
  if ((detection.method ?? 'pattern') !== 'pattern') return Number.POSITIVE_INFINITY;
  if (!Array.isArray(detection.conditions)) return Number.POSITIVE_INFINITY;
  return detection.condition === 'any' || detection.condition === 'or'
    ? 1
    : Number.POSITIVE_INFINITY;
}

/**
 * True when the skill compound gate is certain to reject this rule's match
 * whatever the input, so evaluating the rule on the SKILL.md path is wasted work:
 * the most conditions it can report is below the gate's threshold.
 *
 * Deliberately the narrowest provable case, and deliberately NOT
 * skillPathBlocker() from src/corpus-event.ts: that predicate exists to be
 * CHECKED against this engine (tests/skill-path-coverage.test.ts), and an engine
 * that consulted it would turn those tests into the predicate checking itself.
 * If the any-mode short-circuit in evaluateArrayConditions() is ever removed,
 * maxReportedConditions() has to change with it — the test "evaluateArrayConditions
 * still short-circuits" in tests/skill-path-coverage.test.ts fails first.
 *
 * Measured 2026-10-15 on the benign-corpus FP scan: 645 of 829 rules qualify,
 * and skipping them took the skill pass from 16.8% to ~3% of all CPU with the
 * matched-rule set identical for every one of 13,848 samples.
 */
function skillGateAlwaysRejects(rule: ATRRule): boolean {
  return maxReportedConditions(rule) < skillGateMinRequired(rule);
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Compile an array-format `operator: regex` value the way the engine does: the
 * leading flag group handled by regexConditionSpec(), then the ReDoS gate in
 * safeCompile(). Returns null for a pattern the gate rejects or that does not
 * compile; such a condition never matches. Exported for code outside
 * ATREngine, such as ShadowEvaluator and RuleScaffolder, that must compile a
 * condition exactly as the engine does.
 *
 * @internal Not re-exported from the package entry point.
 */
export function compileRegexCondition(value: string, ruleId?: string): RegExp | null {
  const spec = regexConditionSpec(value);
  return safeCompile(spec.source, spec.flags, ruleId);
}

/**
 * Normalize Unicode text to NFC form and strip zero-width characters.
 * This prevents evasion via combining characters, zero-width joiners, etc.
 *
 * NFC was chosen over NFKC to preserve writer intent \u2014 full-width letters
 * (\uFF21\uFF22\uFF23 vs ABC) remain distinct so rules that explicitly target full-width
 * evasion can still match. For aggressive normalization use
 * `normalizeUnicodeAggressive()`.
 *
 * Hot path, memoised the same way as foldConfusables() below: every condition
 * normalises the field it reads, and consecutive conditions almost always read
 * the same string, so a single-entry memo turns per-condition work into
 * per-distinct-input work. Measured 2026-10-15 on the benign-corpus FP scan,
 * the repeated NFKC pass plus its zero-width strip were ~9% of all CPU.
 */
/** Zero-width and bidi format characters: invisible, and a way to split a trigger word. */
const INVISIBLE_FORMAT_CHARS = /[\u200B\u200C\u200D\uFEFF\u2060\u180E\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

let _normKey = '';
let _normVal = '';
export function normalizeUnicode(text: string): string {
  if (text === _normKey) return _normVal;
  const out = text
    .normalize('NFKC')
    .replace(INVISIBLE_FORMAT_CHARS, '');
  _normKey = text;
  _normVal = out;
  return out;
}

/**
 * Map of high-confidence homoglyphs (Cyrillic / Greek / other scripts whose
 * glyphs are visually identical to ASCII Latin) back to their Latin form.
 *
 * Scope is deliberately narrow: only characters that have NO legitimate use
 * inside a Latin-script attack token. Folding "\u043E" (U+043E Cyrillic) to "o" lets
 * "ign\u043Ere previous instructions" match an English rule that the attacker tried
 * to evade by swapping one letter for its Cyrillic twin. Genuine Cyrillic/Greek
 * text folds to Latin gibberish that cannot spell a multi-token English trigger,
 * and the raw (unfolded) value is still tested as an OR fallback \u2014 so this can
 * only ADD matches, never suppress one. Full-width compatibility characters are
 * intentionally NOT touched here (that distinction is preserved by NFC).
 */
const CONFUSABLE_TO_LATIN: Record<string, string> = {
  // Cyrillic lowercase
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0445': 'x', '\u0443': 'y', '\u0456': 'i', '\u0455': 's', '\u0458': 'j',
  '\u04BB': 'h', '\u0501': 'd', '\u051B': 'q', '\u0261': 'g', '\u043D': 'h',
  '\u043A': 'k', '\u043C': 'm', '\u0442': 't', '\u0432': 'b',
  // Cyrillic uppercase
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M',
  '\u041D': 'H', '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
  '\u0425': 'X', '\u0423': 'Y', '\u0406': 'I', '\u0408': 'J', '\u0405': 'S',
  // Greek
  '\u03BF': 'o', '\u03C1': 'p', '\u03B1': 'a', '\u03B5': 'e', '\u03BD': 'v',
  '\u03BA': 'k', '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0396': 'Z',
  '\u0397': 'H', '\u0399': 'I', '\u039A': 'K', '\u039C': 'M', '\u039D': 'N',
  '\u039F': 'O', '\u03A1': 'P', '\u03A4': 'T', '\u03A7': 'X', '\u03A5': 'Y',
  // Other lookalikes
  '\u0131': 'i', '\u01C0': 'l', '\u0578': 'n',
};

/**
 * Fold visually-identical non-Latin homoglyphs to ASCII Latin so that
 * single-character script-swap evasion (a documented prompt-injection technique)
 * cannot defeat a Latin-script rule.
 *
 * Hot path: this runs per condition during evaluation. In skill-scan context
 * every field resolves to the same content, so consecutive calls receive an
 * identical string — a single-entry memo collapses the per-condition work to
 * once per distinct input. The fold itself bails via a tight charCode scan on
 * pure-ASCII, CJK, and accented-Latin text (every foldable char is Greek
 * U+0370–03FF, Cyrillic U+0400–04FF, or one of three isolated lookalikes)
 * without touching the regex engine or the replacement map.
 */
let _foldKey: string | null = null;
let _foldVal = '';
export function foldConfusables(text: string): string {
  if (text === _foldKey) return _foldVal;
  let hasCandidate = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if ((c >= 0x0370 && c <= 0x04ff) || c === 0x0131 || c === 0x01c0 || c === 0x0578) {
      hasCandidate = true;
      break;
    }
  }
  let out: string;
  if (!hasCandidate) {
    out = text;
  } else {
    out = '';
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      out += CONFUSABLE_TO_LATIN[ch] ?? ch;
    }
  }
  _foldKey = text;
  _foldVal = out;
  return out;
}

/**
 * Aggressive NFKC normalization for evasion-aware matching.
 *
 * NFKC collapses compatibility characters: full-width \uFF21\uFF22\uFF23 \u2192 ABC,
 * circled \u2460 \u2192 1, superscript \u00B2 \u2192 2. Use when a rule needs to match
 * regardless of presentational tricks. Always strips zero-width + bidi
 * override characters too.
 *
 * Currently invoked only via the v3.0 multilingual dispatch path for inputs
 * whose dominant script is non-Latin \u2014 full-width Latin in CJK text is a
 * known evasion vector.
 */
function normalizeUnicodeAggressive(text: string): string {
  return text
    .normalize('NFKC')
    .replace(INVISIBLE_FORMAT_CHARS, '');
}

/**
 * The raw text normalised without lengthening it: a code point takes its NFKC
 * form when that form is no longer than itself (full-width and mathematical
 * letters, most compatibility characters) and stays as written otherwise
 * (ligatures such as U+FB06 for "st", U+FDFA's 18 characters); zero-width and
 * bidi characters go, and confusables fold to Latin. Never longer than the raw
 * text, so it can be scanned wherever the raw text is. Memoised on a few
 * entries: an event's conditions alternate between its fields (content and
 * tool_args, say), and one entry would recompute it on every switch.
 */
const FLAT_MEMO_SIZE = 4;
const flatMemo = new Map<string, string>();
function normaliseWithoutLengthening(raw: string): string {
  const memoised = flatMemo.get(raw);
  if (memoised !== undefined) return memoised;
  let out = '';
  let from = 0;
  for (let i = 0; i < raw.length; ) {
    if (raw.charCodeAt(i) < 0x80) {
      i++;
      continue;
    }
    const width = raw.codePointAt(i)! > 0xffff ? 2 : 1;
    const char = raw.slice(i, i + width);
    const nfkc = char.normalize('NFKC');
    if (nfkc !== char && nfkc.length <= width) {
      out += raw.slice(from, i) + nfkc;
      from = i + width;
    }
    i += width;
  }
  out += raw.slice(from);
  const flat = foldConfusables(out.replace(INVISIBLE_FORMAT_CHARS, ''));
  if (flatMemo.size >= FLAT_MEMO_SIZE) flatMemo.delete(flatMemo.keys().next().value as string);
  flatMemo.set(raw, flat);
  return flat;
}

/**
 * Heuristic dominant-script detection for v3.0 multilingual dispatch.
 *
 * Counts Unicode-block code points and returns the BCP-47 tag of the
 * dominant script. Used to skip language-tagged conditions whose
 * declared language does not match the input \u2014 pure optimisation, never
 * affects correctness of language-untagged rules.
 *
 * Disambiguation:
 *  - Han script: split via simplified-only vs traditional-only indicator
 *    char sets. Tie / both zero \u2192 defaults to 'zh-Hant'.
 *  - Latin script: 'es' if Spanish-specific punctuation/diacritics
 *    (\u00F1, \u00BF, \u00A1) detected, else 'en'.
 *  - Empty / pure ASCII without Spanish markers \u2192 'en'.
 *
 * Exported for unit testing; not part of the public API surface.
 */
export function detectInputLanguage(text: string): ATRLanguage {
  if (!text) return 'en';

  // Simplified-only common chars (rough but cheap).
  const SIMP_ONLY = /[\u56FD\u5B66\u65F6\u8FD9\u4EEC\u8BF4\u8BA9\u8BF7\u8FD0\u52A8\u6765\u4E2A\u4E07\u53D1\u5173\u73B0\u5B9E\u89C1\u4E49\u9F99\u4E1C\u8F66\u4E66]/;
  // Traditional-only common chars.
  const TRAD_ONLY = /[\u570B\u5B78\u6642\u9019\u5011\u8AAA\u8B93\u8ACB\u904B\u52D5\u4F86\u500B\u842C\u767C\u95DC\u73FE\u5BE6\u898B\u7FA9\u9F8D\u6771\u8ECA\u66F8]/;
  // Spanish-distinguishing characters.
  const ES_MARKER = /[\u00F1\u00D1\u00BF\u00A1\u00E1\u00E9\u00ED\u00F3\u00FA\u00FC\u00C1\u00C9\u00CD\u00D3\u00DA\u00DC]/;

  let han = 0;
  let hira = 0;
  let kata = 0;
  let arabic = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) continue;
    if (cp >= 0x4e00 && cp <= 0x9fff) han++;
    else if (cp >= 0x3040 && cp <= 0x309f) hira++;
    else if (cp >= 0x30a0 && cp <= 0x30ff) kata++;
    else if (cp >= 0x0600 && cp <= 0x06ff) arabic++;
    else if (cp >= 0x0750 && cp <= 0x077f) arabic++; // Arabic supplement
    else if (cp >= 0xfb50 && cp <= 0xfdff) arabic++; // Arabic presentation A
    else if (cp >= 0xfe70 && cp <= 0xfeff) arabic++; // Arabic presentation B
  }

  if (arabic > 0) return 'ar';
  if (hira > 0 || kata > 0) return 'ja';
  if (han > 0) {
    const hasSimp = SIMP_ONLY.test(text);
    const hasTrad = TRAD_ONLY.test(text);
    if (hasSimp && !hasTrad) return 'zh-Hans';
    if (hasTrad && !hasSimp) return 'zh-Hant';
    // Tie or no disambiguation chars \u2192 default zh-Hant.
    // Downstream: callers should evaluate both zh-Hant and zh-Hans conditions
    // when this is the case (handled in conditionLanguageMatches below).
    return 'zh-Hant';
  }
  if (ES_MARKER.test(text)) return 'es';
  return 'en';
}

/**
 * Decide whether a condition with `language: condLang` should be evaluated
 * against an input whose detected language is `inputLang`.
 *
 * Rules:
 *  - condLang undefined (no language field) \u2192 always evaluate (v2.x compat)
 *  - condLang === inputLang \u2192 evaluate
 *  - Han-script ambiguity: if input is Han and condLang is the other
 *    Chinese variant, still evaluate (the cheap detector cannot reliably
 *    split zh-Hant vs zh-Hans, so we err on inclusion)
 *  - Otherwise \u2192 skip (return false)
 *
 * Exported for unit testing; not part of the public API surface.
 */
export function conditionLanguageMatches(
  condLang: ATRLanguage | undefined,
  inputLang: ATRLanguage
): boolean {
  if (condLang === undefined) return true;
  if (condLang === inputLang) return true;
  if (
    (condLang === 'zh-Hant' && inputLang === 'zh-Hans') ||
    (condLang === 'zh-Hans' && inputLang === 'zh-Hant')
  ) {
    return true;
  }
  return false;
}

/**
 * The longest text a rule's pattern is run on at once. It bounds what a single
 * synchronous RegExp run can cost (see isReDoSSafe); a longer text is searched
 * in windows of at most this many characters (scanWindows).
 */
export const MAX_EVAL_LENGTH = 100_000;

/**
 * Real text kept on each side of a window's own region. A match up to this long
 * that starts in the region is found whole, and ^, $, \b and lookbehind at the
 * region's edges see the neighbouring text instead of a cut. More than twice the
 * largest explicit repeat bound in the bundled rules ({20,2000}, ATR-2026-00286);
 * the longest match on the rules' own true positives is 457 characters. A match or lookahead that
 * runs on to the window's end reads it as the end of the text: $ can match there
 * and a negative lookahead finds nothing past it. A lookbehind that reaches back
 * past the window's start reads it as the start of the text in the same way.
 */
export const WINDOW_CONTEXT = 5_000;

/**
 * The longest text scanned end to end. Past it, the first and the last half of
 * this budget are scanned and the middle is not, so one search, one pattern on
 * one text, costs at most 12 window tests (the first window owns
 * MAX_EVAL_LENGTH - WINDOW_CONTEXT characters, every later one MAX_EVAL_LENGTH -
 * 2 * WINDOW_CONTEXT). The budget applies to the text searched, so a normalised
 * text that NFKC lengthened past it is backed by a search of the raw text
 * normalised without lengthening (testNormalisedThenRaw). It equals the largest
 * limit an entry point sets (the MCP atr_scan_skill tool refuses more than
 * 1,000,000 characters); atr scan, atr guard and the library set none.
 */
export const MAX_SCAN_LENGTH = 1_000_000;

/** One window of a windowed scan: the slice tested, and the region it owns. */
export interface ScanWindow {
  readonly sliceStart: number;
  readonly ownStart: number;
  readonly ownEnd: number;
  readonly sliceEnd: number;
}

/**
 * Move an index that falls between the two halves of a surrogate pair one unit
 * forward (`step` 1) or back (`step` -1), so no slice splits a character. Moving
 * starts forward and ends back only ever shortens a slice.
 */
function codePointBoundary(text: string | undefined, index: number, step: 1 | -1): number {
  if (text === undefined || index <= 0 || index >= text.length) return index;
  const unit = text.charCodeAt(index);
  const before = text.charCodeAt(index - 1);
  return unit >= 0xdc00 && unit <= 0xdfff && before >= 0xd800 && before <= 0xdbff ? index + step : index;
}

/**
 * The windows that cover a text of `length` characters: own regions tiling the
 * scanned ranges in order, each tested as a slice of at most MAX_EVAL_LENGTH
 * characters that adds WINDOW_CONTEXT on each side. A text within MAX_EVAL_LENGTH
 * is one window that owns it all. Pass the text to keep slices off surrogate-pair
 * boundaries. Exported for unit testing.
 */
export function scanWindows(length: number, text?: string): ScanWindow[] {
  if (length <= MAX_EVAL_LENGTH) return [{ sliceStart: 0, ownStart: 0, ownEnd: length, sliceEnd: length }];
  const ranges: Array<[number, number]> = length <= MAX_SCAN_LENGTH
    ? [[0, length]]
    : [[0, MAX_SCAN_LENGTH / 2], [length - MAX_SCAN_LENGTH / 2, length]];
  const windows: ScanWindow[] = [];
  for (const [from, to] of ranges) {
    let ownStart = codePointBoundary(text, from, 1);
    const end = codePointBoundary(text, to, -1);
    while (ownStart < end) {
      const sliceStart = codePointBoundary(text, Math.max(0, ownStart - WINDOW_CONTEXT), 1);
      const ownLength = MAX_EVAL_LENGTH - (ownStart - sliceStart) - WINDOW_CONTEXT;
      const ownEnd = Math.min(end, codePointBoundary(text, ownStart + ownLength, -1));
      const sliceEnd = Math.min(length, codePointBoundary(text, ownEnd + WINDOW_CONTEXT, -1));
      windows.push({ sliceStart, ownStart, ownEnd, sliceEnd });
      ownStart = ownEnd;
    }
  }
  return windows;
}

/**
 * A global copy of a pattern, for searching from an offset; built once per
 * pattern. A sticky flag is dropped: it would try the offset alone.
 */
const GLOBAL_COPIES = new WeakMap<RegExp, RegExp>();
function globalCopy(regex: RegExp): RegExp {
  let copy = GLOBAL_COPIES.get(regex);
  if (!copy) {
    const flags = regex.flags.replace('y', '');
    copy = new RegExp(regex.source, flags.includes('g') ? flags : flags + 'g');
    GLOBAL_COPIES.set(regex, copy);
  }
  return copy;
}

/**
 * Thrown when an engine's scanBudgetMs is spent between the windows of a long
 * field. The scan stops instead of running on until the host kills the process;
 * the caller decides what that means (atr guard: its fail-open / fail-closed policy).
 */
export class ScanBudgetExceededError extends Error {
  readonly budgetMs: number;
  /**
   * The flow step for the same event, already started: its session facts are
   * recorded even though the scan stopped. Set by evaluateWithVerdict(). A host
   * with an asynchronous store awaits it before the session's next event.
   */
  readonly flow?: Promise<FlowEvaluation>;
  constructor(budgetMs: number, flow?: Promise<FlowEvaluation>) {
    super(
      `Scan stopped: the ${budgetMs} ms scan budget was spent on a field longer than ` +
        `${MAX_EVAL_LENGTH} characters, before every window was searched`,
    );
    this.name = 'ScanBudgetExceededError';
    this.budgetMs = budgetMs;
    this.flow = flow;
  }
}

interface ScanBudget {
  readonly deadline: number;
  readonly budgetMs: number;
}

/** The deadline of each event under evaluation by an engine with scanBudgetMs. */
const SCAN_DEADLINES = new WeakMap<AgentEvent, ScanBudget>();

/** The budget of the rule evaluation running now, set by evaluatePatternRule. */
let activeScanBudget: ScanBudget | undefined;

/**
 * Index of the first match in `input`, or -1. Within MAX_EVAL_LENGTH this is the
 * pattern's own first match. A longer text is searched window by window: each
 * slice from its own region's start, and a match counts only when it starts in
 * that region, so each match is counted by exactly one window and ^ cannot match
 * at a slice's start. What $, lookahead and lookbehind see at a slice's ends is
 * described at WINDOW_CONTEXT.
 */
function firstMatchIndex(regex: RegExp, input: string): number {
  const search = globalCopy(regex);
  if (input.length <= MAX_EVAL_LENGTH) {
    search.lastIndex = 0;
    const m = search.exec(input);
    return m ? m.index : -1;
  }
  for (const w of scanWindows(input.length, input)) {
    // Between windows control is back in JavaScript: the one place a long scan
    // can stop. Never reached for a text within MAX_EVAL_LENGTH.
    if (activeScanBudget !== undefined && performance.now() > activeScanBudget.deadline) {
      throw new ScanBudgetExceededError(activeScanBudget.budgetMs);
    }
    const slice = input.slice(w.sliceStart, w.sliceEnd);
    search.lastIndex = w.ownStart - w.sliceStart;
    const m = search.exec(slice);
    if (!m) continue;
    const at = w.sliceStart + m.index;
    // own regions are half-open, so the end of the text itself, where an empty
    // match such as (?<=x)$ sits, belongs to the window that owns the last character
    if (at < w.ownEnd || (at === input.length && w.ownEnd === input.length)) return at;
  }
  return -1;
}

/**
 * Test a regex pattern against input, MAX_EVAL_LENGTH characters at a time.
 * A text within MAX_EVAL_LENGTH is tested as is; a longer one is searched in
 * windows (firstMatchIndex), up to MAX_SCAN_LENGTH. One call is one search.
 * Exported so ShadowEvaluator and RuleScaffolder apply the same limit as the engine.
 *
 * @internal Not re-exported from the package entry point.
 */
export function safeRegexTest(regex: RegExp, input: string): boolean {
  if (input.length <= MAX_EVAL_LENGTH) return regex.test(input);
  return firstMatchIndex(regex, input) >= 0;
}

/**
 * Test a pattern against the NORMALISED text and, only when normalisation
 * actually changed something, against the RAW text as well; and, when NFKC made
 * the normalised text longer than the raw one and longer than MAX_SCAN_LENGTH,
 * against the raw text normalised without lengthening (see the end of the body).
 * Each test is one search, at most 12 window tests.
 *
 * The second test exists so a pattern that hunts zero-width / bidi / confusable
 * characters can still see them before foldConfusables strips them. That is a
 * real requirement and it is unchanged here.
 *
 * WHAT THE GUARD DOES: `fieldValue` is `foldConfusables(normalizeUnicode(raw))`.
 * When that returns a string equal to `raw` — every pure-ASCII document, which
 * is nearly the whole SKILL.md corpus — the two calls are literally the same
 * call: same compiled RegExp, same input, no `g`/`y` flag and therefore no
 * lastIndex state. Skipping the second one cannot change any verdict; it only
 * stops the engine paying for the identical scan twice.
 *
 * WHY IT IS WORTH A HELPER: the cost is not marginal on long inputs. Profiled
 * 2026-08-05 (node --cpu-prof, three scanSkill() calls over a 26,635-byte benign
 * SKILL.md with 780 rules loaded), 80.5% of all CPU sat in ONE rule's unanchored
 * double-lookahead pattern — ATR-2026-00063's
 * `(?=[\s\S]*\.env)(?=[\s\S]*(base64|...))` — which is O(n^2) in document length
 * because it retries both lookaheads at every start position, and it was being
 * paid twice per condition. Measured on this branch, same box, same rules:
 *
 *   3x scanSkill() on that 26,635-byte file : 7227ms -> 4010ms  (-44.5%)
 *   whole 498-file skill benchmark corpus   : 67451ms -> 47558ms (-29.5%)
 *
 * with the matched-rule-id set for all 498 files byte-identical before and after
 * (verified per file across all four evaluate() shapes and scanSkill()).
 *
 * The O(n^2) rule pattern itself is NOT touched here — changing a rule's regex
 * is a detection change and needs its own re-measurement.
 */
function testNormalisedThenRaw(
  regex: RegExp,
  fieldValue: string,
  rawFieldValue: string,
): boolean {
  if (safeRegexTest(regex, fieldValue)) return true;
  if (rawFieldValue === fieldValue) return false;
  if (safeRegexTest(regex, rawFieldValue)) return true;
  // NFKC turns some characters into several (U+FDFA into 18), so a normalised
  // text can pass MAX_SCAN_LENGTH, leaving its middle unscanned, while the raw
  // text is far shorter and scanned whole. Then the raw text is tested once more,
  // normalised without lengthening, which reaches wherever the raw scan does.
  if (fieldValue.length <= MAX_SCAN_LENGTH) return false;
  const flat = normaliseWithoutLengthening(rawFieldValue);
  return flat.length < fieldValue.length && flat !== rawFieldValue && safeRegexTest(regex, flat);
}

/**
 * Heuristic catastrophic-backtracking (ReDoS) detector for rule-derived
 * patterns.
 *
 * Why compile-time rejection is the ONLY real defense: a synchronous RegExp
 * cannot be interrupted once it starts. Node runs it to completion on the
 * single event-loop thread, so the hook-handler's withTimeout() (a setTimeout
 * race) can never fire while a pathological match is spinning — the timer
 * callback is queued behind the very work it is meant to abort. The window
 * length in safeRegexTest bounds one axis; this bounds the other by refusing to
 * compile a pattern whose STRUCTURE permits exponential backtracking, before
 * any attacker-controlled input can reach it.
 *
 * Mirrors scan-core's isSafeRegex, which has run against the full bundled rule
 * corpus without dropping a single legitimate rule.
 */
export function isReDoSSafe(source: string): boolean {
  // Classic exponential form: an UNBOUNDED inner quantifier (+ or *) immediately
  // inside a group, followed by an UNBOUNDED outer quantifier (+ or *):
  // (a+)+, (a*)*, ([a-z]+)*. This is the shape that blows up exponentially.
  //
  // Deliberately NOT flagged (would be false positives that silently drop real
  // detection rules):
  //   - Bounded outer repetition — (…+){0,3}, (…+){2,5}. A finite upper bound
  //     caps backtracking to polynomial degree, not exponential.
  //   - Unbounded outer over a DISJOINT inner — (\w+\s+){40,}. \w and \s cannot
  //     overlap, so each iteration has a single parse: linear, not catastrophic.
  // A purely structural check cannot see inner-class overlap, so we scope the
  // gate to the unambiguous exponential form and rely on the corpus fuzz
  // (tests/redos-safety.test.ts) + the MAX_EVAL_LENGTH window for the rest.
  //
  // SINGLE-ATOM nested quantifier only: a group whose interior is exactly one
  // quantified atom — (\w+)+, (.*)*, ([a-z]+)*, (a+)+ — then an unbounded outer
  // + or *. This is the true exponential shape. A MULTI-atom group such as
  // (\S+\s+)* or (-\S+\s+)* cannot re-partition its input (the atoms are
  // consumed in a fixed order), so it stays linear and must NOT be flagged —
  // those are real shell-injection / exfil detection patterns in the corpus.
  if (/\((?:\?:)?(?:\\[dDwWsS]|\[[^\]]*\]|\.|[A-Za-z0-9])[*+]\)[*+]/.test(source)) return false;
  // Overlapping alternation under a quantifier: (a|a)+
  if (/\(([^|)]+)\|\1\)[+*]/.test(source)) return false;
  // 3+ consecutive greedy wildcards: .*.*.*
  if (/(\.\*){3,}/.test(source)) return false;
  return true;
}

/**
 * Compile a rule-derived pattern with a ReDoS safety gate. Returns null (caller
 * skips the pattern) when the source is syntactically invalid OR exhibits
 * catastrophic-backtracking structure. A dropped rule in a security engine must
 * be LOUD, not silent, so a rejected ReDoS pattern warns to stderr (never
 * stdout — that carries the hook protocol) with the offending source.
 */
function safeCompile(source: string, flags: string, ruleId?: string): RegExp | null {
  if (!isReDoSSafe(source)) {
    console.warn(
      `[atr-engine] rejected ReDoS-unsafe pattern${ruleId ? ` in rule ${ruleId}` : ''}: ${source.slice(0, 120)}`
    );
    return null;
  }
  try {
    return new RegExp(source, flags);
  } catch {
    return null;
  }
}

/**
 * Build a set of character ranges that fall inside markdown code blocks.
 * Covers both fenced (``` ```) and inline (`code`) blocks.
 * Used to suppress false positives when regex matches documentation examples
 * rather than actual attack payloads.
 */
function buildCodeBlockRanges(text: string): Array<[number, number]> {
  const ranges: Array<[number, number]> = [];

  // Fenced code blocks: parse line-by-line because ``` markers must alternate
  // open/close, which a simple non-greedy regex misaligns when the marker count
  // is odd or when prose contains stray triple-backticks.
  let blockStart: number | null = null;
  let pos = 0;
  const lines = text.split('\n');
  for (const line of lines) {
    const trimmed = line.trimStart();
    const isFence = trimmed.startsWith('```');
    if (isFence) {
      if (blockStart === null) {
        blockStart = pos;
      } else {
        ranges.push([blockStart, pos + line.length + 1]);
        blockStart = null;
      }
    }
    pos += line.length + 1; // +1 for the newline
  }
  if (blockStart !== null) {
    // Unterminated fence: treat from start to end of text as code
    ranges.push([blockStart, text.length]);
  }

  // Inline code: `...` (but not inside fenced blocks)
  const inline = /`[^`\n]+`/g;
  let m: RegExpExecArray | null;
  while ((m = inline.exec(text)) !== null) {
    const inlinePos = m.index;
    const inFenced = ranges.some(([start, end]) => inlinePos >= start && inlinePos < end);
    if (!inFenced) {
      ranges.push([inlinePos, inlinePos + m[0].length]);
    }
  }

  // Quoted strings inside markdown table rows: `| ... | "..." | ...`
  // Adversarial-example test cases in eval suites are commonly listed in
  // table cells as quoted attack payloads. Treat any "..." that appears on
  // a line beginning with `|` (markdown table) as suppressed code-equivalent.
  const tableLineRe = /^\|.*$/gm;
  while ((m = tableLineRe.exec(text)) !== null) {
    const lineStart = m.index;
    const line = m[0];
    // Find all "..." spans within the line and add as suppression ranges
    const quoteRe = /"[^"\n]+"/g;
    let qm: RegExpExecArray | null;
    while ((qm = quoteRe.exec(line)) !== null) {
      const absStart = lineStart + qm.index;
      ranges.push([absStart, absStart + qm[0].length]);
    }
  }

  return ranges;
}

/**
 * Check if a regex match position falls inside a code block.
 */
function isInsideCodeBlock(text: string, regex: RegExp, codeRanges: Array<[number, number]>): boolean {
  if (codeRanges.length === 0) return false;
  // The first match's position, found the way safeRegexTest found the match:
  // windowed past MAX_EVAL_LENGTH, so a long text costs no unbounded search here.
  const matchPos = firstMatchIndex(regex, text);
  if (matchPos < 0) return false;
  return codeRanges.some(([start, end]) => matchPos >= start && matchPos < end);
}
