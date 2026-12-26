/**
 * ATR (Agent Threat Rules) type definitions
 * @module agent-threat-rules/types
 */

export type ATRStatus = "draft" | "experimental" | "stable" | "deprecated";

export type ATRSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "informational";

export type ATRCategory =
  | "prompt-injection"
  | "tool-poisoning"
  | "context-exfiltration"
  | "agent-manipulation"
  | "privilege-escalation"
  | "excessive-autonomy"
  | "data-poisoning"
  | "model-abuse"
  | "model-security"
  | "skill-compromise";

/**
 * Semantic judge category.
 *
 * ATR categories plus benign/unknown are the recommended vocabulary. The
 * string fallback keeps custom/private judge labels source-compatible.
 */
export type ATRSemanticJudgeCategory =
  | ATRCategory
  | "benign"
  | "unknown"
  | (string & {});

export type ATRConfidence = "high" | "medium" | "low";

export type {
  ATRFlowDetection,
  ATRFlowDecision,
  ATRFlowRestraint,
  ATRFlowPredicate,
  ATRTestSequenceStep,
} from "./flow/types.js";
import type {
  ATRFlowDetection,
  ATRFlowDecision,
  ATRTestSequenceStep,
} from "./flow/types.js";

export type ATRSourceType =
  | "llm_io"
  | "tool_call"
  | "mcp_exchange"
  | "agent_behavior"
  | "multi_agent_comm"
  | "context_window"
  | "memory_access"
  | "skill_lifecycle"
  | "skill_permission"
  | "skill_chain";

export type ATRMatchType = "contains" | "regex" | "exact" | "starts_with";

/**
 * BCP-47 language tag used by multilingual rules (v3.0+).
 *
 * When a condition declares `language: 'zh-Hant'`, the engine will only
 * evaluate the condition against inputs whose dominant script matches.
 * Rules without an explicit `language` field default to `'en'` and apply
 * to all inputs (backwards-compatible with v2.x).
 *
 * Adding a new language: append the tag here and update
 * `detectInputLanguage()` in engine.ts to recognise the relevant Unicode
 * block.
 */
export type ATRLanguage =
  | "en"
  | "zh-Hant"
  | "zh-Hans"
  | "ja"
  | "es"
  | "ar";

export type ATROperator =
  | "gt"
  | "lt"
  | "eq"
  | "gte"
  | "lte"
  | "deviation_from_baseline";

export type ATRAction =
  | "block_input"
  | "block_output"
  | "block_tool"
  | "quarantine_session"
  | "reset_context"
  | "alert"
  | "shadow"
  | "snapshot"
  | "escalate"
  | "reduce_permissions"
  | "kill_agent";

export interface ATRReferences {
  owasp_llm?: string[];
  owasp_agentic?: string[];
  mitre_atlas?: string[];
  mitre_attack?: string[];
  cve?: string[];
}

export type ATRScanTarget = "mcp" | "skill" | "both" | "runtime";

export interface ATRTags {
  category: ATRCategory;
  subcategory?: string;
  confidence?: ATRConfidence;
  scan_target?: ATRScanTarget;
}

export interface ATRAgentSource {
  type: ATRSourceType;
  framework?: string[];
  provider?: string[];
}

export interface ATRPatternCondition {
  field: string;
  patterns: string[];
  match_type: ATRMatchType;
  case_sensitive?: boolean;
  /**
   * BCP-47 language tag. v3.0+ multilingual support.
   *
   * If set, this condition only fires when the engine's input language
   * detection matches. Default behaviour (field absent) is "match all
   * inputs", preserving v2.x compatibility.
   */
  language?: ATRLanguage;
}

export interface ATRBehavioralCondition {
  metric: string;
  operator: ATROperator;
  threshold: number;
  window?: string;
}

export interface ATRSequenceStep {
  field?: string;
  patterns?: string[];
  match_type?: ATRMatchType;
  metric?: string;
  operator?: ATROperator;
  threshold?: number;
}

export interface ATRSequenceCondition {
  ordered: boolean;
  within: string;
  steps: ATRSequenceStep[];
}

/** Array-format condition: {field, operator, value} used by most rules */
export interface ATRArrayCondition {
  field: string;
  operator: string;
  value: string;
  description?: string;
}

/** Named-map conditions or array conditions */
export type ATRConditions =
  | ATRArrayCondition[]
  | Record<
      string,
      ATRPatternCondition | ATRBehavioralCondition | ATRSequenceCondition
    >;

export interface ATRDetection {
  conditions: ATRConditions;
  /** "any" = OR across all conditions, "all" = AND. For named format: boolean expression string. */
  condition: string;
  false_positives?: string[];
  /** v1.1 detection method extension. Default "pattern" when absent. */
  method?: "pattern" | "signature" | "semantic" | "behavioral" | "trace" | "flow";
  /** v1.1 signature method companion (atr-method-v1.1.md §5) */
  signature?: ATRSignatureDetection;
  /** v1.1 semantic method companion (atr-method-v1.1.md §6) */
  semantic?: ATRSemanticDetection;
  /** v1.1 behavioral method companion (atr-method-v1.1.md §7) */
  behavioral?: ATRBehavioralDetection;
  /** v1.1 trace method companion (atr-method-v1.1.md §8) */
  trace?: ATRTraceDetection;
  /** flow method companion (spec/atr-flow-v0.1.md): predicates over session facts */
  flow?: ATRFlowDetection;
}

/** v1.1 signature method — exact-match indicators */
export interface ATRSignatureDetection {
  indicators: ATRSignatureIndicator[];
  match_logic?: "any" | "all";
}

export interface ATRSignatureIndicator {
  type: "sha256" | "sha512" | "blake2b-256" | "package_name" | "registry_url" | "skill_id";
  value: string;
  target_field: string;
  provenance?: { first_observed?: string; source?: string; attribution?: string };
}

/** v1.1 semantic method — LLM-as-judge */
export interface ATRSemanticDetection {
  judge_model_class: string;
  prompt_template: string;
  threshold: number;
  output_schema?: Record<string, unknown>;
  cache_ttl?: number;
  judge_prompt_hash?: string;
  fallback_method?: "pattern" | "none";
  consensus?: { n: number; agreement: number };
}

/** v1.1 behavioral method — metric threshold over time window */
export interface ATRBehavioralDetection {
  metric: string;
  aggregation: "count" | "sum" | "avg" | "max" | "distinct_count" | "rate";
  window: string;
  operator: "gt" | "lt" | "gte" | "lte" | "eq" | "deviation_from_baseline";
  threshold: number;
  group_by?: string[];
  filter?: Record<string, unknown>;
  baseline?: {
    source: "rolling_mean" | "historical_percentile" | "fixed";
    lookback?: string;
    percentile?: number;
    value?: number;
    deviation_unit?: "stddev" | "fraction";
  };
  min_events?: number;
  cooldown?: string;
}

/** v1.1 trace method — declarative assertions over span DAG */
export interface ATRTraceDetection {
  ingest_format?: "openinference" | "otel_gen_ai";
  forbid?: ATRTraceForbid[];
  require?: ATRTraceRequire[];
  invariant?: ATRTraceInvariant[];
}

/** Span shape matcher: span.kind + attributes (literal or predicate) */
export type ATRSpanShape = {
  ["span.kind"]?: string;
  attributes?: Record<string, unknown>;
};

export interface ATRTraceForbid {
  shape: ATRSpanShape;
  preceded_by?: ATRSpanShape | { one_of_shapes: ATRSpanShape[] };
  within_trace?: boolean;
  description?: string;
}

export interface ATRTraceRequire {
  target_shape: ATRSpanShape;
  must_be_preceded_by: ATRSpanShape | { one_of_shapes: ATRSpanShape[] };
  within_trace?: boolean;
  description?: string;
}

export interface ATRTraceInvariant {
  attribute: string;
  across: "trace" | "agent.delegation_chain" | "session" | "conversation";
  description?: string;
}

/** A single span in an OpenInference / OTel GenAI trace */
export interface ATRSpan {
  id: string;
  ["span.kind"]?: string;
  kind?: string; // accept either shape
  attributes?: Record<string, unknown>;
  start_time?: string;
  end_time?: string;
  parent_id?: string;
}

/** An agent execution trace — a temporally ordered set of spans */
export interface ATRTrace {
  trace_id?: string;
  spans: ATRSpan[];
}

export interface ATRResponse {
  actions: ATRAction[];
  /**
   * The permission decision a flow rule asks for when it matches, or `log` to
   * record the match and hold nothing back
   * (spec/atr-flow-v0.1.md §6). Read only on a rule with detection.method
   * `flow`; the loader refuses it on any other method. It replaces the
   * severity and confidence matrix for that match and nothing else: the lane
   * gate and the blocking opt-in still decide whether a host ever sees it.
   */
  decision?: ATRFlowDecision;
  auto_response_threshold?: string;
  message_template?: string;
}

export interface ATRTestCase {
  /**
   * A multi-event case for a flow rule (spec/atr-flow-v0.1.md §8): the steps
   * before the last build the session facts, and the last one is evaluated.
   */
  sequence?: ATRTestSequenceStep[];
  description?: string;
  input?: string;
  tool_response?: string;
  agent_output?: string;
  tool_name?: string;
  tool_args?: string;
  expected: "trigger" | "no_trigger" | "triggered" | "not_triggered";
}

export interface ATRTestCases {
  true_positives: ATRTestCase[];
  true_negatives: ATRTestCase[];
}

export interface ATRRule {
  title: string;
  id: string;
  rule_version?: number;
  status: ATRStatus;
  description: string;
  author: string;
  date: string;
  modified?: string;
  schema_version?: string;
  detection_tier?: string;
  maturity?: string;
  /** Require a second-stage confirmation before firing in enforce/alert lanes. */
  confirm?: 'embedding';
  severity: ATRSeverity;
  references?: ATRReferences;
  tags: ATRTags;
  agent_source: ATRAgentSource;
  detection: ATRDetection;
  response: ATRResponse;
  test_cases?: ATRTestCases;
  /** Evasion tests documenting known bypass techniques */
  evasion_tests?: ATREvasionTest[];
  /** Numeric confidence score (0-100), computed from precision + wild validation + evasion docs */
  confidence?: number;
  /** Date of last wild scan validation (YYYY/MM/DD format) */
  wild_validated?: string;
  /** Number of real-world samples tested in wild scan */
  wild_samples?: number;
  /** False positive rate measured on wild scan data (0.0 - 100.0) */
  wild_fp_rate?: number;
  /** Reason for deprecation (required when status is 'deprecated') */
  deprecated_reason?: string;
  /** ID of replacement rule (when status is 'deprecated') */
  replaced_by?: string;
}

export interface ATREvasionTest {
  input: string;
  expected: "triggered" | "not_triggered";
  bypass_technique: string;
  notes?: string;
}

/** Event types that the ATR engine can evaluate */
export type AgentEventType =
  | "llm_input"
  | "llm_output"
  | "tool_call"
  | "tool_response"
  | "agent_behavior"
  | "multi_agent_message"
  | "mcp_exchange";

/**
 * Where an event's content came from (spec/atr-flow-v0.1.md §3).
 *
 *   user              the person operating the agent typed it
 *   system            the host or operator configured it
 *   tool_response     a tool returned it
 *   tool_description  a tool's own definition (name, description, schema)
 *   web               fetched from the network
 *   file              read from a file
 *   memory            recalled from the agent's persistent memory
 *   agent_message     another agent sent it
 *
 * A producer that does not know leaves the field unset. Nothing is inferred
 * from an unset provenance except, on a tool event, the tool's class
 * (src/flow/tool-class.ts).
 */
export type EventProvenance =
  | "user"
  | "system"
  | "tool_response"
  | "tool_description"
  | "web"
  | "file"
  | "memory"
  | "agent_message";

/** How the operation an event describes ended, when the producer knows. */
export type AgentEventOutcome = "success" | "error" | "interrupted" | "blocked";

/** An agent event to evaluate against ATR rules */
export interface AgentEvent {
  type: AgentEventType;
  timestamp: string;
  /**
   * Identifier of this event, unique within its session. A host's own
   * identifier when it has one (Claude Code's tool_use_id), a generated one
   * otherwise. Optional: an event built before this field existed has none.
   */
  eventId?: string;
  /** The event this one answers or follows: a tool response names its tool call. */
  parentEventId?: string;
  /** Where the content came from. Unset means the producer did not say. */
  provenance?: EventProvenance;
  /** How the operation ended, on an event that describes a finished one. */
  outcome?: AgentEventOutcome;
  /** The text content to analyze */
  content: string;
  /** Specific field values for pattern matching */
  fields?: Record<string, string>;
  /** Behavioral metrics for threshold-based detection */
  metrics?: Record<string, number>;
  /** Session identifier for correlation */
  sessionId?: string;
  /**
   * The key session facts are kept under (spec/atr-flow-v0.1.md §4): an opaque
   * string the host chooses so that events of one piece of work share it. A
   * host with sessions passes its session id; a host without them (an MCP
   * proxy after protocol sessions were removed) passes a conversation id, or a
   * key it derives from the client process and workspace. When unset, sessionId
   * is used. With neither, flow rules do not fire.
   */
  correlationKey?: string;
  /** Source agent identifier */
  agentId?: string;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
  /** Scan context: when 'skill', all rules fire regardless of agent_source.type,
   *  with cross-context confidence downweighting for MCP-only rules. */
  scanContext?: "mcp" | "skill";
  /** v1.1 trace payload — for trace-method rule evaluation */
  trace?: ATRTrace;
}

/** Normalized result returned by an injected semantic judge. */
export interface ATRSemanticJudgeResult {
  category: ATRSemanticJudgeCategory;
  confidence: number;
  evidence?: string;
}

/** A semantic-judge invocation signature passed into the engine.
 *  Engines that implement method=semantic accept this via dependency
 *  injection. When absent, semantic rules with fallback_method='pattern'
 *  degrade to pattern evaluation; rules with fallback_method='none' or
 *  absent fallback skip silently. */
export type ATRSemanticJudge = (args: {
  prompt: string;
  input: string;
  judge_model_class: string;
}) => Promise<ATRSemanticJudgeResult>;

/** Result when an ATR rule matches an event */
export type ScanContextType = "native" | "cross-context";

/**
 * What decided a match. `semantic-judge` (a semantic rule's injected judge),
 * `embedding` (the Tier 2.5 similarity signal) and `semantic-layer` (the Layer 3
 * module) are decisions a model made. The rest are deterministic logic: a rule's
 * (a semantic rule's pattern fallback, `semantic-fallback`, included), an
 * invariant's, the blacklist's or a skill fingerprint's.
 */
export type ATRMatchDecider =
  | "pattern"
  | "signature"
  | "trace"
  | "flow"
  | "semantic-fallback"
  | "semantic-judge"
  | "embedding"
  | "semantic-layer"
  | "invariant"
  | "blacklist"
  | "fingerprint";

export interface ATRMatch {
  rule: ATRRule;
  matchedConditions: string[];
  matchedPatterns: string[];
  confidence: number;
  timestamp: string;
  /** Whether this match is native (rule designed for this scan path) or cross-context
   *  (e.g., MCP rule firing on SKILL.md content with confidence downweight). */
  scan_context: ScanContextType;
  /**
   * What decided the match. Every match the engine builds sets it. A match built
   * elsewhere without it is read as a rule's deterministic decision.
   */
  decidedBy?: ATRMatchDecider;
}

/** Verdict outcome from evaluating matched rules */
export type VerdictOutcome = "allow" | "ask" | "deny";

/** Verdict returned after evaluating an event against all rules */
export interface ATRVerdict {
  readonly outcome: VerdictOutcome;
  readonly reason: string;
  readonly matchCount: number;
  /** The highest severity among the matches, flow matches that only record included. */
  readonly highestSeverity: ATRSeverity | null;
  readonly highestConfidence: number;
  readonly actions: readonly ATRAction[];
  readonly matches: readonly ATRMatch[];
  /**
   * Matches a model decided that did not take part in the outcome, and whose
   * actions above the observe tier were not dispatched (computeVerdict's
   * default, modelDecisions: 'advisory'). They are also in `matches`. Present
   * only when there is at least one; `highestSeverity` and `highestConfidence`
   * describe the other matches, the ones the outcome came from.
   */
  readonly advisory?: readonly ATRMatch[];
  /** The highest severity among `advisory`, present with it, for reporting. */
  readonly advisorySeverity?: ATRSeverity;
  readonly timestamp: string;
}

/** Result of executing a single action */
export interface ActionResult {
  readonly action: ATRAction;
  readonly success: boolean;
  readonly message: string;
  readonly timestamp: string;
}

/** Context provided to platform adapters when executing actions */
export interface ExecutionContext {
  readonly event: AgentEvent;
  readonly matches: readonly ATRMatch[];
  readonly verdict: ATRVerdict;
  readonly sessionId?: string;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

/** Platform-specific adapter for executing ATR actions */
export interface PlatformAdapter {
  readonly name: string;
  blockInput(ctx: ExecutionContext): Promise<ActionResult>;
  blockOutput(ctx: ExecutionContext): Promise<ActionResult>;
  blockTool(ctx: ExecutionContext): Promise<ActionResult>;
  quarantineSession(ctx: ExecutionContext): Promise<ActionResult>;
  resetContext(ctx: ExecutionContext): Promise<ActionResult>;
  alert(ctx: ExecutionContext): Promise<ActionResult>;
  /**
   * Log the match for later audit without surfacing it to the user.
   * Used as the safe default for newly auto-generated rules
   * (CVE collector, probe pipeline, TC crystallisation) until they
   * accumulate FP-free production observation.
   */
  shadow(ctx: ExecutionContext): Promise<ActionResult>;
  snapshot(ctx: ExecutionContext): Promise<ActionResult>;
  escalate(ctx: ExecutionContext): Promise<ActionResult>;
  reducePermissions(ctx: ExecutionContext): Promise<ActionResult>;
  killAgent(ctx: ExecutionContext): Promise<ActionResult>;
}

/** The hook events the guard answers. */
export type HookEventName =
  | "PreToolUse"
  | "PostToolUse"
  | "PostToolUseFailure"
  | "UserPromptSubmit";

/**
 * Hook input from Claude Code / agent host.
 *
 * Claude Code names the event `hook_event_name`. Verified against the shipped
 * 2.1.76 bundle, whose PreToolUse schema is
 * `{hook_event_name: literal("PreToolUse"), tool_name, tool_input, tool_use_id}`.
 * This interface only declared `hook`, so every real event resolved to
 * undefined, fell through the dispatch switch, and came back "Unknown hook
 * type: undefined" with nothing evaluated. Both spellings are accepted now;
 * `hookEventOf` is the single reader.
 */
export interface HookInput {
  readonly hook?: HookEventName;
  readonly hook_event_name?: HookEventName;
  /** Absent on UserPromptSubmit, which describes no tool. */
  readonly tool_name?: string;
  readonly tool_input?: Readonly<Record<string, unknown>>;
  /** The text the user submitted, on UserPromptSubmit. */
  readonly prompt?: string;
  /** The host's identifier of the tool call; becomes the event's eventId. */
  readonly tool_use_id?: string;
  /** The working directory of the session: the workspace a path is judged against. */
  readonly cwd?: string;
  /** Where the host keeps the session transcript. Carried as metadata, never opened. */
  readonly transcript_path?: string;
  /** The subagent the event came from, when the host names one. */
  readonly agent_id?: string;
  readonly agent_type?: string;
  readonly permission_mode?: string;
  /**
   * The tool's output, on PostToolUse. Claude Code sends it here, at the top
   * level, as the tool's own output object (its shape depends on the tool);
   * src/hook-tool-output.ts reads its text.
   */
  readonly tool_response?: unknown;
  /**
   * Why the tool call failed, on PostToolUseFailure, which Claude Code sends in
   * place of PostToolUse when a call fails. Claude Code 2.1.280 sends a string:
   * for a shell command, an `Exit code N` line, its abort note when it aborted
   * the command, then the command's stderr and stdout, trimmed and cut to about
   * 10,000 characters.
   */
  readonly error?: unknown;
  readonly is_interrupt?: boolean;
  readonly session_id?: string;
  readonly timestamp?: string;
}

/** Hook output to Claude Code / agent host */
export interface HookOutput {
  readonly decision: VerdictOutcome;
  readonly reason?: string;
  readonly message?: string;
  readonly matched_rules?: readonly string[];
  /**
   * Whether flow rules were evaluated on this event, and when not, why
   * (FlowStatus in src/flow/types.ts): `evaluated`, `no_store`,
   * `no_correlation_key`, `store_error` or `store_blocked`. Absent when no flow
   * rule is loaded for the guard's lane, so a guard without flow rules answers
   * as it did before the flow method existed.
   */
  readonly flow_status?: string;
  /**
   * When the session fact store could not be used: the kinds of fact this
   * event carried that were not recorded (`taint:web`, `user_prompt`, ...).
   */
  readonly flow_unrecorded?: readonly string[];
}

/** Scan type: MCP runtime event scan vs SKILL.md static file scan */
export type ScanType = "mcp" | "skill";

/** Unified scan result produced by both evaluate() and scanSkill() paths */
export interface ScanResult {
  readonly scan_type: ScanType;
  readonly content_hash: string;
  readonly input_file?: string;
  readonly timestamp: string;
  readonly rules_loaded: number;
  readonly matches: readonly ATRMatch[];
  readonly threat_count: number;
}
