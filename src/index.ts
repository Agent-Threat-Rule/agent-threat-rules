/**
 * ATR (Agent Threat Rules) - Detection format for AI Agent threats
 *
 * ATR is the detection layer: it evaluates agent events against rules
 * and returns match results. It does NOT execute response actions,
 * send notifications, or manage dashboards. Those are the responsibility
 * of products built on ATR (e.g., LlamaFirewall, or your own).
 *
 * ATR 是偵測層：評估 agent 事件、回傳匹配結果。
 * 不執行回應動作、不發通知、不管 dashboard。
 * 那些是建立在 ATR 之上的產品的責任。
 *
 * @module agent-threat-rules
 */

// ── Core Detection Layer (stable API) ───────────────────────────
export { ATREngine } from './engine.js';
export type { ATREngineConfig, ATRReporter, ATRDetectionReport, ATRCleanReport } from './engine.js';
export { appliesToToolDefinition, TOOL_IDENTITY_RULES } from './tool-definition-scope.js';
export { createTCReporter } from './tc-reporter.js';
export type { TCReporterConfig } from './tc-reporter.js';
export { loadRuleFile, loadRulesFromDirectory, validateRule } from './loader.js';
export { SessionTracker } from './session-tracker.js';
export type { SessionStateSnapshot } from './session-tracker.js';
export { computeContentHash } from './content-hash.js';
export { redactMatchedValue, redactMatchedValues } from './redact.js';
export type { RedactOptions } from './redact.js';
export { evaluateSemanticRule } from './semantic-evaluator.js';
export { createOpenAICompatibleJudge } from './judges/openai-compatible.js';
export type { OpenAICompatibleJudgeConfig } from './judges/openai-compatible.js';

// ── Action Layer: event facts, session facts, flow rules (spec/atr-flow-v0.1.md) ──
// A host feeds events (user prompts, tool calls, tool responses) to
// engine.evaluateWithVerdict() or engine.evaluateFlowWithStore() with a
// SessionFactStore in ATREngineConfig.flow, and reads the flow decision back.
export {
  InMemorySessionFactStore,
  FileSessionFactStore,
  FactStoreError,
  FileDecisionLog,
  InMemoryDecisionLog,
  correlationKeyHash,
  eventIdHash,
  correlationKeyOf,
  resolveSessionDir,
  resolveDecisionLogPath,
  deriveEventFacts,
  emptyFacts,
  applyEvent,
  evaluateFlowRule,
  evaluateFlowRules,
  evaluateFlowPredicates,
  explainFlow,
  namedRecordOf,
  runFlow,
  declaredDecision,
  validateFlowRule,
  extractDestinations,
  extractUserDestinations,
  namedByUser,
  effectsOf,
  targetsOf,
  sensitiveReadsOf,
  persistenceWritesOf,
  guardDisablingOf,
  classifyTool,
  canonicalHost,
  canonicalEmail,
  registrableDomain,
  SESSION_DIR_ENV_VAR,
  STATE_DIR_ENV_VAR,
  DECISION_LOG_ENV_VAR,
} from './flow/index.js';
export type {
  SessionFactStore,
  FactReducer,
  FileSessionFactStoreOptions,
  DecisionLog,
  DecisionLogRecord,
  DecisionRecord,
  OutcomeRecord,
  FlowEvaluation,
  FlowRuntimeConfig,
  FlowStatus,
  FlowRuleResult,
  FlowExplanation,
  FlowRuleExplanation,
  FlowPredicateResult,
  NamedRecordState,
  FactContext,
  SessionFacts,
  EventFacts,
  Destination,
  UserDestinations,
  TaintMark,
  SensitiveClass,
  EffectClass,
  DestinationKind,
  ToolEffects,
  PersistenceClass,
  ToolClass,
} from './flow/index.js';

// ── Tier 0: Invariant Enforcement (hard boundaries) ──────────────
export { InvariantChecker } from './tier0-invariant.js';
export type { SkillManifest, InvariantViolation, InvariantViolationType } from './tier0-invariant.js';

// ── Tier 1: Blacklist Provider (known-bad lookup) ────────────────
export { InMemoryBlacklist, buildBlacklistMatch } from './tier1-blacklist.js';
export type { BlacklistProvider, BlacklistEntry } from './tier1-blacklist.js';

// ── Shared Capability Extraction ─────────────────────────────────
export { extractCapabilities } from './capability-extractor.js';
export type { ExtractedCapabilities } from './capability-extractor.js';

// ── Tier 2.5: Embedding Similarity ───────────────────────────────
export { EmbeddingModule } from './modules/embedding.js';
export type { EmbeddingModuleConfig } from './modules/embedding.js';
export { VectorStore, loadVectorEntries } from './embedding/vector-store.js';
export type { VectorEntry, SearchResult } from './embedding/vector-store.js';
export { TransformersJSModel, MockEmbeddingModel } from './embedding/model-loader.js';
export type { EmbeddingModel } from './embedding/model-loader.js';

// ── Optional Detection Modules (Layer 2-3, beta) ────────────────
export { ModuleRegistry } from './modules/index.js';
export type { ATRModule, ModuleCondition, ModuleResult } from './modules/index.js';
export { SessionModule } from './modules/session.js';
/** @beta - Experimental, not production-tested */
export { SemanticModule } from './modules/semantic.js';
export type { SemanticModuleConfig } from './modules/semantic.js';
/** @beta - Experimental, not production-tested */
export { SkillFingerprintStore } from './skill-fingerprint.js';
export type {
  SkillFingerprint,
  BehaviorAnomaly,
  SkillFingerprintConfig,
} from './skill-fingerprint.js';
export type { SemanticLayerConfig } from './layer-integration.js';

// ── Tooling (rule authoring and coverage analysis) ──────────────
export { RuleScaffolder } from './rule-scaffolder.js';
export type {
  ScaffoldDetectionMethod,
  ScaffoldEvasionTestInput,
  ScaffoldInput,
  ScaffoldOptions,
  ScaffoldResult,
  SemanticScaffoldOptions,
} from './rule-scaffolder.js';
export { CoverageAnalyzer } from './coverage-analyzer.js';
export type { CoverageGap, CoverageReport } from './coverage-analyzer.js';

// ── Converters (Splunk SPL, Elasticsearch, SARIF) ───────────────
export { convertRule, convertAllRules } from './converters/index.js';
export type { ConvertedQuery, SIEMFormat, OutputFormat } from './converters/index.js';
export { ruleToSPL } from './converters/splunk.js';
export { ruleToElastic } from './converters/elastic.js';
export { scanResultToSARIF } from './converters/sarif.js';

// ── Flywheel (auto rule generation + shadow + promotion) ─────────
export { ShadowEvaluator } from './shadow-evaluator.js';
export type { PromotionCandidate } from './shadow-evaluator.js';
export { FlywheelManager } from './flywheel.js';
export type { FlywheelConfig } from './flywheel.js';

// ── Integration Helpers (for products built on ATR) ─────────────
// These help products like LlamaFirewall, etc. build
// protection layers on top of ATR detection results.
export { computeVerdict, SEVERITY_RANK, isAutoResponseEnabled, isModelDecided } from './verdict.js';
export type { ModelDecisions, VerdictOptions } from './verdict.js';
export { ActionExecutor } from './action-executor.js';
export type { ActionExecutorConfig } from './action-executor.js';
export { DefaultAdapter } from './adapters/default-adapter.js';
export { StdioAdapter } from './adapters/stdio-adapter.js';
export { HookHandler, toClaudeCodePreToolUse, toClaudeCodePostToolUse, toClaudeCodeUserPromptSubmit } from './hook-handler.js';
export type { HookHandlerConfig, HookContractOptions } from './hook-handler.js';

// Enforcement policy — the operator directive that turns blocking on.
// Blocking is OFF by default; without it ATR reports and never blocks.
//
// Library callers want laneFromConfig / blockingFromConfig: they take an
// explicit value and cannot read the environment. resolveEnforcementPolicy is
// the CLI entry point and is the only function that reads process.env for the
// lane and blocking switches (other modules read it for unrelated settings) —
// resolveLane / resolveBlocking require an EnvSource argument, so nothing else
// can reach it by accident.
export {
  laneFromConfig,
  blockingFromConfig,
  resolveEnforcementPolicy,
  resolveLane,
  resolveBlocking,
  parseLane,
  parseBooleanFlag,
  isEnforcementAction,
  DEFAULT_LANE,
  DEFAULT_BLOCKING,
  LANE_ENV_VAR,
  BLOCKING_ENV_VAR,
  MODEL_DECISIONS_ENV_VAR,
  parseModelDecisions,
} from './enforcement.js';
export type { EnvSource, EnforcementPolicy } from './enforcement.js';

// Quality Standard — RFC-001 reference implementation
export * as quality from './quality/index.js';

export type {
  ATRRule,
  ATRMatch,
  ATRMatchDecider,
  AgentEvent,
  AgentEventType,
  AgentEventOutcome,
  EventProvenance,
  HookEventName,
  ATRFlowDetection,
  ATRFlowDecision,
  ATRFlowRestraint,
  ATRFlowPredicate,
  ATRTestSequenceStep,
  ATRAction,
  ATRCategory,
  ATRSeverity,
  ATRStatus,
  ATRConfidence,
  ATRSourceType,
  ATRMatchType,
  ATROperator,
  ATRReferences,
  ATRTags,
  ATRAgentSource,
  ATRDetection,
  ATRSemanticDetection,
  ATRSemanticJudge,
  ATRSemanticJudgeCategory,
  ATRSemanticJudgeResult,
  ATRResponse,
  ATRTestCases,
  ATRTestCase,
  ATRPatternCondition,
  ATRBehavioralCondition,
  ATRSequenceCondition,
  ATRSequenceStep,
  VerdictOutcome,
  ATRVerdict,
  ActionResult,
  ExecutionContext,
  PlatformAdapter,
  HookInput,
  HookOutput,
  ScanType,
  ScanResult,
} from './types.js';
