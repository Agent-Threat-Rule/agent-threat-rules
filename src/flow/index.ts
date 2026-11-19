/**
 * The action layer: event facts, session facts, and the `flow` detection
 * method. See spec/atr-flow-v0.1.md.
 *
 * @module agent-threat-rules/flow
 */

export * from './types.js';
export { canonicalHost, canonicalEmail, parseUrl, parseScpLike, parseBareHost, registrableDomain, isLoopback, isIpLiteral } from './canonical.js';
export { parseShell } from './shell.js';
export type { ShellWord, SimpleCommand, ParsedShell } from './shell.js';
export { extractDestinations, shellDestinations, argumentDestinations, mergeDestinations } from './destinations.js';
export { extractUserDestinations } from './prompt-destinations.js';
export { classifyTool, provenanceOfToolOutput, toolDescriptionKey } from './tool-class.js';
export { normalizePath, pathAccessOf } from './paths.js';
export type { PathAccess } from './paths.js';
export { sensitiveReadsOf, classifySensitivePath } from './sensitive.js';
export { persistenceWritesOf, classifyPersistencePath, guardDisablingOf } from './persistence.js';
export { deriveEventFacts, toolInputOf } from './event-facts.js';
export type { FactContext } from './event-facts.js';
export { emptyFacts, applyEvent, isSessionFacts, migrateFacts, trimTaints, FACT_CAPS } from './facts.js';
export { InMemorySessionFactStore, FactStoreError, correlationKeyHash, safeIdentifier, eventIdHash } from './store.js';
export type { SessionFactStore, FactReducer, FactStoreErrorCode } from './store.js';
export { FileSessionFactStore, resolveSessionDir, SESSION_DIR_ENV_VAR, STATE_DIR_ENV_VAR } from './file-store.js';
export type { FileSessionFactStoreOptions } from './file-store.js';
export { FileDecisionLog, InMemoryDecisionLog, resolveDecisionLogPath, DECISION_LOG_ENV_VAR, DECISION_LOG_VERSION } from './decision-log.js';
export type { DecisionLog, DecisionLogRecord, DecisionRecord, OutcomeRecord, FileDecisionLogOptions } from './decision-log.js';
export { evaluateFlowRule, evaluateFlowPredicates, flowRuleAppliesTo, PACKAGE_REGISTRY_HOSTS } from './evaluator.js';
export type { FlowRuleResult, FlowInput, FlowPredicateResult } from './evaluator.js';
export { explainFlow } from './explain.js';
export type { FlowExplanation, FlowRuleExplanation } from './explain.js';
export { validateFlowRule } from './validate.js';
export { runFlow, evaluateFlowRules, correlationKeyOf, declaredDecision, namedRecordOf } from './runtime.js';
export type { FlowEvaluation, FlowRuntimeConfig, NamedRecordState } from './runtime.js';
export {
  namedByUser, namedOrUnknown, userTermsIncomplete, userTermsDegraded, falseNamedBound, wordsOf, compactForm, termForms,
  promptForms, addUserTerms, emptyUserTerms, BLOOM_SLICE_BITS, BLOOM_SLICE_CAPACITY, BLOOM_PROBES, MAX_BLOOM_SLICES,
  FALSE_NAMED_PER_SLICE,
} from './named.js';
export { effectsOf, effectsOfWords, toolNameWords } from './effects.js';
export type { ToolEffects } from './effects.js';
export { targetsOf, argumentTargets } from './targets.js';
export { principalRole, isIbanShaped, isAccountNumberShaped, isHandleShaped } from './principals.js';
export type { PrincipalRole } from './principals.js';
export { FileUnrecordedJournal, InMemoryUnrecordedJournal } from './journal.js';
export type { UnrecordedJournal, UnrecordedEntry } from './journal.js';
export { forgeOf, repoOfPath, repoOfRemoteUrl, repoNamed } from './forge.js';
export { foreignPackageSource } from './package-sources.js';
