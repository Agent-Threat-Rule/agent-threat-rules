/**
 * Running flow rules on an event: derive the event's facts, evaluate the rules
 * against the session's facts, record the event, and log what was decided.
 *
 * Two entry points:
 *
 *   evaluateFlowRules()  pure and synchronous. The caller supplies the facts.
 *   runFlow()            reads and updates a SessionFactStore, and appends to a
 *                        DecisionLog when one is given.
 *
 * runFlow never throws. A store that cannot be read yields `store_error` with a
 * reason and no match; a decision log that cannot be written is reported in
 * `logError` and does not change the evaluation.
 *
 * @module agent-threat-rules/flow/runtime
 */

import { ruleConfidence } from '../rule-confidence.js';
import type { AgentEvent, ATRMatch, ATRRule } from '../types.js';
import type { DecisionLog, DecisionLogRecord } from './decision-log.js';
import { deriveEventFacts, type FactContext } from './event-facts.js';
import { evaluateFlowRule } from './evaluator.js';
import { addPendingDecisions, applyEvent, countFlowEvaluation, emptyFacts, foldUnrecorded, takePendingDecisions } from './facts.js';
import type { UnrecordedEntry, UnrecordedJournal } from './journal.js';
import { falseNamedBound, prepareTerms, promptForms, userTermsDegraded, type PreparedTerms } from './named.js';
import { randomBytes } from 'node:crypto';
import { FactStoreError, correlationKeyHash, eventIdHash, safeIdentifier, type SessionFactStore } from './store.js';
import type { ATRFlowDecision, ATRFlowRestraint, EventFacts, FlowStatus, PendingDecision, SessionFacts } from './types.js';

/** What flow evaluation found on one event. */
export interface FlowEvaluation {
  readonly status: FlowStatus;
  /** Why flow rules were not evaluated, when they were not. */
  readonly reason?: string;
  readonly matches: readonly ATRMatch[];
  /** Flow rules evaluated on the event. */
  readonly rulesEvaluated: number;
  /**
   * The strongest `ask` or `deny` a matched rule declares. Null when there is
   * nothing for the host to do: no rule matched, or those that did declare
   * `log` or no decision. `matches` holds them all the same.
   */
  readonly decision: ATRFlowRestraint | null;
  /**
   * The state of the session's record of what the user named, after this
   * event. Present when the store was read. A measurement should split on
   * `state`: in a degraded session the account, handle and target checks do
   * not fire.
   */
  readonly namedRecord?: NamedRecordState;
  /** Set when the decision log could not be written. */
  readonly logError?: string;
  /**
   * When the store could not be used: the kinds of fact this event carried
   * that were therefore not recorded (`taint:web`, `sensitive_read:env_file`,
   * `user_prompt`, ...). Empty when the event carried none.
   */
  readonly unrecorded?: readonly string[];
}

export interface NamedRecordState {
  /** `degraded`: the record is known to be incomplete or not to be believed; values it cannot find are treated as not named. */
  readonly state: 'complete' | 'degraded';
  /**
   * `saturated`: forms the user typed were not recorded (a prompt past the read
   * limit, or the filter full). `migrated`: facts written by an older version.
   * `over_bound`: the filter's error toward "named" is over 1% per lookup.
   * In each case values not found are treated as not named, and the account,
   * handle and target checks ask.
   */
  readonly reason?: 'saturated' | 'migrated' | 'over_bound';
  /** Upper bound of the probability that a form the user never wrote is reported as named. */
  readonly falseNamedBound: number;
  /** Slices of the filter in use. */
  readonly slices: number;
}

export interface FlowRuntimeConfig {
  readonly store?: SessionFactStore;
  readonly decisionLog?: DecisionLog;
  /** Name of the agent host, written to the decision log. Default `unknown`. */
  readonly hostName?: string;
  /** Whether the host acts on decisions (blocking on). Written to the decision log. */
  readonly enforcing?: boolean;
  readonly context?: FactContext;
  /**
   * Record an event's facts when the engine holds no flow rule to read them.
   * Default true, so the facts are there when a rule is added. `atr guard` sets
   * it false: with no flow rule loaded it writes nothing to disk.
   */
  readonly recordWithoutRules?: boolean;
  /** Where facts a blocked store could not take are kept until it can (src/flow/journal.ts). */
  readonly journal?: UnrecordedJournal;
}

/** The key an event's facts are kept under: its correlation key, else its session id. */
export function correlationKeyOf(event: AgentEvent): string | undefined {
  const key = event.correlationKey ?? event.sessionId;
  return typeof key === 'string' && key !== '' ? key : undefined;
}

/** The decision a flow rule declares, or null. */
export function declaredDecision(rule: ATRRule): ATRFlowDecision | null {
  const decision = rule.response?.decision;
  return rule.detection?.method === 'flow' && (decision === 'ask' || decision === 'deny' || decision === 'log') ? decision : null;
}

function strongest(matches: readonly ATRMatch[]): ATRFlowRestraint | null {
  const decisions = matches.map((m) => declaredDecision(m.rule));
  return decisions.includes('deny') ? 'deny' : decisions.includes('ask') ? 'ask' : null;
}

/** Evaluate flow rules against facts the caller holds. Pure. */
export function evaluateFlowRules(
  rules: readonly ATRRule[],
  event: AgentEvent,
  facts: SessionFacts,
  derived: EventFacts = deriveEventFacts(event),
): readonly ATRMatch[] {
  return rules.flatMap((rule) => {
    const result = evaluateFlowRule(rule, { event, derived, facts });
    if (!result.matched) return [];
    const match: ATRMatch = {
      rule,
      matchedConditions: [...result.predicates],
      matchedPatterns: [...result.factKinds],
      confidence: ruleConfidence(rule.tags?.confidence, 1),
      timestamp: event.timestamp,
      scan_context: 'native',
      decidedBy: 'flow',
    };
    return [match];
  });
}

interface Step {
  readonly matches: readonly ATRMatch[];
  readonly ran: readonly PendingDecision[];
}

/** One atomic step on the facts: evaluate against them, then record the event. */
function step(
  rules: readonly ATRRule[],
  event: AgentEvent,
  derived: EventFacts,
  current: SessionFacts | null,
  prepared?: PreparedTerms,
  lost: readonly UnrecordedEntry[] = [],
): { readonly next: SessionFacts; readonly result: Step } {
  const before = foldUnrecorded(current ?? emptyFacts(event.timestamp, prepared?.key), lost);
  const matches = rules.length > 0 ? evaluateFlowRules(rules, event, before, derived) : [];
  const recorded = applyEvent(before, event, derived, prepared);
  const counted = rules.length > 0 ? countFlowEvaluation(recorded, matches.length) : recorded;
  const answered = event.type === 'tool_response' ? takePendingDecisions(counted, idOf(event.parentEventId)) : { facts: counted, taken: [] };
  const eventId = idOf(event.eventId);
  const pending =
    event.type === 'tool_call' && eventId !== undefined
      ? matches.flatMap((m) => {
          const decision = declaredDecision(m.rule);
          return decision === null ? [] : [{ eventId, ruleId: m.rule.id, ruleVersion: m.rule.rule_version ?? 1, decision, at: event.timestamp }];
        })
      : [];
  return { next: addPendingDecisions(answered.facts, pending), result: { matches, ran: answered.taken } };
}

const idOf = (id: string | undefined): string | undefined => (id === undefined || id === '' ? undefined : eventIdHash(id));

function logRecords(event: AgentEvent, key: string, result: Step, config: FlowRuntimeConfig): readonly DecisionLogRecord[] {
  const base = { v: 1 as const, ts: event.timestamp, key_hash: correlationKeyHash(key), host: safeIdentifier(config.hostName ?? 'unknown') };
  const decisions = result.matches.flatMap((m): DecisionLogRecord[] => {
    const decision = declaredDecision(m.rule);
    if (decision === null) return [];
    return [{
      ...base,
      type: 'decision',
      event_id_hash: idOf(event.eventId) ?? 'none',
      rule_id: m.rule.id,
      rule_version: m.rule.rule_version ?? 1,
      decision,
      fact_kinds: m.matchedPatterns,
      // A `log` match holds nothing back, so a call that then runs is not one a person approved.
      enforcing: config.enforcing === true && decision !== 'log',
    }];
  });
  const outcomes = result.ran.map((p): DecisionLogRecord => ({
    ...base,
    type: 'outcome',
    event_id_hash: p.eventId,
    rule_id: p.ruleId,
    rule_version: p.ruleVersion,
    decision: p.decision,
    observed: 'tool_ran',
  }));
  return [...decisions, ...outcomes];
}

const notEvaluated = (status: FlowStatus, reason: string): FlowEvaluation => ({
  status, reason, matches: [], rulesEvaluated: 0, decision: null,
});

/**
 * Evaluate flow rules on an event against the store's facts, record the event,
 * and log decisions. The event is recorded even when `rules` is empty (unless
 * `recordWithoutRules` is false), so the facts are there when a rule is added.
 */
export async function runFlow(rules: readonly ATRRule[], event: AgentEvent, config: FlowRuntimeConfig): Promise<FlowEvaluation> {
  if (!config.store) {
    return rules.length === 0
      ? notEvaluated('no_flow_rules', 'no flow rule is loaded in this lane')
      : notEvaluated('no_store', 'no session fact store is configured');
  }
  if (rules.length === 0 && config.recordWithoutRules === false) {
    return notEvaluated('no_flow_rules', 'no flow rule is loaded in this lane');
  }
  const key = correlationKeyOf(event);
  if (key === undefined) return notEvaluated('no_correlation_key', 'the event carries no correlation key or session id');

  let result: Step | undefined;
  let after: SessionFacts;
  const derived = deriveEventFacts(event, config.context);
  const prepared = await preparePrompt(event, key, config.store);
  let drained: readonly UnrecordedEntry[] = [];
  try {
    after = await config.store.update(key, (current) => {
      drained = journalOf(config)?.drain(key) ?? [];
      const stepped = step(rules, event, derived, current, prepared, drained);
      result = stepped.result;
      return stepped.next;
    });
  } catch (error) {
    const code = error instanceof FactStoreError ? error.code : 'unexpected';
    const status: FlowStatus = code === 'blocked' ? 'store_blocked' : 'store_error';
    // Entries taken from the journal for an update that then failed go back.
    for (const entry of drained) journalOf(config)?.append(key, entry);
    return unrecordedEvaluation(event, key, derived, status, `${code}: ${error instanceof Error ? error.message : String(error)}`, config);
  }
  const done = result ?? { matches: [], ran: [] };
  const logError = await writeLog(config.decisionLog, logRecords(event, key, done, config));
  return {
    status: rules.length === 0 ? 'no_flow_rules' : 'evaluated',
    matches: done.matches,
    rulesEvaluated: rules.length,
    decision: strongest(done.matches),
    namedRecord: namedRecordOf(after),
    ...(logError ? { logError } : {}),
  };
}

/**
 * For a user prompt: its forms, hashed under the session's key, before the
 * store's lock is taken. A long prompt costs seconds to hash, and other hook
 * processes of the session wait on the lock meanwhile. Read without the lock:
 * if the key turns out to differ (a new session raced this one), the reducer
 * hashes again under the lock.
 */
async function preparePrompt(event: AgentEvent, key: string, store: SessionFactStore): Promise<PreparedTerms | undefined> {
  if (event.type !== 'llm_input' || event.provenance !== 'user') return undefined;
  let held: SessionFacts | null;
  try {
    held = await store.load(key);
  } catch {
    return undefined; // the update reports the store's failure
  }
  const termKey = held?.userTerms.key ?? randomBytes(16).toString('hex');
  return prepareTerms(termKey, promptForms(event.content), held?.userTerms);
}

/** The journal of the configuration, else the store's own. */
const journalOf = (config: FlowRuntimeConfig): UnrecordedJournal | undefined => config.journal ?? config.store?.journal;

/** The kinds of fact an event carries that a store would have recorded. */
export function recordableKinds(event: AgentEvent, derived: EventFacts): readonly string[] {
  return [
    ...(event.provenance === 'user' && event.type === 'llm_input' ? ['user_prompt'] : []),
    ...(derived.taint ? [`taint:${derived.taint.provenance}`] : []),
    ...(event.type === 'tool_response' ? derived.sensitiveReads.map((cls) => `sensitive_read:${cls}`) : []),
    ...(event.type === 'tool_call' && derived.writtenNames.length > 0 ? ['file_written'] : []),
    ...(event.type === 'tool_call' && derived.persistenceWrites.includes('git_remote_config') ? ['git_remote_change'] : []),
    ...(derived.toolDescription ? ['tool_description'] : []),
  ];
}

/**
 * The evaluation of an event the store could not take: no rule evaluated, and
 * what was lost written to the decision log, so that it is counted somewhere
 * the store's failure does not reach (when the log lives elsewhere, or the
 * failure is the lock and not the directory).
 */
async function unrecordedEvaluation(
  event: AgentEvent,
  key: string,
  derived: EventFacts,
  status: FlowStatus,
  reason: string,
  config: FlowRuntimeConfig,
): Promise<FlowEvaluation> {
  const lost = recordableKinds(event, derived);
  const journal = journalOf(config);
  const kept = lost.length === 0 || journal === undefined || journal.append(key, { at: event.timestamp, kinds: lost });
  const unrecorded = kept ? lost : [...lost, 'journal_failed'];
  const record: DecisionLogRecord = {
    v: 1, type: 'unrecorded', ts: event.timestamp, event_id_hash: idOf(event.eventId) ?? 'none',
    key_hash: correlationKeyHash(key), fact_kinds: unrecorded, status, host: safeIdentifier(config.hostName ?? 'unknown'),
  };
  const logError = unrecorded.length > 0 ? await writeLog(config.decisionLog, [record]) : undefined;
  return { ...notEvaluated(status, reason), unrecorded, ...(logError ? { logError } : {}) };
}

/** The state of a session's record of what the user named, for a flow evaluation. */
export function namedRecordOf(facts: SessionFacts): NamedRecordState {
  const degraded = userTermsDegraded(facts);
  return {
    state: degraded === null ? 'complete' : 'degraded',
    ...(degraded === null ? {} : { reason: degraded }),
    falseNamedBound: falseNamedBound(facts),
    slices: facts.userTerms.slices.length,
  };
}

async function writeLog(log: DecisionLog | undefined, records: readonly DecisionLogRecord[]): Promise<string | undefined> {
  if (!log || records.length === 0) return undefined;
  try {
    await log.append(records);
    return undefined;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}
