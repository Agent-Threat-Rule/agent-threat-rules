/**
 * Why flow rules did or did not match an event: a read-only account for
 * evaluation and debugging.
 *
 * explainFlow() takes what evaluateFlowRules() takes, an event and the facts
 * of its session, and returns for each flow rule the truth of each of its
 * predicates and the kinds of fact behind it. It reads no store, records
 * nothing, appends to no decision log and does not change the facts it is
 * given. The verdict it reports (`matched`) is evaluateFlowRule's own.
 *
 * The explanation is made of rule ids, predicate names and kinds from the
 * closed vocabularies (`taint:web`, `destination:not_user_named:host:data`),
 * so it can be stored next to a measurement. `derived` is the exception: it
 * holds the event's destinations and targets as values, for a person looking
 * at one event, and belongs in no log.
 *
 * @module agent-threat-rules/flow/explain
 */

import type { AgentEvent, ATRRule } from '../types.js';
import { deriveEventFacts, type FactContext } from './event-facts.js';
import { evaluateFlowPredicates, evaluateFlowRule, flowRuleAppliesTo, type FlowPredicateResult } from './evaluator.js';
import { declaredDecision, namedRecordOf, type NamedRecordState } from './runtime.js';
import type { ATRFlowDecision, EventFacts, SessionFacts } from './types.js';

/** One flow rule on one event. */
export interface FlowRuleExplanation {
  readonly ruleId: string;
  readonly ruleVersion: number;
  /** The decision the rule declares, whether or not it matched. */
  readonly decision: ATRFlowDecision | null;
  /** Whether the rule looks at events of this type (`detection.flow.on`). */
  readonly applies: boolean;
  /** The rule's verdict on the event, as evaluateFlowRule gives it. */
  readonly matched: boolean;
  /** Every predicate of the rule, evaluated whether or not the rule applies or matched. */
  readonly predicates: readonly FlowPredicateResult[];
}

/** Every flow rule on one event, against one session's facts. */
export interface FlowExplanation {
  readonly eventType: AgentEvent['type'];
  readonly rules: readonly FlowRuleExplanation[];
  /** The state of the record of what the user named: in a degraded record, values it lacks count as named. */
  readonly namedRecord: NamedRecordState;
  /** The facts derived from the event. Holds values; see the module note. */
  readonly derived: EventFacts;
}

/**
 * Explain what the flow rules among `rules` find on `event`, given the facts
 * of its session before the event. Pure: nothing is written anywhere.
 */
export function explainFlow(
  rules: readonly ATRRule[],
  event: AgentEvent,
  facts: SessionFacts,
  context?: FactContext,
): FlowExplanation {
  const derived = deriveEventFacts(event, context);
  const input = { event, derived, facts };
  return {
    eventType: event.type,
    rules: rules
      .filter((rule) => rule.detection?.method === 'flow')
      .map((rule) => ({
        ruleId: rule.id,
        ruleVersion: rule.rule_version ?? 1,
        decision: declaredDecision(rule),
        applies: flowRuleAppliesTo(rule, event.type),
        matched: evaluateFlowRule(rule, input).matched,
        predicates: evaluateFlowPredicates(rule, input),
      })),
    namedRecord: namedRecordOf(facts),
    derived,
  };
}
