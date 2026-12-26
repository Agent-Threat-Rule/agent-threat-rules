/**
 * Verdict computation from ATR rule matches.
 *
 * Pure functions that determine the outcome (allow/ask/deny)
 * based on severity, confidence, and auto-response thresholds.
 *
 * @module agent-threat-rules/verdict
 */

import type {
  ATRFlowDecision,
  ATRMatch,
  ATRMatchDecider,
  ATRSeverity,
  ATRAction,
  ATRVerdict,
  VerdictOutcome,
} from './types.js';
import { ACTION_TIERS, TIERED_ACTIONS, actionTier } from './quality/action-eligibility.js';

/**
 * Deciders that are a rule's own deterministic logic. Every other decider is a
 * model: a semantic rule's judge (`semantic-judge`), the Tier 2.5 embedding
 * signal (`embedding`), the Layer 3 semantic module (`semantic-layer`), and any
 * value this list does not know. No evidence a response tier is earned from
 * measures a model's decisions (the benign-corpus evidence runs the synchronous
 * engine, where a semantic rule is its pattern fallback), so by default they are
 * reported and not enforced.
 */
const DETERMINISTIC_DECIDERS: ReadonlySet<string> = new Set<ATRMatchDecider>([
  'pattern',
  'signature',
  'trace',
  'flow',
  'semantic-fallback',
  'invariant',
  'blacklist',
  'fingerprint',
]);

/**
 * Whether a model, not a rule's deterministic logic, decided this match. A match
 * without a decider (built outside the engine, as every match was before
 * decidedBy existed) is read as deterministic; an unknown decider as a model.
 */
export function isModelDecided(match: Pick<ATRMatch, 'decidedBy'>): boolean {
  return match.decidedBy !== undefined && !DETERMINISTIC_DECIDERS.has(match.decidedBy);
}

/**
 * What a model-decided match may do.
 *   'advisory' (default): it is reported and its observe-tier actions run, but
 *     it takes no part in the outcome and its actions above observe are not
 *     dispatched.
 *   'enforce': it counts like any other match. Its false-positive rate has not
 *     been measured; choose this only if you accept that.
 */
export type ModelDecisions = 'advisory' | 'enforce';

export interface VerdictOptions {
  readonly modelDecisions?: ModelDecisions;
}

/** Read a modelDecisions setting, refusing anything but the two values. */
export function modelDecisionsFromConfig(value: unknown): ModelDecisions {
  if (value === undefined) return 'advisory';
  if (value === 'advisory' || value === 'enforce') return value;
  throw new TypeError(
    `modelDecisions must be 'advisory' or 'enforce', not ${JSON.stringify(value)}`,
  );
}

/** Severity rank from most severe (0) to least severe (4) */
export const SEVERITY_RANK: Readonly<Record<ATRSeverity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

/**
 * Minimum confidence at which a high-severity match denies; below it, asks.
 *
 * Compared as given. A confidence the engine derives from a rule's
 * `tags.confidence` label reaches this threshold only from a `high` label:
 * `src/rule-confidence.ts` caps every lower label one basis point under it.
 */
export const HIGH_SEVERITY_DENY_CONFIDENCE = 0.8;

/**
 * Minimum confidence at which a medium-severity match asks; below it, allows.
 * A `low` label reaches it exactly (0.6) when every condition matched.
 */
export const MEDIUM_SEVERITY_ASK_CONFIDENCE = 0.6;

/**
 * Check whether auto-response is enabled for a matched rule.
 * The auto_response_threshold field on ATRResponse indicates the
 * minimum confidence level at which the action should be taken
 * automatically (without human approval).
 */
export function isAutoResponseEnabled(
  match: ATRMatch
): boolean {
  const threshold = match.rule.response.auto_response_threshold;
  if (!threshold) return false;

  const thresholdMap: Record<string, number> = {
    high: 0.9,
    medium: 0.7,
    low: 0.5,
  };

  const requiredConfidence = thresholdMap[threshold];
  if (requiredConfidence === undefined) return false;

  return match.confidence >= requiredConfidence;
}

/**
 * Determine the verdict outcome based on severity and confidence.
 *
 * Decision matrix:
 *   - critical severity           -> deny
 *   - high severity, conf >= 0.8  -> deny
 *   - high severity, conf < 0.8   -> ask
 *   - medium severity, conf >= 0.6 -> ask
 *   - everything else             -> allow
 */
function determineOutcome(
  severity: ATRSeverity,
  confidence: number
): VerdictOutcome {
  if (severity === 'critical') {
    return 'deny';
  }
  if (severity === 'high') {
    return confidence >= HIGH_SEVERITY_DENY_CONFIDENCE ? 'deny' : 'ask';
  }
  if (severity === 'medium' && confidence >= MEDIUM_SEVERITY_ASK_CONFIDENCE) {
    return 'ask';
  }
  return 'allow';
}

/**
 * Collect unique actions from all matched rules, preserving order
 * of first appearance.
 */
function collectUniqueActions(
  matches: readonly ATRMatch[]
): readonly ATRAction[] {
  const seen = new Set<ATRAction>();
  const actions: ATRAction[] = [];

  for (const match of matches) {
    for (const action of match.rule.response.actions) {
      if (!seen.has(action)) {
        seen.add(action);
        actions.push(action);
      }
    }
  }

  return Object.freeze(actions);
}

/**
 * The observe-tier actions of matches whose other actions are not dispatched.
 * Only actions the tier ladder names: actionTier() reads an unknown name as
 * observe, and a name it does not know is not one this policy can vouch for.
 */
export function observeActions(matches: readonly ATRMatch[]): readonly ATRAction[] {
  return collectUniqueActions(matches).filter(
    (a) => TIERED_ACTIONS.includes(a) && actionTier(a) === ACTION_TIERS.OBSERVE,
  );
}

/** Severity first, then confidence: the order computeVerdict reads matches in. */
function bySeverityThenConfidence(a: ATRMatch, b: ATRMatch): number {
  const bySeverity = (SEVERITY_RANK[a.rule.severity] ?? 4) - (SEVERITY_RANK[b.rule.severity] ?? 4);
  return bySeverity !== 0 ? bySeverity : b.confidence - a.confidence;
}

const RESTRAINT: Readonly<Record<VerdictOutcome, number>> = { allow: 0, ask: 1, deny: 2 };

/** The decision a flow rule declares for its match; undefined for any other match. */
function declaredBy(match: ATRMatch): ATRFlowDecision | undefined {
  return match.decidedBy === 'flow' ? match.rule.response?.decision : undefined;
}

/**
 * The outcome one match asks for. A flow rule that declares `response.decision`
 * gets exactly that (spec/atr-flow-v0.1.md §6), and `log` restrains nothing;
 * every other match goes through the severity and confidence matrix, as before.
 */
function outcomeOf(match: ATRMatch): VerdictOutcome {
  const declared = declaredBy(match);
  if (declared === 'ask' || declared === 'deny') return declared;
  if (declared === 'log') return 'allow';
  return determineOutcome(match.rule.severity, match.confidence);
}

/**
 * The match the outcome comes from, among matches sorted by severity then
 * confidence: the first that asks for the most restraining outcome. Without a
 * declared decision the matrix is monotone in that order, so this is the first
 * match, as it always was.
 */
function decidingMatch(sorted: readonly ATRMatch[]): { match: ATRMatch | undefined; outcome: VerdictOutcome } {
  let best: { match: ATRMatch | undefined; outcome: VerdictOutcome } = { match: sorted[0], outcome: 'allow' };
  sorted.forEach((match, i) => {
    const outcome = outcomeOf(match);
    if (i === 0 || RESTRAINT[outcome] > RESTRAINT[best.outcome]) best = { match, outcome };
  });
  return best;
}

/**
 * Build a human-readable reason string from the highest severity match.
 */
function buildReason(
  highestMatch: ATRMatch | undefined,
  outcome: VerdictOutcome,
  matchCount: number
): string {
  if (!highestMatch) {
    return 'No rules matched.';
  }

  const { rule, confidence } = highestMatch;
  const pct = Math.round(confidence * 100);

  return (
    `${outcome.toUpperCase()}: ${rule.title} ` +
    `[${rule.severity}/${pct}% confidence] ` +
    `(${matchCount} rule${matchCount === 1 ? '' : 's'} matched)`
  );
}

/**
 * Compute a verdict from an array of ATR matches.
 *
 * A match a model decided (isModelDecided) is reported but, unless
 * options.modelDecisions is 'enforce', takes no part in the outcome, and of its
 * actions only the observe tier is dispatched: no benign-corpus measurement
 * stands behind a model's decision. A flow match that declares `log` likewise
 * dispatches only its observe-tier actions. Every other match counts as before.
 *
 * This is a pure function -- no side effects, no mutation.
 * Returns a frozen ATRVerdict object.
 */
export function computeVerdict(
  matches: readonly ATRMatch[],
  options: VerdictOptions = {},
): ATRVerdict {
  const modelDecisions = modelDecisionsFromConfig(options.modelDecisions);

  if (matches.length === 0) {
    return Object.freeze({
      outcome: 'allow' as const,
      reason: 'No rules matched.',
      matchCount: 0,
      highestSeverity: null,
      highestConfidence: 0,
      actions: Object.freeze([]),
      matches: Object.freeze([]),
      timestamp: new Date().toISOString(),
    });
  }

  // Sorted here rather than trusted: not every caller sorts (the engine appends
  // the embedding match last, and scanSkill appends decoded-payload matches).
  // The sort is stable, so an already sorted list keeps its order.
  const sorted = [...matches].sort(bySeverityThenConfidence);
  const advisory = modelDecisions === 'advisory' ? sorted.filter(isModelDecided) : [];
  const enforcing = advisory.length === 0 ? sorted : sorted.filter((m) => !isModelDecided(m));

  // The reason names the match the outcome came from; highestSeverity and
  // highestConfidence stay those of the first match, as before.
  const highestMatch = enforcing[0];
  const { match: deciding, outcome } = decidingMatch(enforcing);
  const actions = Object.freeze([
    ...new Set([
      ...collectUniqueActions(enforcing.filter((m) => declaredBy(m) !== 'log')),
      ...observeActions(enforcing.filter((m) => declaredBy(m) === 'log')),
      ...observeActions(advisory),
    ]),
  ]);
  const topAdvisory = advisory[0];
  const reason = highestMatch
    ? buildReason(deciding ?? highestMatch, outcome, matches.length) + advisoryNote(advisory.length)
    : `ALLOW: ${topAdvisory!.rule.title} [${topAdvisory!.rule.severity}/` +
      `${Math.round(topAdvisory!.confidence * 100)}% confidence, decided by ` +
      `${topAdvisory!.decidedBy}]: ${advisory.length} model-decided ` +
      `match${advisory.length === 1 ? '' : 'es'} reported, not enforced (modelDecisions: advisory).`;

  return Object.freeze({
    outcome,
    reason,
    matchCount: matches.length,
    highestSeverity: highestMatch?.rule.severity ?? null,
    highestConfidence: highestMatch?.confidence ?? 0,
    actions,
    matches: Object.freeze(sorted),
    // Present only when something was held back, so a verdict without a model
    // decision has exactly the fields it always had.
    ...(topAdvisory
      ? { advisory: Object.freeze(advisory), advisorySeverity: topAdvisory.rule.severity }
      : {}),
    timestamp: new Date().toISOString(),
  });
}

function advisoryNote(count: number): string {
  return count === 0 ? '' : `; ${count} model-decided match${count === 1 ? '' : 'es'} reported, not enforced`;
}
