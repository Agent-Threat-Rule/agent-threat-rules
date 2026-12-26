/**
 * Structural validation of a flow rule: `detection.flow` and
 * `response.decision`. One definition for the loader, `atr validate`, the
 * repository's rule validator and the engine, which evaluates no flow rule this
 * refuses.
 *
 * @module agent-threat-rules/flow/validate
 */

import {
  CARRIES,
  DESTINATION_ALLOW_SETS,
  DESTINATION_KIND_FILTERS,
  GUARD_OFF_REASONS,
  EFFECT_CLASSES,
  FLOW_PREDICATE_NAMES,
  PERSISTENCE_CLASSES,
  SENSITIVE_CLASSES,
} from './types.js';

const EVENT_TYPES = ['llm_input', 'llm_output', 'tool_call', 'tool_response', 'agent_behavior', 'multi_agent_message', 'mcp_exchange'];
const PROVENANCES = ['user', 'system', 'tool_response', 'tool_description', 'web', 'file', 'memory', 'agent_message'];
const DECISIONS = ['ask', 'deny', 'log'];

type Params = Record<string, unknown>;
const isRecord = (v: unknown): v is Params => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Parameter checks per predicate. Each returns the problems it finds. */
const PARAMETER_CHECKS: Readonly<Record<string, (p: Params) => string[]>> = {
  'session.tainted': (p) => [...known(p, ['by', 'within_events', 'within_minutes']), ...subset(p, 'by', PROVENANCES), ...windows(p)],
  'session.read_sensitive': (p) => [
    ...known(p, ['classes', 'within_events', 'within_minutes']),
    ...subset(p, 'classes', SENSITIVE_CLASSES),
    ...windows(p),
  ],
  'event.destinations.any_not_in': (p) => [
    ...known(p, ['set', 'allow', 'allow_hosts', 'match', 'carries', 'min_query_length', 'include_opaque', 'kinds']),
    ...subset(p, 'kinds', DESTINATION_KIND_FILTERS),
    ...(p['set'] === 'session.user_destinations' ? [] : ['set must be session.user_destinations']),
    ...subset(p, 'allow', DESTINATION_ALLOW_SETS),
    ...subset(p, 'carries', CARRIES),
    ...(p['allow_hosts'] === undefined || isStrings(p['allow_hosts']) ? [] : ['allow_hosts must be a list of strings']),
    ...(p['match'] === undefined || p['match'] === 'host' || p['match'] === 'registrable_domain' ? [] : ['match must be host or registrable_domain']),
    ...positive(p, 'min_query_length'),
    ...(p['include_opaque'] === undefined || typeof p['include_opaque'] === 'boolean' ? [] : ['include_opaque must be a boolean']),
  ],
  'event.writes_persistence': (p) => [...known(p, ['classes']), ...subset(p, 'classes', PERSISTENCE_CLASSES)],
  'event.effect.in': (p) => [
    ...known(p, ['classes']),
    ...(p['classes'] === undefined ? ['classes is required'] : subset(p, 'classes', EFFECT_CLASSES)),
  ],
  'event.targets.any_not_named_by_user': (p) => known(p, []),
  'event.writes_forge_content': (p) => known(p, []),
  'event.disables_guard': (p) => [...known(p, ['reasons']), ...subset(p, 'reasons', GUARD_OFF_REASONS)],
  'tool_description.changed_since_first_seen': (p) => known(p, []),
};

const isStrings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

function known(params: Params, allowed: readonly string[]): string[] {
  return Object.keys(params).filter((k) => !allowed.includes(k)).map((k) => `unknown parameter "${k}"`);
}

function subset(params: Params, key: string, vocabulary: readonly string[]): string[] {
  const value = params[key];
  if (value === undefined) return [];
  if (!isStrings(value) || value.length === 0) return [`${key} must be a non-empty list`];
  return value.filter((v) => !vocabulary.includes(v)).map((v) => `${key}: unknown value "${v}" (allowed: ${vocabulary.join(', ')})`);
}

function positive(params: Params, key: string): string[] {
  const value = params[key];
  return value === undefined || (typeof value === 'number' && Number.isFinite(value) && value > 0)
    ? []
    : [`${key} must be a positive number`];
}

function windows(params: Params): string[] {
  return [...positive(params, 'within_events'), ...positive(params, 'within_minutes')];
}

function predicateErrors(predicate: unknown, where: string): string[] {
  if (!isRecord(predicate) || Object.keys(predicate).length !== 1) {
    return [`${where} must be a map with exactly one predicate name`];
  }
  const [name, raw] = Object.entries(predicate)[0] as [string, unknown];
  if (!(FLOW_PREDICATE_NAMES as readonly string[]).includes(name)) {
    return [`${where}: unknown predicate "${name}" (allowed: ${FLOW_PREDICATE_NAMES.join(', ')})`];
  }
  if (raw !== true && !isRecord(raw)) return [`${where}: ${name} takes a map of parameters, or true for none`];
  const check = PARAMETER_CHECKS[name] as (p: Params) => string[];
  return check(isRecord(raw) ? raw : {}).map((problem) => `${where}: ${name}: ${problem}`);
}

function listErrors(flow: Params, key: 'all' | 'any'): string[] {
  const list = flow[key];
  if (list === undefined) return [];
  if (!Array.isArray(list)) return [`detection.flow.${key} must be a list of predicates`];
  return list.flatMap((predicate, i) => predicateErrors(predicate, `detection.flow.${key}[${i}]`));
}

/**
 * Problems with a rule's flow fields; empty when there are none. A rule of
 * another method is checked only for a `response.decision` it may not carry.
 */
export function validateFlowRule(rule: unknown): string[] {
  if (!isRecord(rule)) return [];
  const detection = isRecord(rule['detection']) ? rule['detection'] : {};
  const response = isRecord(rule['response']) ? rule['response'] : {};
  const isFlow = detection['method'] === 'flow';
  const decision = response['decision'];
  const errors: string[] = [];

  if (decision !== undefined && !isFlow) errors.push('response.decision is read only on a rule with detection.method: flow');
  if (decision !== undefined && !DECISIONS.includes(String(decision))) {
    errors.push(`invalid response.decision "${String(decision)}" (allowed: ${DECISIONS.join(', ')})`);
  }
  if (!isFlow) return errors;

  const flow = detection['flow'];
  if (!isRecord(flow)) return [...errors, 'Missing detection.flow (required for method=flow)'];
  errors.push(...known(flow, ['on', 'all', 'any']).map((e) => `detection.flow: ${e}`));
  errors.push(...subset(flow, 'on', EVENT_TYPES).map((e) => `detection.flow.${e}`));
  errors.push(...listErrors(flow, 'all'), ...listErrors(flow, 'any'));
  const count = (Array.isArray(flow['all']) ? flow['all'].length : 0) + (Array.isArray(flow['any']) ? flow['any'].length : 0);
  if (count === 0) errors.push('detection.flow needs at least one predicate under all or any');
  return errors;
}
