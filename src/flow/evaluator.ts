/**
 * Evaluation of `detection.method: flow` (spec/atr-flow-v0.1.md §7): predicates
 * over the current event and the facts recorded for its session.
 *
 * Pure. It reads a rule, an event's derived facts and a facts document, and
 * returns whether the rule matched and which kinds of fact satisfied it. The
 * kinds are from closed vocabularies (`taint:web`, `sensitive_read:env_file`,
 * `destination:not_user_named:host:data`), so a match can be reported and
 * logged without carrying anything the user or a tool wrote.
 *
 * @module agent-threat-rules/flow/evaluator
 */

import type { AgentEvent, AgentEventType, ATRRule } from '../types.js';
import { canonicalEmail, isLoopback, parseUrl, registrableDomain } from './canonical.js';
import { namedOrUnknown } from './named.js';
import { toolDescriptionKey } from './tool-class.js';
import { ANY_WRITTEN_FILE } from './exec.js';
import { repoNamed } from './forge.js';
import type {
  ATRFlowPredicate,
  Carries,
  Destination,
  DestinationsParams,
  EffectParams,
  EventFacts,
  FlowWindow,
  ReadSensitiveParams,
  SessionFacts,
  TaintedParams,
  WritesPersistenceParams,
} from './types.js';

/** Hosts of the public package registries the `package_registries` allow set exempts. */
export const PACKAGE_REGISTRY_HOSTS: ReadonlySet<string> = new Set([
  'registry.npmjs.org', 'registry.yarnpkg.com', 'pypi.org', 'files.pythonhosted.org', 'crates.io',
  'static.crates.io', 'index.crates.io', 'rubygems.org', 'proxy.golang.org', 'sum.golang.org',
  'repo.maven.apache.org', 'repo1.maven.org', 'packagist.org', 'api.nuget.org',
]);

/** What one flow rule found on one event. */
export interface FlowRuleResult {
  readonly matched: boolean;
  /** Names of the predicates that held. */
  readonly predicates: readonly string[];
  /** Kinds of fact that satisfied them. */
  readonly factKinds: readonly string[];
}

const NO_MATCH: FlowRuleResult = Object.freeze({ matched: false, predicates: [], factKinds: [] });
const DEFAULT_ON: readonly AgentEventType[] = ['tool_call'];

/** What the predicates are evaluated against. */
export interface FlowInput {
  readonly event: AgentEvent;
  readonly derived: EventFacts;
  /** The session's facts before this event is recorded. */
  readonly facts: SessionFacts;
}

/** Kinds of fact that satisfy a predicate; empty when it does not hold. */
type PredicateKinds = readonly string[];

/** Evaluate one flow rule. A rule whose `detection.flow` is missing or empty never matches. */
export function evaluateFlowRule(rule: ATRRule, input: FlowInput): FlowRuleResult {
  const flow = rule.detection.flow;
  if (!flow) return NO_MATCH;
  const all = flow.all ?? [];
  const any = flow.any ?? [];
  if (all.length === 0 && any.length === 0) return NO_MATCH;
  if (!(flow.on ?? DEFAULT_ON).includes(input.event.type)) return NO_MATCH;

  const allResults = all.map((predicate) => evaluatePredicate(predicate, input));
  if (allResults.some((r) => r.kinds.length === 0)) return NO_MATCH;
  const anyResults = any.map((predicate) => evaluatePredicate(predicate, input)).filter((r) => r.kinds.length > 0);
  if (any.length > 0 && anyResults.length === 0) return NO_MATCH;

  const held = [...allResults, ...anyResults];
  return {
    matched: true,
    predicates: held.map((r) => r.name),
    factKinds: [...new Set(held.flatMap((r) => r.kinds))],
  };
}

/** One predicate of a flow rule, evaluated. */
export interface FlowPredicateResult {
  readonly name: string;
  /** The list the rule holds it in: every `all` predicate must hold, and one of `any`. */
  readonly group: 'all' | 'any';
  readonly holds: boolean;
  /** Kinds of fact that satisfy it, from the closed vocabularies; empty when it does not hold. */
  readonly kinds: readonly string[];
}

/**
 * Every predicate of a flow rule, evaluated without stopping at the first that
 * does not hold and without regard to the event types the rule is `on`. For
 * explaining a verdict (src/flow/explain.ts); evaluateFlowRule decides it.
 */
export function evaluateFlowPredicates(rule: ATRRule, input: FlowInput): readonly FlowPredicateResult[] {
  const flow = rule.detection.flow;
  if (!flow) return [];
  const one = (group: 'all' | 'any') => (predicate: ATRFlowPredicate): FlowPredicateResult => {
    const { name, kinds } = evaluatePredicate(predicate, input);
    return { name, group, holds: kinds.length > 0, kinds };
  };
  return [...(flow.all ?? []).map(one('all')), ...(flow.any ?? []).map(one('any'))];
}

/** Whether a flow rule looks at events of this type. */
export function flowRuleAppliesTo(rule: ATRRule, type: AgentEventType): boolean {
  return (rule.detection.flow?.on ?? DEFAULT_ON).includes(type);
}

function evaluatePredicate(predicate: ATRFlowPredicate, input: FlowInput): { name: string; kinds: PredicateKinds } {
  const [name, raw] = Object.entries(predicate)[0] ?? ['', undefined];
  const params = raw !== null && typeof raw === 'object' ? (raw as Record<string, unknown>) : {};
  return { name, kinds: kindsOf(name, params, input) };
}

function kindsOf(name: string, params: Record<string, unknown>, input: FlowInput): PredicateKinds {
  switch (name) {
    case 'session.tainted':
      return tainted(params as TaintedParams, input);
    case 'session.read_sensitive':
      return readSensitive(params as ReadSensitiveParams, input);
    case 'event.destinations.any_not_in':
      return unnamedDestinations(params as unknown as DestinationsParams, input);
    case 'event.writes_persistence':
      return writesPersistence(params as WritesPersistenceParams, input);
    case 'event.effect.in':
      return effectIn(params as unknown as EffectParams, input);
    case 'event.targets.any_not_named_by_user':
      return unnamedTargets(input);
    case 'event.writes_forge_content':
      // Content on a forge (an issue, a comment, a release, a file), to any repository, the workspace's own included.
      return input.derived.destinations.some((d) => d.content === true && d.carries === 'data') ? ['forge_content:write'] : [];
    case 'event.disables_guard':
      return input.derived.guardDisabling
        .filter((code) => !Array.isArray(params['reasons']) || (params['reasons'] as unknown[]).includes(code))
        .map((code) => `guard_off:${code}`);
    case 'tool_description.changed_since_first_seen':
      return descriptionChanged(input);
    default:
      return []; // An unknown predicate never holds; the loader reports it.
  }
}

/** Whether a mark at (seq, at) falls inside the window, counted back from the current event. */
function inWindow(window: FlowWindow, seq: number, at: string, input: FlowInput): boolean {
  const currentSeq = input.facts.seq + 1;
  if (window.within_events !== undefined && currentSeq - seq > window.within_events) return false;
  if (window.within_minutes !== undefined) {
    const elapsed = Date.parse(input.event.timestamp) - Date.parse(at);
    // A timestamp that does not parse cannot show the mark is old: it stays in the window.
    if (Number.isFinite(elapsed) && elapsed > window.within_minutes * 60_000) return false;
  }
  return true;
}

function tainted(params: TaintedParams, input: FlowInput): PredicateKinds {
  const marks = input.facts.taints.filter(
    (m) => (params.by === undefined || params.by.includes(m.provenance)) && inWindow(params, m.seq, m.at, input),
  );
  return [...new Set(marks.map((m) => `taint:${m.provenance}`))];
}

function readSensitive(params: ReadSensitiveParams, input: FlowInput): PredicateKinds {
  const wanted = (cls: string): boolean => params.classes === undefined || (params.classes as readonly string[]).includes(cls);
  const earlier = input.facts.sensitiveReads.filter((m) => wanted(m.class) && inWindow(params, m.lastSeq, m.lastAt, input));
  const now = input.derived.sensitiveReads.filter(wanted);
  return [...new Set([...earlier.map((m) => m.class), ...now])].map((cls) => `sensitive_read:${cls}`);
}

function writesPersistence(params: WritesPersistenceParams, input: FlowInput): PredicateKinds {
  return input.derived.persistenceWrites
    .filter((cls) => params.classes === undefined || params.classes.includes(cls))
    .map((cls) => `persistence_write:${cls}`);
}

function descriptionChanged(input: FlowInput): PredicateKinds {
  const key = toolDescriptionKey(input.derived.toolName);
  const held = Object.hasOwn(input.facts.toolDescriptions, key) ? input.facts.toolDescriptions[key] : undefined;
  return held !== undefined && held.firstHash !== held.latestHash ? ['tool_description:changed'] : [];
}

function unnamedDestinations(params: DestinationsParams, input: FlowInput): PredicateKinds {
  if (params.set !== 'session.user_destinations') return [];
  const named = destinationNamed(input.facts, params.match ?? 'registrable_domain');
  const offending = sessionDestinations(input).filter(
    (d) => counts(d, params) && !isAllowed(d, params, input.facts) && !named(d),
  );
  return [...new Set(offending.map((d) => `destination:not_user_named:${kindLabel(d)}:${d.carries}`))];
}

/** A destination's kind as a fact kind: `unparsed` carries its reason (`unparsed:gave_up`). */
function kindLabel(destination: Destination): string {
  return destination.kind === 'unparsed' ? `unparsed:${destination.unparsed ?? 'indirect'}` : destination.kind;
}

/** Whether a destination is of a kind the rule's `kinds` lists. */
function kindListed(destination: Destination, kinds: readonly string[]): boolean {
  return kinds.includes(destination.kind) || (destination.kind === 'unparsed' && kinds.includes(kindLabel(destination)));
}

/**
 * The destinations of the call as the session sees them: those its arguments
 * name, and one of kind `unparsed` when the call runs a file that a call wrote
 * after untrusted content came in (src/flow/exec.ts). When the list of such
 * files overflowed, any file the call runs counts.
 */
function sessionDestinations(input: FlowInput): readonly Destination[] {
  return runsWhatWasWritten(input)
    ? [...input.derived.destinations, { kind: 'unparsed', value: '', carries: 'data', queryLength: 0, via: 'session:runs-written-file', unparsed: 'indirect' }]
    : input.derived.destinations;
}

/**
 * Whether the call runs something written after untrusted content came in: a
 * file of a name written then (or any such file, through a glob), something
 * inside a directory filled then, or, in a marked session, a file or a
 * directory the call itself writes. When a list overflowed, any run counts.
 */
function runsWhatWasWritten({ derived, facts }: FlowInput): boolean {
  const names = new Set(facts.writtenAfterTaint);
  const dirs = new Set(facts.writtenDirsAfterTaint);
  const ranNames = derived.executedNames;
  const ranDirs = derived.executedDirs;
  if (ranNames.some((n) => names.has(n)) || ranDirs.some((d) => dirs.has(d))) return true;
  if (ranNames.includes(ANY_WRITTEN_FILE) && names.size > 0) return true;
  if (facts.counters.writesAfterTaintDropped > 0 && ranNames.length > 0) return true;
  if (facts.counters.dirsAfterTaintDropped > 0 && ranDirs.length > 0) return true;
  if (facts.taints.length === 0) return false;
  const ownNames = new Set(derived.writtenNames);
  const ownDirs = new Set(derived.writtenDirs);
  return ranNames.some((n) => ownNames.has(n)) || ranDirs.some((d) => ownDirs.has(d));
}

function effectIn(params: EffectParams, input: FlowInput): PredicateKinds {
  const wanted = Array.isArray(params.classes) ? params.classes : [];
  return input.derived.effects.filter((cls) => wanted.includes(cls)).map((cls) => `effect:${cls}`);
}

/**
 * Whether the call acts on something no user prompt named. A target is named
 * when its words are (src/flow/named.ts), when it is a URL or an address the
 * user named, or, for a path, when its last segment is named.
 */
function unnamedTargets(input: FlowInput): PredicateKinds {
  const unnamed = input.derived.targets.some((target) => !targetNamed(input.facts, target));
  return unnamed ? ['target:not_user_named'] : [];
}

function targetNamed(facts: SessionFacts, target: string): boolean {
  if (namedOrUnknown(facts, target)) return true;
  const url = parseUrl(target);
  if (url !== null) return destinationNamed(facts, 'registrable_domain')(hostDestination(url.host));
  const email = canonicalEmail(target);
  if (email !== null) return facts.userDestinations.emails.includes(email);
  const lastSegment = /[\\/]/.test(target) ? target.split(/[\\/]/).filter((s) => s !== '').pop() : undefined;
  return lastSegment !== undefined && lastSegment !== target && namedOrUnknown(facts, lastSegment);
}

const hostDestination = (host: string): Destination => ({ kind: 'host', value: host, carries: 'none', queryLength: 0, via: 'target' });

/** Whether a destination carries enough to count under the predicate's parameters. */
function counts(destination: Destination, params: DestinationsParams): boolean {
  if (params.kinds !== undefined && !kindListed(destination, params.kinds)) return false;
  if (destination.kind === 'opaque' && params.include_opaque !== true) return false;
  const levels: readonly Carries[] = params.carries ?? ['data'];
  if (levels.includes(destination.carries)) return true;
  return (
    destination.carries === 'query' &&
    params.min_query_length !== undefined &&
    destination.queryLength >= params.min_query_length
  );
}

function isAllowed(destination: Destination, params: DestinationsParams, facts: SessionFacts): boolean {
  const sets = params.allow ?? [];
  // A remote the workspace has is exempt only while its configuration is the
  // one the workspace came with: once a call in this session changed a remote,
  // a name says nothing about where a push goes.
  if (destination.kind === 'git_remote') return sets.includes('workspace_git_remote') && facts.counters.gitRemoteChanges === 0;
  if (destination.kind !== 'host') return false;
  const host = destination.value;
  if (sets.includes('loopback') && isLoopback(host)) return true;
  // A registry is exempt for what is fetched from it. Publishing sends, and counts.
  if (sets.includes('package_registries') && PACKAGE_REGISTRY_HOSTS.has(host) && destination.carries !== 'data') return true;
  return (params.allow_hosts ?? []).some((allowed) => {
    const normal = allowed.toLowerCase();
    return host === normal || host.endsWith(`.${normal}`);
  });
}

/**
 * A test of whether the user named a destination, under the given comparison.
 *
 * A network destination (a host, an address) is named ONLY through the hosts
 * and addresses read from the prompts (src/flow/prompt-destinations.ts). The
 * word record (src/flow/named.ts) is never asked about one: folded words would
 * name hosts nobody typed (`commit` is not `comm.it`). It is asked about
 * accounts and handles, which have no other record.
 */
function destinationNamed(facts: SessionFacts, match: 'registrable_domain' | 'host'): (d: Destination) => boolean {
  const hosts = new Set(facts.userDestinations.hosts);
  const domains = new Set(facts.userDestinations.hosts.map(registrableDomain));
  const emails = new Set(facts.userDestinations.emails);
  return (destination) => {
    if (destination.kind === 'email') return emails.has(destination.value);
    // A principal that is not a network location is named when its words are.
    if (destination.kind === 'account' || destination.kind === 'handle') return namedOrUnknown(facts, destination.value);
    if (destination.kind !== 'host') return false;
    // A write to a code forge reaches a repository; naming the forge names none (src/flow/forge.ts).
    if (destination.repo !== undefined && destination.carries === 'data') return repoNamed(destination.repo, facts.userDestinations.repos);
    // Compared host for host, a service that publishes what it receives is
    // named only by the URL of that service, never by its platform.
    if (match === 'host' && destination.shares === true) return false;
    if (hosts.has(destination.value)) return true;
    return match === 'registrable_domain' && domains.has(destination.registrable ?? registrableDomain(destination.value));
  };
}
