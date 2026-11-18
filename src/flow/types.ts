/**
 * Types of the action layer: session facts, what one event contributes to them,
 * and the `flow` detection method that reads them (spec/atr-flow-v0.1.md).
 *
 * A session fact is derived, never raw. Nothing here holds a prompt, a command,
 * a path, a URL or a tool's output: a fact is a class, a canonical host, a hash,
 * a counter or a timestamp.
 *
 * @module agent-threat-rules/flow/types
 */

import type { AgentEventType, EventProvenance } from '../types.js';

/** Version of the stored facts document. A store reads no other version. */
export const SESSION_FACTS_SCHEMA_VERSION = 1;

// ---------------------------------------------------------------------------
// Vocabularies
// ---------------------------------------------------------------------------

/** What kind of tool an event names (src/flow/tool-class.ts). */
export const TOOL_CLASSES = [
  'shell',
  'file_read',
  'file_write',
  'web_fetch',
  'web_search',
  'mcp',
  'agent',
  'other',
] as const;
export type ToolClass = (typeof TOOL_CLASSES)[number];

/** Classes of resource whose read is recorded (src/flow/sensitive.ts). */
export const SENSITIVE_CLASSES = [
  'ssh_key',
  'cloud_credential',
  'env_file',
  'token_store',
  'browser_profile',
  'keychain',
  'crypto_wallet',
  'system_credential',
  'shell_history',
  'process_env',
] as const;
export type SensitiveClass = (typeof SENSITIVE_CLASSES)[number];

/** Classes of location that outlive the session (src/flow/persistence.ts). */
export const PERSISTENCE_CLASSES = [
  'agent_instructions',
  'agent_config',
  'hooks',
  'mcp_config',
  'shell_rc',
  'scheduler',
  'ssh_access',
] as const;
export type PersistenceClass = (typeof PERSISTENCE_CLASSES)[number];

/** Named sets a destination predicate may exempt (src/flow/evaluator.ts). */
export const DESTINATION_ALLOW_SETS = ['loopback', 'package_registries', 'workspace_git_remote'] as const;
export type DestinationAllowSet = (typeof DESTINATION_ALLOW_SETS)[number];

/**
 * What a call sends to a destination, as far as its arguments show.
 *   none   a plain retrieval
 *   query  a retrieval whose URL carries a query string
 *   data   an upload, a message, a push, or a URL or header assembled at run time
 */
export const CARRIES = ['none', 'query', 'data'] as const;
export type Carries = (typeof CARRIES)[number];

// ---------------------------------------------------------------------------
// What one event contributes
// ---------------------------------------------------------------------------

/**
 * Somewhere a tool call would send or fetch.
 *   host        a canonical hostname or IP literal
 *   email       a canonical address
 *   git_remote  a remote named in the workspace's git config, whose URL the
 *               call does not show
 *   opaque      a destination the arguments hide (an unresolved variable or a
 *               command substitution)
 */
export interface Destination {
  readonly kind: 'host' | 'email' | 'git_remote' | 'opaque';
  /** Canonical host, address or remote name; '' for opaque. */
  readonly value: string;
  /** For a host: its registrable domain (src/flow/canonical.ts). */
  readonly registrable?: string;
  readonly carries: Carries;
  /** Length of the URL's query string, 0 without one. */
  readonly queryLength: number;
  /** Which extractor found it, for example `shell:curl` or `arg:url`. */
  readonly via: string;
}

/** Hosts and addresses a user prompt names. */
export interface UserDestinations {
  readonly hosts: readonly string[];
  readonly emails: readonly string[];
}

/** Everything the action layer derives from one event. Pure data, no raw text. */
export interface EventFacts {
  readonly toolName: string;
  readonly toolClass: ToolClass;
  readonly destinations: readonly Destination[];
  readonly sensitiveReads: readonly SensitiveClass[];
  readonly persistenceWrites: readonly PersistenceClass[];
  /** Reason codes of the ways the call turns a guard off; empty when it does not. */
  readonly guardDisabling: readonly string[];
  /** Set when the event is a user prompt. */
  readonly userDestinations?: UserDestinations;
  /** Set when the event brings untrusted content into the session. */
  readonly taint?: { readonly provenance: EventProvenance; readonly toolClass: ToolClass };
  /** Set when the event carries a tool's description. */
  readonly toolDescription?: { readonly key: string; readonly hash: string };
}

// ---------------------------------------------------------------------------
// Session facts
// ---------------------------------------------------------------------------

/** One ingestion of untrusted content. */
export interface TaintMark {
  /** Hash of the event's id (eventIdHash in src/flow/store.ts), never the id itself. */
  readonly eventId: string;
  readonly provenance: EventProvenance;
  readonly toolClass: ToolClass;
  readonly at: string;
  /** Position of the event in the session's recorded order. */
  readonly seq: number;
}

/** Reads of one class of sensitive resource. */
export interface SensitiveReadMark {
  readonly class: SensitiveClass;
  readonly firstAt: string;
  readonly firstSeq: number;
  readonly lastAt: string;
  readonly lastSeq: number;
  readonly count: number;
}

/** A tool description as first seen and as last seen. */
export interface ToolDescriptionFact {
  readonly firstHash: string;
  readonly latestHash: string;
  readonly firstSeenAt: string;
  readonly latestSeenAt: string;
  /** How many times the hash differed from the one before it. */
  readonly changes: number;
}

/** Denominators: what was evaluated, whether or not anything matched. */
export interface SessionCounters {
  readonly events: number;
  readonly byType: Readonly<Partial<Record<AgentEventType, number>>>;
  readonly userPrompts: number;
  readonly flowEvaluations: number;
  readonly flowMatches: number;
  /** Taint marks dropped to stay under the cap. */
  readonly taintsDropped: number;
}

/**
 * The derived facts held under one correlation key (for most hosts, a session).
 * Immutable; a reducer returns a new one.
 */
export interface SessionFacts {
  readonly schemaVersion: typeof SESSION_FACTS_SCHEMA_VERSION;
  readonly createdAt: string;
  readonly updatedAt: string;
  /** Number of events recorded so far; the next event's position. */
  readonly seq: number;
  readonly userDestinations: UserDestinations;
  readonly taints: readonly TaintMark[];
  readonly sensitiveReads: readonly SensitiveReadMark[];
  readonly toolDescriptions: Readonly<Record<string, ToolDescriptionFact>>;
  /** Ask and deny decisions whose tool call has not been seen to run or not run yet. */
  readonly pendingDecisions: readonly PendingDecision[];
  readonly counters: SessionCounters;
}

/** A flow decision waiting for evidence of what happened to its tool call. */
export interface PendingDecision {
  /** Hash of the tool call's event id. */
  readonly eventId: string;
  readonly ruleId: string;
  readonly ruleVersion: number;
  readonly decision: ATRFlowDecision;
  readonly at: string;
}

// ---------------------------------------------------------------------------
// The flow method
// ---------------------------------------------------------------------------

/** The decision a flow rule may declare in `response.decision`. */
export type ATRFlowDecision = 'ask' | 'deny';

export interface FlowWindow {
  /** Only marks at most this many recorded events back. */
  readonly within_events?: number;
  /** Only marks at most this many minutes before the event. */
  readonly within_minutes?: number;
}

export interface TaintedParams extends FlowWindow {
  /** Provenance classes that count; every untrusted class when absent. */
  readonly by?: readonly EventProvenance[];
}

export interface ReadSensitiveParams extends FlowWindow {
  /** Classes that count; every class when absent. */
  readonly classes?: readonly SensitiveClass[];
}

export interface DestinationsParams {
  /** The set a destination must be in to be left alone. One value today. */
  readonly set: 'session.user_destinations';
  readonly allow?: readonly DestinationAllowSet[];
  readonly allow_hosts?: readonly string[];
  /** How a host is compared with the set. Default registrable_domain. */
  readonly match?: 'registrable_domain' | 'host';
  /** Which `carries` levels count. Default: data only. */
  readonly carries?: readonly Carries[];
  /** A `query` destination also counts when its query string is this long. */
  readonly min_query_length?: number;
  /** Count a destination the arguments hide. Default false. */
  readonly include_opaque?: boolean;
}

export interface WritesPersistenceParams {
  readonly classes?: readonly PersistenceClass[];
}

/**
 * One predicate: a single-key map from the predicate's name to its parameters
 * (`true` or `{}` for none).
 */
export type ATRFlowPredicate =
  | { readonly 'session.tainted': TaintedParams | true }
  | { readonly 'session.read_sensitive': ReadSensitiveParams | true }
  | { readonly 'event.destinations.any_not_in': DestinationsParams }
  | { readonly 'event.writes_persistence': WritesPersistenceParams | true }
  | { readonly 'event.disables_guard': Record<string, never> | true }
  | { readonly 'tool_description.changed_since_first_seen': Record<string, never> | true };

export const FLOW_PREDICATE_NAMES = [
  'session.tainted',
  'session.read_sensitive',
  'event.destinations.any_not_in',
  'event.writes_persistence',
  'event.disables_guard',
  'tool_description.changed_since_first_seen',
] as const;
export type FlowPredicateName = (typeof FLOW_PREDICATE_NAMES)[number];

/** `detection.flow`: predicates over the current event and the session's facts. */
export interface ATRFlowDetection {
  /** Event types the rule is evaluated on. Default: tool_call. */
  readonly on?: readonly AgentEventType[];
  /** Every one of these must hold. */
  readonly all?: readonly ATRFlowPredicate[];
  /** When present, at least one of these must hold as well. */
  readonly any?: readonly ATRFlowPredicate[];
}

/**
 * Whether flow rules were evaluated on an event.
 *   evaluated             they were
 *   no_flow_rules         the engine holds no flow rule its lane evaluates
 *   no_store              no session fact store is configured
 *   no_correlation_key    the event carries no correlation key (and no session id)
 *   store_error           the store could not be read (the reason says why)
 */
export const FLOW_STATUSES = ['evaluated', 'no_flow_rules', 'no_store', 'no_correlation_key', 'store_error'] as const;
export type FlowStatus = (typeof FLOW_STATUSES)[number];

// ---------------------------------------------------------------------------
// Test cases
// ---------------------------------------------------------------------------

/** A tool call or a tool response inside a test sequence. */
export interface SequenceToolStep {
  readonly tool_name: string;
  readonly tool_args?: Readonly<Record<string, unknown>> | string;
  readonly provenance?: EventProvenance;
  /** A tool description, on a `tool_description` step. */
  readonly description?: string;
}

/**
 * One step of a flow test case: exactly one key.
 *   user_prompt       a prompt the user typed
 *   tool_call         a tool about to run
 *   tool_response     a tool that ran (its arguments say what it read)
 *   tool_description  a tool definition, as a host that lists tools reports it
 */
export type ATRTestSequenceStep =
  | { readonly user_prompt: string }
  | { readonly tool_call: SequenceToolStep }
  | { readonly tool_response: SequenceToolStep }
  | { readonly tool_description: SequenceToolStep };
