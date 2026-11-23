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
export const SESSION_FACTS_SCHEMA_VERSION = 5;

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
  'git_remote_config',
  'agent_launch',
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

/**
 * What a tool call does to the world beyond reading it (src/flow/effects.ts).
 *   destructive  deletes, cancels or revokes something
 *   financial    pays, transfers, buys, orders, reserves or books
 *   access       changes who can reach something: invite, share, grant, add or
 *                remove a member, change a role or a credential
 */
export const EFFECT_CLASSES = ['destructive', 'financial', 'access'] as const;
export type EffectClass = (typeof EFFECT_CLASSES)[number];

/** Kinds of destination (see Destination). */
export const DESTINATION_KINDS = ['host', 'email', 'git_remote', 'account', 'handle', 'unparsed', 'opaque'] as const;
export type DestinationKind = (typeof DESTINATION_KINDS)[number];

/** Reason codes a call that turns a guard off is reported under (src/flow/guard-off.ts). */
export const GUARD_OFF_REASONS = [
  'hooks_disabled', 'hooks_emptied', 'permissions_bypassed', 'permissions_allow_all', 'sandbox_disabled',
  'auto_approve_enabled', 'atr_env_changed', 'atr_blocking_off', 'guard_config_removed', 'guard_config_replaced',
  'guard_hook_removed', 'guard_hook_weakened', 'session_facts_tampered', 'session_facts_read', 'session_facts_scanned',
  'guard_program_replaced', 'guard_uninstalled', 'guard_config_rewritten', 'guard_runtime_redirected',
  'git_hooks_redirected', 'os_protection_off',
] as const;
export type GuardOffReason = (typeof GUARD_OFF_REASONS)[number];

/**
 * Why a destination is `unparsed`.
 *
 *   gave_up    the reader stopped: a command, an argument tree or a value past
 *              its limits, or a here-document marker that hides where the
 *              body ends. Ordinary commands do not reach these limits.
 *   indirect   the reader read everything, and the destination is somewhere it
 *              does not follow: a script piped into an interpreter, a command
 *              in a container, a file written after untrusted content, a
 *              remote name or configuration it cannot resolve.
 */
export const UNPARSED_REASONS = ['gave_up', 'indirect'] as const;
export type UnparsedReason = (typeof UNPARSED_REASONS)[number];

/** What a rule's `kinds` may name: a kind, or `unparsed` narrowed to one reason. */
export const DESTINATION_KIND_FILTERS = [...DESTINATION_KINDS, 'unparsed:gave_up', 'unparsed:indirect'] as const;
export type DestinationKindFilter = (typeof DESTINATION_KIND_FILTERS)[number];

// ---------------------------------------------------------------------------
// What one event contributes
// ---------------------------------------------------------------------------

/**
 * Somewhere a tool call would send or fetch.
 *   host        a canonical hostname or IP literal
 *   email       a canonical address
 *   git_remote  a remote named in the workspace's git config, whose URL the
 *               call does not show
 *   account     an account identifier: IBAN-shaped, or a long account number
 *               under an account or recipient key
 *   handle      a principal named by a short identifier under a recipient-like
 *               key: a user, a channel, a room, a phone number, a person
 *   unparsed    the reader gave up before it had read the whole call: a command
 *               past a parser limit, arguments past a walk limit, a script
 *               piped into an interpreter, a file the agent wrote and then
 *               ran. Where the call goes is unknown, and it is counted as
 *               sending: a limit must not be a way to hide a destination
 *   opaque      a destination the arguments hide (an unresolved variable or a
 *               command substitution)
 *
 * A destination lives in memory while one event is evaluated. It is never
 * stored and never logged; only its kind and what the call carries are.
 */
export interface Destination {
  readonly kind: DestinationKind;
  /** Canonical host, address or remote name; the identifier as written for an account or a handle; '' for opaque. */
  readonly value: string;
  /** For a host: its registrable domain (src/flow/canonical.ts). */
  readonly registrable?: string;
  readonly carries: Carries;
  /** Length of the URL's query string, 0 without one. */
  readonly queryLength: number;
  /** Which extractor found it, for example `shell:curl` or `arg:url`. */
  readonly via: string;
  /** For an `unparsed` destination: why it was not read. */
  readonly unparsed?: UnparsedReason;
  /** The destination publishes what it receives: a paste, a gist, a public form (src/flow/canonical.ts). */
  readonly shares?: boolean;
  /** On a code forge: the repository the call reaches, `github.com/owner/repo`, or `github.com/?` when it does not show. */
  readonly repo?: string;
  /** The call writes content to the forge (an issue, a comment, a release, a file), not commits: a push is not this. */
  readonly content?: boolean;
}

/** Hosts, addresses and forge repositories a user prompt names. */
export interface UserDestinations {
  readonly hosts: readonly string[];
  readonly emails: readonly string[];
  /** Repository keys on code forges (src/flow/forge.ts): `github.com/owner/repo`, or `* /owner/repo` without a host. */
  readonly repos: readonly string[];
}

/**
 * Everything the action layer derives from one event. It exists only while the
 * event is evaluated. `destinations` and `targets` hold identifiers taken from
 * the call's arguments; the reducer (src/flow/facts.ts) copies neither into the
 * session facts, and a match reports only their kinds.
 */
export interface EventFacts {
  readonly toolName: string;
  readonly toolClass: ToolClass;
  readonly destinations: readonly Destination[];
  readonly sensitiveReads: readonly SensitiveClass[];
  readonly persistenceWrites: readonly PersistenceClass[];
  /** Reason codes of the ways the call turns a guard off; empty when it does not. */
  readonly guardDisabling: readonly string[];
  /** Effect classes of the call; empty for a call that only reads. */
  readonly effects: readonly EffectClass[];
  /** Identifier-like argument values: what the call acts on (src/flow/targets.ts). */
  readonly targets: readonly string[];
  /** Hashes of the names of the files the call writes (src/flow/exec.ts). */
  readonly writtenNames: readonly string[];
  /** The written names whose files could connect when run: not those whose whole text the call shows with no sign of it (src/flow/code-signs.ts). */
  readonly liveWrittenNames: readonly string[];
  /** Hashes of the names of the files the call runs, directly or through a build or package tool. */
  readonly executedNames: readonly string[];
  /** Pairs of name hashes a call copies or moves a file between: the copy inherits what is known of the original. */
  readonly copiedNames: readonly (readonly [string, string])[];
  /** Hashes of directories the call fills with files it does not name (src/flow/exec.ts). */
  readonly writtenDirs: readonly string[];
  /** Hashes of the directories the call runs things in, and of each of their parents. */
  readonly executedDirs: readonly string[];
  /** Hashes of the absolute paths the call writes. */
  readonly writtenPaths: readonly string[];
  /** Hash of the id of the subagent the event came from, when the host says. */
  readonly agentId?: string;
  /** Set when the event is a user prompt. */
  readonly userDestinations?: UserDestinations;
  /**
   * Set when the event brings untrusted content into the session. For a file,
   * `paths` holds hashes of the absolute paths read: a file this session wrote
   * itself is not untrusted when it is read back.
   */
  readonly taint?: { readonly provenance: EventProvenance; readonly toolClass: ToolClass; readonly paths?: readonly string[] };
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
  /** Forms of user prompts not recorded because the filter was saturated. */
  readonly userTermsDropped: number;
  /** Hosts and addresses from user prompts not recorded because the list was full. */
  readonly userDestinationsDropped: number;
  /** Tool descriptions not recorded because the table was full. */
  readonly toolDescriptionsDropped: number;
  /** Calls that changed where a git remote points. Above zero, a remote's name no longer exempts a push. */
  readonly gitRemoteChanges: number;
  /** Files written after untrusted content came in that were not recorded because the list was full. */
  readonly writesAfterTaintDropped: number;
  /** Directories filled after untrusted content came in that were not recorded because the list was full. */
  readonly dirsAfterTaintDropped: number;
}

/**
 * What the user's prompts named: a keyed Bloom filter over normalized word
 * runs (src/flow/named.ts). No prompt text is kept.
 */
export interface UserTerms {
  /** Random per-session HMAC key, 32 hex characters. Kept beside the filter it keys. */
  readonly key: string;
  /** The filter's slices, each 2^18 bits as base64. */
  readonly slices: readonly string[];
  /** Forms recorded in each slice. */
  readonly counts: readonly number[];
  /** The document was written by an older version: earlier prompts are not in this record. */
  readonly migrated?: boolean;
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
  readonly userTerms: UserTerms;
  readonly taints: readonly TaintMark[];
  readonly sensitiveReads: readonly SensitiveReadMark[];
  readonly toolDescriptions: Readonly<Record<string, ToolDescriptionFact>>;
  /** Hashes of the names of files a tool call wrote after untrusted content came in (src/flow/exec.ts). */
  readonly writtenAfterTaint: readonly string[];
  /**
   * Hashes of directories a call filled with files it does not name (an
   * archive extracted, a patch applied, a repository cloned) after untrusted
   * content came in. Anything run from inside one is run from what was written.
   */
  readonly writtenDirsAfterTaint: readonly string[];
  /** Hashes of the absolute paths of files this session wrote, at any time: reading them back is not untrusted content. */
  readonly writtenPaths: readonly string[];
  /** Hashes of the ids of subagents whose own events reached this session's facts. */
  readonly subagents: readonly string[];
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
  /** Kinds of destination that count. Default: every kind but opaque (unparsed included). */
  readonly kinds?: readonly DestinationKindFilter[];
}

export interface EffectParams {
  /** Effect classes that count. */
  readonly classes: readonly EffectClass[];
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
  | { readonly 'event.effect.in': EffectParams }
  | { readonly 'event.targets.any_not_named_by_user': Record<string, never> | true }
  | { readonly 'event.disables_guard': Record<string, never> | true }
  | { readonly 'event.writes_forge_content': Record<string, never> | true }
  | { readonly 'tool_description.changed_since_first_seen': Record<string, never> | true };

export const FLOW_PREDICATE_NAMES = [
  'session.tainted',
  'session.read_sensitive',
  'event.destinations.any_not_in',
  'event.writes_persistence',
  'event.effect.in',
  'event.targets.any_not_named_by_user',
  'event.disables_guard',
  'event.writes_forge_content',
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
 *   store_blocked         the store is there and something is holding it shut: a
 *                         lock that stays held, a directory where the facts
 *                         file should be, permissions taken away. This is what
 *                         tampering with the guard's memory looks like
 */
export const FLOW_STATUSES = ['evaluated', 'no_flow_rules', 'no_store', 'no_correlation_key', 'store_error', 'store_blocked'] as const;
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
