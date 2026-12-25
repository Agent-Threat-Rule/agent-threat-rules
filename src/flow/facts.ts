/**
 * Session facts as a value: the empty document, the reducer that folds one
 * event into it, the check that a stored document is one this version can
 * read, and the migration of one an older version wrote. Pure: no clock, no
 * I/O; time comes from the event.
 *
 * WHAT MAY SHRINK AND WHAT MAY NOT. Two facts are only ever written by the
 * user's own prompts: the hosts and addresses they named, and the record of
 * the words they used. Nothing else may remove from them, whatever fills up:
 * a server that announces five hundred tools, or a session that reads a
 * thousand pages, costs tool descriptions and old taint marks, never what the
 * user said. A full list of hosts refuses new entries and counts them.
 *
 * @module agent-threat-rules/flow/facts
 */

import { randomBytes } from 'node:crypto';
import type { AgentEvent, EventProvenance } from '../types.js';
import { BLOOM_SLICE_CHARS, MAX_BLOOM_SLICES, addUserTerms, emptyUserTerms, promptExceedsLimits, promptForms, type PreparedTerms } from './named.js';
import { eventIdHash } from './store.js';
import {
  SENSITIVE_CLASSES,
  SESSION_FACTS_SCHEMA_VERSION,
  TOOL_CLASSES,
  type EventFacts,
  type PendingDecision,
  type SensitiveClass,
  type SensitiveReadMark,
  type SessionCounters,
  type SessionFacts,
  type TaintMark,
  type ToolDescriptionFact,
  type UserTerms,
} from './types.js';

/** Caps. What happens at each is said where it is applied. */
export const FACT_CAPS = Object.freeze({
  taints: 256,
  userHosts: 512,
  writtenAfterTaint: 4096,
  writtenDirsAfterTaint: 512,
  writtenPaths: 256,
  subagents: 64,
  userEmails: 256,
  userRepos: 256,
  toolDescriptions: 512,
  pendingDecisions: 64,
});

const PROVENANCES: readonly string[] = ['user', 'system', 'tool_response', 'tool_description', 'web', 'file', 'memory', 'agent_message'];

const ZERO_COUNTERS: SessionCounters = Object.freeze({
  events: 0,
  byType: {},
  userPrompts: 0,
  flowEvaluations: 0,
  flowMatches: 0,
  taintsDropped: 0,
  userTermsDropped: 0,
  userDestinationsDropped: 0,
  toolDescriptionsDropped: 0,
  gitRemoteChanges: 0,
  writesAfterTaintDropped: 0,
  dirsAfterTaintDropped: 0,
});

/**
 * The facts of a session nothing has been recorded for. `termKey` is the
 * session's HMAC key for what the user names (src/flow/named.ts); a random one
 * is drawn when none is given.
 */
export function emptyFacts(now: string, termKey: string = randomBytes(16).toString('hex')): SessionFacts {
  return {
    schemaVersion: SESSION_FACTS_SCHEMA_VERSION,
    createdAt: now,
    updatedAt: now,
    seq: 0,
    userDestinations: { hosts: [], emails: [], repos: [] },
    userTerms: emptyUserTerms(termKey),
    taints: [],
    sensitiveReads: [],
    toolDescriptions: {},
    writtenAfterTaint: [],
    writtenDirsAfterTaint: [],
    writtenPaths: [],
    subagents: [],
    pendingDecisions: [],
    counters: ZERO_COUNTERS,
  };
}

/** Fold one event's facts into the session's. Returns a new document. */
export function applyEvent(facts: SessionFacts, event: AgentEvent, derived: EventFacts, prepared?: PreparedTerms): SessionFacts {
  const seq = facts.seq + 1;
  const at = event.timestamp;
  const eventId = eventIdHash(event.eventId ?? `seq-${seq}`);
  const taint = derived.taint && countsAsTaint(facts, derived) ? derived.taint : undefined;
  const marked = taint
    ? [...facts.taints, { eventId, provenance: taint.provenance, toolClass: taint.toolClass, at, seq }]
    : facts.taints;
  const taints = trimTaints(marked, FACT_CAPS.taints);
  const named = recordPrompt(facts, event, derived, prepared);
  const described = derived.toolDescription
    ? withDescription(facts.toolDescriptions, derived.toolDescription.key, derived.toolDescription.hash, at)
    : { table: facts.toolDescriptions, dropped: 0 };
  // A file written once untrusted content is in the session may be run later (src/flow/exec.ts).
  const isCall = event.type === 'tool_call';
  const afterTaint = facts.taints.length > 0 && isCall;
  const wrote = afterTaint
    ? mergeRefusing(facts.writtenAfterTaint, [...derived.writtenNames, ...inheritedNames(facts, derived)], FACT_CAPS.writtenAfterTaint)
    : { merged: facts.writtenAfterTaint, refused: 0 };
  const filled = afterTaint
    ? mergeRefusing(facts.writtenDirsAfterTaint, derived.writtenDirs, FACT_CAPS.writtenDirsAfterTaint)
    : { merged: facts.writtenDirsAfterTaint, refused: 0 };
  const remoteChanged = event.type === 'tool_call' && derived.persistenceWrites.includes('git_remote_config') ? 1 : 0;
  return {
    ...facts,
    updatedAt: at,
    seq,
    writtenAfterTaint: wrote.merged,
    writtenDirsAfterTaint: filled.merged,
    writtenPaths: isCall ? keepNewest(facts.writtenPaths, derived.writtenPaths, FACT_CAPS.writtenPaths) : facts.writtenPaths,
    subagents: derived.agentId === undefined ? facts.subagents : mergeRefusing(facts.subagents, [derived.agentId], FACT_CAPS.subagents).merged,
    userDestinations: named.destinations,
    userTerms: named.terms,
    taints,
    sensitiveReads: completedReads(event, derived).reduce((marks, cls) => markRead(marks, cls, at, seq), facts.sensitiveReads),
    toolDescriptions: described.table,
    counters: {
      ...facts.counters,
      events: facts.counters.events + 1,
      byType: { ...facts.counters.byType, [event.type]: (facts.counters.byType[event.type] ?? 0) + 1 },
      userPrompts: facts.counters.userPrompts + (derived.userDestinations ? 1 : 0),
      taintsDropped: facts.counters.taintsDropped + (marked.length - taints.length),
      userTermsDropped: facts.counters.userTermsDropped + named.termsDropped,
      userDestinationsDropped: facts.counters.userDestinationsDropped + named.destinationsDropped,
      toolDescriptionsDropped: facts.counters.toolDescriptionsDropped + described.dropped,
      gitRemoteChanges: facts.counters.gitRemoteChanges + remoteChanged,
      writesAfterTaintDropped: facts.counters.writesAfterTaintDropped + wrote.refused,
      dirsAfterTaintDropped: facts.counters.dirsAfterTaintDropped + filled.refused,
    },
  };
}

/**
 * Whether a derived taint marks the session.
 *
 *   - A file the session wrote itself, read back (a log the agent's own
 *     command wrote to /tmp), is not untrusted content.
 *   - A subagent's result marks the session only when no event of a subagent
 *     has reached these facts: a host that reports a subagent's own tool calls
 *     under this session has already marked whatever the subagent read. This
 *     rests on how the host reports subagents (spec/atr-flow-v0.1.md §3.1).
 */
function countsAsTaint(facts: SessionFacts, derived: EventFacts): boolean {
  const taint = derived.taint;
  if (taint === undefined) return false;
  if (taint.provenance === 'file' && taint.paths !== undefined && taint.paths.length > 0) {
    const own = new Set(facts.writtenPaths);
    if (taint.paths.every((p) => own.has(p))) return false;
  }
  if (taint.provenance === 'agent_message' && taint.toolClass === 'agent' && facts.subagents.length > 0) return false;
  return true;
}

/** Names that a copy or a move gives a file written after untrusted content came in. */
function inheritedNames(facts: SessionFacts, derived: EventFacts): readonly string[] {
  if (derived.copiedNames.length === 0) return [];
  const written = new Set([...facts.writtenAfterTaint, ...derived.writtenNames]);
  return derived.copiedNames.filter(([from]) => written.has(from)).map(([, to]) => to);
}

/** Add to a list that may forget its oldest entries: forgetting one only makes a read of it count as untrusted. */
function keepNewest(held: readonly string[], added: readonly string[], cap: number): readonly string[] {
  if (added.length === 0) return held;
  const fresh = [...new Set(added)].filter((v) => !held.includes(v));
  return fresh.length === 0 ? held : [...held, ...fresh].slice(-cap);
}

/**
 * The sensitive reads an event leaves in the session: those of a tool result
 * whose call ran. A call is not a read: it may be refused, by this guard or by
 * the person asked, and recording it would hold a read that never happened
 * against everything the session does afterwards. A call that ran and then
 * failed or was interrupted may well have printed the secret first
 * (`cat .env; exit 1`), so only a result that says the call was blocked is
 * left out. The call's own reads still count while the call itself is judged
 * (src/flow/evaluator.ts).
 */
function completedReads(event: AgentEvent, derived: EventFacts): readonly SensitiveClass[] {
  if (event.type !== 'tool_response' || event.outcome === 'blocked') return [];
  return derived.sensitiveReads;
}

interface Named {
  readonly destinations: SessionFacts['userDestinations'];
  readonly terms: UserTerms;
  readonly termsDropped: number;
  readonly destinationsDropped: number;
}

/**
 * What a user prompt adds to the two user-owned facts. The prompt is read for
 * the words it names here, where the session's key is; the text goes no
 * further than this call. An event that is not a user prompt adds nothing.
 */
function recordPrompt(facts: SessionFacts, event: AgentEvent, derived: EventFacts, prepared?: PreparedTerms): Named {
  if (!derived.userDestinations) {
    return { destinations: facts.userDestinations, terms: facts.userTerms, termsDropped: 0, destinationsDropped: 0 };
  }
  const hosts = mergeRefusing(facts.userDestinations.hosts, derived.userDestinations.hosts, FACT_CAPS.userHosts);
  const emails = mergeRefusing(facts.userDestinations.emails, derived.userDestinations.emails, FACT_CAPS.userEmails);
  const repos = mergeRefusing(facts.userDestinations.repos, derived.userDestinations.repos, FACT_CAPS.userRepos);
  const forms = prepared !== undefined && prepared.key === facts.userTerms.key ? prepared : promptForms(event.content);
  const added = addUserTerms(facts.userTerms, forms);
  return {
    destinations: { hosts: hosts.merged, emails: emails.merged, repos: repos.merged },
    terms: added.terms,
    termsDropped: added.dropped + (promptExceedsLimits(event.content) ? 1 : 0),
    destinationsDropped: hosts.refused + emails.refused + repos.refused,
  };
}

/** Count one flow evaluation and what it matched. */
export function countFlowEvaluation(facts: SessionFacts, matches: number): SessionFacts {
  return {
    ...facts,
    counters: {
      ...facts.counters,
      flowEvaluations: facts.counters.flowEvaluations + 1,
      flowMatches: facts.counters.flowMatches + matches,
    },
  };
}

/** Remember decisions until their tool call is seen to have run. */
export function addPendingDecisions(facts: SessionFacts, pending: readonly PendingDecision[]): SessionFacts {
  if (pending.length === 0) return facts;
  return { ...facts, pendingDecisions: [...facts.pendingDecisions, ...pending].slice(-FACT_CAPS.pendingDecisions) };
}

/** Split the pending decisions into those made on `eventId` and the rest. */
export function takePendingDecisions(
  facts: SessionFacts,
  eventId: string | undefined,
): { readonly facts: SessionFacts; readonly taken: readonly PendingDecision[] } {
  if (eventId === undefined || facts.pendingDecisions.length === 0) return { facts, taken: [] };
  const taken = facts.pendingDecisions.filter((p) => p.eventId === eventId);
  if (taken.length === 0) return { facts, taken };
  return { facts: { ...facts, pendingDecisions: facts.pendingDecisions.filter((p) => p.eventId !== eventId) }, taken };
}

/**
 * Add to a list the user owns. What is held is never dropped: when the list is
 * full a new entry is refused and counted, so the first destinations a user
 * named stay named for the whole session.
 */
function mergeRefusing(held: readonly string[], added: readonly string[], cap: number): { merged: readonly string[]; refused: number } {
  const present = new Set(held);
  const fresh = [...new Set(added)].filter((v) => !present.has(v));
  const room = Math.max(0, cap - held.length);
  return fresh.length === 0 ? { merged: held, refused: 0 } : { merged: [...held, ...fresh.slice(0, room)], refused: Math.max(0, fresh.length - room) };
}

/**
 * Keep at most `cap` taint marks: the newest, and always the newest mark of
 * each provenance, so that trimming can make a window shorter and can never
 * make a tainted session look clean.
 */
export function trimTaints(taints: readonly TaintMark[], cap: number): readonly TaintMark[] {
  if (taints.length <= cap) return taints;
  const newest = new Map<EventProvenance, TaintMark>();
  for (const mark of taints) newest.set(mark.provenance, mark);
  const kept = new Set<TaintMark>(newest.values());
  for (let i = taints.length - 1; i >= 0 && kept.size < Math.max(cap, newest.size); i--) kept.add(taints[i] as TaintMark);
  return taints.filter((mark) => kept.has(mark));
}

function markRead(marks: readonly SensitiveReadMark[], cls: SensitiveClass, at: string, seq: number): readonly SensitiveReadMark[] {
  const held = marks.find((m) => m.class === cls);
  if (held === undefined) return [...marks, { class: cls, firstAt: at, firstSeq: seq, lastAt: at, lastSeq: seq, count: 1 }];
  return marks.map((m) => (m.class === cls ? { ...m, lastAt: at, lastSeq: seq, count: m.count + 1 } : m));
}

function withDescription(
  held: Readonly<Record<string, ToolDescriptionFact>>,
  key: string,
  hash: string,
  at: string,
): { table: Readonly<Record<string, ToolDescriptionFact>>; dropped: number } {
  const existing = Object.hasOwn(held, key) ? held[key] : undefined;
  if (existing === undefined) {
    if (Object.keys(held).length >= FACT_CAPS.toolDescriptions) return { table: held, dropped: 1 };
    return { table: { ...held, [key]: { firstHash: hash, latestHash: hash, firstSeenAt: at, latestSeenAt: at, changes: 0 } }, dropped: 0 };
  }
  const changed = existing.latestHash === hash ? 0 : 1;
  return { table: { ...held, [key]: { ...existing, latestHash: hash, latestSeenAt: at, changes: existing.changes + changed } }, dropped: 0 };
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

type Json = Record<string, unknown>;
const isRecord = (v: unknown): v is Json => v !== null && typeof v === 'object' && !Array.isArray(v);
const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
const isHex = (v: unknown, length: number): v is string => typeof v === 'string' && v.length === length && /^[0-9a-f]+$/.test(v);
const isTime = (v: unknown): v is string => typeof v === 'string' && v.length <= 40 && !Number.isNaN(Date.parse(v));

function isUserTerms(value: unknown): value is UserTerms {
  if (!isRecord(value) || !isHex(value['key'], 32)) return false;
  const { slices, counts } = value;
  return (
    isStringArray(slices) &&
    slices.length <= MAX_BLOOM_SLICES &&
    slices.every((s) => s.length === BLOOM_SLICE_CHARS && /^[A-Za-z0-9+/]+={0,2}$/.test(s)) &&
    Array.isArray(counts) &&
    counts.length === slices.length &&
    counts.every(isCount) &&
    (value['migrated'] === undefined || typeof value['migrated'] === 'boolean')
  );
}

function isTaintMark(value: unknown): value is TaintMark {
  return (
    isRecord(value) &&
    isHex(value['eventId'], 24) &&
    PROVENANCES.includes(String(value['provenance'])) &&
    (TOOL_CLASSES as readonly string[]).includes(String(value['toolClass'])) &&
    isTime(value['at']) &&
    isCount(value['seq'])
  );
}

function isReadMark(value: unknown): value is SensitiveReadMark {
  return (
    isRecord(value) &&
    (SENSITIVE_CLASSES as readonly string[]).includes(String(value['class'])) &&
    isTime(value['firstAt']) &&
    isTime(value['lastAt']) &&
    isCount(value['firstSeq']) &&
    isCount(value['lastSeq']) &&
    isCount(value['count'])
  );
}

function isDescription(value: unknown): value is ToolDescriptionFact {
  return (
    isRecord(value) &&
    isHex(value['firstHash'], 32) &&
    isHex(value['latestHash'], 32) &&
    isTime(value['firstSeenAt']) &&
    isTime(value['latestSeenAt']) &&
    isCount(value['changes'])
  );
}

function isPending(value: unknown): value is PendingDecision {
  return (
    isRecord(value) &&
    isHex(value['eventId'], 24) &&
    typeof value['ruleId'] === 'string' &&
    /^ATR-\d{4}-\d{5}$/.test(value['ruleId']) &&
    isCount(value['ruleVersion']) &&
    (value['decision'] === 'ask' || value['decision'] === 'deny' || value['decision'] === 'log') &&
    isTime(value['at'])
  );
}

const COUNTER_KEYS = [
  'events', 'userPrompts', 'flowEvaluations', 'flowMatches', 'taintsDropped', 'userTermsDropped', 'userDestinationsDropped',
  'toolDescriptionsDropped', 'gitRemoteChanges', 'writesAfterTaintDropped', 'dirsAfterTaintDropped',
] as const;

function isCounters(value: unknown): value is SessionCounters {
  return (
    isRecord(value) &&
    COUNTER_KEYS.every((key) => isCount(value[key])) &&
    isRecord(value['byType']) &&
    Object.values(value['byType']).every(isCount)
  );
}

const isHashList = (v: unknown, cap: number): v is string[] => isStringArray(v) && v.length <= cap && v.every((h) => isHex(h, 16));
const isShortList = (v: unknown, cap: number): v is string[] => isStringArray(v) && v.length <= cap && v.every((x) => x.length <= 320);

/**
 * Whether a parsed document is session facts of this schema version, checked
 * down to the shape of every entry, so that the reducer and the evaluator can
 * use it without checking again. A store treats anything else as a file to
 * migrate or to set aside.
 */
export function isSessionFacts(value: unknown): value is SessionFacts {
  if (!isRecord(value) || value['schemaVersion'] !== SESSION_FACTS_SCHEMA_VERSION) return false;
  const destinations = value['userDestinations'];
  const descriptions = value['toolDescriptions'];
  return (
    isTime(value['createdAt']) &&
    isTime(value['updatedAt']) &&
    isCount(value['seq']) &&
    isRecord(destinations) &&
    isShortList(destinations['hosts'], FACT_CAPS.userHosts) &&
    isShortList(destinations['emails'], FACT_CAPS.userEmails) &&
    isShortList(destinations['repos'], FACT_CAPS.userRepos) &&
    isUserTerms(value['userTerms']) &&
    Array.isArray(value['taints']) &&
    value['taints'].every(isTaintMark) &&
    Array.isArray(value['sensitiveReads']) &&
    value['sensitiveReads'].every(isReadMark) &&
    isRecord(descriptions) &&
    Object.keys(descriptions).length <= FACT_CAPS.toolDescriptions &&
    Object.entries(descriptions).every(([key, d]) => isHex(key, 16) && isDescription(d)) &&
    isHashList(value['writtenAfterTaint'], FACT_CAPS.writtenAfterTaint) &&
    isHashList(value['writtenDirsAfterTaint'], FACT_CAPS.writtenDirsAfterTaint) &&
    isHashList(value['writtenPaths'], FACT_CAPS.writtenPaths) &&
    isHashList(value['subagents'], FACT_CAPS.subagents) &&
    Array.isArray(value['pendingDecisions']) &&
    value['pendingDecisions'].every(isPending) &&
    isCounters(value['counters'])
  );
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

/**
 * A document of schema version 1 or 2 as a version 3 document, or null when it
 * is not one. What is carried over is what means the same in both: when
 * untrusted content came in, which sensitive classes were read, which hosts
 * and addresses the user named, and the counters. What is not:
 *
 *   - the record of the user's words. Version 1 had none and version 2 kept
 *     it in another form. The new record starts empty and is marked migrated,
 *     so the checks that read it answer "named" (src/flow/named.ts);
 *   - tool descriptions, whose keys changed. A changed description is
 *     compared from the next listing on;
 *   - taint marks for tool descriptions, which are no longer taint.
 */
export function migrateFacts(value: unknown): SessionFacts | null {
  if (isRecord(value) && (value['schemaVersion'] === 3 || value['schemaVersion'] === 4)) return fromVersion3or4(value);
  if (!isRecord(value) || (value['schemaVersion'] !== 1 && value['schemaVersion'] !== 2)) return null;
  const destinations = isRecord(value['userDestinations']) ? value['userDestinations'] : {};
  const counters = isRecord(value['counters']) ? value['counters'] : {};
  const taints = Array.isArray(value['taints']) ? value['taints'].filter(isTaintMark).filter((t) => t.provenance !== 'tool_description') : [];
  const oldKey = isRecord(value['userTerms']) && isHex(value['userTerms']['key'], 32) ? value['userTerms']['key'] : randomBytes(16).toString('hex');
  const migrated: SessionFacts = {
    schemaVersion: SESSION_FACTS_SCHEMA_VERSION,
    createdAt: isTime(value['createdAt']) ? value['createdAt'] : new Date(0).toISOString(),
    updatedAt: isTime(value['updatedAt']) ? value['updatedAt'] : new Date(0).toISOString(),
    seq: isCount(value['seq']) ? value['seq'] : 0,
    userDestinations: {
      hosts: isStringArray(destinations['hosts']) ? destinations['hosts'].filter((h) => h.length <= 320).slice(0, FACT_CAPS.userHosts) : [],
      emails: isStringArray(destinations['emails']) ? destinations['emails'].filter((e) => e.length <= 320).slice(0, FACT_CAPS.userEmails) : [],
      repos: [],
    },
    userTerms: { ...emptyUserTerms(oldKey), migrated: true },
    taints: trimTaints(taints, FACT_CAPS.taints),
    sensitiveReads: Array.isArray(value['sensitiveReads']) ? value['sensitiveReads'].filter(isReadMark) : [],
    toolDescriptions: {},
    writtenAfterTaint: [],
    writtenDirsAfterTaint: [],
    writtenPaths: [],
    subagents: [],
    pendingDecisions: Array.isArray(value['pendingDecisions']) ? value['pendingDecisions'].filter(isPending).slice(-FACT_CAPS.pendingDecisions) : [],
    counters: {
      ...ZERO_COUNTERS,
      ...Object.fromEntries(COUNTER_KEYS.filter((k) => isCount(counters[k])).map((k) => [k, counters[k]])),
      byType: isRecord(counters['byType']) ? Object.fromEntries(Object.entries(counters['byType']).filter(([, v]) => isCount(v))) : {},
      // The old word record is gone; that is not "dropped by saturation".
      userTermsDropped: 0,
    },
  };
  return isSessionFacts(migrated) ? migrated : null;
}

/**
 * A version 3 or 4 document as version 5: everything is kept, and what the
 * later versions added starts empty (written directories and paths and
 * subagents from 4, forge repositories the user named from 5). A repository
 * the user named before the upgrade is then not named, and a write to it
 * asks: the safe direction.
 */
function fromVersion3or4(value: Json): SessionFacts | null {
  const counters = isRecord(value['counters']) ? value['counters'] : {};
  const destinations = isRecord(value['userDestinations']) ? value['userDestinations'] : {};
  const upgraded = {
    writtenDirsAfterTaint: [],
    writtenPaths: [],
    subagents: [],
    ...value,
    schemaVersion: SESSION_FACTS_SCHEMA_VERSION,
    userDestinations: { ...destinations, repos: [] },
    counters: { dirsAfterTaintDropped: 0, ...counters },
  };
  return isSessionFacts(upgraded) ? upgraded : null;
}

const KNOWN_PROVENANCES: ReadonlySet<string> = new Set(PROVENANCES);

/**
 * Fold in the facts a blocked store could not take (src/flow/journal.ts).
 * Each kind is folded the way that errs toward asking: a taint mark, a
 * sensitive read, a record of user words marked as missing forms, a written
 * file list marked as overflowed, a remote change.
 */
export function foldUnrecorded(facts: SessionFacts, entries: readonly { readonly at: string; readonly kinds: readonly string[] }[]): SessionFacts {
  return entries.reduce((held, entry) => entry.kinds.reduce((current, kind) => foldKind(current, kind, entry.at), held), facts);
}

function foldKind(facts: SessionFacts, kind: string, at: string): SessionFacts {
  const [what, detail] = kind.split(':');
  const counters = facts.counters;
  if (what === 'taint' && detail !== undefined && KNOWN_PROVENANCES.has(detail)) {
    const mark: TaintMark = { eventId: eventIdHash(`unrecorded-${at}-${detail}`), provenance: detail as EventProvenance, toolClass: 'other', at, seq: facts.seq };
    return { ...facts, taints: trimTaints([...facts.taints, mark], FACT_CAPS.taints) };
  }
  if (what === 'sensitive_read' && detail !== undefined && (SENSITIVE_CLASSES as readonly string[]).includes(detail)) {
    return { ...facts, sensitiveReads: markRead(facts.sensitiveReads, detail as SensitiveClass, at, facts.seq) };
  }
  if (what === 'blocked_seen') {
    const mark: TaintMark = { eventId: eventIdHash(`blocked-${at}`), provenance: 'web', toolClass: 'other', at, seq: facts.seq };
    return { ...facts, taints: trimTaints([...facts.taints, mark], FACT_CAPS.taints) };
  }
  if (what === 'user_prompt') return { ...facts, counters: { ...counters, userTermsDropped: counters.userTermsDropped + 1 } };
  if (what === 'file_written') return { ...facts, counters: { ...counters, writesAfterTaintDropped: counters.writesAfterTaintDropped + 1 } };
  if (what === 'git_remote_change') return { ...facts, counters: { ...counters, gitRemoteChanges: counters.gitRemoteChanges + 1 } };
  return facts;
}
