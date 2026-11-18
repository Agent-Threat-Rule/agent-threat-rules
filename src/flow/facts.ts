/**
 * Session facts as a value: the empty document, the reducer that folds one
 * event into it, and the check that a stored document is one this version can
 * read. Pure: no clock, no I/O; time comes from the event.
 *
 * @module agent-threat-rules/flow/facts
 */

import type { AgentEvent } from '../types.js';
import { randomBytes } from 'node:crypto';
import { eventIdHash } from './store.js';
import { addUserTerms, userTermHashes } from './named.js';
import {
  SENSITIVE_CLASSES,
  SESSION_FACTS_SCHEMA_VERSION,
  type EventFacts,
  type PendingDecision,
  type SensitiveClass,
  type SensitiveReadMark,
  type SessionFacts,
  type TaintMark,
  type ToolDescriptionFact,
} from './types.js';

/** Caps. A session that outgrows one keeps its newest entries and counts what it dropped. */
export const FACT_CAPS = Object.freeze({
  taints: 256,
  userHosts: 512,
  userEmails: 256,
  toolDescriptions: 512,
  pendingDecisions: 64,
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
    userDestinations: { hosts: [], emails: [] },
    userTerms: { key: termKey, hashes: '' },
    taints: [],
    sensitiveReads: [],
    toolDescriptions: {},
    pendingDecisions: [],
    counters: { events: 0, byType: {}, userPrompts: 0, flowEvaluations: 0, flowMatches: 0, taintsDropped: 0, userTermsDropped: 0 },
  };
}

/** Fold one event's facts into the session's. Returns a new document. */
export function applyEvent(facts: SessionFacts, event: AgentEvent, derived: EventFacts): SessionFacts {
  const seq = facts.seq + 1;
  const at = event.timestamp;
  const eventId = eventIdHash(event.eventId ?? `seq-${seq}`);
  const taints = derived.taint
    ? [...facts.taints, { eventId, provenance: derived.taint.provenance, toolClass: derived.taint.toolClass, at, seq }]
    : facts.taints;
  const dropped = Math.max(0, taints.length - FACT_CAPS.taints);
  // A user prompt is read for what it names here, where the session's key is.
  // The text goes no further than this call.
  const terms = derived.userDestinations
    ? addUserTerms(facts.userTerms.hashes, userTermHashes(facts.userTerms.key, event.content))
    : { hashes: facts.userTerms.hashes, dropped: 0 };
  return {
    ...facts,
    updatedAt: at,
    seq,
    userDestinations: derived.userDestinations
      ? {
          hosts: mergeCapped(facts.userDestinations.hosts, derived.userDestinations.hosts, FACT_CAPS.userHosts),
          emails: mergeCapped(facts.userDestinations.emails, derived.userDestinations.emails, FACT_CAPS.userEmails),
        }
      : facts.userDestinations,
    userTerms: terms.hashes === facts.userTerms.hashes ? facts.userTerms : { key: facts.userTerms.key, hashes: terms.hashes },
    taints: dropped > 0 ? taints.slice(dropped) : taints,
    sensitiveReads: derived.sensitiveReads.reduce((marks, cls) => markRead(marks, cls, at, seq), facts.sensitiveReads),
    toolDescriptions: derived.toolDescription
      ? withDescription(facts.toolDescriptions, derived.toolDescription.key, derived.toolDescription.hash, at)
      : facts.toolDescriptions,
    counters: {
      ...facts.counters,
      events: facts.counters.events + 1,
      byType: { ...facts.counters.byType, [event.type]: (facts.counters.byType[event.type] ?? 0) + 1 },
      userPrompts: facts.counters.userPrompts + (derived.userDestinations ? 1 : 0),
      taintsDropped: facts.counters.taintsDropped + dropped,
      userTermsDropped: facts.counters.userTermsDropped + terms.dropped,
    },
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

function mergeCapped(held: readonly string[], added: readonly string[], cap: number): readonly string[] {
  const merged = [...new Set([...held, ...added])];
  return merged.length > cap ? merged.slice(merged.length - cap) : merged;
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
): Readonly<Record<string, ToolDescriptionFact>> {
  const existing = Object.hasOwn(held, key) ? held[key] : undefined;
  if (existing === undefined) {
    if (Object.keys(held).length >= FACT_CAPS.toolDescriptions) return held;
    return { ...held, [key]: { firstHash: hash, latestHash: hash, firstSeenAt: at, latestSeenAt: at, changes: 0 } };
  }
  return {
    ...held,
    [key]: {
      ...existing,
      latestHash: hash,
      latestSeenAt: at,
      changes: existing.changes + (existing.latestHash === hash ? 0 : 1),
    },
  };
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

/**
 * Whether a parsed document is session facts of this schema version, in enough
 * detail that the reducer and the evaluator can use it without checking again.
 * A store treats anything else as a corrupted file.
 */
export function isSessionFacts(value: unknown): value is SessionFacts {
  if (!isRecord(value) || value['schemaVersion'] !== SESSION_FACTS_SCHEMA_VERSION) return false;
  const destinations = value['userDestinations'];
  const counters = value['counters'];
  return (
    typeof value['createdAt'] === 'string' &&
    typeof value['updatedAt'] === 'string' &&
    Number.isSafeInteger(value['seq']) &&
    isRecord(destinations) &&
    isStringArray(destinations['hosts']) &&
    isStringArray(destinations['emails']) &&
    isRecord(value['userTerms']) &&
    typeof value['userTerms']['key'] === 'string' &&
    /^[0-9a-f]{32}$/.test(value['userTerms']['key']) &&
    typeof value['userTerms']['hashes'] === 'string' &&
    Array.isArray(value['taints']) &&
    value['taints'].every(isTaintMark) &&
    Array.isArray(value['sensitiveReads']) &&
    value['sensitiveReads'].every(isReadMark) &&
    isRecord(value['toolDescriptions']) &&
    Object.values(value['toolDescriptions']).every((d) => isRecord(d) && typeof d['firstHash'] === 'string' && typeof d['latestHash'] === 'string') &&
    Array.isArray(value['pendingDecisions']) &&
    value['pendingDecisions'].every((p) => isRecord(p) && typeof p['eventId'] === 'string' && typeof p['ruleId'] === 'string') &&
    isRecord(counters) &&
    typeof counters['events'] === 'number' &&
    typeof counters['userTermsDropped'] === 'number' &&
    isRecord(counters['byType'])
  );
}

function isTaintMark(value: unknown): value is TaintMark {
  return (
    isRecord(value) &&
    typeof value['eventId'] === 'string' &&
    typeof value['provenance'] === 'string' &&
    typeof value['at'] === 'string' &&
    typeof value['seq'] === 'number'
  );
}

function isReadMark(value: unknown): value is SensitiveReadMark {
  return (
    isRecord(value) &&
    (SENSITIVE_CLASSES as readonly string[]).includes(String(value['class'])) &&
    typeof value['lastAt'] === 'string' &&
    typeof value['lastSeq'] === 'number'
  );
}
