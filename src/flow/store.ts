/**
 * Where session facts are kept between events.
 *
 * A store is keyed by a CORRELATION KEY: an opaque string the host supplies so
 * that the events of one piece of work share it. ATR does not define what it
 * is. Claude Code's session id is one; a host with no sessions passes a
 * conversation id or a key it derives from the client process and workspace.
 * A store never keeps the key itself, only a hash of it.
 *
 * Two implementations ship: InMemorySessionFactStore here, for tests and for a
 * host that lives as long as its sessions, and FileSessionFactStore
 * (src/flow/file-store.ts), for a hook that is a new process on every event.
 *
 * @module agent-threat-rules/flow/store
 */

import { createHash } from 'node:crypto';
import type { SessionFacts } from './types.js';

/** Folds a change into the facts held under a key. `current` is null when nothing is held. */
export type FactReducer = (current: SessionFacts | null) => SessionFacts;

import type { UnrecordedJournal } from './journal.js';

export interface SessionFactStore {
  /** The facts held under the key, or null. A corrupted record reads as null. */
  load(correlationKey: string): Promise<SessionFacts | null>;
  /**
   * Read, change and write the facts under the key as one step: no other
   * writer's change may be lost between the read and the write.
   */
  update(correlationKey: string, reducer: FactReducer): Promise<SessionFacts>;
  /**
   * Where facts are kept that this store could not take when it was blocked,
   * until it can (src/flow/journal.ts). Optional: a store without one loses them.
   */
  readonly journal?: UnrecordedJournal;
}

/** Why a store could not do what it was asked. */
/**
 *   io           the store is not there or cannot be created
 *   blocked      the store is there and held shut (a lock that stays held, a
 *                directory in place of the facts file, permission refused)
 *   invalid_key  the correlation key is not a non-empty string
 */
export type FactStoreErrorCode = 'blocked' | 'io' | 'invalid_key';

export class FactStoreError extends Error {
  constructor(
    readonly code: FactStoreErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = 'FactStoreError';
  }
}

/** The hash a correlation key is stored and logged under: 32 hex characters of SHA-256. */
export function correlationKeyHash(correlationKey: string): string {
  return createHash('sha256').update(correlationKey, 'utf8').digest('hex').slice(0, 32);
}

const DEFAULT_MAX_SESSIONS = 10_000;

/** Facts in process memory. Lost when the process ends. */
export class InMemorySessionFactStore implements SessionFactStore {
  private readonly sessions = new Map<string, SessionFacts>();

  constructor(private readonly maxSessions: number = DEFAULT_MAX_SESSIONS) {}

  async load(correlationKey: string): Promise<SessionFacts | null> {
    return this.sessions.get(correlationKeyHash(correlationKey)) ?? null;
  }

  async update(correlationKey: string, reducer: FactReducer): Promise<SessionFacts> {
    const key = correlationKeyHash(correlationKey);
    const next = reducer(this.sessions.get(key) ?? null);
    // Re-insert so the map's order is least recently updated first.
    this.sessions.delete(key);
    this.sessions.set(key, next);
    if (this.sessions.size > this.maxSessions) {
      const oldest = this.sessions.keys().next().value;
      if (oldest !== undefined) this.sessions.delete(oldest);
    }
    return next;
  }

  /** How many correlation keys hold facts. */
  size(): number {
    return this.sessions.size;
  }
}

const SAFE_IDENTIFIER = /^[A-Za-z0-9_.:-]{1,128}$/;

/**
 * An identifier as it may be stored or logged: itself when it is a plain token,
 * otherwise a hash of it. A host-supplied id is data from outside; this keeps
 * free text from riding into the store or the decision log through it.
 */
export function safeIdentifier(value: string): string {
  return SAFE_IDENTIFIER.test(value)
    ? value
    : `h:${createHash('sha256').update(value, 'utf8').digest('hex').slice(0, 24)}`;
}

/**
 * The form an event id is stored and logged in: 24 hex characters of its
 * SHA-256. An event id comes from the host (Claude Code's tool_use_id) and is
 * an identifier, but nothing guarantees what a host puts in one, so it is never
 * kept as written. A record can still be joined to the host's own transcript by
 * hashing the id found there.
 */
export function eventIdHash(eventId: string): string {
  return createHash('sha256').update(eventId, 'utf8').digest('hex').slice(0, 24);
}
