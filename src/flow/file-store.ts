/**
 * Session facts on disk, for a guard that is a new process on every event.
 *
 * One JSON file per correlation key, named by the key's hash, in a directory
 * only the user can read (0700, files 0600).
 *
 *   Writes are atomic: the new document is written to a temporary file in the
 *   same directory and renamed over the old one, so a reader sees the old
 *   document or the new one, never half of one.
 *
 *   Writers are serialised by a lock file created with O_EXCL. A hook process
 *   that finds it held waits and retries; a lock older than `staleLockMs`
 *   belongs to a process that died and is taken over. A writer that cannot get
 *   the lock in `lockTimeoutMs` throws FactStoreError('lock_timeout') instead
 *   of writing without it.
 *
 *   A file that does not parse, or is not this schema version, is moved aside
 *   (`<hash>.corrupt-<time>`) and read as "no facts". Nothing is thrown for it:
 *   a damaged file must not stop the guard. The cost is stated, not hidden: the
 *   session's earlier facts are gone, so flow rules that needed them do not
 *   fire until new ones accumulate. `onRecover` reports each such file.
 *
 *   Old files are removed: a session not updated for `ttlMs`, and the oldest
 *   beyond `maxSessions`. The sweep runs at most once an hour, from update().
 *
 * FAILING OPEN. An I/O error or a lock timeout throws FactStoreError. The
 * engine catches it, evaluates no flow rule for that event, and reports
 * `store_error` (FlowStatus); pattern rules are unaffected. What a host does
 * with that is its own policy: `atr guard` treats it as a guard error, which
 * is allowed through by default and denied under `--fail-open false`.
 *
 * @module agent-threat-rules/flow/file-store
 */

import {
  closeSync, existsSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync, unlinkSync,
  utimesSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { isSessionFacts } from './facts.js';
import { USER_TERM_HASH_HEX } from './named.js';
import { FactStoreError, correlationKeyHash, type FactReducer, type SessionFactStore } from './store.js';
import type { SessionFacts } from './types.js';

/** Overrides the directory session facts are kept in. */
export const SESSION_DIR_ENV_VAR = 'ATR_SESSION_DIR';
/** Overrides ATR's state directory (default `~/.atr`); facts live in its `sessions` folder. */
export const STATE_DIR_ENV_VAR = 'ATR_HOME';

const HOUR_MS = 3_600_000;

export interface FileSessionFactStoreOptions {
  /** Directory to keep facts in. Wins over the environment. */
  readonly dir?: string;
  /** Environment to read the directory from when `dir` is not given. Default: none. */
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** A session not updated for this long is removed. Default 7 days. */
  readonly ttlMs?: number;
  /** Largest facts file written; older taint marks are dropped to fit. Default 256 KiB. */
  readonly maxFileBytes?: number;
  /** Most session files kept. Default 2000. */
  readonly maxSessions?: number;
  /** How long a writer waits for the lock. Default 2000 ms. */
  readonly lockTimeoutMs?: number;
  /** Age at which a lock is taken to be abandoned. Default 10000 ms. */
  readonly staleLockMs?: number;
  /** Called with the file name each time a corrupted file is set aside. */
  readonly onRecover?: (file: string, reason: string) => void;
  /** Clock, for tests. */
  readonly now?: () => number;
}

/**
 * The directory session facts are kept in: the `dir` option, else
 * ATR_SESSION_DIR, else `sessions` under ATR_HOME, else `~/.atr/sessions`.
 */
export function resolveSessionDir(
  dir: string | undefined,
  env: Readonly<Record<string, string | undefined>> = {},
): string {
  if (dir !== undefined && dir !== '') return dir;
  const fromEnv = env[SESSION_DIR_ENV_VAR];
  if (fromEnv !== undefined && fromEnv.trim() !== '') return fromEnv;
  const state = env[STATE_DIR_ENV_VAR];
  return join(state !== undefined && state.trim() !== '' ? state : join(homedir(), '.atr'), 'sessions');
}

const sleepCell = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms: number): void {
  Atomics.wait(sleepCell, 0, 0, ms);
}

export class FileSessionFactStore implements SessionFactStore {
  readonly dir: string;
  private readonly ttlMs: number;
  private readonly maxFileBytes: number;
  private readonly maxSessions: number;
  private readonly lockTimeoutMs: number;
  private readonly staleLockMs: number;
  private readonly onRecover: (file: string, reason: string) => void;
  private readonly now: () => number;

  constructor(options: FileSessionFactStoreOptions = {}) {
    this.dir = resolveSessionDir(options.dir, options.env);
    this.ttlMs = options.ttlMs ?? 7 * 24 * HOUR_MS;
    this.maxFileBytes = options.maxFileBytes ?? 256 * 1024;
    this.maxSessions = options.maxSessions ?? 2000;
    this.lockTimeoutMs = options.lockTimeoutMs ?? 2000;
    this.staleLockMs = options.staleLockMs ?? 10_000;
    this.onRecover = options.onRecover ?? (() => undefined);
    this.now = options.now ?? Date.now;
  }

  async load(correlationKey: string): Promise<SessionFacts | null> {
    return this.read(this.fileOf(correlationKey));
  }

  async update(correlationKey: string, reducer: FactReducer): Promise<SessionFacts> {
    const file = this.fileOf(correlationKey);
    this.ensureDir();
    const lock = `${file}.lock`;
    this.acquire(lock);
    try {
      const next = this.fit(reducer(this.read(file)));
      this.writeAtomic(file, JSON.stringify(next));
      return next;
    } finally {
      this.release(lock);
      this.sweepIfDue();
    }
  }

  private fileOf(correlationKey: string): string {
    if (typeof correlationKey !== 'string' || correlationKey === '') {
      throw new FactStoreError('invalid_key', 'a correlation key must be a non-empty string');
    }
    return join(this.dir, `${correlationKeyHash(correlationKey)}.json`);
  }

  private ensureDir(): void {
    try {
      mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    } catch (cause) {
      throw new FactStoreError('io', `cannot create the session directory: ${describe(cause)}`, { cause });
    }
  }

  /** The facts in a file; null when it is absent or was set aside as corrupted. */
  private read(file: string): SessionFacts | null {
    let raw: string;
    try {
      raw = readFileSync(file, 'utf8');
    } catch (cause) {
      if ((cause as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw new FactStoreError('io', `cannot read session facts: ${describe(cause)}`, { cause });
    }
    try {
      const parsed: unknown = JSON.parse(raw);
      if (isSessionFacts(parsed)) return parsed;
      this.setAside(file, 'not session facts of this schema version');
    } catch {
      this.setAside(file, 'not valid JSON');
    }
    return null;
  }

  private setAside(file: string, reason: string): void {
    try {
      renameSync(file, `${file.replace(/\.json$/, '')}.corrupt-${this.now()}`);
    } catch {
      // Another process already moved it. The file is read as empty either way.
    }
    this.onRecover(file, reason);
  }

  /** Drop the oldest taint marks, then the oldest user destinations, until the document fits. */
  private fit(facts: SessionFacts): SessionFacts {
    let fitted = facts;
    while (Buffer.byteLength(JSON.stringify(fitted), 'utf8') > this.maxFileBytes) {
      const half = <T>(list: readonly T[]): readonly T[] => list.slice(Math.ceil(list.length / 2));
      if (fitted.taints.length > 1) {
        const kept = half(fitted.taints);
        const dropped = fitted.taints.length - kept.length;
        fitted = { ...fitted, taints: kept, counters: { ...fitted.counters, taintsDropped: fitted.counters.taintsDropped + dropped } };
      } else if (fitted.userDestinations.hosts.length + fitted.userDestinations.emails.length > 1) {
        fitted = { ...fitted, userDestinations: { hosts: half(fitted.userDestinations.hosts), emails: half(fitted.userDestinations.emails) } };
      } else if (fitted.userTerms.hashes.length > USER_TERM_HASH_HEX) {
        // Keep the earliest half: the first prompts state the task. What goes is counted, and
        // the record is then incomplete (namedOrUnknown in src/flow/named.ts).
        const total = fitted.userTerms.hashes.length / USER_TERM_HASH_HEX;
        const kept = Math.floor(total / 2);
        fitted = {
          ...fitted,
          userTerms: { key: fitted.userTerms.key, hashes: fitted.userTerms.hashes.slice(0, kept * USER_TERM_HASH_HEX) },
          counters: { ...fitted.counters, userTermsDropped: fitted.counters.userTermsDropped + (total - kept) },
        };
      } else if (Object.keys(fitted.toolDescriptions).length > 0) {
        fitted = { ...fitted, toolDescriptions: {} };
      } else {
        throw new FactStoreError('io', `session facts do not fit in ${this.maxFileBytes} bytes`);
      }
    }
    return fitted;
  }

  private writeAtomic(file: string, body: string): void {
    const temporary = `${file}.${process.pid}.${this.now()}.tmp`;
    try {
      writeFileSync(temporary, body, { mode: 0o600 });
      renameSync(temporary, file);
    } catch (cause) {
      try {
        unlinkSync(temporary);
      } catch {
        // Nothing was written, or it is already gone.
      }
      throw new FactStoreError('io', `cannot write session facts: ${describe(cause)}`, { cause });
    }
  }

  private acquire(lock: string): void {
    const deadline = this.now() + this.lockTimeoutMs;
    for (let attempt = 0; ; attempt++) {
      try {
        closeSync(openSync(lock, 'wx', 0o600));
        return;
      } catch (cause) {
        if ((cause as NodeJS.ErrnoException).code !== 'EEXIST') {
          throw new FactStoreError('io', `cannot create the session lock: ${describe(cause)}`, { cause });
        }
      }
      // The deadline is checked before every retry, including the retry after a
      // stale lock was removed: a lock that can be seen but not removed must
      // end in lock_timeout, not in a loop.
      if (this.now() >= deadline) {
        throw new FactStoreError('lock_timeout', `session facts stayed locked for ${this.lockTimeoutMs} ms`);
      }
      if (this.lockIsStale(lock)) continue;
      sleepSync(Math.min(5 + attempt * 5, 50));
    }
  }

  /** Remove a lock whose holder is taken to have died. True when it was removed. */
  private lockIsStale(lock: string): boolean {
    try {
      if (this.now() - statSync(lock).mtimeMs < this.staleLockMs) return false;
      unlinkSync(lock);
      return true;
    } catch {
      return true; // The holder released it between our open and our stat.
    }
  }

  private release(lock: string): void {
    try {
      unlinkSync(lock);
    } catch {
      // Taken over as stale by another process; nothing to release.
    }
  }

  /** Run the sweep when the marker file says an hour has passed. Never throws. */
  private sweepIfDue(): void {
    const marker = join(this.dir, '.sweep');
    try {
      const last = existsSync(marker) ? statSync(marker).mtimeMs : 0;
      if (this.now() - last < HOUR_MS) return;
      writeFileSync(marker, '', { mode: 0o600 });
      const stamp = new Date(this.now());
      utimesSync(marker, stamp, stamp);
      this.sweep();
    } catch {
      // Housekeeping must not fail the event that triggered it.
    }
  }

  /** Remove expired sessions, leftovers of crashed writers, and the oldest sessions beyond the cap. */
  sweep(): number {
    const now = this.now();
    const entries = readdirSync(this.dir).flatMap((name) => {
      try {
        return [{ name, mtimeMs: statSync(join(this.dir, name)).mtimeMs }];
      } catch {
        return [];
      }
    });
    const sessions = entries.filter((e) => /^[0-9a-f]{32}\.json$/.test(e.name)).sort((a, b) => b.mtimeMs - a.mtimeMs);
    const leftovers = entries.filter((e) => /\.(?:tmp|lock)$|\.corrupt-\d+$/.test(e.name));
    const doomed = [
      ...sessions.filter((e, i) => now - e.mtimeMs > this.ttlMs || i >= this.maxSessions),
      ...leftovers.filter((e) => now - e.mtimeMs > Math.max(this.staleLockMs, HOUR_MS)),
    ];
    let removed = 0;
    for (const entry of doomed) {
      try {
        unlinkSync(join(this.dir, entry.name));
        removed += 1;
      } catch {
        // Already gone.
      }
    }
    return removed;
  }
}

function describe(cause: unknown): string {
  const code = (cause as NodeJS.ErrnoException | undefined)?.code;
  return code ?? (cause instanceof Error ? cause.message : String(cause));
}
