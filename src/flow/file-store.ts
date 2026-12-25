/**
 * Session facts on disk, for a guard that is a new process on every event.
 *
 * One JSON file per correlation key, named by the key's hash, in a directory
 * only the user can read (0700, files 0600; a directory that already exists
 * with wider permissions is narrowed).
 *
 *   Writes are atomic: the new document is written to a temporary file in the
 *   same directory and renamed over the old one, so a reader sees the old
 *   document or the new one, never half of one.
 *
 *   Writers are serialised by a lock file created with O_EXCL that holds its
 *   owner's process id, the time that process started and a random token. A
 *   writer that finds it held waits and retries. A lock is taken over when it
 *   is older than `lockCeilingMs` (30 s; a holder keeps it for well under a
 *   second), when its owner is no longer running or its process id now
 *   belongs to a later process, or when it names no owner and is older than
 *   `staleLockMs`. Taking over renames the lock away, which only one
 *   contender can do, and puts it back if what was renamed is not the lock
 *   that was judged. A holder checks its token is still in the lock just
 *   before it writes, and writes nothing if it is not. A writer that cannot
 *   get the lock in `lockTimeoutMs` throws FactStoreError('blocked'); it does
 *   not write without the lock.
 *
 *   A file that does not parse is moved aside (`<hash>.corrupt-<time>-<pid>`)
 *   under the lock and read as "no facts". Nothing is thrown for it: a damaged
 *   file must not stop the guard. The session's earlier facts are then gone,
 *   and `onRecover` reports each such file. A file written by an older schema
 *   version is migrated (src/flow/facts.ts) instead.
 *
 *   Old files are removed: a session not updated for `ttlMs`, and the oldest
 *   beyond `maxSessions`. The sweep runs at most once an hour, from update().
 *
 * SIZE. A document is bounded by its own caps, and `maxFileBytes` is above
 * that bound by default. When a smaller limit is set, what is given up, in
 * order, is: tool descriptions, then the oldest taint marks (never the newest
 * of a provenance), then pending decisions. The hosts and addresses the user
 * named and the record of the user's words are never trimmed; a document that
 * still does not fit is an error, not a quieter session.
 *
 * WHEN THE STORE CANNOT BE USED. Two errors, kept apart:
 *
 *   io        the store is not there or cannot be created.
 *   blocked   the store is there and held shut: the lock stayed held for the
 *             whole timeout, the facts path is a directory, or permission to
 *             read or write it is refused. An agent that wants the guard to
 *             forget can cause each of these with one command.
 *
 * The engine catches both, evaluates no flow rule for the event, and reports
 * `store_error` or `store_blocked`. What a host does then is its own policy;
 * `atr guard` is described in spec/atr-flow-v0.1.md §7.4.
 *
 * @module agent-threat-rules/flow/file-store
 */

import {
  chmodSync, closeSync, existsSync, linkSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync,
  unlinkSync, utimesSync, writeFileSync, writeSync,
} from 'node:fs';
import { spawnSync } from 'node:child_process';
import { homedir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { isSessionFacts, migrateFacts, trimTaints } from './facts.js';
import { FileUnrecordedJournal } from './journal.js';
import { FactStoreError, correlationKeyHash, type FactReducer, type SessionFactStore } from './store.js';
import type { SessionFacts } from './types.js';

/** Overrides the directory session facts are kept in. */
export const SESSION_DIR_ENV_VAR = 'ATR_SESSION_DIR';
/** Overrides ATR's state directory (default `~/.atr`); facts live in its `sessions` folder. */
export const STATE_DIR_ENV_VAR = 'ATR_HOME';

const HOUR_MS = 3_600_000;
/** Error codes that mean "it is there and I am not allowed". */
const REFUSED: ReadonlySet<string> = new Set(['EACCES', 'EPERM', 'EISDIR', 'ENOTDIR', 'ELOOP']);

export interface FileSessionFactStoreOptions {
  /** Directory to keep facts in. Wins over the environment. */
  readonly dir?: string;
  /** Environment to read the directory from when `dir` is not given. Default: none. */
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** A session not updated for this long is removed. Default 7 days. */
  readonly ttlMs?: number;
  /** Largest facts file written. Default 4 MiB, above what a document can reach. */
  readonly maxFileBytes?: number;
  /** Most session files kept. Default 2000. */
  readonly maxSessions?: number;
  /** How long a writer waits for the lock. Default 2000 ms. */
  readonly lockTimeoutMs?: number;
  /** Age at which a lock that names no live owner is taken to be abandoned. Default 10000 ms. */
  readonly staleLockMs?: number;
  /** Age at which any lock is taken to be abandoned, whoever it names. Default 30000 ms. */
  readonly lockCeilingMs?: number;
  /** Called with the file name each time a file is set aside or migrated. */
  readonly onRecover?: (file: string, reason: string) => void;
  /** Where the journal goes when the session directory cannot take it. Default: a sibling directory, `<dir>-journal`. */
  readonly fallbackJournalDir?: string;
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

const codeOf = (cause: unknown): string => (cause as NodeJS.ErrnoException | undefined)?.code ?? '';

/** An I/O failure as a store error: `blocked` when access was refused, `io` otherwise. */
function storeError(what: string, cause: unknown): FactStoreError {
  const code = codeOf(cause);
  const detail = code !== '' ? code : cause instanceof Error ? cause.message : String(cause);
  return new FactStoreError(REFUSED.has(code) ? 'blocked' : 'io', `${what}: ${detail}`, { cause });
}

/** When this process started, to the millisecond as well as the clock allows. */
const PROCESS_STARTED_MS = Math.round(Date.now() - process.uptime() * 1000);

/**
 * Whether the process now running under `pid` started at another time than
 * `started`: the id was reused. Asked of `ps`, only for a lock past the stale
 * age; when `ps` cannot answer, the ceiling decides instead.
 */
function startedOtherwise(pid: number, started: number): boolean {
  try {
    const out = spawnSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', timeout: 500 });
    const at = Date.parse((out.stdout ?? '').trim());
    return Number.isFinite(at) && Math.abs(at - started) > 2000;
  } catch {
    return false;
  }
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (cause) {
    return codeOf(cause) === 'EPERM'; // it exists and belongs to someone else
  }
}

export class FileSessionFactStore implements SessionFactStore {
  readonly dir: string;
  /** The journal for facts this store could not take: in its directory, else in a sibling directory. */
  readonly journal: FileUnrecordedJournal;
  /** The directory that journal falls back to; part of the guard's state. */
  readonly fallbackJournalDir: string;
  private readonly ttlMs: number;
  private readonly maxFileBytes: number;
  private readonly maxSessions: number;
  private readonly lockTimeoutMs: number;
  private readonly staleLockMs: number;
  private readonly lockCeilingMs: number;
  private readonly onRecover: (file: string, reason: string) => void;
  private readonly now: () => number;

  constructor(options: FileSessionFactStoreOptions = {}) {
    this.dir = resolveSessionDir(options.dir, options.env);
    this.fallbackJournalDir = options.fallbackJournalDir ?? `${this.dir}-journal`;
    this.journal = new FileUnrecordedJournal([this.dir, this.fallbackJournalDir]);
    this.ttlMs = options.ttlMs ?? 7 * 24 * HOUR_MS;
    this.maxFileBytes = options.maxFileBytes ?? 4 * 1024 * 1024;
    this.maxSessions = options.maxSessions ?? 2000;
    this.lockTimeoutMs = options.lockTimeoutMs ?? 2000;
    this.staleLockMs = options.staleLockMs ?? 10_000;
    this.lockCeilingMs = Math.max(options.lockCeilingMs ?? 30_000, this.staleLockMs);
    this.onRecover = options.onRecover ?? (() => undefined);
    this.now = options.now ?? Date.now;
  }

  /** The facts under a key. Reads only: a damaged or older file is reported and left where it is. */
  async load(correlationKey: string): Promise<SessionFacts | null> {
    return this.read(this.fileOf(correlationKey), false);
  }

  async update(correlationKey: string, reducer: FactReducer): Promise<SessionFacts> {
    const file = this.fileOf(correlationKey);
    this.ensureDir();
    const lock = `${file}.lock`;
    const { token, tookOver } = this.acquire(lock);
    // A lock that had to be taken over was held by something that is gone or stuck: what that
    // held back is unknown, so the session counts as having read untrusted content.
    if (tookOver) this.journal.append(correlationKey, { at: new Date(this.now()).toISOString(), kinds: ['blocked_seen'] });
    try {
      const next = this.fit(reducer(this.read(file, true)));
      const body = JSON.stringify(next);
      // A lock judged abandoned by mistake (a holder paused past the ceiling)
      // may have been taken over: write only while the lock is still ours.
      this.confirmHeld(lock, token);
      this.writeAtomic(file, body);
      return next;
    } finally {
      this.release(lock, token);
      this.sweepIfDue();
    }
  }

  private fileOf(correlationKey: string): string {
    if (typeof correlationKey !== 'string' || correlationKey === '') {
      throw new FactStoreError('invalid_key', 'a correlation key must be a non-empty string');
    }
    return join(this.dir, `${correlationKeyHash(correlationKey)}.json`);
  }

  /** Create the directory for the user alone, and narrow one that exists with wider permissions. */
  private ensureDir(): void {
    try {
      mkdirSync(this.dir, { recursive: true, mode: 0o700 });
      const narrow = [this.dir, ...(basename(dirname(this.dir)) === '.atr' ? [dirname(this.dir)] : [])];
      for (const path of narrow) {
        if (process.platform !== 'win32' && (statSync(path).mode & 0o077) !== 0) chmodSync(path, 0o700);
      }
    } catch (cause) {
      throw storeError('cannot prepare the session directory', cause);
    }
  }

  /**
   * The facts in a file; null when it is absent or damaged. `repair` is true
   * under the lock: only then is a damaged file moved aside.
   */
  private read(file: string, repair: boolean): SessionFacts | null {
    let raw: string;
    try {
      raw = readFileSync(file, 'utf8');
    } catch (cause) {
      if (codeOf(cause) === 'ENOENT') return null;
      throw storeError('cannot read session facts', cause);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return this.damaged(file, 'not valid JSON', repair);
    }
    if (isSessionFacts(parsed)) return parsed;
    const migrated = migrateFacts(parsed);
    if (migrated === null) return this.damaged(file, 'not session facts of a known schema version', repair);
    this.onRecover(file, 'migrated from an older schema version');
    return migrated;
  }

  private damaged(file: string, reason: string, repair: boolean): null {
    if (repair) {
      const aside = `${file.replace(/\.json$/, '')}.corrupt-${this.now()}-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
      try {
        renameSync(file, aside);
      } catch {
        // Could not be moved; the document written next replaces it.
      }
    }
    this.onRecover(file, reason);
    return null;
  }

  /** Make a document fit `maxFileBytes`. See the module note for what may be given up. */
  private fit(facts: SessionFacts): SessionFacts {
    let fitted = facts;
    const tooBig = (): boolean => Buffer.byteLength(JSON.stringify(fitted), 'utf8') > this.maxFileBytes;
    if (tooBig() && Object.keys(fitted.toolDescriptions).length > 0) {
      const dropped = Object.keys(fitted.toolDescriptions).length;
      fitted = { ...fitted, toolDescriptions: {}, counters: { ...fitted.counters, toolDescriptionsDropped: fitted.counters.toolDescriptionsDropped + dropped } };
    }
    while (tooBig()) {
      const kept = trimTaints(fitted.taints, Math.floor(fitted.taints.length / 2));
      if (kept.length === fitted.taints.length) break;
      const dropped = fitted.taints.length - kept.length;
      fitted = { ...fitted, taints: kept, counters: { ...fitted.counters, taintsDropped: fitted.counters.taintsDropped + dropped } };
    }
    if (tooBig() && fitted.pendingDecisions.length > 0) fitted = { ...fitted, pendingDecisions: [] };
    if (tooBig()) throw new FactStoreError('io', `session facts do not fit in ${this.maxFileBytes} bytes`);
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
      throw storeError('cannot write session facts', cause);
    }
  }

  /** Take the lock. Returns the token written into it, by which the holder knows it is still its own. */
  private acquire(lock: string): { readonly token: string; readonly tookOver: boolean } {
    const deadline = this.now() + this.lockTimeoutMs;
    const token = `${process.pid} ${PROCESS_STARTED_MS} ${Math.random().toString(36).slice(2, 12)}`;
    let tookOver = false;
    for (let attempt = 0; ; attempt++) {
      if (this.tryCreate(lock, token)) return { token, tookOver };
      // The deadline is checked before every retry, including the one after a
      // takeover: a lock that keeps coming back must end here, not in a loop.
      if (this.now() >= deadline) {
        throw new FactStoreError('blocked', `session facts stayed locked for ${this.lockTimeoutMs} ms`);
      }
      if (this.takeOverIfAbandoned(lock)) tookOver = true;
      else sleepSync(Math.min(5 + attempt * 5, 50));
    }
  }

  /** Create the lock with this process's id, start time and a token in it. False when it exists. */
  private tryCreate(lock: string, token: string): boolean {
    let fd: number;
    try {
      fd = openSync(lock, 'wx', 0o600);
    } catch (cause) {
      if (codeOf(cause) === 'EEXIST') return false;
      throw storeError('cannot create the session lock', cause);
    }
    try {
      writeSync(fd, token);
    } finally {
      closeSync(fd);
    }
    return true;
  }

  /**
   * Whether the lock as it is now belongs to nobody. A lock is abandoned when
   * it is older than the ceiling, whoever it names (a holder updates it in well
   * under a second, and a process id can be reused); when the process it
   * names is not running; when that process id now belongs to a process that
   * started later than the lock's owner did; or when it names no owner and is
   * older than `staleLockMs`.
   */
  private abandoned(lock: string): { ino: number } | null {
    try {
      const stat = statSync(lock);
      if (!stat.isFile()) return null;
      const age = this.now() - stat.mtimeMs;
      if (age > this.lockCeilingMs) return { ino: stat.ino };
      const [pidText, startedText] = readFileSync(lock, 'utf8').trim().split(/\s+/);
      const pid = Number.parseInt(pidText ?? '', 10);
      if (!(Number.isSafeInteger(pid) && pid > 0)) return age < this.staleLockMs ? null : { ino: stat.ino };
      if (!isAlive(pid)) return { ino: stat.ino };
      const started = Number.parseInt(startedText ?? '', 10);
      return age > this.staleLockMs && Number.isSafeInteger(started) && startedOtherwise(pid, started) ? { ino: stat.ino } : null;
    } catch {
      return null; // gone or unreadable: the next attempt to create it decides
    }
  }

  /** Throw unless the lock still holds this writer's token. */
  private confirmHeld(lock: string, token: string): void {
    let held = '';
    try {
      held = readFileSync(lock, 'utf8').trim();
    } catch {
      held = '';
    }
    if (held !== token) throw new FactStoreError('blocked', 'the session lock was taken over before the write');
  }

  /**
   * Take an abandoned lock out of the way. Renaming is atomic, so of several
   * contenders one wins. If what was renamed is not the lock that was judged
   * (its owner released it and another writer took it in between), it is put
   * back. True when the way is clear to try creating the lock again at once.
   */
  private takeOverIfAbandoned(lock: string): boolean {
    const judged = this.abandoned(lock);
    if (judged === null) return false;
    const aside = `${lock}.stale-${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
    try {
      renameSync(lock, aside);
    } catch {
      return false; // another contender took it, or it cannot be moved: wait
    }
    try {
      if (statSync(aside).ino !== judged.ino) linkSync(aside, lock);
    } catch {
      // A newer lock is already in place; ours to leave alone.
    }
    try {
      unlinkSync(aside);
    } catch {
      // Left for the sweep.
    }
    return true;
  }

  private release(lock: string, token: string): void {
    try {
      if (readFileSync(lock, 'utf8').trim() === token) unlinkSync(lock);
    } catch {
      // Taken over as abandoned by another process; nothing of ours to release.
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
        const stat = statSync(join(this.dir, name));
        return stat.isFile() ? [{ name, mtimeMs: stat.mtimeMs }] : [];
      } catch {
        return [];
      }
    });
    const sessions = entries.filter((e) => /^[0-9a-f]{32}\.json$/.test(e.name)).sort((a, b) => b.mtimeMs - a.mtimeMs);
    const leftovers = entries.filter((e) => /\.(?:tmp|lock)$|\.corrupt-[\w-]+$|\.stale-[\w-]+$/.test(e.name));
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
