/**
 * The decision log: one JSON line for every flow rule that asked, denied or
 * (`decision: log`) only recorded its match, and one when the tool call it was made on is later seen to have run.
 *
 * It is the record of what the action layer decided and why, in a form that
 * can leave the machine: a record holds identifiers, classes and a decision,
 * and nothing a user or a tool wrote. That is a property of the record's type,
 * not of a filter applied afterwards. Every field is one of:
 *
 *   - a value from a closed vocabulary (decision, fact kinds, record type);
 *   - a rule's id and version;
 *   - a hash of the correlation key;
 *   - a hash of the host's event id (an auditor joins a record to the host's
 *     transcript by hashing the id found there);
 *   - the host's name, checked against a narrow character set and replaced by
 *     its hash when it does not fit;
 *   - a timestamp.
 *
 * A destination appears only as its kind, what the call carried, and the fact
 * that the user had not named it. No host, no path, no URL, no command.
 *
 * @module agent-threat-rules/flow/decision-log
 */

import { appendFileSync, mkdirSync, readdirSync, renameSync, statSync, unlinkSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { resolveSessionDir } from './file-store.js';
import type { ATRFlowDecision } from './types.js';

export { safeIdentifier, eventIdHash } from './store.js';

/** Overrides the decision log's path. */
export const DECISION_LOG_ENV_VAR = 'ATR_DECISION_LOG';
export const DECISION_LOG_VERSION = 1;

/** A flow rule asked, denied, or recorded its match (`log`). */
export interface DecisionRecord {
  readonly v: typeof DECISION_LOG_VERSION;
  readonly type: 'decision';
  readonly ts: string;
  /** Hash of the host's event id (eventIdHash); `none` when the event had no id. */
  readonly event_id_hash: string;
  readonly key_hash: string;
  readonly rule_id: string;
  readonly rule_version: number;
  readonly decision: ATRFlowDecision;
  /** The kinds of fact that satisfied the rule, for example `taint:web`. */
  readonly fact_kinds: readonly string[];
  /** The agent host that produced the event, for example `claude-code`. */
  readonly host: string;
  /** Whether the host was set to act on the decision (blocking on) when it was made. Always false for `log`. */
  readonly enforcing: boolean;
}

/**
 * The tool call a decision was made on was later reported as run. With
 * `enforcing` true on the decision, that is a person approving an `ask` (or a
 * host that ran the call despite a `deny`); with it false, the decision was
 * advisory and nothing was held back.
 */
export interface OutcomeRecord {
  readonly v: typeof DECISION_LOG_VERSION;
  readonly type: 'outcome';
  readonly ts: string;
  /** Hash of the host's event id (eventIdHash); `none` when the event had no id. */
  readonly event_id_hash: string;
  readonly key_hash: string;
  readonly rule_id: string;
  readonly rule_version: number;
  readonly decision: ATRFlowDecision;
  readonly observed: 'tool_ran';
  readonly host: string;
}

/**
 * An event whose facts could not be recorded because the store was held shut
 * or failed: the kinds of fact that were lost, so that an auditor can tell a
 * session that was quiet from one whose guard was blind.
 */
export interface UnrecordedRecord {
  readonly v: typeof DECISION_LOG_VERSION;
  readonly type: 'unrecorded';
  readonly ts: string;
  readonly event_id_hash: string;
  readonly key_hash: string;
  /** Kinds of fact the event carried and the store did not take (closed vocabulary). */
  readonly fact_kinds: readonly string[];
  /** Why: `store_blocked` or `store_error`. */
  readonly status: string;
  readonly host: string;
}

export type DecisionLogRecord = DecisionRecord | OutcomeRecord | UnrecordedRecord;

export interface DecisionLog {
  append(records: readonly DecisionLogRecord[]): Promise<void>;
}

/** Records kept in memory, for tests and for a host that ships them itself. */
export class InMemoryDecisionLog implements DecisionLog {
  private held: readonly DecisionLogRecord[] = [];

  async append(records: readonly DecisionLogRecord[]): Promise<void> {
    this.held = [...this.held, ...records];
  }

  records(): readonly DecisionLogRecord[] {
    return this.held;
  }
}

export interface FileDecisionLogOptions {
  /** The log file. Wins over the environment. */
  readonly path?: string;
  /** The session directory the default path is placed in. */
  readonly sessionDir?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  /** Size at which the file is renamed to `<path>.<time>` and a new one started. Default 10 MiB. */
  readonly maxBytes?: number;
  /** Rotated files kept; older ones are removed at the next rotation. Default 20. */
  readonly keepRotated?: number;
}

/** The decision log's path: the option, else ATR_DECISION_LOG, else `decisions.jsonl` in the session directory. */
export function resolveDecisionLogPath(options: FileDecisionLogOptions = {}): string {
  if (options.path !== undefined && options.path !== '') return options.path;
  const fromEnv = options.env?.[DECISION_LOG_ENV_VAR];
  if (fromEnv !== undefined && fromEnv.trim() !== '') return fromEnv;
  return join(resolveSessionDir(options.sessionDir, options.env), 'decisions.jsonl');
}

/**
 * A JSON Lines file, appended to. Each call writes its records in one
 * `write(2)` on a descriptor opened with O_APPEND, so lines from concurrent
 * hook processes do not interleave.
 */
export class FileDecisionLog implements DecisionLog {
  readonly path: string;
  private readonly maxBytes: number;
  private readonly keepRotated: number;

  constructor(options: FileDecisionLogOptions = {}) {
    this.path = resolveDecisionLogPath(options);
    this.maxBytes = options.maxBytes ?? 10 * 1024 * 1024;
    this.keepRotated = options.keepRotated ?? 20;
  }

  async append(records: readonly DecisionLogRecord[]): Promise<void> {
    if (records.length === 0) return;
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    this.rotateIfLarge();
    appendFileSync(this.path, records.map((r) => `${JSON.stringify(r)}\n`).join(''), { mode: 0o600 });
  }

  private rotateIfLarge(): void {
    try {
      // A name of its own for every rotated file: the log is a record, and an
      // earlier part of it is never written over.
      if (statSync(this.path).size < this.maxBytes) return;
      // The process id and a random part: two processes rotating in the same millisecond do not collide.
      renameSync(this.path, `${this.path}.${Date.now()}-${process.pid}-${Math.random().toString(36).slice(2, 8)}`);
      this.sweepRotated();
    } catch {
      // No file yet, or another process rotated it first.
    }
  }

  /** Keep the newest `keepRotated` rotated files; remove the rest. Never throws. */
  private sweepRotated(): void {
    try {
      const dir = dirname(this.path);
      const prefix = `${basename(this.path)}.`;
      const rotated = readdirSync(dir).filter((name) => name.startsWith(prefix) && /^\d+(?:-\d+-[a-z0-9]+)?$/.test(name.slice(prefix.length))).sort();
      for (const name of rotated.slice(0, Math.max(0, rotated.length - this.keepRotated))) unlinkSync(join(dir, name));
    } catch {
      // Housekeeping must not fail the event that triggered it.
    }
  }
}
