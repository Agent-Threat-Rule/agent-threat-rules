/**
 * Facts that a held-shut store could not take, kept until it can.
 *
 * When the session fact store is blocked (its lock held, its file replaced by
 * a directory, its permissions taken away), an event's facts are not
 * recorded. A web page read at that moment would otherwise leave no taint, and
 * the next call, once the store works again, would be judged as if nothing
 * had come in. So the kinds of fact that were lost are appended, outside the
 * lock, to a small journal next to the store, and the next update that gets
 * the lock folds them in (src/flow/runtime.ts):
 *
 *   taint:<provenance>       a taint mark of that provenance
 *   sensitive_read:<class>   a read of that class
 *   user_prompt              the record of what the user named is marked as
 *                            missing forms: values it lacks are not named
 *   file_written             the list of files written after taint is marked
 *                            as overflowed: any later run of a file asks
 *   git_remote_change        remote names stop exempting pushes
 *
 * Each fold errs toward asking. Appending needs no lock: one line per event,
 * written with O_APPEND. A journal is tried in each directory in turn (the
 * session directory, then a sibling `<sessions>-journal`), so that taking
 * the session directory away does not lose the line; both are part of the
 * guard's state (src/flow/guard-off.ts). When no journal can be written the
 * evaluation says so (`unrecorded` with `journal_failed`).
 *
 * @module agent-threat-rules/flow/journal
 */

import { appendFileSync, chmodSync, mkdirSync, readFileSync, renameSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { correlationKeyHash } from './store.js';

export interface UnrecordedEntry {
  readonly at: string;
  readonly kinds: readonly string[];
}

export interface UnrecordedJournal {
  /** Append one event's lost kinds. False when no journal could be written. */
  append(correlationKey: string, entry: UnrecordedEntry): boolean;
  /** Take every entry kept for a key, and remove them. Never throws. */
  drain(correlationKey: string): readonly UnrecordedEntry[];
}

const MAX_JOURNAL_BYTES = 262_144;
const KIND = /^[a-z_]+(?::[a-z_]+)?$/;

function parseLines(text: string): readonly UnrecordedEntry[] {
  return text.slice(0, MAX_JOURNAL_BYTES).split('\n').flatMap((line) => {
    try {
      const value = JSON.parse(line) as { at?: unknown; kinds?: unknown };
      const kinds = Array.isArray(value.kinds) ? value.kinds.filter((k): k is string => typeof k === 'string' && KIND.test(k)) : [];
      return typeof value.at === 'string' && kinds.length > 0 ? [{ at: value.at.slice(0, 40), kinds }] : [];
    } catch {
      return [];
    }
  });
}

/** A journal of files named by the correlation key's hash, in each of `dirs`. */
export class FileUnrecordedJournal implements UnrecordedJournal {
  constructor(private readonly dirs: readonly string[]) {}

  append(correlationKey: string, entry: UnrecordedEntry): boolean {
    const line = `${JSON.stringify({ at: entry.at, kinds: entry.kinds })}\n`;
    for (const dir of this.dirs) {
      try {
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        chmodSync(dir, 0o700);
        appendFileSync(join(dir, `${correlationKeyHash(correlationKey)}.journal`), line, { mode: 0o600, flag: 'a' });
        return true;
      } catch {
        // Try the next place.
      }
    }
    return false;
  }

  drain(correlationKey: string): readonly UnrecordedEntry[] {
    const name = `${correlationKeyHash(correlationKey)}.journal`;
    return this.dirs.flatMap((dir) => {
      const file = join(dir, name);
      const taken = `${file}.${process.pid}-${Math.random().toString(36).slice(2, 8)}`;
      try {
        renameSync(file, taken); // later appends start a new file
      } catch {
        return [];
      }
      try {
        return parseLines(readFileSync(taken, 'utf8'));
      } catch {
        return [];
      } finally {
        try {
          unlinkSync(taken);
        } catch {
          // Left for the store's sweep.
        }
      }
    });
  }
}

/** A journal held in memory, for tests and long-lived hosts. */
export class InMemoryUnrecordedJournal implements UnrecordedJournal {
  private readonly held = new Map<string, UnrecordedEntry[]>();

  append(correlationKey: string, entry: UnrecordedEntry): boolean {
    this.held.set(correlationKey, [...(this.held.get(correlationKey) ?? []), entry]);
    return true;
  }

  drain(correlationKey: string): readonly UnrecordedEntry[] {
    const entries = this.held.get(correlationKey) ?? [];
    this.held.delete(correlationKey);
    return entries;
  }
}
