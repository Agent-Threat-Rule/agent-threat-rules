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
 *   blocked_seen             a taint mark: the store or the journal was
 *                            interfered with (a lock taken over, a journal
 *                            file that is not a regular file or is oversize),
 *                            so what came in meanwhile is unknown
 *
 * Each fold errs toward asking. Appending needs no lock: one new file per
 * event. A journal is tried in each directory in turn (the
 * session directory, then a sibling `<sessions>-journal`), so that taking
 * the session directory away does not lose the line; both are part of the
 * guard's state (src/flow/guard-off.ts). When no journal can be written the
 * evaluation says so (`unrecorded` with `journal_failed`).
 *
 * @module agent-threat-rules/flow/journal
 */

import { randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readSync, renameSync, unlinkSync, writeSync } from 'node:fs';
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

/**
 * A journal of files in each of `dirs`, one file per entry, each named by the
 * correlation key's hash and a random suffix, created new (O_EXCL) and never
 * through a link (O_NOFOLLOW). A name nobody can guess cannot be planted in
 * advance as a directory, a link to /dev/null, or a file padded so that the
 * real line falls past what is read. What `drain` finds under the key's
 * prefix that is not a regular file, or is longer than an entry can be, is
 * taken as evidence that the journal was tampered with, and folded as
 * untrusted content (`blocked_seen`).
 */
export class FileUnrecordedJournal implements UnrecordedJournal {
  constructor(private readonly dirs: readonly string[]) {}

  append(correlationKey: string, entry: UnrecordedEntry): boolean {
    const line = `${JSON.stringify({ at: entry.at, kinds: entry.kinds })}\n`;
    const name = `${correlationKeyHash(correlationKey)}.journal-${process.pid}-${randomBytes(6).toString('hex')}`;
    for (const dir of this.dirs) {
      try {
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        const fd = openSync(join(dir, name), constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
        try {
          writeSync(fd, line);
        } finally {
          closeSync(fd);
        }
        return true;
      } catch {
        // Try the next place.
      }
    }
    return false;
  }

  drain(correlationKey: string): readonly UnrecordedEntry[] {
    const prefix = `${correlationKeyHash(correlationKey)}.journal`;
    return this.dirs.flatMap((dir) => {
      let names: string[];
      try {
        names = readdirSync(dir).filter((n) => n.startsWith(prefix) && !n.includes('.taking-'));
      } catch {
        return [];
      }
      return names.flatMap((name) => takeEntry(join(dir, name)));
    });
  }
}

/** Evidence that the journal was interfered with: counted as untrusted content of unknown origin. */
const TAMPERED: UnrecordedEntry = { at: new Date(0).toISOString(), kinds: ['blocked_seen'] };

/** Read one journal file and remove it. Anything but a regular file of a sane size is evidence of tampering. */
function takeEntry(file: string): readonly UnrecordedEntry[] {
  let stat;
  try {
    stat = lstatSync(file);
  } catch {
    return [];
  }
  if (!stat.isFile()) return [TAMPERED];
  const taken = `${file}.taking-${process.pid}-${randomBytes(4).toString('hex')}`;
  try {
    renameSync(file, taken); // later appends use new names
  } catch {
    return [TAMPERED];
  }
  try {
    const fd = openSync(taken, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const size = fstatSync(fd).size;
      const length = Math.min(size, MAX_JOURNAL_BYTES);
      const buffer = Buffer.alloc(length);
      readSync(fd, buffer, 0, length, size - length); // the end of an oversize file, where the last line is
      const entries = parseLines(buffer.toString('utf8'));
      return size > MAX_JOURNAL_BYTES ? [...entries, TAMPERED] : entries;
    } finally {
      closeSync(fd);
    }
  } catch {
    return [TAMPERED];
  } finally {
    try {
      unlinkSync(taken);
    } catch {
      // Left for the store's sweep.
    }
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
