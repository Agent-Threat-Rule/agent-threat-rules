/**
 * Whether a write to an agent settings file weakens the guard's own hook
 * entries.
 *
 * Text patterns catch a hook list emptied or `disableAllHooks` set. They do
 * not catch an entry that is still there and no longer does its job: a
 * matcher narrowed from every tool to `Read`, the guard moved from
 * `PreToolUse` to another event, `true ||` put in front of its command, a
 * flag added that weakens it (`--no-session-facts`, `--facts-only` on the
 * event that judges tool calls, `--no-blocking`) or a rule directory changed.
 * So the file is read as it is now (the host supplies the reader), the new
 * content is computed from the call (a whole write, or its string
 * replacements applied), both are parsed, and the guard's entries are
 * compared: event, matcher and command. Every entry there now must be there
 * afterwards, the same. New guard entries may be added. A new content that
 * does not parse as JSON drops them all.
 *
 * Without a reader, or when the file has no guard entry now, this says
 * nothing; the text patterns still apply.
 *
 * @module agent-threat-rules/flow/hook-entries
 */

import type { FileEdit } from './paths.js';

const MAX_SETTINGS = 1_048_576;
const GUARD_COMMAND = /agent-threat-rules|\batr\s+guard\b|[\\/]dist[\\/]cli\.js(?:\\?["'])?\s+guard\b/i;

interface GuardEntry {
  readonly event: string;
  readonly matcher: string;
  readonly command: string;
  /** The entry's `timeout`, in seconds, when it sets one. */
  readonly timeout?: number;
}

/** Below this many seconds a hook's timeout cuts the guard short of its own 5-second budget. */
export const MIN_GUARD_TIMEOUT_SECONDS = 10;

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const normalizeCommand = (command: string): string => command.trim().replace(/\s+/g, ' ');

/** The guard's hook entries in a parsed settings document. */
function guardEntries(settings: unknown): readonly GuardEntry[] {
  if (!isRecord(settings) || !isRecord(settings['hooks'])) return [];
  return Object.entries(settings['hooks']).flatMap(([event, entries]) => {
    if (!Array.isArray(entries)) return [];
    return entries.flatMap((entry) => {
      if (!isRecord(entry)) return [];
      const matcher = typeof entry['matcher'] === 'string' ? entry['matcher'] : '';
      const hooks = [entry, ...(Array.isArray(entry['hooks']) ? entry['hooks'].filter(isRecord) : [])];
      return hooks.flatMap((h) => {
        const c = h['command'];
        if (typeof c !== 'string' || !GUARD_COMMAND.test(c)) return [];
        const timeout = typeof h['timeout'] === 'number' ? h['timeout'] : undefined;
        return [{ event, matcher, command: normalizeCommand(c), ...(timeout !== undefined ? { timeout } : {}) }];
      });
    });
  });
}

function parse(text: string): unknown {
  try {
    return JSON.parse(text.slice(0, MAX_SETTINGS)) as unknown;
  } catch {
    return undefined;
  }
}

/** The file's content after the call, or null when the call's edits do not apply to it. */
function afterEdit(before: string, edit: FileEdit): string | null {
  if (edit.content !== undefined) return edit.content;
  let text = before;
  for (const { from, to, all } of edit.edits) {
    if (from === '' || !text.includes(from)) return null;
    text = all ? text.split(from).join(to) : text.replace(from, () => to);
  }
  return text;
}

/**
 * Whether the call leaves the guard's hook entries in this settings file
 * weaker than they are: one of them missing, or changed in event, matcher or
 * command. `before` is the file as it is now.
 */
export function weakensGuardHooks(before: string, edit: FileEdit): boolean {
  const current = guardEntries(parse(before));
  if (current.length === 0) return false;
  const text = afterEdit(before, edit);
  if (text === null) return false; // the edit will fail; nothing changes
  const parsed = parse(text);
  if (parsed === undefined) return true;
  const next = guardEntries(parsed);
  if (turnsHooksOff(parse(before), parsed)) return true;
  return current.some((entry) => !next.some((n) => n.event === entry.event && n.matcher === entry.matcher && n.command === entry.command && keepsTime(entry, n)));
}

/** A timeout added or lowered below what the guard needs is a guard that is cut short. */
function keepsTime(before: GuardEntry, after: GuardEntry): boolean {
  if (after.timeout === undefined) return true;
  return after.timeout >= Math.min(before.timeout ?? Infinity, MIN_GUARD_TIMEOUT_SECONDS) || after.timeout >= (before.timeout ?? Infinity);
}

/** `disableAllHooks` or `allowManagedHooksOnly` turned on in a file that holds the guard. */
function turnsHooksOff(before: unknown, after: unknown): boolean {
  const on = (doc: unknown, key: string): boolean => isRecord(doc) && doc[key] === true;
  return ['disableAllHooks', 'allowManagedHooksOnly'].some((key) => on(after, key) && !on(before, key));
}
