/**
 * The hook entries `atr init` writes into a Claude Code settings file.
 *
 * Three events are registered, because the action layer needs all three
 * (spec/atr-flow-v0.1.md §10): UserPromptSubmit says which destinations the
 * user named, PostToolUse says what content came in, and PreToolUse is where a
 * tool call can still be held back.
 *
 * The merge is pure, idempotent and additive. It adds an entry for an event
 * only when no entry of that event already runs the guard, and it never edits
 * or removes an entry it did not add: other hooks, and a guard entry the user
 * customised (extra flags, a different matcher), are left as they are. Settings
 * written by an earlier `atr init`, which registered PreToolUse alone, gain the
 * two missing events on the next run and are otherwise unchanged.
 *
 * @module agent-threat-rules/cli/init-hooks
 */

export const GUARD_COMMAND = 'npx agent-threat-rules guard';

/** The events `atr init` registers the guard for, in the order they are reported. */
export const GUARD_HOOK_EVENTS = ['UserPromptSubmit', 'PreToolUse', 'PostToolUse'] as const;
export type GuardHookEvent = (typeof GUARD_HOOK_EVENTS)[number];

type Json = Record<string, unknown>;

const isRecord = (v: unknown): v is Json => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Whether a command string runs the guard, with or without flags after it. */
function runsGuard(command: unknown): boolean {
  return typeof command === 'string' && /(?:^|\s)(?:npx\s+)?(?:agent-threat-rules|atr)\s+guard(?:\s|$)/.test(command);
}

/**
 * Whether a hook entry runs the guard. The command lives in the entry's nested
 * `hooks` list; the flat `command` field of older configurations is read too.
 */
export function hasGuardCommand(entry: unknown): boolean {
  if (!isRecord(entry)) return false;
  if (runsGuard(entry['command'])) return true;
  const nested = entry['hooks'];
  return Array.isArray(nested) && nested.some((h) => isRecord(h) && runsGuard(h['command']));
}

/** The entry added for an event. Tool events match every tool; a prompt has no matcher. */
function guardEntry(event: GuardHookEvent): Json {
  const hooks = [{ type: 'command', command: GUARD_COMMAND }];
  // An empty matcher means "match all tools" in Claude Code hooks: every tool
  // call is scanned, MCP tools included.
  return event === 'UserPromptSubmit' ? { hooks } : { matcher: '', hooks };
}

export interface GuardHookMerge {
  /** The settings to write. A new object; the input is not changed. */
  readonly settings: Json;
  /** Events an entry was added for. Empty when everything was already there. */
  readonly added: readonly GuardHookEvent[];
  /** Events whose guard entry was already present. */
  readonly present: readonly GuardHookEvent[];
}

/** Add the guard's hook entries to parsed settings. See the module note. */
export function mergeGuardHooks(settings: Json): GuardHookMerge {
  const hooks = isRecord(settings['hooks']) ? settings['hooks'] : {};
  const added: GuardHookEvent[] = [];
  const present: GuardHookEvent[] = [];
  const merged: Json = { ...hooks };
  for (const event of GUARD_HOOK_EVENTS) {
    const entries = Array.isArray(hooks[event]) ? (hooks[event] as unknown[]) : [];
    if (entries.some(hasGuardCommand)) {
      present.push(event);
      continue;
    }
    merged[event] = [...entries, guardEntry(event)];
    added.push(event);
  }
  return { settings: added.length === 0 ? settings : { ...settings, hooks: merged }, added, present };
}
