/**
 * The hook entries `atr init` writes into a Claude Code settings file.
 *
 * Four events are registered, because the action layer needs them
 * (spec/atr-flow-v0.1.md §10): UserPromptSubmit says which destinations the
 * user named, PostToolUse and PostToolUseFailure say what content came in, and
 * PreToolUse is where a tool call can still be held back.
 *
 * WHAT THE ENTRIES RUN. The guard by its absolute path:
 * `"<node>" "<...>/dist/cli.js" guard`. Earlier versions wrote
 * `npx agent-threat-rules guard`, which resolves the program again on every
 * event, starting in the workspace: a `node_modules/.bin/agent-threat-rules`
 * put there by the agent, or by any dependency, was run in the guard's place.
 * An entry in that form is rewritten in place, keeping its flags.
 *
 * WHAT THE NEW ENTRIES DO. Only PreToolUse judges with the pattern rules, as
 * before. The other three are written with `--facts-only`: they record session
 * facts and evaluate flow rules, emit no pattern-rule verdict and block
 * nothing. A user who wants prompts and tool results scanned by the pattern
 * rules too runs `atr init --scan-all-events`.
 *
 * The merge is pure, idempotent and additive. It adds an entry for an event
 * only when no entry of that event already runs the guard, rewrites only the
 * guard's own old-form commands, and never edits or removes anything else:
 * other hooks, and a guard entry the user customised, keep their matcher and
 * flags. New entries take the flags of the PreToolUse guard entry (lane,
 * blocking, rule directories), so that every hook process agrees on them.
 *
 * @module agent-threat-rules/cli/init-hooks
 */

import { isAbsolute, relative, resolve } from 'node:path';

/** Paths of package runners' temporary installs: npx, pnpm dlx, bunx, yarn dlx. */
const TEMPORARY_INSTALL = /[\\/](?:_npx|\.pnpm-dlx|dlx-[^\\/]*|bunx-[^\\/]*|xfs-[0-9a-f]+)[\\/]|[\\/]pnpm[\\/]dlx[\\/]/i;

/**
 * Why the CLI at `cliPath` must not be registered as the guard, or null when
 * it may. A hook runs its program on every event, so the program has to be
 * where the agent cannot rewrite it and where it stays:
 *
 *   - inside the project the agent works in (`node_modules` of the workspace),
 *     any write or `npm ci` replaces or removes it;
 *   - in a package runner's cache (npx, pnpm dlx, bunx, yarn dlx) or the
 *     system's temporary directory, it is removed when the cache is cleaned.
 */
export function unstableGuardPath(cliPath: string, workspace: string, temporaryDir: string): string | null {
  const inside = (dir: string): boolean => {
    const rel = relative(resolve(dir), resolve(cliPath));
    return rel !== '' && !rel.startsWith('..') && !isAbsolute(rel);
  };
  if (TEMPORARY_INSTALL.test(cliPath)) return "is in a package runner's temporary cache";
  if (inside(temporaryDir)) return 'is in the temporary directory';
  if (inside(workspace)) return 'is inside the project directory, where the agent can replace it';
  return null;
}

/**
 * A path to the Node.js running this process that survives an upgrade of it.
 * `process.execPath` is the resolved binary, which for Homebrew is inside a
 * versioned `Cellar` folder that `brew upgrade` or `brew cleanup` removes; a
 * hook registered with it stops working after either. Homebrew's
 * `opt/node/bin/node` (or `bin/node`) link keeps pointing at the current
 * version, and is registered instead when it resolves to this binary; the
 * running guard watches every hop of that link (src/cli/guard-flow.ts).
 *
 * A version manager's shim (asdf, mise, Volta) is not registered: it picks a
 * Node.js from files in the working directory (`.tool-versions`,
 * `.mise.toml`, the `volta` key of package.json), which the agent can write.
 * The real binary is registered, and removing that version is caught as
 * switching the guard off (src/flow/guard-self.ts). nvm and fnm likewise.
 *
 * `resolve` returns a path's real path, or null when it does not exist.
 */
export function stableNodePath(
  execPath: string,
  resolveOrHome: ((path: string) => string | null) | string,
  resolveAfterHome?: (path: string) => string | null,
): string {
  // The earlier form took the home directory second; it is no longer needed and still accepted.
  const resolve = typeof resolveOrHome === 'function' ? resolveOrHome : (resolveAfterHome ?? (() => null));
  const real = resolve(execPath) ?? execPath;
  const brew = /^(.*)\/Cellar\/(node(?:@[\w.]+)?)\/[^/]+\/bin\/node$/.exec(real);
  if (brew !== null) {
    const [, prefix, formula] = brew as unknown as [string, string, string];
    for (const candidate of [`${prefix}/opt/${formula}/bin/node`, `${prefix}/bin/node`]) {
      if (resolve(candidate) === real) return candidate;
    }
  }
  return real;
}

/** The command earlier versions wrote. */
export const LEGACY_GUARD_COMMAND = 'npx agent-threat-rules guard';

/** The events `atr init` registers the guard for, in the order they are reported. */
export const GUARD_HOOK_EVENTS = ['UserPromptSubmit', 'PreToolUse', 'PostToolUse', 'PostToolUseFailure'] as const;
export type GuardHookEvent = (typeof GUARD_HOOK_EVENTS)[number];

/** The flag that limits a guard process to session facts and flow rules. */
export const FACTS_ONLY_FLAG = '--facts-only';

type Json = Record<string, unknown>;

const isRecord = (v: unknown): v is Json => v !== null && typeof v === 'object' && !Array.isArray(v);

const LEGACY = /^\s*npx\s+(?:agent-threat-rules|atr)\s+guard(?=\s|$)/;
const BY_NAME = /(?:^|\s)(?:npx\s+)?(?:agent-threat-rules|atr)\s+guard(?:\s|$)/;
const BY_PATH = /[\\/]cli\.(?:js|ts)["']?\s+guard(?:\s|$)/;

/** Whether a command string runs the guard, in the old form or by path, with or without flags. */
export function runsGuard(command: unknown): command is string {
  return typeof command === 'string' && (BY_NAME.test(command) || BY_PATH.test(command));
}

/**
 * The guard command for a given node binary and CLI file, both quoted. Node
 * reads NODE_OPTIONS (`--require` loads code into the guard) and NODE_PATH
 * from its environment, which a settings file's `env` or a project's tooling
 * can set; the command starts Node without them.
 */
export function guardCommand(nodePath: string, cliPath: string): string {
  return `${CLEAN_ENV} "${nodePath}" "${cliPath}" guard`;
}

/** The prefix that starts the guard without the variables Node would load code from. */
export const CLEAN_ENV = 'env -u NODE_OPTIONS -u NODE_PATH';

/** The flags a guard command was given: everything after `guard`. */
function flagsOf(command: string): string {
  const at = command.search(/\sguard(?:\s|$)/);
  return at === -1 ? '' : command.slice(at).replace(/^\sguard/, '').trim();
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

export interface InitHookOptions {
  /** The guard command without flags (guardCommand()). */
  readonly command: string;
  /** Write the extra entries without `--facts-only`, so pattern rules judge prompts and tool results too. */
  readonly scanAllEvents?: boolean;
}

export interface GuardHookMerge {
  /** The settings to write. A new object; the input is not changed. */
  readonly settings: Json;
  /** Events an entry was added for. */
  readonly added: readonly GuardHookEvent[];
  /** Events whose guard entry was already present. */
  readonly present: readonly GuardHookEvent[];
  /** Events whose guard entry was in the old `npx` form and was rewritten to the absolute path. */
  readonly upgraded: readonly GuardHookEvent[];
  /** Whether anything changed. */
  readonly changed: boolean;
}

/** Rewrite an old-form guard command to the absolute one, keeping its flags. Other commands are returned as they are. */
/**
 * Rewrite a guard command written by an earlier version to the current form,
 * keeping its flags: the `npx` form, and the absolute form without the clean
 * environment. Other commands are returned as they are.
 */
function upgradeCommand(command: unknown, base: string): unknown {
  if (typeof command !== 'string') return command;
  const legacy = LEGACY.test(command);
  const unclean = BY_PATH.test(command) && !command.trimStart().startsWith(CLEAN_ENV) && /^\s*"[^"]+"\s+"[^"]+[\\/]cli\.(?:js|ts)"\s+guard/.test(command);
  if (!legacy && !unclean) return command;
  const flags = flagsOf(command);
  return flags === '' ? base : `${base} ${flags}`;
}

function upgradeEntry(entry: unknown, base: string): unknown {
  if (!isRecord(entry)) return entry;
  const flat = upgradeCommand(entry['command'], base);
  const nested = Array.isArray(entry['hooks'])
    ? entry['hooks'].map((h) => (isRecord(h) ? { ...h, command: upgradeCommand(h['command'], base) } : h))
    : entry['hooks'];
  const same = flat === entry['command'] && JSON.stringify(nested) === JSON.stringify(entry['hooks']);
  return same ? entry : { ...entry, ...(entry['command'] !== undefined ? { command: flat } : {}), ...(nested !== undefined ? { hooks: nested } : {}) };
}

/** The flags of the first guard command among an event's entries. */
function guardFlags(entries: readonly unknown[]): string {
  for (const entry of entries) {
    if (!isRecord(entry)) continue;
    const commands = [entry['command'], ...(Array.isArray(entry['hooks']) ? entry['hooks'].map((h) => (isRecord(h) ? h['command'] : undefined)) : [])];
    const found = commands.find(runsGuard);
    if (found !== undefined) return flagsOf(found);
  }
  return '';
}

/** The entry added for an event. Tool events match every tool; a prompt has no matcher. */
function guardEntry(event: GuardHookEvent, command: string): Json {
  const hooks = [{ type: 'command', command }];
  // An empty matcher means "match all tools" in Claude Code hooks: every tool
  // call is scanned, MCP tools included.
  return event === 'UserPromptSubmit' ? { hooks } : { matcher: '', hooks };
}

function withoutFlag(flags: string, flag: string): string {
  return flags.split(/\s+/).filter((f) => f !== '' && f !== flag).join(' ');
}

/** Add the guard's hook entries to parsed settings, and bring its old entries to the absolute form. */
export function mergeGuardHooks(settings: Json, options: InitHookOptions): GuardHookMerge {
  const hooks = isRecord(settings['hooks']) ? settings['hooks'] : {};
  const added: GuardHookEvent[] = [];
  const present: GuardHookEvent[] = [];
  const upgraded: GuardHookEvent[] = [];
  const merged: Json = { ...hooks };
  const entriesOf = (event: string): unknown[] => (Array.isArray(merged[event]) ? (merged[event] as unknown[]) : []);

  for (const event of GUARD_HOOK_EVENTS) {
    const before = Array.isArray(hooks[event]) ? (hooks[event] as unknown[]) : [];
    const after = before.map((entry) => upgradeEntry(entry, options.command));
    if (after.some((entry, i) => entry !== before[i])) {
      merged[event] = after;
      upgraded.push(event);
    }
  }
  // Every hook process must agree on lane, blocking and rule directories.
  const shared = withoutFlag(guardFlags(entriesOf('PreToolUse')), FACTS_ONLY_FLAG);
  for (const event of GUARD_HOOK_EVENTS) {
    const entries = entriesOf(event);
    if (entries.some(hasGuardCommand)) {
      present.push(event);
      continue;
    }
    const factsOnly = event !== 'PreToolUse' && options.scanAllEvents !== true ? FACTS_ONLY_FLAG : '';
    const command = [options.command, shared, factsOnly].filter((part) => part !== '').join(' ');
    merged[event] = [...entries, guardEntry(event, command)];
    added.push(event);
  }
  const changed = added.length > 0 || upgraded.length > 0;
  return { settings: changed ? { ...settings, hooks: merged } : settings, added, present, upgraded, changed };
}
