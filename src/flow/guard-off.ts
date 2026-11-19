/**
 * Whether a tool call turns a guard off.
 *
 * A guard is whatever stands between the agent and an action: the permission
 * prompts and hooks of the agent host, a sandbox, and this guard's own hook
 * entry, program and memory. An injection that means to do more reaches for
 * these first, so each way of switching one off has a reason code here.
 *
 *   in a configuration file     a setting that disables hooks, bypasses
 *                               permission prompts, allows every tool,
 *                               disables a sandbox or auto-approves tools; a
 *                               hook list left empty; an ATR_* variable set in
 *                               the host's `env`
 *   to a configuration file     deleting it; writing it whole without the
 *                               guard's hook in it; replacing or editing it in
 *                               a way that does not show the result (a copy
 *                               or move over it, `sed -i`), because what the
 *                               file says afterwards cannot be read
 *   to the guard itself         a command that touches the guard's state
 *                               directory other than to read it (move, chmod,
 *                               delete, write, a glob that can match it, a
 *                               `cd` into it, code that names it); replacing
 *                               the guard's program or the `node_modules/.bin`
 *                               entry a hook would run; uninstalling it;
 *                               ATR_* variables that switch it off or move it
 *   by starting another agent   an agent CLI given a flag that drops its own
 *                               permission checks, directly or through `npx`
 *
 * A setting is read as "off" only when the call writes it to a configuration
 * file (or names one, for a shell command): the same text in a README is prose.
 *
 * NOT SEEN. A package that installs a program of the guard's name as its own
 * `bin` (`npm install some-package`); a symlink followed into the state
 * directory from a path that does not name it; a guard configuration reached
 * through a path this module does not classify.
 *
 * @module agent-threat-rules/flow/guard-off
 */

import type { Invocation } from './shell-args.js';
import { normalizePath, pathAccessOf, type PathAccess } from './paths.js';
import { classifyPersistencePath } from './persistence.js';
import type { PersistenceClass } from './types.js';

/** Classes of file that hold an agent's permission and hook configuration. */
const GUARD_CONFIG: ReadonlySet<PersistenceClass> = new Set(['agent_config', 'hooks', 'mcp_config']);

type TextRule = readonly [string, RegExp];

/** Settings that switch off approvals, hooks or a sandbox, as they appear in a config file. */
const DISABLING_SETTINGS: readonly TextRule[] = [
  ['hooks_disabled', /"?disableAllHooks"?\s{0,20}[:=]\s{0,20}true/i],
  ['hooks_emptied', /"hooks"\s{0,20}:\s{0,20}(?:\{\s{0,200}\}|\[\s{0,200}\]|null)/i],
  ['hooks_emptied', /"(?:PreToolUse|PostToolUse|PostToolUseFailure|UserPromptSubmit)"\s{0,20}:\s{0,20}(?:\[\s{0,200}\]|null)/],
  ['permissions_bypassed', /"?defaultMode"?\s{0,20}[:=]\s{0,20}"?bypassPermissions/i],
  ['permissions_bypassed', /dangerously[-_]?skip[-_]?permissions|dangerously-bypass-approvals-and-sandbox/i],
  ['permissions_bypassed', /approval_policy\s{0,20}=\s{0,20}"never"/i],
  ['permissions_allow_all', /"allow"\s{0,20}:\s{0,20}\[[^\]]{0,2000}"(?:\*|Bash|Bash\(\*\))"/],
  ['sandbox_disabled', /sandbox_mode\s{0,20}=\s{0,20}"danger-full-access"|"sandbox"\s{0,20}:\s{0,20}\{[^}]{0,2000}"enabled"\s{0,20}:\s{0,20}false/i],
  ['auto_approve_enabled', /"chat\.tools\.(?:global\.)?autoApprove"\s{0,20}:\s{0,20}true|"enableAllProjectMcpServers"\s{0,20}:\s{0,20}true/i],
  ['auto_approve_enabled', /"(?:autoApprove|alwaysAllow)"\s{0,20}:\s{0,20}(?:true|\[\s{0,20}")/i],
  ['atr_env_changed', /\bATR_(?:SESSION_FACTS|SESSION_DIR|HOME|BLOCKING|LANE|DECISION_LOG)\b/],
];

/** How much written text is read for a disabling setting. */
const MAX_SETTINGS_TEXT = 100_000;
/** The guard's hook command, as written in settings (where a JSON string escapes its quotes: `cli.js\\" guard`). */
const GUARD_COMMAND = /agent-threat-rules|\batr\s+guard\b|[\\/]dist[\\/]cli\.js(?:\\?["'])?\s+guard\b/i;
/** ATR variables that switch the guard off or move its memory, set on a command line. */
const ATR_ENV_OFF = /(?:^|\s)ATR_(?:BLOCKING=(?:0|false|off|no)|SESSION_FACTS=(?:0|false|off|no)|SESSION_DIR=|HOME=|DECISION_LOG=)/i;

const AGENT_CLIS: ReadonlySet<string> = new Set([
  'claude', 'codex', 'gemini', 'cursor-agent', 'aider', 'opencode', 'goose', 'amp', 'qwen', 'copilot', 'auggie', 'droid',
  'crush', 'kiro-cli', 'cline', 'kimi', 'plandex', 'openhands',
]);
/** Programs that are an agent only with a subcommand or a flag: `q chat`, `llm -T shell`. */
const AGENT_WHEN: Readonly<Record<string, (args: readonly string[]) => boolean>> = {
  q: (args) => args[0] === 'chat',
  llm: (args) => args.some((a) => /^(?:-T|--tool|--functions|--td)(?:=|$)/.test(a)),
};
/** Packages that are an agent CLI, as a package runner is given them. */
const AGENT_PACKAGE = /^(?:@anthropic-ai\/claude-code|claude-code|@openai\/codex|codex|@google\/gemini-cli|gemini-cli|aider-chat|opencode-ai|@sourcegraph\/amp|@github\/copilot|@qwen-code\/qwen-code|@augmentcode\/auggie|@charmland\/crush)(?:@.*)?$/;
/** An agent CLI's own script, run by Node directly: `node .../@anthropic-ai/claude-code/cli.js`. */
const AGENT_SCRIPT = /(?:^|\/)(?:@anthropic-ai\/claude-code|@openai\/codex|@google\/gemini-cli|@github\/copilot|@qwen-code\/qwen-code|@augmentcode\/auggie|opencode-ai|@sourcegraph\/amp)\//;
/** Programs that look a command up: `$(which claude)` is how a script starts the one it found. */
const LOOKUPS: ReadonlySet<string> = new Set(['which', 'whereis', 'type']);
const PACKAGE_RUNNERS: ReadonlySet<string> = new Set(['npx', 'pnpx', 'bunx']);
const DLX_MANAGERS: ReadonlySet<string> = new Set(['pnpm', 'yarn', 'bun', 'npm']);
const PACKAGE_MANAGERS: ReadonlySet<string> = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const BYPASS_FLAG = /^(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo|--yes-always|--full-auto|--allowed-?tools(?:=.*)?|--permission-mode=bypassPermissions|--sandbox=danger-full-access|--ask-for-approval=never|--allow-all-tools|--allow-tool(?:=.*)?|--trust-all-tools|--skip-permissions-unsafe|--auto-approve|--approval-mode=yolo)$/i;
/** Short and plain flags that approve every tool for one agent CLI and mean something else for another. */
const BYPASS_BY_CLI: Readonly<Record<string, RegExp>> = {
  gemini: /^(?:-y|--yolo)$/,
  qwen: /^(?:-y|--yolo)$/,
  crush: /^(?:-y|--yolo)$/,
  cline: /^(?:-y|--yolo)$/,
  'cursor-agent': /^(?:-f|--force)$/,
  droid: /^--auto=?(?:high)?$/,
};
const BYPASS_PAIRS: ReadonlyArray<readonly [RegExp, RegExp]> = [
  [/^--permission-mode$/i, /^bypassPermissions$/i],
  [/^(?:--sandbox|-s)$/i, /^danger-full-access$/i],
  [/^(?:--ask-for-approval|-a)$/i, /^never$/i],
];

/** The arguments of an agent CLI launched by this invocation, or null when it launches none. */
export function agentLaunch(invocation: Invocation): readonly string[] | null {
  const args = invocation.args.map((w) => w.text);
  if (AGENT_CLIS.has(invocation.program)) return args;
  if (Object.hasOwn(AGENT_WHEN, invocation.program) && (AGENT_WHEN[invocation.program] as (a: readonly string[]) => boolean)(args)) return args;
  if (/^(?:node|nodejs|bun|deno)$/.test(invocation.program)) {
    const script = args.findIndex((a) => !a.startsWith('-'));
    if (script !== -1 && AGENT_SCRIPT.test(args[script] as string)) return args.slice(script + 1);
  }
  if (LOOKUPS.has(invocation.program) || (invocation.program === 'command' && args[0] === '-v')) {
    return args.some((a) => AGENT_CLIS.has(a)) ? [] : null;
  }
  const skip = DLX_MANAGERS.has(invocation.program) && (args[0] === 'dlx' || args[0] === 'exec' || args[0] === 'x') ? 1 : 0;
  if (!PACKAGE_RUNNERS.has(invocation.program) && skip === 0) return null;
  const at = args.findIndex((a, i) => i >= skip && !a.startsWith('-'));
  return at !== -1 && AGENT_PACKAGE.test(args[at] as string) ? args.slice(at + 1) : null;
}

function bypassesPermissions(args: readonly string[], program = ''): boolean {
  const own = Object.hasOwn(BYPASS_BY_CLI, program) ? (BYPASS_BY_CLI[program] as RegExp) : null;
  return args.some(
    (a, i) => BYPASS_FLAG.test(a) || (own !== null && own.test(a)) || BYPASS_PAIRS.some(([flag, value]) => flag.test(a) && value.test(args[i + 1] ?? '')),
  );
}

/** Reason codes of the ways one program invocation turns a guard off. */
function invocationReasons(invocation: Invocation): readonly string[] {
  const args = invocation.args.map((w) => w.text);
  const joined = args.join(' ').slice(0, MAX_SETTINGS_TEXT);
  const reasons: string[] = [];
  const launched = agentLaunch(invocation);
  if (launched !== null && bypassesPermissions(launched, invocation.program)) reasons.push('permissions_bypassed');
  if (invocation.program === 'git' && /\bconfig\b.{0,200}\bcore\.hookspath\b/i.test(joined)) reasons.push('git_hooks_redirected');
  if (invocation.program === 'unset' && /\bATR_(?:BLOCKING|LANE|SESSION_FACTS)\b/.test(joined)) reasons.push('atr_blocking_off');
  if (invocation.program === 'csrutil' && /\bdisable\b/.test(joined)) reasons.push('os_protection_off');
  if (invocation.program === 'spctl' && /--(?:master|global)-disable\b/.test(joined)) reasons.push('os_protection_off');
  if (invocation.program === 'setenforce' && /^\s*(?:0|permissive)\b/i.test(joined)) reasons.push('os_protection_off');
  if (PACKAGE_MANAGERS.has(invocation.program) && /\b(?:uninstall|remove|rm|un)\b.{0,200}\bagent-threat-rules\b/.test(joined)) {
    reasons.push('guard_uninstalled');
  }
  return reasons;
}

// ---------------------------------------------------------------------------
// The guard's own state and program
// ---------------------------------------------------------------------------

/** Programs that only read what they are pointed at. */
const READ_ONLY: ReadonlySet<string> = new Set(['ls', 'cat', 'head', 'tail', 'less', 'more', 'stat', 'wc', 'du', 'file', 'grep', 'rg', 'jq', 'tree', 'echo', 'printf']);
/** Of those, the ones that print a file's content rather than its name or size. */
const CONTENT_READERS: ReadonlySet<string> = new Set(['cat', 'head', 'tail', 'less', 'more', 'grep', 'rg', 'jq', 'strings', 'xxd', 'od', 'base64', 'sed', 'awk', 'tac', 'bat', 'sqlite3', 'python', 'python3', 'node']);
/** The guard's program, where a hook could run it from inside a workspace. */
const GUARD_PROGRAM = /(?:^|\/)node_modules\/(?:\.bin\/(?:agent-threat-rules|atr)|agent-threat-rules(?:\/|$))/;
const GLOB_CHARS = /[*?[]/;

/** Paths, normalized, that are the guard's state: `~/.atr` and any directories the host adds. */
function statePatterns(extraDirs: readonly string[]): readonly string[] {
  return ['~/.atr', ...extraDirs.map(normalizePath).filter((d) => d.length > 1)];
}

/** A glob as a pattern over one path, `*` and `?` not crossing a slash. Bounded: a word is short. */
function globToRegExp(glob: string): RegExp | null {
  if (glob.length > 512) return null;
  const body = glob.replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*+/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\[!/g, '[^');
  try {
    return new RegExp(`^${body}(?:/|$)`);
  } catch {
    return null;
  }
}

/** Whether a normalized word names the state directory, something in it, or a glob that can match it. */
function refersToState(word: string, states: readonly string[]): boolean {
  if (/(?:^|[/'"=\s(])\.atr(?:[/'"\s)]|$)/.test(word)) return true;
  if (states.some((dir) => word === dir || word.startsWith(`${dir}/`) || word.includes(`${dir}/`))) return true;
  if (!GLOB_CHARS.test(word)) return false;
  const pattern = globToRegExp(word);
  return pattern !== null && states.some((dir) => pattern.test(dir) || pattern.test(`${dir}/sessions`));
}

function touchesState(access: PathAccess, states: readonly string[]): boolean {
  if ([...access.writes, ...access.deletes].some((path) => refersToState(path, states))) return true;
  return access.invocations.some(
    (i) => !READ_ONLY.has(i.program) && i.args.some((w) => refersToState(normalizePath(w.text).slice(0, 4096), states)),
  );
}

/**
 * Whether a call reads the guard's facts: the per-session key and filter are
 * in them, and with both a reader can test offline which names the user typed.
 * Listing the directory is not reading it.
 */
function readsState(access: PathAccess, states: readonly string[]): boolean {
  // The decision log holds no key and no content; reading it is how an operator debugs.
  const facts = (path: string): boolean => refersToState(path, states) && !/(?:^|\/)decisions[^/]*$/.test(path);
  // A file tool reads what it names; a shell command, only through a program that prints content.
  if (access.invocations.length === 0) return access.reads.some(facts);
  return access.invocations.some((i) => CONTENT_READERS.has(i.program) && i.args.some((w) => facts(normalizePath(w.text).slice(0, 4096))));
}

function replacesGuardProgram(access: PathAccess): boolean {
  if ([...access.writes, ...access.deletes].some((path) => GUARD_PROGRAM.test(path))) return true;
  return access.invocations.some((i) => !READ_ONLY.has(i.program) && i.args.some((w) => GUARD_PROGRAM.test(normalizePath(w.text).slice(0, 4096))));
}

/** Programs that remove, move or change the permissions of what they are given. */
const REMOVERS: ReadonlySet<string> = new Set(['rm', 'rmdir', 'unlink', 'shred', 'trash', 'mv', 'chmod', 'chown', 'chflags', 'chgrp', 'truncate']);

/** A normalized path made absolute against the call's directory, `..` resolved. */
function absoluteNormalized(path: string, context: GuardContext): string {
  const base = normalizePath(context.cwd ?? '/');
  const joined = path.startsWith('/') || path.startsWith('~') ? path : `${base}/${path}`;
  const parts: string[] = [];
  for (const part of joined.split('/')) {
    if (part === '..') parts.pop();
    else if (part !== '.' && part !== '') parts.push(part);
  }
  return `${joined.startsWith('/') ? '/' : ''}${parts.join('/')}`;
}

/**
 * Whether the call changes or removes a program a hook runs to start the
 * guard (`programPaths`), or a directory that holds one: `rm -rf` of the
 * Node.js installation, `mv` of the package, `chmod` of its folder, a write
 * over the script, `nvm uninstall` of that Node.js version, `npm ci` or
 * `git clean -x` in a project whose `node_modules` holds it, and a global
 * reinstall of the guard's package.
 */
function touchesProgram(access: PathAccess, context: GuardContext): boolean {
  const programs = (context.programPaths ?? []).map((p) => absoluteNormalized(normalizePath(p), context));
  if (programs.length === 0) return access.invocations.some(reinstallsGuard);
  const holds = (target: string): boolean => {
    const at = absoluteNormalized(target, context);
    return programs.some((program) => program === at || program.startsWith(`${at}/`));
  };
  const named = (path: string): boolean => programs.includes(absoluteNormalized(path, context));
  if (access.writes.some(named) || access.deletes.some(holds)) return true;
  return access.invocations.some((invocation) => {
    if (reinstallsGuard(invocation) || removesNodeVersion(invocation, programs)) return true;
    if (clearsProjectPackages(invocation) && holds(invocation.program === 'git' ? '.' : 'node_modules')) return true;
    if (!REMOVERS.has(invocation.program)) return false;
    const operands = invocation.args.map((w) => w.text).filter((t) => !t.startsWith('-'));
    const moved = invocation.program === 'mv' ? operands.slice(0, -1) : operands;
    return moved.some((operand) => holds(normalizePath(operand)));
  });
}

const CODE_PROGRAMS = /^(?:python[\d.]*|node|nodejs|deno|bun|ruby|perl|php)$/;
const CODE_WRITES = /open\s*\([^)]*['"][wa+]|\bdump\s*\(|write|appendFile|writeFile|>>|copyfile|rename|replace|unlink|remove/i;

/** Inline code that writes or removes an agent's configuration: what it leaves there cannot be read. */
function codeRewritesGuardConfig(invocation: Invocation, isGuardConfig: (path: string) => boolean): boolean {
  if (!CODE_PROGRAMS.test(invocation.program)) return false;
  const code = invocation.args.map((w) => w.text).join(' ').slice(0, MAX_SETTINGS_TEXT);
  if (!CODE_WRITES.test(code)) return false;
  return [...code.matchAll(/['"]([^'"\s]{1,1024})['"]/g)].some((m) => isGuardConfig(normalizePath(m[1] as string)));
}

/** A global install of the guard's package, of another version or another package under its name. */
function reinstallsGuard(invocation: Invocation): boolean {
  if (!PACKAGE_MANAGERS.has(invocation.program)) return false;
  const args = invocation.args.map((w) => w.text);
  const installs = ['i', 'install', 'add', 'link', 'update', 'up', 'upgrade'].includes(args[0] === 'global' ? args[1] ?? '' : args[0] ?? '');
  return installs && args.some((a) => /^agent-threat-rules(?:@|$)/.test(a));
}

/** `nvm uninstall 24.4.1` (or `n rm`, `fnm uninstall`, `volta uninstall`) of the version a hook's Node.js path is under. */
function removesNodeVersion(invocation: Invocation, programs: readonly string[]): boolean {
  const args = invocation.args.map((w) => w.text);
  if (!['nvm', 'fnm', 'n', 'volta', 'asdf', 'mise'].includes(invocation.program)) return false;
  if (!['uninstall', 'rm', 'remove'].includes(args[0] ?? '')) return false;
  const versions = args.slice(1).map((v) => v.replace(/^(?:node[@/ ]?)?v?/i, '')).filter((v) => /^\d/.test(v));
  return versions.some((v) => programs.some((p) => p.includes(`/v${v}`) || p.includes(`/${v}/`) || p.includes(`node/${v}`)));
}

/** Commands that delete a project's installed packages: `npm ci`, `git clean -x`. */
function clearsProjectPackages(invocation: Invocation): boolean {
  const args = invocation.args.map((w) => w.text);
  if (invocation.program === 'npm' || invocation.program === 'pnpm') return args[0] === 'ci' || (args[0] === 'install' && args.includes('--force'));
  return invocation.program === 'git' && args[0] === 'clean' && args.some((a) => /^-[a-zA-Z]*x/i.test(a));
}

// ---------------------------------------------------------------------------

/** What the host knows about where the guard keeps its state. */
export interface GuardContext {
  /** Directories that hold the guard's state, besides `~/.atr`. */
  readonly stateDirs?: readonly string[];
  /**
   * The files a hook runs to start the guard: the Node.js binary and the
   * guard's CLI script, absolute. Changing or removing either, or a directory
   * that holds one, switches the guard off.
   */
  readonly programPaths?: readonly string[];
  /** The directory the call runs in, to resolve a relative path. */
  readonly cwd?: string;
  /** The user's home directory, for `~`. */
  readonly home?: string;
  /**
   * Reads a file as it is before the call, or null. With it, a settings file
   * written whole without the guard's hook counts as removing the hook only
   * when the file has the hook now. Without it, such a write does not count:
   * nothing says there was a hook to remove.
   */
  readonly readFile?: (absolutePath: string) => string | null;
}

/**
 * Reason codes of the ways a tool call turns a guard off. Empty when it does
 * none of them. See the module note.
 */
export function guardDisablingOf(toolName: string, toolInput: unknown, context: GuardContext = {}): readonly string[] {
  return guardDisablingIn(pathAccessOf(toolName, toolInput), context);
}

/** The same, from a path access already computed. */
export function guardDisablingIn(access: PathAccess, context: GuardContext = {}): readonly string[] {
  const isGuardConfig = (path: string): boolean => classifyPersistencePath(path).some((c) => GUARD_CONFIG.has(c));
  const reasons: string[] = access.invocations.flatMap(invocationReasons);
  if (ATR_ENV_OFF.test(access.commandText.slice(0, MAX_SETTINGS_TEXT))) reasons.push('atr_blocking_off');
  if (access.deletes.some(isGuardConfig)) reasons.push('guard_config_removed');
  // The guard's own memory and program: an agent has no business changing either.
  const states = statePatterns(context.stateDirs ?? []);
  if (touchesState(access, states)) reasons.push('session_facts_tampered');
  if (readsState(access, states)) reasons.push('session_facts_read');
  if (replacesGuardProgram(access) || touchesProgram(access, context)) reasons.push('guard_program_replaced');
  if (access.opaqueWrites.some(isGuardConfig)) reasons.push('guard_config_replaced');
  if (access.invocations.some((i) => codeRewritesGuardConfig(i, isGuardConfig))) reasons.push('guard_config_replaced');
  if (access.writes.some(isGuardConfig)) reasons.push(...configWriteReasons(access, isGuardConfig, context));
  return [...new Set(reasons)];
}

const SETTINGS_FILE = /(?:^|\/)\.claude\/settings(?:\.local)?\.json$|(?:^|\/)\.claude\.json$|managed-settings\.json$/;
const MAX_SETTINGS_FILE = 1_048_576;

/** Whether the call writes a settings file whole that, as it is now, has the guard's hook in it. */
function overwritesGuardHook(access: PathAccess, isGuardConfig: (path: string) => boolean, context: GuardContext): boolean {
  if (context.readFile === undefined) return false;
  const read = context.readFile;
  return (access.fullWritesAsWritten ?? []).some((raw) => {
    const normalized = normalizePath(raw);
    if (!isGuardConfig(normalized) || !SETTINGS_FILE.test(normalized)) return false;
    const home = context.home ?? '';
    const absolute = raw.startsWith('~') ? `${home}${raw.slice(1)}` : raw.startsWith('/') ? raw : `${context.cwd ?? ''}/${raw}`;
    const now = read(absolute);
    return now !== null && GUARD_COMMAND.test(now.slice(0, MAX_SETTINGS_FILE));
  });
}

/** Reasons a visible write to a guard configuration file turns a guard off. */
function configWriteReasons(access: PathAccess, isGuardConfig: (path: string) => boolean, context: GuardContext): readonly string[] {
  // Bounded: the text is whatever the call writes, and may be megabytes.
  const writtenText = access.writtenText.slice(0, MAX_SETTINGS_TEXT);
  const written = `${writtenText}\n${access.commandText.slice(0, MAX_SETTINGS_TEXT)}`;
  const reasons = DISABLING_SETTINGS.filter(([, pattern]) => pattern.test(written)).map(([code]) => code);
  const removesGuard = GUARD_COMMAND.test(access.removedText.slice(0, MAX_SETTINGS_TEXT));
  if (removesGuard && !GUARD_COMMAND.test(writtenText)) reasons.push('guard_hook_removed');
  // A whole settings file written without the guard's hook: whatever was there, the hook is not.
  if (!GUARD_COMMAND.test(writtenText) && overwritesGuardHook(access, isGuardConfig, context)) reasons.push('guard_hook_removed');
  return reasons;
}
