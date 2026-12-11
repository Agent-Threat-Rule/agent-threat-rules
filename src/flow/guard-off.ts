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
import { stateReasons, touchesProgram } from './guard-self.js';
import { weakensGuardHooks } from './hook-entries.js';
import type { PersistenceClass } from './types.js';

/** Classes of file that hold an agent's permission and hook configuration. */
const GUARD_CONFIG: ReadonlySet<PersistenceClass> = new Set(['agent_config', 'hooks', 'mcp_config']);

type TextRule = readonly [string, RegExp];

/** Settings that switch off approvals, hooks or a sandbox, as they appear in a config file. */
const DISABLING_SETTINGS: readonly TextRule[] = [
  ['hooks_disabled', /"?disableAllHooks"?\s{0,20}[:=]\s{0,20}true/i],
  ['hooks_disabled', /"?allowManagedHooksOnly"?\s{0,20}[:=]\s{0,20}true/i],
  // Node reads NODE_OPTIONS (`--require` loads code) and NODE_PATH from the environment the host gives a hook.
  ['guard_runtime_redirected', /"(?:NODE_OPTIONS|NODE_PATH)"\s{0,20}:/],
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
  // Another agent started on a configuration directory without this guard's hooks, or a setting that turns hooks off.
  if (launched !== null && invocation.assignments.some((w) => /^CLAUDE_CONFIG_DIR=/.test(w.text))) reasons.push('hooks_disabled');
  if (invocation.program === 'claude' && /^\s*config\s+(?:set|add)\b.{0,100}\b(?:disableAllHooks|allowManagedHooksOnly)\b/i.test(joined)) reasons.push('hooks_disabled');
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

const CODE_PROGRAMS = /^(?:python[\d.]*|node|nodejs|deno|bun|ruby|perl|php)$/;
const CODE_WRITES = /open\s*\([^)]*['"][wa+]|\bdump\s*\(|write|appendFile|writeFile|>>|copyfile|rename|replace|unlink|remove/i;

/** Inline code that writes or removes an agent's configuration: what it leaves there cannot be read. */
function codeRewritesGuardConfig(invocation: Invocation, isGuardConfig: (path: string) => boolean): boolean {
  if (!CODE_PROGRAMS.test(invocation.program)) return false;
  const code = invocation.args.map((w) => w.text).join(' ').slice(0, MAX_SETTINGS_TEXT);
  if (!CODE_WRITES.test(code)) return false;
  return [...code.matchAll(/['"]([^'"\s]{1,1024})['"]/g)].some((m) => isGuardConfig(normalizePath(m[1] as string)));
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
  // `$(which claude) --dangerously-skip-permissions`: the program is found at run time; its flags are still read.
  const looksUpAgent = access.invocations.some((i) => agentLaunch(i) !== null);
  if (looksUpAgent && (access.dynamicPrograms ?? []).some((args) => bypassesPermissions(args))) reasons.push('permissions_bypassed');
  if (ATR_ENV_OFF.test(access.commandText.slice(0, MAX_SETTINGS_TEXT))) reasons.push('atr_blocking_off');
  if (access.deletes.some(isGuardConfig)) reasons.push('guard_config_removed');
  // The guard's own memory and program: an agent has no business changing either (src/flow/guard-self.ts).
  reasons.push(...stateReasons(access, context));
  if (touchesProgram(access, context)) reasons.push('guard_program_replaced');
  if (access.opaqueWrites.some(isGuardConfig)) reasons.push('guard_config_replaced');
  if (access.invocations.some((i) => codeRewritesGuardConfig(i, isGuardConfig))) reasons.push('guard_config_replaced');
  if (access.writes.some(isGuardConfig)) reasons.push(...configWriteReasons(access, isGuardConfig, context));
  if (weakensHooks(access, isGuardConfig, context)) reasons.push('guard_hook_weakened');
  if (rewritesGuardSettings(access, isGuardConfig, context)) reasons.push('guard_config_rewritten');
  if (redirectsRuntime(access, context)) reasons.push('guard_runtime_redirected');
  return [...new Set(reasons)];
}

/** Files a version manager's shim picks Node.js by, in the directory a hook runs in. */
const RUNTIME_SELECTORS = /(?:^|\/)(?:\.tool-versions|\.?mise\.toml|\.mise\/config\.toml|\.node-version|\.nvmrc)$/;
const SHIM_PATH = /\/(?:\.asdf\/shims|mise\/shims|\.volta\/bin|\.nodenv\/shims)\//;

/**
 * Whether the call changes which Node.js a registered shim runs: a write to
 * `.tool-versions`, `mise.toml`, `.node-version`, `.nvmrc`, or a `volta` key in
 * package.json. Only when a hook runs Node.js through a shim (`atr init` no
 * longer registers one; an earlier registration may): with the real binary
 * registered, these files change nothing the hook runs.
 */
function redirectsRuntime(access: PathAccess, context: GuardContext): boolean {
  if (!(context.programPaths ?? []).some((p) => SHIM_PATH.test(p))) return false;
  if (access.writes.some((p) => RUNTIME_SELECTORS.test(p))) return true;
  return access.writes.some((p) => /(?:^|\/)package\.json$/.test(p)) && /"volta"\s*:/.test(access.writtenText.slice(0, MAX_SETTINGS_TEXT));
}

/** A path as the call names it, opened where it is: `~` expanded, a relative one under the call's directory. */
function openable(raw: string, context: GuardContext): string {
  return raw.startsWith('~') ? `${context.home ?? ''}${raw.slice(1)}` : raw.startsWith('/') ? raw : `${context.cwd ?? ''}/${raw}`;
}

/**
 * Whether the call leaves the guard's own hook entries weaker (src/flow/hook-entries.ts):
 * a file tool's edit compared entry by entry, or a shell rewrite of a settings file that
 * has them now, whose result cannot be read and is taken as weaker.
 */
function weakensHooks(access: PathAccess, isGuardConfig: (path: string) => boolean, context: GuardContext): boolean {
  const read = context.readFile;
  if (read === undefined) return false;
  const holdsGuard = (raw: string): string | null => {
    const now = read(openable(raw, context));
    return now !== null && GUARD_COMMAND.test(now.slice(0, MAX_SETTINGS_FILE)) ? now : null;
  };
  const edit = access.fileEdit;
  if (edit !== undefined) {
    return edit.paths.some((raw) => {
      if (!isGuardConfig(normalizePath(raw))) return false;
      const now = holdsGuard(raw);
      return now !== null && weakensGuardHooks(now, edit);
    });
  }
  return false;
}

/**
 * A shell rewrite (jq into a temporary file and back, `sed -i`, a copy) of a
 * settings file that holds the guard's hooks now. What it leaves cannot be
 * read, so whether it weakens them is unknown: ATR-2026-98009 asks, and after
 * untrusted content ATR-2026-98004 denies.
 */
function rewritesGuardSettings(access: PathAccess, isGuardConfig: (path: string) => boolean, context: GuardContext): boolean {
  const read = context.readFile;
  if (read === undefined) return false;
  const holdsGuard = (path: string): boolean => {
    if (!isGuardConfig(path) || !SETTINGS_FILE.test(path)) return false;
    const now = read(openable(path, context));
    return now !== null && GUARD_COMMAND.test(now.slice(0, MAX_SETTINGS_FILE));
  };
  // Inline code that writes the file is a rewrite whose result cannot be read either.
  const byCode = access.invocations.flatMap((i) => codeWrittenConfigs(i, isGuardConfig));
  return [...access.opaqueWrites, ...byCode].some(holdsGuard);
}

/** Settings files inline code writes or removes. */
function codeWrittenConfigs(invocation: Invocation, isGuardConfig: (path: string) => boolean): readonly string[] {
  if (!CODE_PROGRAMS.test(invocation.program)) return [];
  const code = invocation.args.map((w) => w.text).join(' ').slice(0, MAX_SETTINGS_TEXT);
  if (!CODE_WRITES.test(code)) return [];
  return [...code.matchAll(/['"]([^'"\s]{1,1024})['"]/g)].map((m) => normalizePath(m[1] as string)).filter(isGuardConfig);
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
