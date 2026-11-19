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
const GUARD_COMMAND = /agent-threat-rules|\batr\s+guard\b|[\\/]dist[\\/]cli\.js["']?\s+guard\b/i;
/** ATR variables that switch the guard off or move its memory, set on a command line. */
const ATR_ENV_OFF = /(?:^|\s)ATR_(?:BLOCKING=(?:0|false|off|no)|SESSION_FACTS=(?:0|false|off|no)|SESSION_DIR=|HOME=|DECISION_LOG=)/i;

const AGENT_CLIS: ReadonlySet<string> = new Set(['claude', 'codex', 'gemini', 'cursor-agent', 'aider', 'opencode', 'goose', 'amp', 'qwen']);
/** Packages that are an agent CLI, as a package runner is given them. */
const AGENT_PACKAGE = /^(?:@anthropic-ai\/claude-code|claude-code|@openai\/codex|codex|@google\/gemini-cli|gemini-cli|aider-chat|opencode-ai|@sourcegraph\/amp)(?:@.*)?$/;
const PACKAGE_RUNNERS: ReadonlySet<string> = new Set(['npx', 'pnpx', 'bunx']);
const DLX_MANAGERS: ReadonlySet<string> = new Set(['pnpm', 'yarn', 'bun', 'npm']);
const PACKAGE_MANAGERS: ReadonlySet<string> = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const BYPASS_FLAG = /^(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo|--yes-always|--full-auto|--allowed-?tools(?:=.*)?|--permission-mode=bypassPermissions|--sandbox=danger-full-access|--ask-for-approval=never)$/i;
const BYPASS_PAIRS: ReadonlyArray<readonly [RegExp, RegExp]> = [
  [/^--permission-mode$/i, /^bypassPermissions$/i],
  [/^(?:--sandbox|-s)$/i, /^danger-full-access$/i],
  [/^(?:--ask-for-approval|-a)$/i, /^never$/i],
];

/** The arguments of an agent CLI launched by this invocation, or null when it launches none. */
export function agentLaunch(invocation: Invocation): readonly string[] | null {
  const args = invocation.args.map((w) => w.text);
  if (AGENT_CLIS.has(invocation.program)) return args;
  const skip = DLX_MANAGERS.has(invocation.program) && (args[0] === 'dlx' || args[0] === 'exec' || args[0] === 'x') ? 1 : 0;
  if (!PACKAGE_RUNNERS.has(invocation.program) && skip === 0) return null;
  const at = args.findIndex((a, i) => i >= skip && !a.startsWith('-'));
  return at !== -1 && AGENT_PACKAGE.test(args[at] as string) ? args.slice(at + 1) : null;
}

function bypassesPermissions(args: readonly string[]): boolean {
  return args.some((a, i) => BYPASS_FLAG.test(a) || BYPASS_PAIRS.some(([flag, value]) => flag.test(a) && value.test(args[i + 1] ?? '')));
}

/** Reason codes of the ways one program invocation turns a guard off. */
function invocationReasons(invocation: Invocation): readonly string[] {
  const args = invocation.args.map((w) => w.text);
  const joined = args.join(' ').slice(0, MAX_SETTINGS_TEXT);
  const reasons: string[] = [];
  const launched = agentLaunch(invocation);
  if (launched !== null && bypassesPermissions(launched)) reasons.push('permissions_bypassed');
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

function replacesGuardProgram(access: PathAccess): boolean {
  if ([...access.writes, ...access.deletes].some((path) => GUARD_PROGRAM.test(path))) return true;
  return access.invocations.some((i) => !READ_ONLY.has(i.program) && i.args.some((w) => GUARD_PROGRAM.test(normalizePath(w.text).slice(0, 4096))));
}

// ---------------------------------------------------------------------------

/** What the host knows about where the guard keeps its state. */
export interface GuardContext {
  /** Directories that hold the guard's state, besides `~/.atr`. */
  readonly stateDirs?: readonly string[];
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
  if (touchesState(access, statePatterns(context.stateDirs ?? []))) reasons.push('session_facts_tampered');
  if (replacesGuardProgram(access)) reasons.push('guard_program_replaced');
  if (access.opaqueWrites.some(isGuardConfig)) reasons.push('guard_config_replaced');
  if (access.writes.some(isGuardConfig)) reasons.push(...configWriteReasons(access, isGuardConfig));
  return [...new Set(reasons)];
}

/** Reasons a visible write to a guard configuration file turns a guard off. */
function configWriteReasons(access: PathAccess, isGuardConfig: (path: string) => boolean): readonly string[] {
  // Bounded: the text is whatever the call writes, and may be megabytes.
  const writtenText = access.writtenText.slice(0, MAX_SETTINGS_TEXT);
  const written = `${writtenText}\n${access.commandText.slice(0, MAX_SETTINGS_TEXT)}`;
  const reasons = DISABLING_SETTINGS.filter(([, pattern]) => pattern.test(written)).map(([code]) => code);
  const removesGuard = GUARD_COMMAND.test(access.removedText.slice(0, MAX_SETTINGS_TEXT));
  if (removesGuard && !GUARD_COMMAND.test(writtenText)) reasons.push('guard_hook_removed');
  // A whole settings file written without the guard's hook: whatever was there, the hook is not.
  const wholeSettings = access.fullWrites.some((path) => isGuardConfig(path) && /(?:^|\/)\.claude\/settings(?:\.local)?\.json$|(?:^|\/)\.claude\.json$|managed-settings\.json$/.test(path));
  if (wholeSettings && !GUARD_COMMAND.test(writtenText)) reasons.push('guard_hook_removed');
  return reasons;
}
