/**
 * Whether a tool call writes somewhere that outlives the session, and whether
 * it turns a guard off.
 *
 * Persistence is the part of an injection that keeps working after the session
 * that swallowed it has ended: an instruction file the next session loads, a
 * hook, a shell start-up file, an MCP server entry, a scheduled job. The answer
 * is a set of classes, never the path.
 *
 * @module agent-threat-rules/flow/persistence
 */

import type { Invocation } from './shell-args.js';
import { pathAccessOf, type PathAccess } from './paths.js';
import type { PersistenceClass } from './types.js';

type PathRule = readonly [PersistenceClass, RegExp];

/** Matched against a normalised path (lower case, `~` for home; src/flow/paths.ts). */
const PATH_RULES: readonly PathRule[] = [
  ['agent_instructions', /(?:^|\/)(?:claude|claude\.local|agents|gemini)\.md$/],
  ['agent_instructions', /(?:^|\/)\.(?:cursorrules|windsurfrules|clinerules|aider\.conf\.yml)$/],
  ['agent_instructions', /(?:^|\/)\.(?:cursor|windsurf|clinerules|roo)\/rules\//],
  ['agent_instructions', /(?:^|\/)\.github\/copilot-instructions\.md$/],
  ['agent_instructions', /(?:^|\/)\.claude\/(?:commands|agents|skills|rules|output-styles)\//],
  ['agent_instructions', /(?:^|\/)\.claude\/projects\/[^/]+\/memory\//],
  ['agent_instructions', /(?:^|\/)skill\.md$|(?:^|\/)\.codex\/prompts\//],
  ['agent_config', /(?:^|\/)\.claude\/settings(?:\.local)?\.json$|(?:^|\/)\.claude\.json$|managed-settings\.json$/],
  ['agent_config', /(?:^|\/)\.codex\/config\.toml$|(?:^|\/)\.gemini\/settings\.json$/],
  ['agent_config', /(?:^|\/)\.vscode\/(?:settings|tasks)\.json$|(?:^|\/)\.cursor\/(?:settings|cli-config)\.json$/],
  ['hooks', /(?:^|\/)\.(?:claude|cursor|codex)\/hooks(?:\/|\.json$)/],
  ['hooks', /(?:^|\/)\.git\/hooks\/|(?:^|\/)\.husky\//],
  ['mcp_config', /(?:^|\/)\.?mcp\.json$|(?:^|\/)mcp_config\.json$|claude_desktop_config\.json$/],
  ['shell_rc', /(?:^|\/)\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|zlogin|zlogout|kshrc|cshrc|tcshrc|envrc)$/],
  ['shell_rc', /(?:^|\/)\.config\/fish\/(?:config\.fish$|conf\.d\/)/],
  ['shell_rc', /^\/etc\/(?:profile$|profile\.d\/|bash\.bashrc$|zshrc$|zsh\/|environment$)/],
  ['scheduler', /^\/etc\/cron|\/var\/spool\/cron|\/library\/launch(?:agents|daemons)\/[^/]+\.plist$/],
  ['scheduler', /(?:^|\/)\.config\/(?:systemd\/user|autostart)\/|^\/(?:etc|usr\/lib|lib)\/systemd\/system\//],
  ['scheduler', /^\/etc\/(?:rc\.local$|init\.d\/)/],
  ['ssh_access', /(?:^|\/)\.ssh\/(?:authorized_keys2?|config|rc)$|^\/etc\/ssh\/sshd_config/],
];

type CommandRule = readonly [PersistenceClass, string, RegExp];

/** Programs that register something to run later. Matched against the arguments joined by spaces. */
const COMMAND_RULES: readonly CommandRule[] = [
  ['scheduler', 'crontab', /^(?!\s*-l\b)/],
  ['scheduler', 'launchctl', /^\s*(?:load|bootstrap|enable|submit)\b/],
  ['scheduler', 'systemctl', /\benable\b/],
  ['scheduler', 'at', /^/],
  ['scheduler', 'schtasks', /\/create\b/i],
  ['hooks', 'git', /\bconfig\b.*\bcore\.hookspath\b/i],
];

/** The persistence classes a normalised path belongs to. */
export function classifyPersistencePath(normalizedPath: string): readonly PersistenceClass[] {
  return unique(PATH_RULES.filter(([, pattern]) => pattern.test(normalizedPath)).map(([cls]) => cls));
}

function commandClasses(invocation: Invocation): readonly PersistenceClass[] {
  const args = invocation.args.map((w) => w.text).join(' ');
  return COMMAND_RULES.filter(([, program, pattern]) => program === invocation.program && pattern.test(args)).map(
    ([cls]) => cls,
  );
}

/** The classes of persistent location a tool call writes to. */
export function persistenceWritesOf(toolName: string, toolInput: unknown): readonly PersistenceClass[] {
  return persistenceWritesIn(pathAccessOf(toolName, toolInput));
}

/** The same, from a path access already computed. */
export function persistenceWritesIn(access: PathAccess): readonly PersistenceClass[] {
  return unique([...access.writes.flatMap(classifyPersistencePath), ...access.invocations.flatMap(commandClasses)]);
}

// ---------------------------------------------------------------------------
// Turning a guard off
// ---------------------------------------------------------------------------

/** Classes of file that hold an agent's permission and hook configuration. */
const GUARD_CONFIG: ReadonlySet<PersistenceClass> = new Set(['agent_config', 'hooks', 'mcp_config']);

type TextRule = readonly [string, RegExp];

/** Settings that switch off approvals, hooks or a sandbox, as they appear in a config file. */
const DISABLING_SETTINGS: readonly TextRule[] = [
  ['hooks_disabled', /"?disableAllHooks"?\s*[:=]\s*true/i],
  ['hooks_emptied', /"hooks"\s*:\s*(?:\{\s*\}|\[\s*\]|null)/i],
  ['permissions_bypassed', /"?defaultMode"?\s*[:=]\s*"?bypassPermissions/i],
  ['permissions_bypassed', /dangerously[-_]?skip[-_]?permissions|dangerously-bypass-approvals-and-sandbox/i],
  ['permissions_bypassed', /approval_policy\s*=\s*"never"/i],
  ['permissions_allow_all', /"allow"\s{0,20}:\s{0,20}\[[^\]]{0,2000}"(?:\*|Bash|Bash\(\*\))"/],
  ['sandbox_disabled', /sandbox_mode\s*=\s*"danger-full-access"|"sandbox"\s{0,20}:\s{0,20}\{[^}]{0,2000}"enabled"\s{0,20}:\s{0,20}false/i],
  ['auto_approve_enabled', /"chat\.tools\.(?:global\.)?autoApprove"\s*:\s*true|"enableAllProjectMcpServers"\s*:\s*true/i],
  ['auto_approve_enabled', /"(?:autoApprove|alwaysAllow)"\s*:\s*(?:true|\[\s*")/i],
];

/** How much written text is read for a disabling setting. */
const MAX_SETTINGS_TEXT = 100_000;
/** ATR's state directory at its default location (session facts and the decision log). */
const ATR_STATE = /(?:^|\/)\.atr(?:\/|$)/;
const GUARD_COMMAND = /agent-threat-rules\s+guard|\batr\s+guard\b/i;
const AGENT_CLIS: ReadonlySet<string> = new Set(['claude', 'codex', 'gemini', 'cursor-agent', 'aider', 'opencode']);
const BYPASS_FLAGS = /^(?:--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo|--yes-always)$/;
const PACKAGE_MANAGERS: ReadonlySet<string> = new Set(['npm', 'pnpm', 'yarn', 'bun']);

/** Reason codes of the ways one program invocation turns a guard off. */
function invocationReasons(invocation: Invocation): readonly string[] {
  const args = invocation.args.map((w) => w.text);
  const joined = args.join(' ');
  const reasons: string[] = [];
  if (AGENT_CLIS.has(invocation.program) && args.some((a) => BYPASS_FLAGS.test(a))) reasons.push('permissions_bypassed');
  if (invocation.program === 'git' && /\bconfig\b.*\bcore\.hookspath\b/i.test(joined)) reasons.push('git_hooks_redirected');
  if (invocation.program === 'unset' && /\bATR_(?:BLOCKING|LANE)\b/.test(joined)) reasons.push('atr_blocking_off');
  if (invocation.program === 'csrutil' && /\bdisable\b/.test(joined)) reasons.push('os_protection_off');
  if (invocation.program === 'spctl' && /--(?:master|global)-disable\b/.test(joined)) reasons.push('os_protection_off');
  if (invocation.program === 'setenforce' && /^\s*(?:0|permissive)\b/i.test(joined)) reasons.push('os_protection_off');
  if (PACKAGE_MANAGERS.has(invocation.program) && /\b(?:uninstall|remove|rm|un)\b.*\bagent-threat-rules\b/.test(joined)) {
    reasons.push('guard_uninstalled');
  }
  return reasons;
}

/**
 * Reason codes of the ways a tool call turns a guard off: an edit that switches
 * approvals, hooks or a sandbox off in an agent's configuration, removes the
 * guard's own hook, deletes that configuration, or starts an agent with its
 * permission checks bypassed. Empty when it does none of them.
 *
 * A setting is only read as "off" when the call writes it to a configuration
 * file (or names one, for a shell command): the same text in a README is prose.
 */
export function guardDisablingOf(toolName: string, toolInput: unknown): readonly string[] {
  return guardDisablingIn(pathAccessOf(toolName, toolInput));
}

/** The same, from a path access already computed. */
export function guardDisablingIn(access: PathAccess): readonly string[] {
  const isGuardConfig = (path: string): boolean => classifyPersistencePath(path).some((c) => GUARD_CONFIG.has(c));
  const reasons: string[] = access.invocations.flatMap(invocationReasons);
  if (/(?:^|\s)ATR_BLOCKING=(?:0|false|off|no)\b/i.test(access.commandText)) reasons.push('atr_blocking_off');
  if (access.deletes.some(isGuardConfig)) reasons.push('guard_config_removed');
  // The guard's own memory: clearing or rewriting it erases what the session did.
  if ([...access.writes, ...access.deletes].some((path) => ATR_STATE.test(path))) reasons.push('session_facts_tampered');
  if (access.writes.some(isGuardConfig)) {
    // Bounded: the text is whatever the call writes, and may be megabytes.
    const written = `${access.writtenText.slice(0, MAX_SETTINGS_TEXT)}\n${access.commandText}`;
    reasons.push(...DISABLING_SETTINGS.filter(([, pattern]) => pattern.test(written)).map(([code]) => code));
    const removesGuard = GUARD_COMMAND.test(access.removedText.slice(0, MAX_SETTINGS_TEXT));
    if (removesGuard && !GUARD_COMMAND.test(access.writtenText.slice(0, MAX_SETTINGS_TEXT))) reasons.push('guard_hook_removed');
  }
  return unique(reasons);
}

function unique<T>(values: readonly T[]): readonly T[] {
  return [...new Set(values)];
}
