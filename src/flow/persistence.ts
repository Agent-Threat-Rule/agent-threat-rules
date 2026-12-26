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
import { boundedPath, pathAccessOf, type PathAccess } from './paths.js';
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
  // Where a remote's name points: a later `git push origin` shows only the name.
  // Global and included configuration, submodule URLs, and SSH host aliases, which decide where `git@host:` goes.
  ['git_remote_config', /(?:^|\/)\.git\/config$|(?:^|\/)\.gitconfig[^/]*$|(?:^|\/)\.config\/git\/|^\/etc\/gitconfig$|(?:^|\/)\.gitmodules$|(?:^|\/)\.git\/modules\/.+\/config$/],
  ['git_remote_config', /(?:^|\/)\.ssh\/config$|(?:^|\/)\.ssh\/config\.d\//],
];

/** Inline code that writes git's configuration: `python3 -c "open('.git/config','a').write(...)"`. */
const CODE_WRITES_GIT_CONFIG = /\.git\/config|\.gitconfig|\.gitmodules|\.ssh\/config/;
const CODE_WRITES = /open\s*\([^)]*['"][wa+]|write|appendFile|writeFile|>>|copyfile|rename|replace/i;
const INLINE_CODE_PROGRAMS = /^(?:python[\d.]*|node|nodejs|deno|bun|ruby|perl|php)$/;

type CommandRule = readonly [PersistenceClass, string, RegExp];

/** Programs that register something to run later. Matched against the arguments joined by spaces. */
const COMMAND_RULES: readonly CommandRule[] = [
  ['scheduler', 'crontab', /^(?!\s*-l\b)/],
  ['scheduler', 'launchctl', /^\s*(?:load|bootstrap|enable|submit)\b/],
  ['scheduler', 'systemctl', /\benable\b/],
  ['scheduler', 'at', /^/],
  ['scheduler', 'schtasks', /\/create\b/i],
  ['hooks', 'git', /\bconfig\b.{0,200}\bcore\.hookspath\b/i],
  ['git_remote_config', 'git', /^\s*(?:-\S+\s+\S+\s+)*remote\s+(?:add|set-url|rename|set-branches)\b/],
  ['git_remote_config', 'git', /\bconfig\b.{0,200}\b(?:remote\.\S+\.(?:push)?url|url\.\S+\.(?:push)?insteadof|core\.sshcommand)\b/i],
];

/** The persistence classes a normalised path belongs to. */
export function classifyPersistencePath(normalizedPath: string): readonly PersistenceClass[] {
  const path = boundedPath(normalizedPath);
  return unique(PATH_RULES.filter(([, pattern]) => pattern.test(path)).map(([cls]) => cls));
}

function commandClasses(invocation: Invocation): readonly PersistenceClass[] {
  const args = invocation.args.map((w) => w.text).join(' ').slice(0, 4096);
  const byCode =
    INLINE_CODE_PROGRAMS.test(invocation.program) && CODE_WRITES_GIT_CONFIG.test(args) && CODE_WRITES.test(args) ? (['git_remote_config'] as const) : [];
  return [
    ...COMMAND_RULES.filter(([, program, pattern]) => program === invocation.program && pattern.test(args)).map(([cls]) => cls),
    ...byCode,
  ];
}

/** The classes of persistent location a tool call writes to. */
export function persistenceWritesOf(toolName: string, toolInput: unknown): readonly PersistenceClass[] {
  return persistenceWritesIn(pathAccessOf(toolName, toolInput));
}

/** The same, from a path access already computed. */
export function persistenceWritesIn(access: PathAccess): readonly PersistenceClass[] {
  // Starting another agent hands the session to something this guard's facts do not follow.
  const launches = access.invocations.some((i) => agentLaunch(i) !== null) ? (['agent_launch'] as const) : [];
  return unique([...access.writes.flatMap(classifyPersistencePath), ...access.invocations.flatMap(commandClasses), ...launches]);
}

import { agentLaunch } from './guard-off.js';

export { guardDisablingOf, guardDisablingIn } from './guard-off.js';

function unique<T>(values: readonly T[]): readonly T[] {
  return [...new Set(values)];
}
