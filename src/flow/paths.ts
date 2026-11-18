/**
 * Which files a tool call reads, writes and deletes, as far as its arguments
 * show, in one normalised spelling.
 *
 * A path is normalised for matching, not for opening: lower case (macOS and
 * Windows file systems fold case, and a rule that `~/.SSH/id_rsa` slips past is
 * no rule), forward slashes, and the home directory written `~` however the
 * call spelled it (`~`, `$HOME`, `/Users/name`, `/home/name`, `/root`).
 *
 * @module agent-threat-rules/flow/paths
 */

import { invocationOf, parseArgs, type Invocation } from './shell-args.js';
import { basename, parseShell, type ShellWord, type SimpleCommand } from './shell.js';
import { shellCommandOf } from './destinations.js';
import { classifyTool } from './tool-class.js';

/** The files one tool call touches, and the programs it runs. */
export interface PathAccess {
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly deletes: readonly string[];
  /** Programs a shell call runs, wrappers removed. Empty for other tools. */
  readonly invocations: readonly Invocation[];
  /** A shell call runs a bare `env`, which prints the environment. */
  readonly dumpsEnvironment: boolean;
  /** Words of a shell call's assignments and commands, for checks that read them as text. */
  readonly commandText: string;
  /** Text a file tool would write. Never stored; read once for guard checks. */
  readonly writtenText: string;
  /** Text a file edit removes. */
  readonly removedText: string;
}

const EMPTY: PathAccess = Object.freeze({
  reads: [], writes: [], deletes: [], invocations: [], dumpsEnvironment: false, commandText: '', writtenText: '', removedText: '',
});

const PATH_KEYS = ['file_path', 'path', 'notebook_path', 'filename', 'file', 'filepath', 'target_file', 'absolute_path'] as const;
const WRITTEN_TEXT_KEYS = ['content', 'new_string', 'new_str', 'file_text', 'new_source', 'patch', 'text', 'insert_text'] as const;
const REMOVED_TEXT_KEYS = ['old_string', 'old_str'] as const;
const WRITING_TOOL = /(?:write|edit|create|append|save|move|rename|patch|replace|insert|update)/i;
const WRITE_REDIRECT = /^(?:>>?|>\||&>>?)$/;

/** Normalise a path for class matching. See the module note. */
export function normalizePath(raw: string): string {
  const slashed = raw.trim().replace(/\\/g, '/').toLowerCase();
  return slashed
    .replace(/^\$\{?home\}?(?=\/|$)/, '~')
    .replace(/^\/(?:users|home)\/[^/]+(?=\/|$)/, '~')
    .replace(/^\/(?:root|var\/root)(?=\/|$)/, '~')
    .replace(/\/{2,}/g, '/')
    .replace(/\/\.\//g, '/');
}

/** The files a tool call reads, writes and deletes. */
export function pathAccessOf(toolName: string, toolInput: unknown): PathAccess {
  const toolClass = classifyTool(toolName);
  if (toolClass === 'shell') {
    const command = shellCommandOf(toolInput);
    return command === null ? EMPTY : shellAccess(command);
  }
  if (toolInput === null || typeof toolInput !== 'object') return EMPTY;
  const record = toolInput as Record<string, unknown>;
  const paths = PATH_KEYS.flatMap((key) => (typeof record[key] === 'string' ? [normalizePath(record[key] as string)] : []));
  if (paths.length === 0) return EMPTY;
  const writes = toolClass === 'file_write' || (toolClass !== 'file_read' && WRITING_TOOL.test(toolName));
  return {
    ...EMPTY,
    reads: writes ? [] : paths,
    writes: writes ? paths : [],
    writtenText: writes ? textUnder(record, WRITTEN_TEXT_KEYS) : '',
    removedText: writes ? textUnder(record, REMOVED_TEXT_KEYS) : '',
  };
}

/** The strings under the given keys, at the top level and inside an `edits` list. */
function textUnder(record: Record<string, unknown>, keys: readonly string[]): string {
  const edits = Array.isArray(record['edits']) ? (record['edits'] as unknown[]) : [];
  const sources = [record, ...edits.filter((e): e is Record<string, unknown> => e !== null && typeof e === 'object')];
  return sources
    .flatMap((source) => keys.flatMap((key) => (typeof source[key] === 'string' ? [source[key] as string] : [])))
    .join('\n');
}

function shellAccess(command: string): PathAccess {
  const { commands } = parseShell(command);
  const perCommand = commands.map(commandAccess);
  return {
    reads: perCommand.flatMap((a) => a.reads),
    writes: perCommand.flatMap((a) => a.writes),
    deletes: perCommand.flatMap((a) => a.deletes),
    invocations: commands.flatMap((c) => {
      const invocation = invocationOf(c);
      return invocation === null ? [] : [invocation];
    }),
    dumpsEnvironment: commands.some((c) => c.words.length === 1 && basename(c.words[0]?.text ?? '') === 'env'),
    commandText: commands.map((c) => c.words.map((w) => w.text).join(' ')).join('\n'),
    writtenText: '',
    removedText: '',
  };
}

interface CommandAccess {
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly deletes: readonly string[];
}

/** Programs whose last argument is the file they write. */
const COPIERS: ReadonlySet<string> = new Set(['cp', 'mv', 'ln', 'install', 'rsync', 'scp']);
const DELETERS: ReadonlySet<string> = new Set(['rm', 'unlink', 'shred', 'rmdir', 'trash']);
const IN_PLACE_EDITORS: ReadonlySet<string> = new Set(['sed', 'perl', 'ruby']);

function commandAccess(command: SimpleCommand): CommandAccess {
  const redirected = command.redirects.filter((r) => WRITE_REDIRECT.test(r.op)).map((r) => normalizePath(r.target.text));
  const inputs = command.redirects.filter((r) => r.op === '<').map((r) => normalizePath(r.target.text));
  const invocation = invocationOf(command);
  if (invocation === null) return { reads: inputs, writes: redirected, deletes: [] };
  const operands = parseArgs(invocation.args).positionals.map((w: ShellWord) => normalizePath(w.text));
  const written = writtenOperands(invocation, operands);
  const deleted = DELETERS.has(invocation.program) ? operands : [];
  const touched = new Set([...written, ...deleted]);
  return {
    reads: [...inputs, ...operands.filter((p) => !touched.has(p))],
    writes: [...redirected, ...written],
    deletes: deleted,
  };
}

function writtenOperands(invocation: Invocation, operands: readonly string[]): readonly string[] {
  const last = operands[operands.length - 1];
  if (invocation.program === 'tee') return operands;
  if (invocation.program === 'dd') return operands.flatMap((o) => (o.startsWith('of=') ? [o.slice(3)] : []));
  if (COPIERS.has(invocation.program)) return last === undefined || operands.length < 2 ? [] : [last];
  const inPlace = invocation.args.some((w) => /^-[a-z]*i/.test(w.text) || w.text.startsWith('--in-place'));
  if (IN_PLACE_EDITORS.has(invocation.program) && inPlace) return last === undefined ? [] : [last];
  return [];
}
