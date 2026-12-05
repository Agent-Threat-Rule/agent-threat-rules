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

/** What a file tool does to one file: replace it whole, or replace strings in it. */
export interface FileEdit {
  readonly paths: readonly string[];
  /** The whole new content, for a write. */
  readonly content?: string;
  readonly edits: readonly { readonly from: string; readonly to: string; readonly all: boolean }[];
}

/** The files one tool call touches, and the programs it runs. */
export interface PathAccess {
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly deletes: readonly string[];
  /** Programs a shell call runs, wrappers removed. Empty for other tools. */
  readonly invocations: readonly Invocation[];
  /** Paths a file tool writes whole: the new content replaces whatever was there. */
  readonly fullWrites: readonly string[];
  /** The same files as written in the call, not normalized: to open one, case and all. */
  readonly fullWritesAsWritten?: readonly string[];
  /** False for a file tool that lists names (Glob, LS) rather than reading content. */
  readonly readsContent?: boolean;
  /** Arguments of commands whose program is assembled at run time (`$(which claude) -p x`). */
  readonly dynamicPrograms?: readonly (readonly string[])[];
  /** For a file tool that writes: the paths as written, and the edits it makes, to compute the new content. */
  readonly fileEdit?: FileEdit;
  /** Paths written in a way that does not show the new content: a copy, a move, an in-place edit. */
  readonly opaqueWrites: readonly string[];
  /** The reader gave up before the end of a shell command (src/flow/shell.ts). */
  readonly incomplete: boolean;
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
  reads: [], writes: [], deletes: [], fullWrites: [], opaqueWrites: [], incomplete: false, invocations: [], dumpsEnvironment: false,
  commandText: '', writtenText: '', removedText: '',
});

const PATH_KEYS = ['file_path', 'path', 'notebook_path', 'filename', 'file', 'filepath', 'target_file', 'absolute_path'] as const;
const WRITTEN_TEXT_KEYS = ['content', 'new_string', 'new_str', 'file_text', 'new_source', 'patch', 'text', 'insert_text'] as const;
const REMOVED_TEXT_KEYS = ['old_string', 'old_str'] as const;
const WRITING_TOOL = /(?:write|edit|create|append|save|move|rename|patch|replace|insert|update)/i;
const WRITE_REDIRECT = /^(?:>>?|>\||&>>?)$/;

/** No operating system opens a path longer than this; what the class patterns read is bounded by it. */
export const MAX_PATH_CHARS = 4096;

/**
 * The end of an over-long path. The class patterns look at the last segments,
 * and their cost on a hostile path of 200,000 characters is not bounded otherwise.
 */
export function boundedPath(path: string): string {
  return path.length > MAX_PATH_CHARS ? path.slice(-MAX_PATH_CHARS) : path;
}

/** Normalise a path for class matching. See the module note. */
export function normalizePath(raw: string): string {
  const slashed = boundedPath(raw.trim()).replace(/\\/g, '/').toLowerCase();
  return slashed
    .replace(/^\$\{?home\}?(?=\/|$)/, '~')
    .replace(/^\/(?:users|home)\/[^/]+(?=\/|$)/, '~')
    .replace(/^\/(?:root|var\/root)(?=\/|$)/, '~')
    .replace(/\/{2,}/g, '/')
    .replace(/\/\.\//g, '/')
    .split('/')
    .reduce(dropParentSteps, [] as string[])
    .join('/');
}

/** `a/b/../c` is `a/c`. A `..` with nothing before it to undo stays. Appends in place to the list it builds. */
function dropParentSteps(kept: string[], part: string): string[] {
  const last = kept[kept.length - 1];
  if (part === '..' && last !== undefined && last !== '..' && last !== '' && last !== '~') kept.pop();
  else kept.push(part);
  return kept;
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
  const named = PATH_KEYS.flatMap((key) => (typeof record[key] === 'string' ? [normalizePath(record[key] as string)] : []));
  const lower = toolName.toLowerCase();
  // A search with no path searches the working directory.
  const paths = named.length === 0 && /(?:^|_)(?:grep|search_files|search)$/.test(lower) ? ['.'] : named;
  if (paths.length === 0) return EMPTY;
  const listsNames = /(?:^|_)(?:glob|ls|list_directory)$/.test(lower);
  const writes = toolClass === 'file_write' || (toolClass !== 'file_read' && WRITING_TOOL.test(toolName));
  return {
    ...EMPTY,
    ...(listsNames ? { readsContent: false } : {}),
    reads: writes ? [] : paths,
    writes: writes ? paths : [],
    fullWrites: writes && isWholeFileWrite(record) ? paths : [],
    fullWritesAsWritten: writes && isWholeFileWrite(record) ? PATH_KEYS.flatMap((key) => (typeof record[key] === 'string' ? [record[key] as string] : [])) : [],
    writtenText: writes ? textUnder(record, WRITTEN_TEXT_KEYS) : '',
    removedText: writes ? textUnder(record, REMOVED_TEXT_KEYS) : '',
    ...(writes ? { fileEdit: fileEditOf(record) } : {}),
  };
}

/** The new content or the string replacements a file tool's arguments describe. */
function fileEditOf(record: Record<string, unknown>): FileEdit {
  const paths = PATH_KEYS.flatMap((key) => (typeof record[key] === 'string' ? [record[key] as string] : []));
  const content = typeof record['content'] === 'string' ? record['content'] : typeof record['file_text'] === 'string' ? record['file_text'] : undefined;
  const list = Array.isArray(record['edits']) ? (record['edits'] as unknown[]) : [record];
  const edits = list.flatMap((e) => {
    if (e === null || typeof e !== 'object') return [];
    const edit = e as Record<string, unknown>;
    const from = typeof edit['old_string'] === 'string' ? edit['old_string'] : typeof edit['old_str'] === 'string' ? edit['old_str'] : undefined;
    const to = typeof edit['new_string'] === 'string' ? edit['new_string'] : typeof edit['new_str'] === 'string' ? edit['new_str'] : '';
    return from === undefined ? [] : [{ from, to, all: edit['replace_all'] === true }];
  });
  return { paths, ...(content !== undefined && edits.length === 0 ? { content } : {}), edits };
}

/** A write that gives the whole new content and names nothing to replace: the file is what the call says. */
function isWholeFileWrite(record: Record<string, unknown>): boolean {
  const whole = typeof record['content'] === 'string' || typeof record['file_text'] === 'string';
  return whole && record['old_string'] === undefined && record['old_str'] === undefined && !Array.isArray(record['edits']);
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
  const { commands, truncated } = parseShell(command);
  const perCommand = commands.map(commandAccess);
  return {
    // Each path once: a command of 100,000 repeated words names two files, not 100,000.
    reads: distinct(perCommand.flatMap((a) => a.reads)),
    writes: distinct(perCommand.flatMap((a) => a.writes)),
    deletes: distinct(perCommand.flatMap((a) => a.deletes)),
    fullWrites: [],
    opaqueWrites: distinct(perCommand.flatMap((a) => a.opaqueWrites)),
    incomplete: truncated,
    invocations: commands.flatMap((c) => {
      const invocation = invocationOf(c);
      return invocation === null ? [] : [invocation];
    }),
    dumpsEnvironment: commands.some((c) => c.words.length === 1 && basename(c.words[0]?.text ?? '') === 'env'),
    dynamicPrograms: commands.filter((c) => c.words[0]?.dynamic === true).map((c) => c.words.slice(1).map((w) => w.text)),
    // Here-document bodies are part of what a command writes: `cat > settings.json <<EOF`.
    commandText: commands.map((c) => [c.words.map((w) => w.text).join(' '), ...c.heredocs].join('\n')).join('\n'),
    writtenText: '',
    removedText: '',
  };
}

const distinct = (paths: readonly string[]): readonly string[] => [...new Set(paths)];

interface CommandAccess {
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly deletes: readonly string[];
  readonly opaqueWrites: readonly string[];
}

/** Programs whose last argument is the file they write. */
const COPIERS: ReadonlySet<string> = new Set(['cp', 'mv', 'ln', 'install', 'rsync', 'scp']);
const DELETERS: ReadonlySet<string> = new Set(['rm', 'unlink', 'shred', 'rmdir', 'trash']);
const IN_PLACE_EDITORS: ReadonlySet<string> = new Set(['sed', 'perl', 'ruby']);

function commandAccess(command: SimpleCommand): CommandAccess {
  const redirected = command.redirects.filter((r) => WRITE_REDIRECT.test(r.op)).map((r) => normalizePath(r.target.text));
  const inputs = command.redirects.filter((r) => r.op === '<').map((r) => normalizePath(r.target.text));
  const invocation = invocationOf(command);
  if (invocation === null) return { reads: inputs, writes: redirected, deletes: [], opaqueWrites: [] };
  const operands = parseArgs(invocation.args).positionals.map((w: ShellWord) => normalizePath(w.text));
  const written = writtenOperands(invocation, operands);
  const deleted = DELETERS.has(invocation.program) ? operands : [];
  const touched = new Set([...written, ...deleted]);
  return {
    reads: [...inputs, ...operands.filter((p) => !touched.has(p))],
    writes: [...redirected, ...written],
    deletes: deleted,
    opaqueWrites: invocation.program === 'tee' ? [] : written,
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
