/**
 * A small reader for shell command lines.
 *
 * It splits a command string into simple commands and their words, the way a
 * POSIX shell would before running them, far enough to answer two questions:
 * which program runs, and with which arguments. It is not a shell. It runs
 * nothing, expands no glob, and knows no control flow: `if`, `for` and `while`
 * are read as programs of that name, and their bodies as commands.
 *
 * What it does resolve, because each is a way to hide a destination from a
 * reader that only looks for `curl <url>`:
 *   - quoting, including ANSI-C `$'...'` with its escapes and `$"..."`, so
 *     `cu"rl"` is curl and `$'https://evil\x2eexample'` is a URL;
 *   - variables assigned earlier in the same string (`U=https://x; curl $U`),
 *     and the default of `${U:-https://x}` when U is unknown;
 *   - commands inside `$( )`, backticks, `bash -c '...'`, `eval`, and a
 *     here-document or here-string handed to a shell;
 *   - here-documents: the body belongs to the command that declares it and is
 *     not read as commands of its own.
 *
 * A word that still holds an unresolved variable or a command substitution is
 * marked `dynamic`: its value is unknown, and the caller must not treat it as
 * the literal it looks like.
 *
 * WHEN IT GIVES UP. The reader stops at MAX_COMMAND_LENGTH characters,
 * MAX_COMMANDS commands and MAX_DEPTH levels of nested scripts, and says so in
 * `incomplete`. A caller MUST treat an incomplete parse as "something here was
 * not read", never as "nothing was found": padding a command past a limit
 * would otherwise hide everything after it. The limits are far above what an
 * ordinary command reaches (a 25,000-character commit message, a 300-line
 * here-document), so that giving up stays rare.
 *
 * @module agent-threat-rules/flow/shell
 */

import { afterOptionsOf, wrappedScripts } from './wrappers.js';

/** One word of a command, after quote removal and variable resolution. */
export interface ShellWord {
  readonly text: string;
  /** The word's value depends on something this reader could not resolve. */
  readonly dynamic: boolean;
}

/** One redirection: `> file`, `>> file`, `< file`. */
export interface ShellRedirect {
  readonly op: string;
  readonly target: ShellWord;
}

/** A program and its arguments, in the order written. */
export interface SimpleCommand {
  readonly words: readonly ShellWord[];
  readonly redirects: readonly ShellRedirect[];
  /** Bodies of the here-documents and here-strings the command reads. */
  readonly heredocs: readonly string[];
  /** The command reads the output of the one before it through a pipe. */
  readonly pipedFrom: boolean;
  /** A here-string the command reads was assembled at run time (`bash <<< "$(cat f)"`). */
  readonly dynamicInput?: boolean;
}

/** Longest command string read. */
export const MAX_COMMAND_LENGTH = 262_144;
/** Most simple commands kept, nested scripts included. */
export const MAX_COMMANDS = 2_000;
/** Deepest nesting of scripts inside scripts (`sh -c "sh -c '...'"`). */
export const MAX_DEPTH = 8;

/** Why a parse is incomplete. */
export type IncompleteReason = 'length' | 'commands' | 'depth' | 'heredoc_marker';

/** Programs that run the text they are given as a shell script. */
export const SHELLS: ReadonlySet<string> = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'ash', 'busybox']);
const DECLARERS: ReadonlySet<string> = new Set(['export', 'declare', 'local', 'readonly', 'typeset', 'set']);
const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;

/** Result of reading a command string. */
export interface ParsedShell {
  readonly commands: readonly SimpleCommand[];
  /** Limits the reader hit; empty when it read everything. */
  readonly incomplete: readonly IncompleteReason[];
  /** True when `incomplete` is not empty. */
  readonly truncated: boolean;
}

interface LexState {
  readonly env: Map<string, ShellWord>;
  readonly out: SimpleCommand[];
  readonly nested: string[];
  readonly incomplete: Set<IncompleteReason>;
}

/**
 * Every simple command in a command string, including the ones inside command
 * substitutions and scripts handed to another shell, in the order they are met.
 */
export function parseShell(command: string): ParsedShell {
  if (lastParse !== null && lastParse.command === command) return lastParse.parsed;
  const state: LexState = { env: new Map(), out: [], nested: [], incomplete: new Set() };
  if (command.length > MAX_COMMAND_LENGTH) state.incomplete.add('length');
  readInto(command.slice(0, MAX_COMMAND_LENGTH), state, 0);
  const parsed: ParsedShell = { commands: state.out, incomplete: [...state.incomplete], truncated: state.incomplete.size > 0 };
  lastParse = { command, parsed };
  return parsed;
}

/**
 * The most recent parse. One event's command is read by several fact
 * extractors (destinations, paths, effects, taint); a parse is a pure function
 * of the command and its result is never modified, so they share it.
 */
let lastParse: { readonly command: string; readonly parsed: ParsedShell } | null = null;

function readInto(text: string, state: LexState, depth: number): void {
  const before = state.out.length;
  lex(text, state);
  const inner = [...state.nested.splice(0), ...state.out.slice(before).flatMap(inlineScripts)].filter((s) => s.trim() !== '');
  if (inner.length === 0) return;
  if (depth >= MAX_DEPTH) {
    state.incomplete.add('depth');
    return;
  }
  for (const script of inner) readInto(script, state, depth + 1);
}

/** Programs that run the command named after them; skipped to find the one that does the work. */
const PREFIX_PROGRAMS: ReadonlySet<string> = new Set(['sudo', 'doas', 'env', 'nohup', 'time', 'command', 'exec', 'nice', 'ionice', 'timeout', 'stdbuf', 'setsid', 'caffeinate', 'unbuffer']);

/** Drop wrappers such as `sudo -u x` and `timeout 5`, with their options, assignments and durations. */
function withoutPrefixes(words: readonly string[]): readonly string[] {
  let rest = words;
  for (let guard = 0; guard < 6 && PREFIX_PROGRAMS.has(basename(rest[0] ?? '')); guard++) {
    let i = 1;
    while (i < rest.length && (/^-/.test(rest[i] as string) || ASSIGNMENT.test(rest[i] as string) || /^\d+(?:\.\d+)?[smhd]?$/.test(rest[i] as string))) i += 1;
    rest = rest.slice(i);
  }
  return rest;
}

/** The words after a program's options. `valueFlags` are the short options that take a value. */
function afterOptions(args: readonly string[], valueFlags: string): readonly string[] {
  return afterOptionsOf(args, valueFlags);
}

const quoted = (word: string): string => `'${word.replace(/'/g, `'\\''`)}'`;

/** The value of the option `flag` (`-c value`), or undefined. */
function optionValue(args: readonly string[], flag: RegExp): string | undefined {
  const at = args.findIndex((w) => flag.test(w));
  return at === -1 ? undefined : args[at + 1];
}

/**
 * The script text a command hands to another shell: `bash -c '...'`, `eval
 * ...`, a here-document or here-string read by a shell that was given no
 * script file, and the command lines other programs run for their caller:
 * `watch`, `script -c`, `su -c`, the remote command of `ssh`, and what `find`
 * runs with `-exec`.
 */
function inlineScripts(command: SimpleCommand): readonly string[] {
  const words = withoutPrefixes(command.words.map((w) => w.text));
  const program = basename(words[0] ?? '');
  const args = words.slice(1);
  return [...ownScripts(command, program, args), ...wrappedScripts(program, args)];
}

function ownScripts(command: SimpleCommand, program: string, args: readonly string[]): readonly string[] {
  if (program === 'eval') return [args.join(' ')];
  if (program === 'watch') return [afterOptions(args, 'nd').join(' ')];
  if (program === 'script' || program === 'su') return [optionValue(args, /^(?:-[a-z]*c|--command)$/) ?? ''];
  if (program === 'ssh') return [afterOptions(args, 'bcDEeFIiJLlmOopQRSWw').slice(1).join(' ')];
  if (program === 'find') return findExecScripts(args);
  const shellArgs = program === 'busybox' && SHELLS.has(args[0] ?? '') ? args.slice(1) : SHELLS.has(program) && program !== 'busybox' ? args : null;
  if (shellArgs === null) return [];
  const script = optionValue(shellArgs, /^-[a-z]*c$/);
  if (script !== undefined) return [script];
  const hasScriptFile = shellArgs.some((w) => !w.startsWith('-') && w !== '');
  return hasScriptFile ? [] : command.heredocs;
}

/** The commands `find` runs: the words between each `-exec` and its `;` or `+`. */
function findExecScripts(args: readonly string[]): readonly string[] {
  const scripts: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (!/^-(?:exec|execdir|ok|okdir)$/.test(args[i] as string)) continue;
    const end = args.findIndex((w, j) => j > i && (w === ';' || w === '+'));
    const stop = end === -1 ? args.length : end;
    scripts.push(args.slice(i + 1, stop).map(quoted).join(' '));
    i = stop;
  }
  return scripts;
}

/** The last path segment of a program word: `/usr/bin/curl` is curl. */
export function basename(program: string): string {
  const slash = program.lastIndexOf('/');
  return slash === -1 ? program : program.slice(slash + 1);
}

const SEPARATORS = new Set([';', '\n', '(', ')', '{', '}']);
const REDIRECT_OPERATOR = /^(?:>>|>&|>\||>|<<<|<<-?|<&|<>|<)/;

interface PendingHeredoc {
  readonly delimiter: string;
  readonly stripTabs: boolean;
}

/** The command being assembled. The only mutable state of the lexer, kept in one place. */
class CommandBuilder {
  private words: ShellWord[] = [];
  private redirects: ShellRedirect[] = [];
  private heredocs: string[] = [];
  private pendingRedirect: string | null = null;
  private buffer = '';
  private dynamic = false;
  private started = false;
  private piped = false;
  private dynamicInput = false;
  /** Here-documents declared on the current line, whose bodies start after its newline. */
  readonly awaited: PendingHeredoc[] = [];

  constructor(private readonly state: LexState) {}

  append(piece: string, dynamic = false): void {
    this.buffer += piece;
    this.dynamic = this.dynamic || dynamic;
    this.started = true;
  }

  inWord(): boolean {
    return this.started;
  }

  endWord(): void {
    if (!this.started) return;
    const word: ShellWord = { text: this.buffer, dynamic: this.dynamic };
    const op = this.pendingRedirect;
    if (op === '<<' || op === '<<-') this.awaited.push({ delimiter: word.text, stripTabs: op === '<<-' });
    // Appended in place: a command of 100,000 words must not copy its word list 100,000 times.
    // The arrays are handed over, and replaced by new ones, in endCommand().
    else if (op === '<<<') {
      this.heredocs.push(word.text);
      this.dynamicInput = this.dynamicInput || word.dynamic;
    }
    else if (op !== null) this.redirects.push({ op, target: word });
    else this.words.push(word);
    this.pendingRedirect = null;
    this.buffer = '';
    this.dynamic = false;
    this.started = false;
  }

  /** Start a redirection. A file descriptor just read (`2>`) belongs to it, not to a word. */
  redirect(op: string): void {
    if (this.started && !this.dynamic && /^\d$/.test(this.buffer)) {
      this.buffer = '';
      this.started = false;
    }
    this.endWord();
    this.pendingRedirect = op;
  }

  /** The marker of a here-document just declared, read by readHeredocMarker(). */
  heredocMarker(marker: string, expands: boolean): void {
    this.awaited.push({ delimiter: marker, stripTabs: this.pendingRedirect === '<<-' });
    if (expands) this.state.incomplete.add('heredoc_marker');
    this.pendingRedirect = null;
  }

  addHeredoc(body: string): void {
    this.heredocs.push(body);
  }

  /** End the command. `pipes` says the next command reads this one's output. */
  endCommand(pipes = false): void {
    this.endWord();
    this.pendingRedirect = null;
    if (this.words.length > 0 || this.redirects.length > 0 || this.heredocs.length > 0) {
      recordAssignments(this.words, this.state.env);
      if (this.state.out.length < MAX_COMMANDS) {
        this.state.out.push({
          words: this.words, redirects: this.redirects, heredocs: this.heredocs, pipedFrom: this.piped,
          ...(this.dynamicInput ? { dynamicInput: true } : {}),
        });
      } else {
        this.state.incomplete.add('commands');
      }
    }
    this.words = [];
    this.redirects = [];
    this.heredocs = [];
    this.dynamicInput = false;
    this.piped = pipes;
  }
}

/** Lexer for one script. Pushes finished commands to state.out and substitutions to state.nested. */
function lex(text: string, state: LexState): void {
  const builder = new CommandBuilder(state);
  let i = 0;
  while (i < text.length) {
    const quoted = readQuoting(text, i, state, builder);
    i = quoted ?? readOperator(text, i, builder);
  }
  builder.endCommand();
}

/** Consume a quote, an escape or an expansion at `i`. Returns the next index, or null when `i` holds none. */
function readQuoting(text: string, i: number, state: LexState, builder: CommandBuilder): number | null {
  const ch = text[i] as string;
  if (ch === '\\') {
    if (text[i + 1] !== '\n') builder.append(text[i + 1] ?? '');
    return i + 2;
  }
  if (ch === "'") {
    const end = indexOrEnd(text, "'", i + 1);
    builder.append(text.slice(i + 1, end));
    return end + 1;
  }
  if (ch === '"' || (ch === '$' && text[i + 1] === '"')) {
    builder.append('');
    return readDoubleQuoted(text, i + (ch === '$' ? 2 : 1), state, (piece, dynamic) => builder.append(piece, dynamic));
  }
  if (ch === '$' && text[i + 1] === "'") {
    const end = ansiEnd(text, i + 2);
    builder.append(decodeAnsiC(text.slice(i + 2, end)));
    return end + 1;
  }
  if (ch === '$') {
    const result = readDollar(text, i, state);
    builder.append(result.text, result.dynamic);
    return result.next;
  }
  if ((ch === '<' || ch === '>') && text[i + 1] === '(') {
    // Process substitution: `<(cmd)` is a file name standing for cmd's output.
    const end = closingParen(text, i + 1);
    state.nested.push(text.slice(i + 2, end));
    builder.append('', true);
    return end + 1;
  }
  if (ch === '`') {
    const end = indexOrEnd(text, '`', i + 1);
    state.nested.push(text.slice(i + 1, end));
    builder.append('', true);
    return end + 1;
  }
  return null;
}

/** Index of the quote that closes a `$'...'` string opened before `from`; a backslash escapes the next character. */
function ansiEnd(text: string, from: number): number {
  let i = from;
  while (i < text.length && text[i] !== "'") i += text[i] === '\\' ? 2 : 1;
  return Math.min(i, text.length);
}

const ANSI_SIMPLE: Readonly<Record<string, string>> = {
  n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?',
};
const ANSI_ESCAPE = /\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|(.))/gs;

/** The value of an ANSI-C quoted string: `\x2e`, `\u002e`, `\056`, `\n` and the rest decoded. */
export function decodeAnsiC(body: string): string {
  return body.replace(ANSI_ESCAPE, (whole, hex: string, u4: string, u8: string, octal: string, simple: string) => {
    const code = hex ?? u4 ?? u8;
    if (code !== undefined) return codePoint(parseInt(code, 16));
    if (octal !== undefined) return codePoint(parseInt(octal, 8));
    return Object.hasOwn(ANSI_SIMPLE, simple) ? (ANSI_SIMPLE[simple] as string) : whole;
  });
}

function codePoint(value: number): string {
  return value >= 0 && value <= 0x10ffff ? String.fromCodePoint(value) : '';
}

/** Consume whitespace, a comment, an operator or one plain character at `i`. Returns the next index. */
function readOperator(text: string, i: number, builder: CommandBuilder): number {
  const ch = text[i] as string;
  if (ch === ' ' || ch === '\t' || ch === '\r') {
    builder.endWord();
    return i + 1;
  }
  if (ch === '#' && !builder.inWord()) return indexOrEnd(text, '\n', i);
  if (ch === '>' || ch === '<') {
    const op = REDIRECT_OPERATOR.exec(text.slice(i, i + 3))?.[0] ?? ch;
    builder.redirect(op);
    if (op === '<<' || op === '<<-') return readHeredocMarker(text, i + op.length, builder);
    return i + op.length;
  }
  if (ch === '&' && text[i + 1] === '>') {
    const op = text[i + 2] === '>' ? '&>>' : '&>';
    builder.redirect(op);
    return i + op.length;
  }
  if (ch === '|' || ch === '&') {
    const doubled = text[i + 1] === ch;
    builder.endCommand(ch === '|' && !doubled);
    return i + (doubled || (ch === '|' && text[i + 1] === '&') ? 2 : 1);
  }
  if (ch === '\n') return readHeredocs(text, i + 1, builder);
  if (SEPARATORS.has(ch) && !isLiteralBrace(text, i, builder)) {
    builder.endCommand();
    return i + 1;
  }
  builder.append(ch);
  return i + 1;
}

/**
 * A brace groups commands only as a word of its own. Inside a word, or as the
 * `{}` of `find -exec` and `xargs -I{}`, it is an ordinary character.
 */
function isLiteralBrace(text: string, i: number, builder: CommandBuilder): boolean {
  const ch = text[i];
  if (ch !== '{' && ch !== '}') return false;
  if (builder.inWord()) return true;
  return ch === '{' && !/^\s?$/.test(text[i + 1] ?? '');
}

/**
 * The end marker of a here-document, as the shell reads it: the word's source
 * text with its quotes removed and nothing expanded. `<<$X` ends at a line
 * that reads `$X`, whatever X holds. A marker that holds an expansion is
 * still matched literally, as the shell does, and the parse is marked
 * incomplete: such a marker has no use but to make a reader end the body
 * somewhere else.
 */
function readHeredocMarker(text: string, from: number, builder: CommandBuilder): number {
  let i = from;
  while (text[i] === ' ' || text[i] === '\t') i++;
  let marker = '';
  let expands = false;
  while (i < text.length && !/[\s;&|<>()]/.test(text[i] as string)) {
    const ch = text[i] as string;
    if (ch === "'" || ch === '"') {
      const end = indexOrEnd(text, ch, i + 1);
      const inner = text.slice(i + 1, end);
      expands = expands || (ch === '"' && /[$`]/.test(inner));
      marker += inner;
      i = end + 1;
    } else if (ch === '\\') {
      marker += text[i + 1] ?? '';
      i += 2;
    } else if (ch === '$' && text[i + 1] === '(') {
      const end = closingParen(text, i + 1);
      marker += text.slice(i, end + 1);
      expands = true;
      i = end + 1;
    } else {
      expands = expands || ch === '$' || ch === '`';
      marker += ch;
      i += 1;
    }
  }
  builder.heredocMarker(marker, expands);
  return i;
}

/** Index of the `)` that closes the `(` at `open`, or the end of the text. */
function closingParen(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }
  return text.length - 1;
}

/**
 * At the end of a line: read the bodies of the here-documents the line
 * declared, give them to its command, and end the command. Returns the index
 * after the last body.
 */
function readHeredocs(text: string, from: number, builder: CommandBuilder): number {
  builder.endWord();
  let at = from;
  for (const pending of builder.awaited.splice(0)) {
    const lines: string[] = [];
    let closed = false;
    while (at < text.length && !closed) {
      const end = indexOrEnd(text, '\n', at);
      const line = text.slice(at, end);
      at = Math.min(end + 1, text.length);
      if ((pending.stripTabs ? line.replace(/^\t+/, '') : line) === pending.delimiter) closed = true;
      else lines.push(line);
    }
    builder.addHeredoc(lines.join('\n'));
  }
  builder.endCommand();
  return at;
}

function indexOrEnd(text: string, needle: string, from: number): number {
  const at = text.indexOf(needle, from);
  return at === -1 ? text.length : at;
}

/** Read a double-quoted string starting after its opening quote; returns the index after the closing one. */
function readDoubleQuoted(
  text: string,
  from: number,
  state: LexState,
  emit: (piece: string, dynamic: boolean) => void,
): number {
  let i = from;
  while (i < text.length && text[i] !== '"') {
    const ch = text[i] as string;
    if (ch === '\\' && /["\\$`\n]/.test(text[i + 1] ?? '')) {
      emit(text[i + 1] === '\n' ? '' : (text[i + 1] as string), false);
      i += 2;
    } else if (ch === '$') {
      const result = readDollar(text, i, state);
      emit(result.text, result.dynamic);
      i = result.next;
    } else if (ch === '`') {
      const end = indexOrEnd(text, '`', i + 1);
      state.nested.push(text.slice(i + 1, end));
      emit('', true);
      i = end + 1;
    } else {
      emit(ch, false);
      i += 1;
    }
  }
  return i + 1;
}

interface Expansion {
  readonly text: string;
  readonly dynamic: boolean;
  readonly next: number;
}

/** Read what follows a `$`: a command substitution, a variable, or a literal dollar. */
function readDollar(text: string, at: number, state: LexState): Expansion {
  const next = text[at + 1];
  if (next === '(') {
    const close = matchingParen(text, at + 1);
    state.nested.push(text.slice(at + 2, close));
    return { text: '', dynamic: true, next: close + 1 };
  }
  if (next === '{') {
    const end = indexOrEnd(text, '}', at + 2);
    return { ...bracedValue(text.slice(at + 2, end), state.env), next: end + 1 };
  }
  const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(at + 1, at + 257))?.[0];
  if (name !== undefined) return { ...lookup(name, state.env), next: at + 1 + name.length };
  if (next !== undefined && /[0-9@*#?$!-]/.test(next)) return { text: '', dynamic: true, next: at + 2 };
  return { text: '$', dynamic: false, next: at + 1 };
}

/**
 * The value of `${...}`. A plain name is looked up. `${NAME:-word}`,
 * `${NAME-word}` and `${NAME:=word}` give the word when NAME is not known
 * here, marked dynamic because the environment may hold another value.
 */
function bracedValue(inner: string, env: ReadonlyMap<string, ShellWord>): { text: string; dynamic: boolean } {
  const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(inner.slice(0, 256))?.[0];
  if (name === undefined) return { text: '', dynamic: true };
  if (name.length === inner.length) return lookup(name, env);
  const known = env.get(name);
  if (known !== undefined) return { text: known.text, dynamic: true };
  const fallback = /^:?[-=]/.exec(inner.slice(name.length, name.length + 2));
  return { text: fallback ? inner.slice(name.length + fallback[0].length) : '', dynamic: true };
}

function lookup(name: string | undefined, env: ReadonlyMap<string, ShellWord>): { text: string; dynamic: boolean } {
  const known = name === undefined ? undefined : env.get(name);
  return known === undefined ? { text: '', dynamic: true } : { text: known.text, dynamic: known.dynamic };
}

/** Index of the parenthesis closing the one at `open`, or the end of the text. */
function matchingParen(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth += 1;
    else if (text[i] === ')') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return text.length;
}

/** Remember `NAME=value` words, alone, as a prefix, or after `export`. */
function recordAssignments(words: readonly ShellWord[], env: Map<string, ShellWord>): void {
  const first = words[0]?.text ?? '';
  const candidates = DECLARERS.has(first) ? words.slice(1) : leadingAssignments(words);
  for (const word of candidates) {
    const match = ASSIGNMENT.exec(word.text);
    if (match && match[1] !== undefined) env.set(match[1], { text: match[2] ?? '', dynamic: word.dynamic });
  }
}

function leadingAssignments(words: readonly ShellWord[]): readonly ShellWord[] {
  const end = words.findIndex((w) => !ASSIGNMENT.test(w.text));
  return end === -1 ? words : words.slice(0, end);
}

/** Whether a word is a `NAME=value` assignment. */
export function isAssignment(word: string): boolean {
  return ASSIGNMENT.test(word);
}
