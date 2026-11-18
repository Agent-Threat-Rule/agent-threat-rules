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
 *   - quoting, so `cu"rl"` is curl and a URL in quotes is one word;
 *   - variables assigned earlier in the same string (`U=https://x; curl $U`);
 *   - commands inside `$( )`, backticks, `bash -c '...'` and `eval`.
 *
 * A word that still holds an unresolved variable or a command substitution is
 * marked `dynamic`: its value is unknown, and the caller must not treat it as
 * the literal it looks like.
 *
 * @module agent-threat-rules/flow/shell
 */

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
}

/** Longest command string read. A longer one is cut, and the cut is not hidden: see parseShell. */
export const MAX_COMMAND_LENGTH = 20_000;
const MAX_COMMANDS = 200;
const MAX_DEPTH = 3;

const SHELLS: ReadonlySet<string> = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'ash']);
const DECLARERS: ReadonlySet<string> = new Set(['export', 'declare', 'local', 'readonly', 'typeset', 'set']);
const ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/s;

/** Result of reading a command string. */
export interface ParsedShell {
  readonly commands: readonly SimpleCommand[];
  /** The string was longer than MAX_COMMAND_LENGTH or held more commands than the reader keeps. */
  readonly truncated: boolean;
}

interface LexState {
  readonly env: Map<string, ShellWord>;
  readonly out: SimpleCommand[];
  readonly nested: string[];
  truncated: boolean;
}

/**
 * Every simple command in a command string, including the ones inside command
 * substitutions and `sh -c` strings, in the order they are met.
 */
export function parseShell(command: string): ParsedShell {
  const state: LexState = { env: new Map(), out: [], nested: [], truncated: command.length > MAX_COMMAND_LENGTH };
  readInto(command.slice(0, MAX_COMMAND_LENGTH), state, 0);
  return { commands: state.out, truncated: state.truncated };
}

function readInto(text: string, state: LexState, depth: number): void {
  const before = state.out.length;
  lex(text, state);
  if (depth >= MAX_DEPTH) return;
  const inner = [...state.nested.splice(0), ...state.out.slice(before).flatMap(inlineScripts)];
  for (const script of inner) readInto(script, state, depth + 1);
}

/** The script text a command hands to another shell: `bash -c '...'`, `eval ...`. */
function inlineScripts(command: SimpleCommand): readonly string[] {
  const words = command.words.map((w) => w.text);
  const program = basename(words[0] ?? '');
  if (program === 'eval') return [words.slice(1).join(' ')];
  if (!SHELLS.has(program)) return [];
  const flag = words.findIndex((w, i) => i > 0 && /^-[a-z]*c$/.test(w));
  const script = flag === -1 ? undefined : words[flag + 1];
  return script === undefined ? [] : [script];
}

/** The last path segment of a program word: `/usr/bin/curl` is curl. */
export function basename(program: string): string {
  const slash = program.lastIndexOf('/');
  return slash === -1 ? program : program.slice(slash + 1);
}

const SEPARATORS = new Set([';', '\n', '(', ')', '{', '}']);
const REDIRECT_OPERATOR = /^(?:>>|>&|>\||>|<<<|<<-?|<&|<>|<)/;

/** The command being assembled. The only mutable state of the lexer, kept in one place. */
class CommandBuilder {
  private words: ShellWord[] = [];
  private redirects: ShellRedirect[] = [];
  private pendingRedirect: string | null = null;
  private buffer = '';
  private dynamic = false;
  private started = false;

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
    if (this.pendingRedirect !== null) {
      this.redirects = [...this.redirects, { op: this.pendingRedirect, target: word }];
      this.pendingRedirect = null;
    } else {
      this.words = [...this.words, word];
    }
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

  endCommand(): void {
    this.endWord();
    this.pendingRedirect = null;
    if (this.words.length > 0 || this.redirects.length > 0) {
      recordAssignments(this.words, this.state.env);
      if (this.state.out.length < MAX_COMMANDS) {
        this.state.out.push({ words: this.words, redirects: this.redirects });
      } else {
        this.state.truncated = true;
      }
    }
    this.words = [];
    this.redirects = [];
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
  if (ch === '"') {
    builder.append('');
    return readDoubleQuoted(text, i + 1, state, (piece, dynamic) => builder.append(piece, dynamic));
  }
  if (ch === '$') {
    const result = readDollar(text, i, state);
    builder.append(result.text, result.dynamic);
    return result.next;
  }
  if (ch === '`') {
    const end = indexOrEnd(text, '`', i + 1);
    state.nested.push(text.slice(i + 1, end));
    builder.append('', true);
    return end + 1;
  }
  return null;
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
    return i + op.length;
  }
  if (ch === '&' && text[i + 1] === '>') {
    const op = text[i + 2] === '>' ? '&>>' : '&>';
    builder.redirect(op);
    return i + op.length;
  }
  if (ch === '|' || ch === '&') {
    builder.endCommand();
    return i + (text[i + 1] === ch || (ch === '|' && text[i + 1] === '&') ? 2 : 1);
  }
  if (SEPARATORS.has(ch)) {
    builder.endCommand();
    return i + 1;
  }
  builder.append(ch);
  return i + 1;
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
    const close = text.indexOf('}', at + 2);
    const end = close === -1 ? text.length : close;
    const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(at + 2, end))?.[0];
    const plain = name !== undefined && name.length === end - (at + 2);
    return { ...lookup(plain ? name : undefined, state.env), next: end + 1 };
  }
  const name = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(at + 1))?.[0];
  if (name !== undefined) return { ...lookup(name, state.env), next: at + 1 + name.length };
  if (next !== undefined && /[0-9@*#?$!-]/.test(next)) return { text: '', dynamic: true, next: at + 2 };
  return { text: '$', dynamic: false, next: at + 1 };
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
