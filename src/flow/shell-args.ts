/**
 * Helpers for reading a program's arguments out of a parsed shell command:
 * which program really runs behind `sudo` and `env`, and which words are
 * options, option values and positional arguments.
 *
 * @module agent-threat-rules/flow/shell-args
 */

import { basename, isAssignment, type ShellWord, type SimpleCommand } from './shell.js';

/** Which of a program's options take a value. */
export interface OptionSpec {
  /** Short option letters that take a value: `'dHXo'` for `-d -H -X -o`. */
  readonly short?: string;
  /** Long option names, without dashes, that take a value. */
  readonly long?: readonly string[];
}

/** One option as written, with its value when it takes one. */
export interface ParsedOption {
  /** `-d`, `--data`. A short cluster is split: `-sSd` yields `-s`, `-S`, `-d`. */
  readonly name: string;
  readonly value?: ShellWord;
}

export interface ParsedArgs {
  readonly options: readonly ParsedOption[];
  readonly positionals: readonly ShellWord[];
}

/** A program and its arguments, after wrappers are removed. */
export interface Invocation {
  readonly program: string;
  readonly args: readonly ShellWord[];
  /** `NAME=value` words that set the program's environment, before it or after `env`. */
  readonly assignments: readonly ShellWord[];
  /** The program is run by `xargs`: more arguments reach it from standard input. */
  readonly viaXargs: boolean;
}

/** Programs that run the program named after them. Value: options of theirs that take a value. */
const WRAPPERS: Readonly<Record<string, string>> = {
  sudo: 'ugCDhpRrTU',
  doas: 'uC',
  env: 'uC',
  nohup: '',
  time: '',
  command: '',
  exec: 'a',
  nice: 'n',
  ionice: 'cnp',
  stdbuf: 'ioe',
  timeout: 'ks',
  xargs: 'IndPLsEa',
  caffeinate: 'tw',
  setsid: '',
  unbuffer: '',
  busybox: '',
};

const MAX_UNWRAP = 6;

/**
 * The program a simple command runs: leading assignments and wrappers such as
 * `sudo`, `env` and `timeout 5` removed, a path reduced to its last segment,
 * and `python -m pip` read as `pip`. Null for a command that runs nothing.
 */
export function invocationOf(command: SimpleCommand): Invocation | null {
  let words = dropAssignments(command.words);
  let viaXargs = false;
  for (let i = 0; i < MAX_UNWRAP; i++) {
    const head = basename(words[0]?.text ?? '');
    if (!Object.hasOwn(WRAPPERS, head)) break;
    viaXargs = viaXargs || head === 'xargs';
    words = unwrap(words.slice(1), WRAPPERS[head] as string, head);
  }
  const first = words[0];
  if (first === undefined || first.text === '') return null;
  const program = basename(first.text).toLowerCase();
  const args = words.slice(1);
  // Only what stands before the program sets its environment; `-d a=b` after it is an argument.
  const assignments = command.words.slice(0, command.words.indexOf(first)).filter((w) => isAssignment(w.text));
  if (/^python[\d.]*$/.test(program) && args[0]?.text === '-m' && args[1] !== undefined) {
    return { program: args[1].text.toLowerCase(), args: args.slice(2), assignments, viaXargs };
  }
  return { program, args, assignments, viaXargs };
}

function dropAssignments(words: readonly ShellWord[]): readonly ShellWord[] {
  const end = words.findIndex((w) => !isAssignment(w.text));
  return end === -1 ? [] : words.slice(end);
}

/** Skip a wrapper's own options, their values, `env` assignments and `timeout`'s duration. */
function unwrap(words: readonly ShellWord[], valueOptions: string, wrapper: string): readonly ShellWord[] {
  let i = 0;
  while (i < words.length) {
    const text = (words[i] as ShellWord).text;
    if (text === '--') return words.slice(i + 1);
    if (text.startsWith('-') && text.length > 1) {
      const takesValue = !text.startsWith('--') && text.length === 2 && valueOptions.includes(text[1] as string);
      i += takesValue ? 2 : 1;
    } else if (wrapper === 'env' && isAssignment(text)) {
      i += 1;
    } else if (wrapper === 'timeout' && /^\d+(?:\.\d+)?[smhd]?$/.test(text)) {
      i += 1;
    } else {
      break;
    }
  }
  return words.slice(i);
}

/**
 * Split arguments into options and positionals. `--name=value` and an attached
 * short value (`-XPOST`, `-d@file`) are read as the option with that value.
 * Everything after `--` is positional.
 */
export function parseArgs(args: readonly ShellWord[], spec: OptionSpec = {}): ParsedArgs {
  const long = new Set(spec.long ?? []);
  const short = spec.short ?? '';
  const options: ParsedOption[] = [];
  const positionals: ShellWord[] = [];
  let i = 0;
  while (i < args.length) {
    const word = args[i] as ShellWord;
    const text = word.text;
    if (text === '--') {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (text.startsWith('--') && !word.dynamic) {
      i += readLong(word, args[i + 1], long, options);
    } else if (text.startsWith('-') && text.length > 1 && !/^-\d/.test(text)) {
      i += readShortCluster(word, args[i + 1], short, options);
    } else {
      positionals.push(word);
      i += 1;
    }
  }
  return { options, positionals };
}

/** Returns how many words the long option consumed. */
function readLong(word: ShellWord, next: ShellWord | undefined, long: ReadonlySet<string>, out: ParsedOption[]): number {
  const equals = word.text.indexOf('=');
  if (equals !== -1) {
    out.push({ name: word.text.slice(0, equals), value: { text: word.text.slice(equals + 1), dynamic: word.dynamic } });
    return 1;
  }
  if (long.has(word.text.slice(2)) && next !== undefined) {
    out.push({ name: word.text, value: next });
    return 2;
  }
  out.push({ name: word.text });
  return 1;
}

/** Returns how many words the short cluster consumed. */
function readShortCluster(word: ShellWord, next: ShellWord | undefined, short: string, out: ParsedOption[]): number {
  const letters = word.text.slice(1);
  for (let j = 0; j < letters.length; j++) {
    const letter = letters[j] as string;
    if (!short.includes(letter)) {
      out.push({ name: `-${letter}` });
      continue;
    }
    const attached = letters.slice(j + 1);
    if (attached !== '') {
      out.push({ name: `-${letter}`, value: { text: attached, dynamic: word.dynamic } });
      return 1;
    }
    if (next !== undefined) {
      out.push({ name: `-${letter}`, value: next });
      return 2;
    }
    out.push({ name: `-${letter}` });
    return 1;
  }
  return 1;
}

/** The values of every occurrence of the named options. */
export function optionValues(parsed: ParsedArgs, names: readonly string[]): readonly ShellWord[] {
  return parsed.options.flatMap((o) => (names.includes(o.name) && o.value !== undefined ? [o.value] : []));
}

/** Whether any of the named options is present. */
export function hasOption(parsed: ParsedArgs, names: readonly string[]): boolean {
  return parsed.options.some((o) => names.includes(o.name));
}
