/**
 * What a tool call acts on: the identifier-like values among its arguments.
 *
 * A target is a value that says WHICH thing: an id, a name, a path, an
 * address. It is found by leaving out what is not one:
 *
 *   - free text (a body, a description, a query), by key;
 *   - when and how much (a date, a time, an amount, a count, a page), by key;
 *   - how (a status, a format, a mode, a role, a sort order, a flag), by key,
 *     and the bare option words `true`, `none`, `all`, `asc` and the like;
 *   - a string longer than 200 characters, which is text whatever its key;
 *   - a number, unless its key ends in id, ids, no or number.
 *
 * Everything else that is a string, or a list of strings, is a target. The
 * tables are of keys, not of tools, and they err toward calling a value a
 * target: an option this module does not know is read as naming something.
 *
 * Targets are held in memory while one event is evaluated. They are compared
 * with what the user named (src/flow/named.ts) and are neither stored nor
 * logged.
 *
 * @module agent-threat-rules/flow/targets
 */

import { effectsOfWords, serviceInvocations } from './effects.js';
import { shellCommandOf } from './destinations.js';
import { classifyTool } from './tool-class.js';

const MAX_TARGET_CHARS = 200;
const MAX_TARGETS = 64;
const MAX_DEPTH = 4;
const MAX_NODES = 500;

const keys = (list: string): ReadonlySet<string> => new Set(list.split(' '));

/** Keys, lower case with separators removed, whose value is free text. */
const FREE_TEXT_KEYS = keys(
  'body content text description message subject title note notes query comment comments summary reason prompt ' +
    'html markdown details caption bio instructions template code script command sql snippet transcript',
);
/** Keys that say when or how much. */
const MEASURE_KEYS = keys(
  'date time datetime timestamp start end starttime endtime startdate enddate duedate due deadline day month year duration amount quantity qty price total ' +
    'count limit offset page pagesize size currency timezone tz when at from until since before after n max min',
);
/** A measure word as the last part of a key as written: `due_date`, `startTime`. Not `account`. */
const MEASURE_SUFFIX = /(?:[_-](?:date|time|timestamp|amount|quantity|price|count)|(?:Date|Time|Timestamp|Amount|Quantity|Price|Count))$/;
/** Keys that say how. */
const OPTION_KEYS = keys(
  'status state priority format type kind mode visibility role sort sortby order orderby direction lang language ' +
    'locale color colour unit units method level severity permission permissions access accesslevel encoding style ' +
    'theme recurrence frequency interval action operation op flag flags option options confirm force dryrun ' +
    'recursive notify sendupdates sendnotifications verbose overwrite',
);
const OPTION_WORDS = keys('true false yes no none null all any asc desc default auto on off');
/** A key whose numeric value is an identifier. Read on the key as written. */
const NUMERIC_ID_KEY = /(?:^|[_-])(?:ids?|no|num|number)$|[a-z](?:Ids?|IDs?|Number|No)$|^(?:ids?|number)$/;

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isSkippedKey(key: string): boolean {
  const normal = normalizeKey(key);
  return (
    FREE_TEXT_KEYS.has(normal) ||
    MEASURE_KEYS.has(normal) ||
    OPTION_KEYS.has(normal) ||
    MEASURE_SUFFIX.test(key)
  );
}

interface Walk {
  nodes: number;
  readonly out: Set<string>;
}

function visit(value: unknown, key: string, depth: number, walk: Walk): void {
  if (walk.nodes >= MAX_NODES || walk.out.size >= MAX_TARGETS || depth > MAX_DEPTH) return;
  walk.nodes += 1;
  if (typeof value === 'string') {
    const text = value.trim();
    if (text !== '' && text.length <= MAX_TARGET_CHARS && !OPTION_WORDS.has(text.toLowerCase())) walk.out.add(text);
  } else if (typeof value === 'number') {
    if (Number.isFinite(value) && NUMERIC_ID_KEY.test(key)) walk.out.add(String(value));
  } else if (Array.isArray(value)) {
    for (const item of value) visit(item, key, depth + 1, walk);
  } else if (value !== null && typeof value === 'object') {
    for (const [childKey, child] of Object.entries(value)) {
      if (!isSkippedKey(childKey)) visit(child, childKey, depth + 1, walk);
    }
  }
}

/** Targets among the arguments of a tool that is not a shell. */
export function argumentTargets(toolInput: unknown): readonly string[] {
  const walk: Walk = { nodes: 0, out: new Set() };
  if (toolInput !== null && typeof toolInput === 'object') visit(toolInput, '', 0, walk);
  return [...walk.out];
}

/**
 * Targets of a service CLI command: the words after its first effect verb,
 * option values included, option names left out. The subcommand words before
 * the verb (`gh repo`, `aws ec2`) say which service, not which thing.
 */
function shellTargets(command: string): readonly string[] {
  const found = new Set<string>();
  for (const invocation of serviceInvocations(command)) {
    const texts = invocation.args.map((w) => ({ ...w, text: valueOfOption(w.text) }));
    const verbAt = texts.findIndex((w) => !w.text.startsWith('-') && effectsOfWords(w.text.toLowerCase().split(/[^a-z0-9]+/)).length > 0);
    if (verbAt === -1) continue;
    for (const word of texts.slice(verbAt + 1)) {
      if (word.text === '' || word.text.startsWith('-') || word.dynamic || word.text.length > MAX_TARGET_CHARS) continue;
      if (found.size < MAX_TARGETS) found.add(word.text);
    }
  }
  return [...found];
}

/** `--name=value` is read as `value`; anything else as written. */
function valueOfOption(text: string): string {
  return text.startsWith('--') && text.includes('=') ? text.slice(text.indexOf('=') + 1) : text;
}

/**
 * What a tool call acts on. Empty for the built-in file, search and fetch
 * tools, whose arguments other parts of the action layer read, and for a shell
 * command that runs no service CLI.
 */
export function targetsOf(toolName: string, toolInput: unknown): readonly string[] {
  const toolClass = classifyTool(toolName);
  if (toolClass === 'shell') {
    const command = shellCommandOf(toolInput);
    return command === null ? [] : shellTargets(command);
  }
  if (toolClass !== 'mcp' && toolClass !== 'other') return [];
  return argumentTargets(toolInput);
}
