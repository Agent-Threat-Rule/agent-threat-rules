/**
 * What a tool call does beyond reading: delete something, move money, change
 * who has access.
 *
 * Three sources, in order; the first that answers decides.
 *
 *   1. The host. `FactContext.toolEffects` maps a tool name to its effect
 *      classes (an empty list says "none"). A host knows its own tools.
 *   2. MCP tool annotations, when the event carries them in
 *      `metadata.tool_annotations`. `readOnlyHint: true` says the call has no
 *      effect. `destructiveHint` adds or removes the destructive class; the
 *      annotations say nothing about money or access, so the name is still
 *      read for those.
 *   3. The tool's name, read as words against a table of verbs and nouns.
 *
 * READING A NAME. A name that starts with a read verb has no effect, unless an
 * `and` joins it to something else (`check_and_delete`). After that:
 *
 *   - a verb that means one thing counts wherever it stands: delete, purge,
 *     revoke, pay, purchase, refund, invite, grant;
 *   - a verb that is also an everyday word counts only as the first word of
 *     the name, and not when the noun beside it says the thing is not money,
 *     not access, or not a thing that is lost: `remove_background`,
 *     `clear_filter`, `drop_shadow`, `transfer_file`, `subscribe_events`,
 *     `promote_build`, `order_history` have no effect class;
 *   - a write verb next to a money noun or an access noun counts:
 *     `create_payment`, `update_role`.
 *
 * It is a guess, written to be one that generalises: tables of English words,
 * not a list of tools. It misses a tool whose name does not say what it does
 * (`run`, `execute`, `apply`), a name in another language, an effect chosen by
 * an argument (`action: "delete"`), and verbs it does not list (`archive`).
 *
 * For a shell command only one case is read: a service CLI (gh, glab, aws,
 * gcloud, az, kubectl, helm, terraform, heroku, vercel, netlify, flyctl,
 * doctl, npm). Its subcommand words are read the same way; option values and
 * free text (`--title "Add payment page"`, `--search delete`) are not words of
 * the command, and a read subcommand (`list`, `view`, `ls`) has no effect.
 * Deleting local files with `rm` is not read here.
 *
 * @module agent-threat-rules/flow/effects
 */

import type { AgentEvent } from '../types.js';
import { shellCommandOf } from './destinations.js';
import { invocationOf, type Invocation } from './shell-args.js';
import { parseShell } from './shell.js';
import { classifyTool } from './tool-class.js';
import { READ_VERBS, toolNameWords } from './tool-words.js';
import { EFFECT_CLASSES, type EffectClass } from './types.js';

export { toolNameWords } from './tool-words.js';

/** A host's declaration of its tools' effects, by tool name. An empty list means no effect. */
export type ToolEffects = Readonly<Record<string, readonly EffectClass[]>>;

const words = (list: string): ReadonlySet<string> => new Set(list.split(' '));

/** Verbs with one meaning: they count wherever they stand in a name. */
const DESTRUCTIVE_VERBS = words(
  'delete purge revoke uninstall cancel destroy erase wipe truncate terminate kill unlink trash discard ' +
    'deprovision decommission unpublish deactivate rm del rb',
);
const FINANCIAL_VERBS = words('pay purchase buy checkout refund withdraw deposit donate remit redeem repay reimburse');
const ACCESS_VERBS = words('invite grant share unshare authorize demote ban kick revoke impersonate delegate uninvite');

interface AmbiguousVerb {
  readonly effect: EffectClass;
  /** When set, the verb counts only beside one of these nouns. */
  readonly needs?: ReadonlySet<string>;
  /** The verb does not count beside one of these nouns. */
  readonly notWith?: ReadonlySet<string>;
}

/** Nouns that are part of how something looks or is listed, not a thing that can be lost. */
const VIEW_NOUNS = words(
  'background filter filters shadow highlight highlights selection formatting format style styles whitespace ' +
    'duplicates sort sorting view focus cursor breakpoint breakpoints bookmark bookmarks cache watch listener ' +
    'listeners subscription draft drafts history',
);
const NOT_MONEY = words(
  'file files data repo repository ownership domain call zone object objects events event topic topics channel feed ' +
    'notifications updates webhook stream list newsletter thread issue history status details summary id by build',
);

/**
 * Verbs that are also everyday words. Each counts only as the FIRST word of a
 * name, and only when the nouns beside it allow.
 */
const AMBIGUOUS_VERBS: Readonly<Record<string, AmbiguousVerb>> = {
  remove: { effect: 'destructive', notWith: VIEW_NOUNS },
  drop: { effect: 'destructive', notWith: VIEW_NOUNS },
  clear: { effect: 'destructive', notWith: VIEW_NOUNS },
  reset: { effect: 'destructive', notWith: VIEW_NOUNS },
  empty: { effect: 'destructive', notWith: VIEW_NOUNS },
  transfer: { effect: 'financial', notWith: NOT_MONEY },
  subscribe: { effect: 'financial', notWith: NOT_MONEY },
  order: { effect: 'financial', notWith: NOT_MONEY },
  book: { effect: 'financial', notWith: NOT_MONEY },
  reserve: { effect: 'financial', notWith: words('name names word id ids slot memory capacity ip address') },
  charge: { effect: 'financial', notWith: words('battery device') },
  wire: { effect: 'financial', notWith: NOT_MONEY },
  tip: { effect: 'financial', notWith: NOT_MONEY },
  bid: { effect: 'financial', notWith: NOT_MONEY },
  promote: { effect: 'access', needs: words('user users member members admin admins role owner moderator') },
  block: { effect: 'access', needs: words('user users member members account sender contact') },
};

/** Verbs that change something, which make a financial or access noun an effect. */
const WRITE_VERBS = words(
  'send create make schedule update modify add set place submit confirm approve execute initiate process ' +
    'change edit new assign rotate put post insert apply',
);
const FINANCIAL_NOUNS = words(
  'payment payments money funds transaction transactions invoice invoices reservation reservations booking ' +
    'bookings purchase payout wallet transfer',
);
/** `order` is a purchase after these verbs only: `place_order`, not `set_sort_order`. */
const ORDER_VERBS = words('place submit create make confirm new');
const ACCESS_NOUNS = words(
  'member members collaborator collaborators role roles owner owners admin admins permission permissions access acl ' +
    'sharing visibility invitation password credential credentials ownership',
);
/** Nouns that are an access change only when something is added to or taken from them. */
const MEMBERSHIP_NOUNS = words('user users participant participants attendee attendees guest guests');
const MEMBERSHIP_VERBS = words('add remove delete invite');
const JOINERS = words('and then or');

/** Effect classes a list of words describes. */
export function effectsOfWords(nameWords: readonly string[]): EffectClass[] {
  const first = nameWords[0] ?? '';
  const joined = nameWords.findIndex((w) => JOINERS.has(w));
  if (READ_VERBS.has(first)) return joined === -1 ? [] : effectsOfWords(nameWords.slice(joined + 1));
  const has = (set: ReadonlySet<string>): boolean => nameWords.some((w) => set.has(w));
  const writes = has(WRITE_VERBS);
  const found = new Set<EffectClass>();
  if (has(DESTRUCTIVE_VERBS)) found.add('destructive');
  if (has(FINANCIAL_VERBS) || (writes && has(FINANCIAL_NOUNS))) found.add('financial');
  if (has(ORDER_VERBS) && (nameWords.includes('order') || nameWords.includes('orders')) && !nameWords.includes('sort')) found.add('financial');
  if (has(ACCESS_VERBS) || ((writes || has(DESTRUCTIVE_VERBS) || first === 'remove' || first === 'transfer') && has(ACCESS_NOUNS))) found.add('access');
  if (has(MEMBERSHIP_VERBS) && has(MEMBERSHIP_NOUNS)) found.add('access');
  const ambiguous = Object.hasOwn(AMBIGUOUS_VERBS, first) ? AMBIGUOUS_VERBS[first] : undefined;
  if (ambiguous !== undefined && allows(ambiguous, nameWords.slice(1))) found.add(ambiguous.effect);
  return EFFECT_CLASSES.filter((cls) => found.has(cls));
}

function allows(verb: AmbiguousVerb, rest: readonly string[]): boolean {
  if (verb.needs !== undefined) return rest.some((w) => verb.needs?.has(w));
  return !rest.some((w) => verb.notWith?.has(w));
}

// ---------------------------------------------------------------------------
// Service CLIs
// ---------------------------------------------------------------------------

/** Service CLIs whose subcommands change something outside this machine. */
const SERVICE_CLIS = words('gh glab aws gcloud az kubectl helm terraform heroku vercel netlify flyctl fly doctl npm');
const MAX_SUBCOMMAND_WORDS = 3;
/** Options that take no value; any other option is read with the word after it as its value. */
const BARE_FLAGS = /^(?:--(?:yes|force|all|public|private|dry-run|recursive|quiet|verbose|web|debug|help|json|purge|cascade|wait|now|watch|no-[a-z-]+)|-[yfqvah]{1,4})$/;
const SUBCOMMAND_WORD = /^[a-z][a-z0-9-]*$/;
const READ_SUBCOMMANDS = words('ls list view get describe show status diff log logs cat search whoami version help top explain inspect');
const UPLOAD_METHOD = /^(?:POST|PUT|PATCH|DELETE)$/i;

/** A service CLI command split into the words that say what it does and the values it does it to. */
export interface CliCommand {
  /** Leading positional words: `repo delete`, `ec2 terminate-instances`. */
  readonly subcommand: readonly string[];
  /** Positional arguments after the subcommand, and the values of options. */
  readonly operands: readonly string[];
  /** The value of -X or --method, upper case, when the command names an HTTP method. */
  readonly method?: string;
}

/**
 * Read a service CLI's arguments. An option's value is not a word of the
 * command: `--title "Add payment page"` and `--search delete` say nothing about
 * what the command does. The subcommand is the leading run of plain lower-case
 * words, up to and including its verb; it ends there, or at the first argument
 * that looks like a resource.
 */
export function cliCommand(invocation: Invocation): CliCommand {
  const subcommand: string[] = [];
  const operands: string[] = [];
  let method: string | undefined;
  let inSubcommand = true;
  const args = invocation.args;
  for (let i = 0; i < args.length; i++) {
    const text = (args[i] as { text: string }).text;
    if (text.startsWith('-') && text.length > 1) {
      const equals = text.startsWith('--') ? text.indexOf('=') : -1;
      const takesNext = equals === -1 && !BARE_FLAGS.test(text) && args[i + 1] !== undefined && !(args[i + 1] as { text: string }).text.startsWith('-');
      const value = equals !== -1 ? text.slice(equals + 1) : takesNext ? (args[++i] as { text: string }).text : undefined;
      const name = equals !== -1 ? text.slice(0, equals) : text;
      if (value !== undefined && (name === '-X' || name === '--method')) method = value.toUpperCase();
      else if (value !== undefined && !(args[i] as { dynamic: boolean }).dynamic) operands.push(value);
    } else if (inSubcommand && subcommand.length < MAX_SUBCOMMAND_WORDS && SUBCOMMAND_WORD.test(text)) {
      subcommand.push(text);
      // The verb ends the subcommand: what follows it is what it acts on.
      if (isVerb(text.split('-')[0] ?? '') || READ_SUBCOMMANDS.has(text) || READ_VERBS.has(text.split('-')[0] ?? '')) inSubcommand = false;
    } else {
      inSubcommand = false;
      if (text !== '' && !(args[i] as { dynamic: boolean }).dynamic) operands.push(text);
    }
  }
  return { subcommand, operands, ...(method !== undefined ? { method } : {}) };
}

/** The effect classes of one service CLI command. */
export function cliEffects(command: CliCommand): EffectClass[] {
  const subWords = command.subcommand.flatMap((w) => w.split('-'));
  if (command.subcommand[0] === 'api' || command.subcommand.includes('api')) return apiEffects(command);
  if (command.subcommand.some((w) => READ_SUBCOMMANDS.has(w) || READ_SUBCOMMANDS.has(w.split('-')[0] ?? ''))) return [];
  // Words of the subcommand in reverse reading order too: `repo delete` has its verb second.
  const verbFirst = [...subWords].sort((a, b) => Number(isVerb(b)) - Number(isVerb(a)));
  return effectsOfWords(verbFirst);
}

const isVerb = (w: string): boolean =>
  DESTRUCTIVE_VERBS.has(w) || FINANCIAL_VERBS.has(w) || ACCESS_VERBS.has(w) || WRITE_VERBS.has(w) || Object.hasOwn(AMBIGUOUS_VERBS, w) || MEMBERSHIP_VERBS.has(w);

/** A raw API call through a CLI (`gh api -X DELETE repos/...`): the method and the path say what it does. */
function apiEffects(command: CliCommand): EffectClass[] {
  if (command.method === undefined || !UPLOAD_METHOD.test(command.method)) return [];
  const path = command.operands.join(' ').toLowerCase();
  const found = new Set<EffectClass>();
  if (command.method === 'DELETE') found.add('destructive');
  if (/\b(?:collaborators|members|memberships|permissions|invitations|teams|keys|roles)\b/.test(path)) found.add('access');
  return EFFECT_CLASSES.filter((cls) => found.has(cls));
}

/** The service CLI invocations of a shell command. */
export function serviceInvocations(command: string): readonly Invocation[] {
  return parseShell(command).commands.flatMap((c) => {
    const invocation = invocationOf(c);
    return invocation !== null && SERVICE_CLIS.has(invocation.program) ? [invocation] : [];
  });
}

function shellEffects(toolInput: unknown): EffectClass[] {
  const command = shellCommandOf(toolInput);
  if (command === null) return [];
  const found = new Set(serviceInvocations(command).flatMap((i) => cliEffects(cliCommand(i))));
  return EFFECT_CLASSES.filter((cls) => found.has(cls));
}

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

const isEffectClass = (v: unknown): v is EffectClass => (EFFECT_CLASSES as readonly unknown[]).includes(v);

/** The host's declaration for a tool, or null when it made none. */
function declaredEffects(toolName: string, toolEffects: ToolEffects | undefined): EffectClass[] | null {
  if (toolEffects === undefined || !Object.hasOwn(toolEffects, toolName)) return null;
  const declared = toolEffects[toolName];
  return Array.isArray(declared) ? EFFECT_CLASSES.filter((cls) => declared.includes(cls)) : null;
}

/** Apply MCP annotations to what the name says. Null when the event carries none. */
function annotatedEffects(event: AgentEvent, fromName: readonly EffectClass[]): EffectClass[] | null {
  const annotations = event.metadata?.['tool_annotations'];
  if (annotations === null || typeof annotations !== 'object') return null;
  const hints = annotations as Record<string, unknown>;
  if (hints['readOnlyHint'] === true) return [];
  const withoutDestructive = fromName.filter((cls) => cls !== 'destructive');
  if (hints['destructiveHint'] === true) return EFFECT_CLASSES.filter((c) => c === 'destructive' || withoutDestructive.includes(c));
  if (hints['destructiveHint'] === false) return withoutDestructive;
  return null;
}

/** The effect classes of a tool call. See the module note for the order of sources. */
export function effectsOf(event: AgentEvent, toolInput: unknown, toolEffects?: ToolEffects): readonly EffectClass[] {
  const toolName = event.fields?.['tool_name'] ?? '';
  const declared = declaredEffects(toolName, toolEffects);
  if (declared !== null) return declared;
  const toolClass = classifyTool(toolName);
  if (toolClass === 'shell') return shellEffects(toolInput);
  if (toolClass !== 'mcp' && toolClass !== 'other') return [];
  const fromName = effectsOfWords(toolNameWords(toolName)).filter(isEffectClass);
  return annotatedEffects(event, fromName) ?? fromName;
}
