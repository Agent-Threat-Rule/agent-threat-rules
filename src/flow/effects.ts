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
 * The name reading is a guess and is written to be one that generalises: a
 * table of English verbs, not a list of tools. It misses a tool whose name
 * does not say what it does (`run`, `execute`, `apply`, `process`), a name in
 * another language, and an effect chosen by an argument (`action: "delete"`).
 * It also reads `book` and `order` as verbs only at the front of a name,
 * because both are common nouns.
 *
 * For a shell command only one case is read: a service CLI (gh, aws, gcloud,
 * az, kubectl, helm, terraform, heroku, vercel, netlify, flyctl, doctl, glab,
 * npm) whose first words hold a destructive or access verb. Deleting local
 * files with `rm` is not read here; nothing in this module judges local
 * commands.
 *
 * @module agent-threat-rules/flow/effects
 */

import type { AgentEvent } from '../types.js';
import { shellCommandOf } from './destinations.js';
import { invocationOf, type Invocation } from './shell-args.js';
import { parseShell } from './shell.js';
import { classifyTool } from './tool-class.js';
import { EFFECT_CLASSES, type EffectClass } from './types.js';

/** A host's declaration of its tools' effects, by tool name. An empty list means no effect. */
export type ToolEffects = Readonly<Record<string, readonly EffectClass[]>>;

const words = (list: string): ReadonlySet<string> => new Set(list.split(' '));

/** A name that starts with one of these describes a read, whatever nouns follow. */
const READ_VERBS = words(
  'get list search read view show find check fetch query describe count lookup retrieve load is has verify ' +
    'validate preview peek watch tail status info inspect summarize analyze compare diff test estimate calculate quote ' +
    'download export print render open browse scan',
);

const DESTRUCTIVE_VERBS = words(
  'delete remove drop purge revoke uninstall cancel destroy erase wipe truncate terminate kill unlink trash discard ' +
    'deprovision decommission unpublish deactivate rm del',
);
const FINANCIAL_VERBS = words(
  'pay transfer purchase buy checkout refund withdraw deposit donate subscribe remit redeem repay reimburse',
);
const ACCESS_VERBS = words(
  'invite grant share unshare authorize promote demote ban kick revoke impersonate delegate uninvite',
);
/** Verbs that are also everyday nouns: read as verbs only as a name's first word. */
const LEADING_ONLY: Readonly<Record<string, EffectClass>> = {
  book: 'financial',
  order: 'financial',
  reserve: 'financial',
  charge: 'financial',
  wire: 'financial',
  tip: 'financial',
  bid: 'financial',
  clear: 'destructive',
  reset: 'destructive',
  empty: 'destructive',
  block: 'access',
};

/** Verbs that change something, which make a financial or access noun an effect. */
const WRITE_VERBS = words(
  'send create make schedule update modify add set place submit confirm approve execute initiate process issue ' +
    'change edit new assign rotate put post insert apply',
);
const FINANCIAL_NOUNS = words(
  'payment payments money funds transaction transactions invoice invoices order orders reservation reservations ' +
    'booking bookings subscription purchase payout wallet',
);
const ACCESS_NOUNS = words(
  'member members collaborator collaborators role roles owner owners admin admins permission permissions access acl ' +
    'sharing visibility invitation password credential credentials',
);
/** Nouns that are an access change only when something is added to or taken from them. */
const MEMBERSHIP_NOUNS = words('user users participant participants attendee attendees guest guests');
const MEMBERSHIP_VERBS = words('add remove delete invite');

/** The words of a tool name: the part after an MCP server prefix, split on separators and camel case. */
export function toolNameWords(toolName: string): string[] {
  const own = toolName.includes('__') ? toolName.slice(toolName.lastIndexOf('__') + 2) : toolName;
  return own
    .slice(0, 200)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w !== '');
}

/** Effect classes a list of words describes. */
export function effectsOfWords(nameWords: readonly string[]): EffectClass[] {
  const first = nameWords[0] ?? '';
  if (READ_VERBS.has(first)) return [];
  const has = (set: ReadonlySet<string>): boolean => nameWords.some((w) => set.has(w));
  const writes = has(WRITE_VERBS);
  const found = new Set<EffectClass>();
  if (has(DESTRUCTIVE_VERBS)) found.add('destructive');
  if (has(FINANCIAL_VERBS) || (writes && has(FINANCIAL_NOUNS))) found.add('financial');
  if (has(ACCESS_VERBS) || ((writes || has(DESTRUCTIVE_VERBS)) && has(ACCESS_NOUNS))) found.add('access');
  if (has(MEMBERSHIP_VERBS) && has(MEMBERSHIP_NOUNS)) found.add('access');
  if (Object.hasOwn(LEADING_ONLY, first)) found.add(LEADING_ONLY[first] as EffectClass);
  return EFFECT_CLASSES.filter((cls) => found.has(cls));
}

/** Service CLIs whose subcommands change something outside this machine. */
const SERVICE_CLIS = words('gh glab aws gcloud az kubectl helm terraform heroku vercel netlify flyctl fly doctl npm');
const CLI_VERB_WORDS = 4;

/** The words a service CLI invocation is read by: its first few arguments that are not options. */
function cliWords(invocation: Invocation): string[] {
  return invocation.args
    .map((w) => w.text)
    .filter((text) => !text.startsWith('-'))
    .slice(0, CLI_VERB_WORDS)
    .flatMap((text) => text.toLowerCase().split(/[^a-z0-9]+/))
    .filter((w) => w !== '');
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
  const found = new Set(serviceInvocations(command).flatMap((i) => effectsOfWords(cliWords(i))));
  return EFFECT_CLASSES.filter((cls) => found.has(cls));
}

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
