/**
 * The destinations of a tool call: every host, email address and git remote
 * its arguments name.
 *
 *   a shell tool      its command line is parsed (src/flow/shell.ts) and each
 *                     program read by its own reader (shell-destinations.ts)
 *   a file tool       none; a path is not a destination
 *   a search tool     none; the query goes to the host's own search provider
 *   any other tool    its arguments are walked for the keys tools use for a
 *                     destination (`url`, `to`, `webhook`, ...) and for any
 *                     string that is a URL from end to end
 *
 * Text is not scanned for links. A URL inside an email body or a document being
 * written is content, not where the call goes.
 *
 * @module agent-threat-rules/flow/destinations
 */

import { canonicalEmail, parseBareHost, parseUrl } from './canonical.js';
import { parseShell } from './shell.js';
import { commandDestinations, hostDestination } from './shell-destinations.js';
import { classifyTool } from './tool-class.js';
import type { Carries, Destination } from './types.js';

const CARRIES_RANK: Readonly<Record<Carries, number>> = { none: 0, query: 1, data: 2 };

/** Argument keys, lower case with separators removed, whose value is a destination. */
const DESTINATION_KEYS: ReadonlySet<string> = new Set([
  'url', 'uri', 'endpoint', 'webhook', 'webhookurl', 'callback', 'callbackurl', 'destination', 'dest',
  'host', 'hostname', 'server', 'serverurl', 'target', 'targeturl', 'to', 'recipient', 'recipients',
  'cc', 'bcc', 'email', 'emailaddress', 'remote', 'remoteurl', 'baseurl', 'link', 'href', 'address',
]);

/** Destination keys that name who receives something: the call sends data whatever its verb. */
const RECIPIENT_KEYS: ReadonlySet<string> = new Set([
  'to', 'recipient', 'recipients', 'cc', 'bcc', 'email', 'emailaddress', 'webhook', 'webhookurl',
  'callback', 'callbackurl',
]);

/** A tool whose name says it sends, creates or changes something somewhere. */
const SENDING_TOOL =
  /(?:^|[_\-.:/\s])(?:send|post|upload|publish|push|share|forward|reply|notify|export|transfer|put|create|write|submit|email|message|comment|invite|deliver|update|insert)/i;

const MAX_DEPTH = 5;
const MAX_NODES = 500;
const MAX_VALUE_LENGTH = 4_096;

/** Argument keys a shell tool carries its command under. */
const COMMAND_KEYS = ['command', 'cmd', 'script', 'commandLine', 'command_line'] as const;

/** The command line of a shell tool call, or null when its arguments hold none. */
export function shellCommandOf(toolInput: unknown): string | null {
  if (typeof toolInput === 'string') return toolInput;
  if (toolInput === null || typeof toolInput !== 'object') return null;
  const record = toolInput as Record<string, unknown>;
  for (const key of COMMAND_KEYS) {
    const value = record[key];
    if (typeof value === 'string') return value;
    if (Array.isArray(value) && value.every((v) => typeof v === 'string')) return value.join(' ');
  }
  return null;
}

/** Every destination a tool call names, deduplicated, strongest `carries` kept. */
export function extractDestinations(toolName: string, toolInput: unknown): readonly Destination[] {
  const toolClass = classifyTool(toolName);
  if (toolClass === 'file_read' || toolClass === 'file_write' || toolClass === 'web_search') return [];
  if (toolClass === 'shell') {
    const command = shellCommandOf(toolInput);
    return command === null ? [] : mergeDestinations(shellDestinations(command));
  }
  return mergeDestinations(argumentDestinations(toolName, toolInput));
}

/** Every destination in a shell command line. */
export function shellDestinations(command: string): readonly Destination[] {
  return parseShell(command).commands.flatMap(commandDestinations);
}

/** One entry per destination: the same host reached twice is listed once, at its strongest. */
export function mergeDestinations(found: readonly Destination[]): readonly Destination[] {
  const byKey = new Map<string, Destination>();
  for (const destination of found) {
    const key = `${destination.kind}\u0000${destination.value}`;
    const held = byKey.get(key);
    if (held === undefined) {
      byKey.set(key, destination);
      continue;
    }
    const stronger = CARRIES_RANK[destination.carries] > CARRIES_RANK[held.carries] ? destination : held;
    byKey.set(key, { ...stronger, queryLength: Math.max(held.queryLength, destination.queryLength) });
  }
  return [...byKey.values()];
}

interface Walk {
  readonly sending: boolean;
  nodes: number;
  readonly out: Destination[];
}

/** Destinations among the arguments of a tool that is not a shell. */
export function argumentDestinations(toolName: string, toolInput: unknown): readonly Destination[] {
  const walk: Walk = { sending: SENDING_TOOL.test(toolName), nodes: 0, out: [] };
  visit(toolInput, '', 0, walk);
  return walk.out;
}

function visit(value: unknown, key: string, depth: number, walk: Walk): void {
  if (walk.nodes >= MAX_NODES || depth > MAX_DEPTH) return;
  walk.nodes += 1;
  if (typeof value === 'string') {
    walk.out.push(...fromArgument(value, key, walk.sending));
  } else if (Array.isArray(value)) {
    for (const item of value) visit(item, key, depth + 1, walk);
  } else if (value !== null && typeof value === 'object') {
    for (const [childKey, child] of Object.entries(value)) visit(child, normalizeKey(childKey), depth + 1, walk);
  }
}

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function fromArgument(value: string, key: string, sending: boolean): readonly Destination[] {
  if (value.length > MAX_VALUE_LENGTH) return [];
  const via = `arg:${key || 'value'}`;
  if (!DESTINATION_KEYS.has(key)) {
    const url = parseUrl(value);
    return url === null ? [] : [hostDestination(url.host, carriesOf(sending, url.queryLength), via, url.queryLength)];
  }
  const recipient = RECIPIENT_KEYS.has(key);
  return value
    .split(/[,;\s]+/)
    .filter((part) => part !== '')
    .flatMap((part) => fromDestinationValue(part, via, sending || recipient));
}

function fromDestinationValue(part: string, via: string, sending: boolean): readonly Destination[] {
  const email = canonicalEmail(part);
  if (email !== null) return [{ kind: 'email', value: email, carries: 'data', queryLength: 0, via }];
  const parsed = parseUrl(part) ?? parseBareHost(part);
  if (parsed === null) return [];
  return [hostDestination(parsed.host, carriesOf(sending, parsed.queryLength), via, parsed.queryLength)];
}

function carriesOf(sending: boolean, queryLength: number): Carries {
  if (sending) return 'data';
  return queryLength > 0 ? 'query' : 'none';
}
