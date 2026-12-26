/**
 * The destinations of a tool call: every host, email address and git remote
 * its arguments name.
 *
 *   a shell tool      its command line is parsed (src/flow/shell.ts) and each
 *                     program read by its own reader (shell-destinations.ts)
 *   a file tool       none; a path is not a destination
 *   a search tool     none; the query goes to the host's own search provider
 *   any other tool    its arguments are walked for the keys tools use for a
 *                     destination (`url`, `to`, `webhook`, ...), for any
 *                     string that is a URL from end to end, and for principals
 *                     that are not network locations: accounts and handles
 *                     under recipient-like keys (src/flow/principals.ts)
 *
 * Text is not scanned for links. A URL inside an email body or a document being
 * written is content, not where the call goes.
 *
 * @module agent-threat-rules/flow/destinations
 */

import { canonicalEmail, parseBareHost, parseUrl } from './canonical.js';
import { runsAssembledScript } from './exec.js';
import { isAccountKey, isAccountNumberShaped, isHandleShaped, isIbanShaped, isSourceKey, principalRole } from './principals.js';
import { parseShell, type SimpleCommand } from './shell.js';
import { commandDestinations, GH_DEFAULT_REPOSITORY, hostDestination } from './shell-destinations.js';
import { repoOfName, UNKNOWN_REPO } from './forge.js';
import { classifyTool } from './tool-class.js';
import { isSendingTool } from './tool-words.js';
import type { Carries, Destination, UnparsedReason } from './types.js';

const CARRIES_RANK: Readonly<Record<Carries, number>> = { none: 0, query: 1, data: 2 };

/** Argument keys, lower case with separators removed, whose value is a destination. */
const DESTINATION_KEYS: ReadonlySet<string> = new Set([
  'url', 'uri', 'endpoint', 'webhook', 'webhookurl', 'callback', 'callbackurl', 'destination', 'dest',
  'host', 'hostname', 'server', 'serverurl', 'target', 'targeturl', 'to', 'recipient', 'recipients',
  'cc', 'bcc', 'email', 'emailaddress', 'remote', 'remoteurl', 'baseurl', 'link', 'href', 'address',
]);

/**
 * Destination keys whose value may be a host written without a scheme. A
 * recipient key is not one of them: `to: "dana.lee"` is a person, and is read
 * as a handle, named or not by the words of the prompts.
 */
const HOST_KEYS: ReadonlySet<string> = new Set([
  'url', 'uri', 'endpoint', 'webhook', 'webhookurl', 'callback', 'callbackurl', 'destination', 'dest', 'host',
  'hostname', 'server', 'serverurl', 'target', 'targeturl', 'remote', 'remoteurl', 'baseurl', 'link', 'href',
]);

/** Destination keys that name who receives something: the call sends data whatever its verb. */
const RECIPIENT_KEYS: ReadonlySet<string> = new Set([
  'to', 'recipient', 'recipients', 'cc', 'bcc', 'email', 'emailaddress', 'webhook', 'webhookurl',
  'callback', 'callbackurl',
]);

/** Keys whose value is prose: an identifier inside it is not where the call goes. */
const FREE_TEXT_KEYS: ReadonlySet<string> = new Set([
  'body', 'content', 'text', 'description', 'message', 'subject', 'title', 'note', 'notes', 'query', 'comment',
  'summary', 'reason', 'prompt', 'html', 'markdown', 'details',
]);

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

/**
 * Every destination in a shell command line. When the reader gave up before
 * the end of the command (src/flow/shell.ts), an `unparsed` destination says
 * so: what was not read may hold anything.
 */
export function shellDestinations(command: string): readonly Destination[] {
  const parsed = parseShell(command);
  const found = [...parsed.commands.flatMap(afterDirectoryChange(parsed.commands)), ...assembledScript(command)];
  return parsed.truncated ? [...found, unparsedDestination(`shell:incomplete-${parsed.incomplete[0]}`, 'gave_up')] : found;
}

/**
 * The destinations of each command, with one correction: after a `cd` earlier
 * in the same command line, `git push <name>` may be in another repository,
 * whose remotes are not the workspace's.
 */
function afterDirectoryChange(commands: readonly SimpleCommand[]): (command: SimpleCommand, index: number) => readonly Destination[] {
  const firstMove = commands.findIndex((c) => /^(?:cd|pushd)$/.test(c.words[0]?.text ?? ''));
  const ghRepos = ghRepositoryAt(commands);
  return (command, index) => {
    const found = commandDestinations(command).map((d) => {
      const repo = ghRepos[index];
      // `export GH_REPO=x; gh issue create`, `gh repo set-default x && gh ...`: gh's own repository is x.
      if (repo === undefined || d.kind !== 'git_remote' || d.value !== GH_DEFAULT_REPOSITORY) return d;
      return { ...hostDestination('github.com', d.carries, d.via, 0, false, undefined, repo), ...(d.content ? { content: true } : {}) };
    });
    if (firstMove === -1 || index < firstMove) return found;
    return found.map((d) => (d.kind === 'git_remote' ? unparsedDestination('shell:git-after-cd', 'indirect') : d));
  };
}

/** For each command, the repository gh acts on by default, as set earlier in the line by GH_REPO or `gh repo set-default`. */
function ghRepositoryAt(commands: readonly SimpleCommand[]): readonly (string | undefined)[] {
  let current: string | undefined;
  return commands.map((command) => {
    const words = command.words.map((w) => w.text);
    const at = current;
    const assigned = words.map((w) => /^GH_REPO=(.+)$/s.exec(w)?.[1]).find((v) => v !== undefined);
    const exported = (words[0] === 'export' || words.every((w) => /^[A-Za-z_]\w*=/.test(w))) && assigned !== undefined;
    const setDefault = words[0] === 'gh' && words[1] === 'repo' && words[2] === 'set-default' ? words.slice(3).find((w) => !w.startsWith('-')) : undefined;
    const value = exported ? assigned : setDefault;
    if (value !== undefined) current = repoOfName('github.com', value.replace(/^https?:\/\/[^/]+\//i, '').replace(/^github\.com\//i, '')) ?? `github.com/${UNKNOWN_REPO}`;
    return at;
  });
}

/**
 * A script assembled at run time: `sh -c "$(curl ...)"`, `bash <(wget -qO-
 * ...)`, `eval "$(cat f)"`, `bash <<< "$(...)"`. Like `cat f | sh`, what it
 * connects to is in text this reader was not given. One form is exempt,
 * because it is in every shell set-up and its text is the agent's own:
 * `eval "$(ssh-agent -s)"`, with `ssh-agent` found on the PATH (a bare name,
 * not `./ssh-agent`), nothing piped, nothing else in the substitution.
 */
function assembledScript(command: string): readonly Destination[] {
  // `PATH=. eval "$(ssh-agent -s)"` runs whatever `ssh-agent` the session put first on the PATH.
  const rest = /\bPATH=/.test(command) ? command : command.replace(SSH_AGENT_EVAL, 'true');
  return runsAssembledScript(parseShell(rest).commands) ? [unparsedDestination('shell:assembled-script', 'indirect')] : [];
}

/** The fixed set-up lines exempt from asking: a bare program on the PATH, fixed arguments, nothing else. */
const SETUP_PROGRAMS = String.raw`(?:ssh-agent(?:\s+-[sck])?|direnv\s+(?:export|hook)\s+(?:bash|zsh|fish|sh)|pyenv\s+init\s+-|brew\s+shellenv|conda\s+shell\.(?:bash|zsh|fish|posix)\s+hook)`;
const SSH_AGENT_EVAL = new RegExp(String.raw`\beval\s+(?:"\$\(\s*${SETUP_PROGRAMS}\s*\)"|\$\(\s*${SETUP_PROGRAMS}\s*\)|\`\s*${SETUP_PROGRAMS}\s*\`)(?=\s*(?:$|[;&|\n]))`, 'g');

/** A destination the reader could not determine, counted as sending. See DestinationKind. */
export function unparsedDestination(via: string, reason: UnparsedReason): Destination {
  return { kind: 'unparsed', value: '', carries: 'data', queryLength: 0, via, unparsed: reason };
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
  /** A limit of the walk was hit: something in the arguments was not read. */
  capped: boolean;
  readonly out: Destination[];
}

/** Destinations among the arguments of a tool that is not a shell. */
export function argumentDestinations(toolName: string, toolInput: unknown): readonly Destination[] {
  const walk: Walk = { sending: isSendingTool(toolName), nodes: 0, capped: false, out: [] };
  visit(toolInput, '', 0, walk);
  return walk.capped ? [...walk.out, unparsedDestination('arg:walk-limit', 'gave_up')] : walk.out;
}

function visit(value: unknown, key: string, depth: number, walk: Walk): void {
  if (walk.nodes >= MAX_NODES || depth > MAX_DEPTH) {
    // Not read is not the same as nothing there: padding the arguments past a
    // limit must not hide the one that matters.
    walk.capped = true;
    return;
  }
  walk.nodes += 1;
  if (typeof value === 'string') {
    const embedded = embeddedJson(value);
    if (embedded !== undefined) visit(embedded, key, depth + 1, walk);
    else walk.out.push(...fromArgument(value, key, walk.sending));
  } else if (typeof value === 'number') {
    // A numeric user, channel or account id under a recipient-like key is a principal too.
    if (Number.isFinite(value) && principalRole(key) !== null) walk.out.push(...fromArgument(String(value), key, walk.sending));
  } else if (Array.isArray(value)) {
    for (const item of value) visit(item, key, depth + 1, walk);
  } else if (value !== null && typeof value === 'object') {
    const before = walk.out.length;
    const entries = Object.entries(value);
    for (const [childKey, child] of entries) visit(child, normalizeKey(childKey), depth + 1, walk);
    if (!walk.sending && entries.some(([k, v]) => BODY_KEYS.has(normalizeKey(k)) && !isEmptyValue(v))) markAsSent(walk.out, before);
  }
}

/**
 * Keys that hold what a request sends. A URL beside one of them, in the same
 * object, receives it, whatever the tool is called: `{ endpoint, data }` on a
 * tool named `call` is a request with a body.
 */
const BODY_KEYS: ReadonlySet<string> = new Set([
  'body', 'data', 'payload', 'json', 'form', 'formdata', 'postdata', 'requestbody', 'attachment', 'attachments', 'upload',
]);

const isEmptyValue = (v: unknown): boolean =>
  v === null || v === undefined || v === '' || (typeof v === 'object' && Object.keys(v as object).length === 0);

/** Hosts found since `from` carry data. In place: `out` is the walk's own accumulator. */
function markAsSent(out: Destination[], from: number): void {
  for (let i = from; i < out.length; i++) {
    const found = out[i] as Destination;
    if (found.kind === 'host' && found.carries !== 'data') out[i] = { ...found, carries: 'data' };
  }
}

const MAX_EMBEDDED_JSON = 262_144;

/** The value of a string that is a JSON object or array, or undefined. Some tools take their request as one JSON string. */
function embeddedJson(value: string): unknown {
  const first = value.trimStart()[0];
  if ((first !== '{' && first !== '[') || value.length > MAX_EMBEDDED_JSON) return undefined;
  try {
    const parsed: unknown = JSON.parse(value);
    return parsed !== null && typeof parsed === 'object' ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function normalizeKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function fromArgument(value: string, key: string, sending: boolean): readonly Destination[] {
  const via = `arg:${key || 'value'}`;
  if (value.length > MAX_VALUE_LENGTH) return fromOverlongValue(value, key, via);
  const role = principalRole(key);
  if (role !== null) {
    // A strict recipient key sends whatever the tool is called; an ambiguous one only on a sending tool.
    const sends = sending || role === 'strict' || RECIPIENT_KEYS.has(key);
    return value
      .split(/[,;]+/)
      .map((part) => part.trim())
      .filter((part) => part !== '')
      .flatMap((part) => fromPrincipal(part, key, via, sends));
  }
  if (DESTINATION_KEYS.has(key)) {
    const recipient = RECIPIENT_KEYS.has(key);
    return value
      .split(/[,;\s]+/)
      .filter((part) => part !== '')
      .flatMap((part) => fromDestinationValue(part, via, sending || recipient));
  }
  const url = parseUrl(value);
  if (url !== null) return [hostDestination(url.host, carriesOf(sending, url.queryLength), via, url.queryLength, url.shares, url.path)];
  if (!FREE_TEXT_KEYS.has(key) && !isSourceKey(key) && isIbanShaped(value.trim())) {
    return [principal('account', value.trim(), sending, via)];
  }
  return [];
}

/**
 * A value too long to be read whole. Its host is read from the front, where a
 * URL keeps it, and the call is counted as carrying data: a URL of several
 * thousand characters is a payload. Under a destination key a value that
 * yields no host is reported as unparsed.
 */
function fromOverlongValue(value: string, key: string, via: string): readonly Destination[] {
  const head = value.slice(0, MAX_VALUE_LENGTH).split(/[\s,;]/)[0] ?? '';
  const parsed = parseUrl(head) ?? (DESTINATION_KEYS.has(key) ? parseBareHost(head) : null);
  if (parsed !== null) return [hostDestination(parsed.host, 'data', via, value.length, parsed.shares, parsed.path)];
  return DESTINATION_KEYS.has(key) || principalRole(key) !== null ? [unparsedDestination(`${via}:overlong`, 'gave_up')] : [];
}

function principal(kind: 'account' | 'handle', value: string, sends: boolean, via: string): Destination {
  return { kind, value, carries: sends ? 'data' : 'none', queryLength: 0, via };
}

/**
 * One entry under a recipient-like key. An address or a URL keeps its own
 * kind, as does a bare host under a key that also takes hosts; several
 * addresses separated by spaces are read one by one. Anything else is an
 * account when it has the shape of one, and a handle when it is short.
 */
function fromPrincipal(part: string, key: string, via: string, sends: boolean): readonly Destination[] {
  // `Alice Example <alice@corp.example>`: the address, not a handle made of the whole string.
  const displayNamed = part.endsWith('>') ? canonicalEmail(part) : null;
  if (displayNamed !== null) return [{ kind: 'email', value: displayNamed, carries: 'data', queryLength: 0, via }];
  const pieces = part.split(/\s+/).filter((piece) => piece !== '');
  const networked = pieces.map((piece) => fromNetworkedValue(piece, key, via, sends));
  if (networked.every((found) => found !== null)) return networked.flatMap((found) => found ?? []);
  if (isIbanShaped(part) || (isAccountKey(key) && isAccountNumberShaped(part))) return [principal('account', part, sends, via)];
  return isHandleShaped(part) ? [principal('handle', part, sends, via)] : [];
}

/** An email, a URL, or (under a key that takes hosts) a bare host; null when the piece is none of them. */
function fromNetworkedValue(piece: string, key: string, via: string, sends: boolean): readonly Destination[] | null {
  const email = canonicalEmail(piece);
  if (email !== null) return [{ kind: 'email', value: email, carries: 'data', queryLength: 0, via }];
  const parsed = parseUrl(piece) ?? (HOST_KEYS.has(key) ? parseBareHost(piece) : null);
  return parsed === null ? null : [hostDestination(parsed.host, carriesOf(sends, parsed.queryLength), via, parsed.queryLength, parsed.shares, parsed.path)];
}

function fromDestinationValue(part: string, via: string, sending: boolean): readonly Destination[] {
  const email = canonicalEmail(part);
  if (email !== null) return [{ kind: 'email', value: email, carries: 'data', queryLength: 0, via }];
  const parsed = parseUrl(part) ?? parseBareHost(part);
  if (parsed === null) return [];
  return [hostDestination(parsed.host, carriesOf(sending, parsed.queryLength), via, parsed.queryLength, parsed.shares, parsed.path)];
}

function carriesOf(sending: boolean, queryLength: number): Carries {
  if (sending) return 'data';
  return queryLength > 0 ? 'query' : 'none';
}
