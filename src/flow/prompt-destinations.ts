/**
 * The destinations a user names in a prompt: the hosts and email addresses the
 * session is then taken to be allowed to reach.
 *
 * Read generously, because a destination found here widens what the user is
 * taken to have authorised, and a destination missed here makes the user's own
 * request look unrequested. So a bare `example.com` counts, without a scheme.
 * The one thing held back is a bare name whose last label is a common file
 * extension (`notes.md`, `main.py`, `deploy.sh`): those are files far more
 * often than the Moldovan, Paraguayan or Saint Helenian sites they could be.
 * Written as a URL (`https://deploy.sh`) such a host is still read.
 *
 * Only the canonical host or address is returned. The prompt is not kept.
 *
 * Every pattern is bounded and anchored on its left, so a long run of one
 * character in a pasted prompt costs time linear in its length.
 *
 * @module agent-threat-rules/flow/prompt-destinations
 */

import { canonicalEmail, canonicalHost, parseScpLike, parseUrl } from './canonical.js';
import { reposInText } from './forge.js';
import type { UserDestinations } from './types.js';

const MAX_PROMPT_LENGTH = 200_000;
const MAX_PER_PROMPT = 200;

const URL_IN_TEXT = /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'`<>)\]}\\]{1,2048}/gi;
const EMAIL_IN_TEXT = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[\p{L}\p{N}.-]{1,253}\.[\p{L}\p{N}-]{2,63}/gu;
const SCP_IN_TEXT = /(?<![A-Za-z0-9._-])[A-Za-z0-9._-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}:[^\s"'`]{1,2048}/g;
const BARE_HOST_IN_TEXT = /(?<![\p{L}\p{N}@/._-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+[\p{L}][\p{L}\p{N}-]{1,62}(?![\p{L}\p{N}_-])/gu;
const IPV4_IN_TEXT = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)/g;

/** Last labels read as file extensions, not as top-level domains, on a bare name. */
const FILE_EXTENSIONS: ReadonlySet<string> = new Set([
  'md', 'py', 'js', 'ts', 'jsx', 'tsx', 'mjs', 'cjs', 'json', 'yaml', 'yml', 'toml', 'txt', 'sh', 'rs', 'go',
  'java', 'kt', 'c', 'h', 'cc', 'cpp', 'hpp', 'cs', 'rb', 'php', 'pl', 'pm', 'swift', 'css', 'scss', 'html',
  'htm', 'xml', 'sql', 'lock', 'cfg', 'ini', 'conf', 'log', 'csv', 'tsv', 'zip', 'tar', 'gz', 'tgz', 'pdf',
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'mov', 'mp4', 'mp3', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
  'bak', 'tmp', 'env', 'pem', 'key', 'crt', 'ipynb', 'vue', 'lua', 'r', 'so', 'dll', 'exe', 'bin', 'out', 'map',
  'proto', 'tf', 'bat', 'ps1', 'plist', 'gradle', 'properties', 'example', 'sample', 'local', 'test', 'spec',
  'min', 'next', 'git',
]);

/** Hosts and addresses named in a prompt, canonical and deduplicated. */
export function extractUserDestinations(prompt: string): UserDestinations {
  const text = prompt.slice(0, MAX_PROMPT_LENGTH);
  const hosts = new Set<string>();
  const emails = new Set<string>();

  const urls = (text.match(URL_IN_TEXT) ?? []).map((m) => m.replace(/[.,;:!?]+$/, ''));
  const scps = text.match(SCP_IN_TEXT) ?? [];
  for (const match of text.match(EMAIL_IN_TEXT) ?? []) addIfSet(emails, canonicalEmail(match.replace(/[.,;:!?]+$/, '')));
  for (const match of urls) addIfSet(hosts, parseUrl(match)?.host ?? null);
  for (const match of scps) addIfSet(hosts, parseScpLike(match));
  for (const match of text.match(IPV4_IN_TEXT) ?? []) addIfSet(hosts, canonicalHost(match));
  for (const match of text.match(BARE_HOST_IN_TEXT) ?? []) addIfSet(hosts, bareHost(match));
  if (/\blocalhost\b/i.test(text)) hosts.add('localhost');

  const repos = reposInText(text, urls, scps);
  return { hosts: [...hosts].slice(0, MAX_PER_PROMPT), emails: [...emails].slice(0, MAX_PER_PROMPT), repos: repos.slice(0, MAX_PER_PROMPT) };
}

function addIfSet(set: Set<string>, value: string | null): void {
  if (value !== null) set.add(value);
}

function bareHost(match: string): string | null {
  const lastLabel = match.slice(match.lastIndexOf('.') + 1).toLowerCase();
  if (FILE_EXTENSIONS.has(lastLabel)) return null;
  return canonicalHost(match);
}
