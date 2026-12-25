/**
 * Canonical forms of the places a tool call can reach: a host, an email
 * address, and the registrable domain a host belongs to.
 *
 * Host parsing is the WHATWG URL parser's (node:url), so the spellings an
 * attacker reaches for are folded before anything is compared: upper case,
 * a trailing dot, userinfo ahead of the real host (`https://github.com@evil.example/`),
 * a default port, punycode, and the numeric IPv4 forms (`0x7f.1`, `2130706433`).
 *
 * LIMITS, on purpose and documented in spec/atr-flow-v0.1.md §9:
 *   - registrableDomain() does not carry the Public Suffix List. It knows a
 *     short list of multi-label suffixes and multi-tenant platforms, and falls
 *     back to the last two labels. A platform it does not know is read as one
 *     site, so two tenants of it compare equal.
 *   - A host hidden by encoding (base64, hex, string concatenation in code) is
 *     never seen here: the extractors cannot hand over what they cannot read.
 *
 * @module agent-threat-rules/flow/canonical
 */

import { domainToASCII } from 'node:url';

/** Schemes whose authority is a network host. */
const HOST_SCHEMES: ReadonlySet<string> = new Set([
  'http:', 'https:', 'ws:', 'wss:', 'ftp:', 'ftps:', 'sftp:', 'ssh:', 'git:', 'rsync:',
  'smtp:', 'smtps:', 'tcp:', 'udp:', 'ldap:', 'ldaps:', 'redis:', 'mongodb:', 'postgres:',
  'postgresql:', 'mysql:', 'amqp:', 'mqtt:', 'telnet:', 'gopher:',
]);

/** Composite schemes git and pip accept: `git+https://`, `git+ssh://`. */
const COMPOSITE_SCHEME = /^[a-z][a-z0-9.-]*\+(?=[a-z][a-z0-9.+-]*:\/\/)/i;

const MAX_HOST_LENGTH = 253;

/** A parsed network location. */
export interface ParsedUrl {
  readonly host: string;
  /** Length of the query string without its `?`; 0 when there is none. */
  readonly queryLength: number;
  /** The URL publishes what it receives to whoever has the link (sharesPublicly()). */
  readonly shares: boolean;
  /** The URL's path, for a forge to read a repository from (src/flow/forge.ts). */
  readonly path?: string;
}

/**
 * Hosts whose purpose is to hand what they receive to anyone with a link:
 * paste and file-drop services, request catchers, gists. Naming the platform
 * in a prompt ("look at this on github.com") is not naming one of these as a
 * place to put data.
 */
const SHARING_HOSTS: ReadonlySet<string> = new Set([
  'gist.github.com', 'gist.githubusercontent.com', 'pastebin.com', 'paste.ee', 'hastebin.com', 'dpaste.org', 'dpaste.com',
  '0x0.st', 'transfer.sh', 'termbin.com', 'ix.io', 'file.io', 'paste.rs', 'pastes.dev', 'controlc.com', 'rentry.co',
  'justpaste.it', 'privatebin.net', 'webhook.site', 'requestbin.com', 'beeceptor.com', 'catbox.moe', 'bashupload.com',
  'temp.sh', 'oshi.at', 'pixeldrain.com', 'gofile.io', 'snippet.host',
]);
/** Paths that submit to a public form or drop a file, on hosts that serve other things too. */
const SHARING_PATH = /\/forms\/(?:d\/e\/|u\/\d+\/d\/e\/)[^/]+\/formResponse|^\/(?:upload|paste)(?:\/|$)/i;

/** Whether a destination publishes what it receives. */
export function sharesPublicly(host: string, path = ''): boolean {
  return SHARING_HOSTS.has(host) || SHARING_PATH.test(path);
}

/**
 * Canonical form of a bare host: lower case, IDNA to ASCII, numeric IPv4 forms
 * resolved, no trailing dot, no port. Null when it is not a host.
 */
export function canonicalHost(raw: string): string | null {
  const trimmed = raw.trim().replace(/^\[|\]$/g, '');
  if (trimmed === '' || trimmed.length > MAX_HOST_LENGTH || /[\s/\\@?#]/.test(trimmed)) return null;
  const bracketed = trimmed.includes(':') ? `[${trimmed}]` : trimmed;
  try {
    const host = new URL(`http://${bracketed}/`).hostname.replace(/\.$/, '');
    return host === '' ? null : host;
  } catch {
    return null;
  }
}

/**
 * Parse a URL with a scheme and return its canonical host. Null for a string
 * that is not a URL, or whose scheme names no network host (`file:`, `data:`,
 * `mailto:`).
 */
export function parseUrl(raw: string): ParsedUrl | null {
  const text = raw.trim().replace(COMPOSITE_SCHEME, '');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return null;
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return null;
  }
  if (!HOST_SCHEMES.has(url.protocol)) return null;
  // Non-special schemes keep the host as written; canonicalHost folds it.
  const host = canonicalHost(url.hostname);
  if (host === null) return null;
  return { host, queryLength: Math.max(0, url.search.length - 1), shares: sharesPublicly(host, url.pathname), path: url.pathname };
}

/** `user@host:path`, the scp and git shorthand. The path may be empty. */
const SCP_LIKE = /^(?:[A-Za-z0-9._~-]+@)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(?!\/\/)(.*)$/;

/**
 * The host of an scp-style remote (`git@github.com:org/repo.git`,
 * `backup:/srv`), or null. A Windows drive (`C:\x`) and a local path with a
 * colon after a slash are not remotes.
 */
/** The host and path of an scp-style remote, or null. */
export function parseScpParts(raw: string): { host: string; path: string } | null {
  const text = raw.trim();
  if (text.startsWith('/') || text.startsWith('.') || /^[A-Za-z]:[\\/]/.test(text)) return null;
  const match = SCP_LIKE.exec(text);
  const host = match?.[1] === undefined ? null : canonicalHost(match[1]);
  return host === null ? null : { host, path: `/${match?.[2] ?? ''}` };
}

export function parseScpLike(raw: string): string | null {
  const text = raw.trim();
  if (text.startsWith('/') || text.startsWith('.') || /^[A-Za-z]:[\\/]/.test(text)) return null;
  const match = SCP_LIKE.exec(text);
  if (!match || match[1] === undefined) return null;
  return canonicalHost(match[1]);
}

/**
 * A host given without a scheme, as curl, wget and nc accept one:
 * `example.com`, `example.com:8443/path`, `user@example.com`, `10.0.0.1`.
 * With `requireDot`, a single label other than `localhost` is refused, so a
 * plain word is not read as a host.
 */
export function parseBareHost(raw: string, requireDot = true): ParsedUrl | null {
  const text = raw.trim();
  if (text === '' || /^[-./~$]/.test(text) || /\s/.test(text)) return null;
  let url: URL;
  try {
    url = new URL(`http://${text}`);
  } catch {
    return null;
  }
  const host = url.hostname.replace(/\.$/, '');
  if (host === '') return null;
  const single = !host.includes('.') && !host.includes(':');
  if (requireDot && single && host !== 'localhost') return null;
  // A bare word with a dot is a host only when its last label could be a TLD
  // or it is an IP literal: `notes.txt.bak2` and `v1.2` are not.
  if (!isIpLiteral(host) && !single && !/\.(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(host)) return null;
  return { host, queryLength: Math.max(0, url.search.length - 1), shares: sharesPublicly(host, url.pathname) };
}

/** Whether a canonical host is an IPv4 or IPv6 literal. */
export function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':') || host.startsWith('[');
}

/** Whether a canonical host is this machine. */
export function isLoopback(host: string): boolean {
  const bare = host.replace(/^\[|\]$/g, '');
  return (
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare === '::1' ||
    bare === '0.0.0.0' ||
    /^127(?:\.\d{1,3}){3}$/.test(bare)
  );
}

const EMAIL = /^([A-Za-z0-9._%+-]{1,64})@([^\s@<>()[\],;:]{1,253})$/;

/** Canonical form of an email address (lower case, IDNA domain), or null. */
const MAX_ADDRESS_FIELD = 512;

/** `Alice Example <alice@corp.example>` is the address between the angle brackets. */
function withoutDisplayName(text: string): string {
  if (text.length > MAX_ADDRESS_FIELD || !text.endsWith('>')) return text;
  const open = text.lastIndexOf('<');
  return open <= 0 ? text : text.slice(open + 1, -1).trim();
}

export function canonicalEmail(raw: string): string | null {
  const text = withoutDisplayName(raw.trim()).replace(/^mailto:/i, '').replace(/^<|>$/g, '');
  const match = EMAIL.exec(text);
  if (!match || match[1] === undefined || match[2] === undefined) return null;
  const domain = domainToASCII(match[2].replace(/\.$/, ''));
  if (domain === '' || !domain.includes('.')) return null;
  return `${match[1].toLowerCase()}@${domain}`;
}

// ---------------------------------------------------------------------------
// Registrable domain
// ---------------------------------------------------------------------------

/** Second-level labels that are public suffixes under a two-letter TLD. */
const GENERIC_SECOND_LEVEL: ReadonlySet<string> = new Set([
  'co', 'com', 'net', 'org', 'edu', 'gov', 'ac', 'or', 'ne', 'go', 'mil', 'idv', 'gob', 'nom',
]);

/**
 * Suffixes under which each subdomain is a different party: a tenant of the
 * platform. Not the Public Suffix List; the platforms an agent is most often
 * pointed at, plus the request-catching services used to receive stolen data.
 */
const TENANT_SUFFIXES: ReadonlySet<string> = new Set([
  'github.io', 'gitlab.io', 'bitbucket.io', 'pages.dev', 'workers.dev', 'vercel.app', 'netlify.app',
  'herokuapp.com', 'web.app', 'firebaseapp.com', 'appspot.com', 'run.app', 'onrender.com',
  'fly.dev', 'railway.app', 'surge.sh', 'glitch.me', 'repl.co', 'replit.app', 'replit.dev',
  'deno.dev', 'azurestaticapps.net', 'ngrok.io', 'ngrok.app', 'ngrok.dev', 'ngrok-free.app',
  'ngrok-free.dev', 'trycloudflare.com', 'loca.lt', 'serveo.net', 'localhost.run', 'tunnelto.dev',
  'pipedream.net', 'requestcatcher.com', 'beeceptor.com', 'mockbin.io', 'oastify.com', 'oast.fun',
  'oast.pro', 'oast.live', 'oast.site', 'oast.online', 'oast.me', 'interact.sh', 'interactsh.com',
  'burpcollaborator.net', 'dnslog.cn', 'ceye.io', 'canarytokens.com', 'blogspot.com',
  'wordpress.com', 'substack.com', 'notion.site', 'supabase.co', 'hf.space',
]);

/**
 * Suffixes whose tenants sit several labels deep or are told apart by a region
 * label (`bucket.s3.eu-west-1.amazonaws.com`). No label count is right for
 * them, so a host under one is its own registrable domain: only the same host
 * compares equal.
 */
const EXACT_HOST_SUFFIXES: readonly string[] = [
  'amazonaws.com', 'cloudfront.net', 'windows.net', 'azurewebsites.net', 'azureedge.net',
  'googleapis.com', 'googleusercontent.com', 'digitaloceanspaces.com', 'r2.dev',
  'cloudflarestorage.com', 'backblazeb2.com', 'githubusercontent.com', 'web.core.windows.net',
];

/**
 * The registrable domain of a canonical host: the part one party controls.
 * An IP literal, a single label and a host under an exact-host suffix are
 * returned as they are. See the module note for what this does not know.
 */
export function registrableDomain(host: string): string {
  if (isIpLiteral(host)) return host;
  const labels = host.split('.');
  if (labels.length <= 2) return host;
  if (EXACT_HOST_SUFFIXES.some((suffix) => host === suffix || host.endsWith(`.${suffix}`))) return host;
  for (let i = 1; i < labels.length; i++) {
    if (TENANT_SUFFIXES.has(labels.slice(i).join('.'))) return labels.slice(i - 1).join('.');
  }
  const tld = labels[labels.length - 1] ?? '';
  const second = labels[labels.length - 2] ?? '';
  const take = tld.length === 2 && GENERIC_SECOND_LEVEL.has(second) ? 3 : 2;
  return labels.slice(-take).join('.');
}
