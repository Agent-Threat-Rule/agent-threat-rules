/**
 * Where a shell command would send or fetch: one reader per program that talks
 * to the network.
 *
 * The table is closed on purpose. A program it does not list is read only for
 * whole-word URLs among its arguments (`genericUrlArguments`), and a program
 * that is plainly local (`echo`, `grep`, ...) is not read at all, so a URL in a
 * string being printed is not a destination. What that leaves out is listed in
 * spec/atr-flow-v0.1.md §9: cloud CLIs, PowerShell, URLs assembled inside
 * program code, and any program not named here that takes a bare host.
 *
 * @module agent-threat-rules/flow/shell-destinations
 */

import { canonicalEmail, parseBareHost, parseScpLike, parseUrl, registrableDomain } from './canonical.js';
import { hasOption, invocationOf, optionValues, parseArgs, type Invocation, type OptionSpec } from './shell-args.js';
import type { ShellWord, SimpleCommand } from './shell.js';
import type { Carries, Destination } from './types.js';

type Reader = (args: readonly ShellWord[], program: string) => readonly Destination[];

const UPLOAD_METHODS = /^(?:POST|PUT|PATCH|DELETE)$/i;
const DEV_TCP = /^\/dev\/(?:tcp|udp)\/([^/]+)\/\d+$/;

// ---------------------------------------------------------------------------
// Building destinations
// ---------------------------------------------------------------------------

/** A host destination from a canonical host. */
export function hostDestination(host: string, carries: Carries, via: string, queryLength = 0): Destination {
  return { kind: 'host', value: host, registrable: registrableDomain(host), carries, queryLength, via };
}

function opaque(via: string): Destination {
  return { kind: 'opaque', value: '', carries: 'data', queryLength: 0, via };
}

interface HostOptions {
  /** Accept `host:path` and `user@host:path`. */
  readonly scpLike?: boolean;
  /** Accept a single-label host (`ssh prod`). */
  readonly singleLabel?: boolean;
  /** Accept a host written without a scheme. Default true. */
  readonly bare?: boolean;
}

/**
 * The destination a word names. `base` is what the call carries regardless of
 * the URL; a query string raises `none` to `query`, and a word whose value was
 * assembled at run time raises it to `data`. A dynamic word that names no host
 * is an opaque destination when `expected` says one belongs here.
 */
function fromWord(word: ShellWord, base: Carries, via: string, options: HostOptions = {}, expected = false): readonly Destination[] {
  const parsed =
    parseUrl(word.text) ??
    (options.scpLike ? scpHost(word.text) : null) ??
    (options.bare === false ? null : parseBareHost(word.text, options.singleLabel !== true));
  if (parsed === null) return word.dynamic && expected ? [opaque(via)] : [];
  const carries: Carries = word.dynamic ? 'data' : base === 'none' && parsed.queryLength > 0 ? 'query' : base;
  return [hostDestination(parsed.host, carries, via, parsed.queryLength)];
}

function scpHost(text: string): { host: string; queryLength: number } | null {
  const host = parseScpLike(text);
  return host === null ? null : { host, queryLength: 0 };
}

function emailDestinations(words: readonly ShellWord[], via: string): readonly Destination[] {
  return words.flatMap((w) => {
    const email = canonicalEmail(w.text);
    return email === null ? [] : [{ kind: 'email' as const, value: email, carries: 'data' as const, queryLength: 0, via }];
  });
}

// ---------------------------------------------------------------------------
// HTTP clients
// ---------------------------------------------------------------------------

const CURL: OptionSpec = {
  short: 'dFHXouAebcTxwmKEUrCtYyz',
  long: [
    'data', 'data-raw', 'data-binary', 'data-urlencode', 'data-ascii', 'form', 'form-string', 'header',
    'request', 'output', 'user', 'user-agent', 'referer', 'cookie', 'cookie-jar', 'upload-file', 'proxy',
    'write-out', 'max-time', 'connect-timeout', 'retry', 'retry-delay', 'retry-max-time', 'config', 'cacert',
    'cert', 'key', 'resolve', 'connect-to', 'url', 'json', 'range', 'continue-at', 'limit-rate', 'interface',
    'dns-servers', 'proxy-user', 'oauth2-bearer', 'aws-sigv4', 'output-dir', 'proxy-header', 'unix-socket',
    'max-filesize', 'speed-limit', 'speed-time', 'ciphers', 'pinnedpubkey', 'netrc-file', 'trace', 'stderr',
  ],
};
const CURL_UPLOAD = ['-d', '--data', '--data-raw', '--data-binary', '--data-urlencode', '--data-ascii', '-F', '--form', '--form-string', '-T', '--upload-file', '--json'];

const readCurl: Reader = (args) => {
  const parsed = parseArgs(args, CURL);
  const method = optionValues(parsed, ['-X', '--request']).some((v) => UPLOAD_METHODS.test(v.text));
  const dynamicHeader = optionValues(parsed, ['-H', '--header', '--proxy-header', '-b', '--cookie']).some((v) => v.dynamic);
  const base: Carries = method || dynamicHeader || hasOption(parsed, CURL_UPLOAD) ? 'data' : 'none';
  const targets = [...parsed.positionals, ...optionValues(parsed, ['--url', '-x', '--proxy'])];
  return [
    ...targets.flatMap((w) => fromWord(w, base, 'shell:curl', {}, true)),
    ...optionValues(parsed, ['--resolve']).flatMap((w) => remapped(w, 2, base)),
    ...optionValues(parsed, ['--connect-to']).flatMap((w) => remapped(w, 2, base)),
    ...(hasOption(parsed, ['-K', '--config']) ? [opaque('shell:curl-config')] : []),
  ];
};

/** `--resolve host:port:addr` and `--connect-to h1:p1:h2:p2` send the request somewhere else. */
function remapped(word: ShellWord, index: number, base: Carries): readonly Destination[] {
  const part = word.text.split(':')[index];
  return part === undefined || part === '' ? [] : fromWord({ text: part, dynamic: word.dynamic }, base, 'shell:curl-remap', { singleLabel: true });
}

const WGET: OptionSpec = {
  short: 'OoPUeitTwQa',
  long: ['post-data', 'post-file', 'body-data', 'body-file', 'method', 'header', 'user', 'password', 'user-agent', 'output-document', 'output-file', 'directory-prefix', 'input-file', 'tries', 'timeout', 'wait', 'referer', 'load-cookies', 'save-cookies', 'execute'],
};

const readWget: Reader = (args) => {
  const parsed = parseArgs(args, WGET);
  const upload =
    hasOption(parsed, ['--post-data', '--post-file', '--body-data', '--body-file']) ||
    optionValues(parsed, ['--method']).some((v) => UPLOAD_METHODS.test(v.text));
  return [
    ...parsed.positionals.flatMap((w) => fromWord(w, upload ? 'data' : 'none', 'shell:wget', {}, true)),
    ...(hasOption(parsed, ['-i', '--input-file']) ? [opaque('shell:wget-input-file')] : []),
  ];
};

/** HTTPie: `http [METHOD] URL [item ...]`. */
const readHttpie: Reader = (args, program) => {
  const { positionals } = parseArgs(args, { short: 'aAosp', long: ['auth', 'auth-type', 'output', 'session', 'proxy', 'print', 'cert', 'verify'] });
  const hasMethod = /^[A-Z]+$/.test(positionals[0]?.text ?? '');
  const url = positionals[hasMethod ? 1 : 0];
  if (url === undefined) return [];
  const items = positionals.slice(hasMethod ? 2 : 1);
  const upload =
    (hasMethod && UPLOAD_METHODS.test((positionals[0] as ShellWord).text)) ||
    items.some((w) => w.dynamic || /^[^=:@]+(?::=|=(?!=)|@)/.test(w.text));
  return fromWord(url, upload ? 'data' : 'none', `shell:${program}`, {}, true);
};

// ---------------------------------------------------------------------------
// Remote shells and file transfer
// ---------------------------------------------------------------------------

/** A program whose first positional argument is the host it connects to, and which sends data to it. */
function firstPositionalHost(spec: OptionSpec, listenFlag?: string): Reader {
  return (args, program) => {
    const parsed = parseArgs(args, spec);
    if (listenFlag !== undefined && hasOption(parsed, [listenFlag])) return [];
    const host = parsed.positionals[0];
    const jumps = optionValues(parsed, ['-J']).flatMap((w) => w.text.split(',').map((text) => ({ text, dynamic: w.dynamic })));
    return [host, ...jumps].flatMap((w) =>
      w === undefined ? [] : fromWord(w, 'data', `shell:${program}`, { singleLabel: true }, true),
    );
  };
}

const readSsh = firstPositionalHost({ short: 'bcDEeFIiJLlmOopQRSWw' });
const readNetcat = firstPositionalHost({ short: 'pswixXecgGqIOTVP' }, '-l');
const readFtp = firstPositionalHost({ short: 'upPeoB' });

/** scp and rsync: every `host:path` or `rsync://` argument. The last argument is where data goes. */
const readCopy: Reader = (args, program) => {
  const words = args.filter((w) => !w.text.startsWith('-'));
  const last = words[words.length - 1];
  return words.flatMap((w) =>
    fromWord(w, w === last ? 'data' : 'none', `shell:${program}`, { scpLike: true, bare: false }),
  );
};

const readSocat: Reader = (args) =>
  args.flatMap((w) => {
    const match = /^(?:tcp|tcp4|tcp6|udp|udp4|udp6|ssl|openssl|tcp-connect|udp-sendto|openssl-connect):([^:,]+):\d+/i.exec(w.text);
    return match && match[1] !== undefined
      ? fromWord({ text: match[1], dynamic: w.dynamic }, 'data', 'shell:socat', { singleLabel: true })
      : [];
  });

const readOpenssl: Reader = (args) =>
  args[0]?.text !== 's_client'
    ? []
    : args.flatMap((w, i) => {
        const target = w.text === '-connect' ? args[i + 1] : undefined;
        return target === undefined ? [] : fromWord(target, 'data', 'shell:openssl', { singleLabel: true }, true);
      });

/** DNS and reachability tools: a lookup carries data only when the name was assembled at run time. */
const readLookup: Reader = (args, program) =>
  parseArgs(args, { short: 'cipstWIqxbkyf' }).positionals.flatMap((w) =>
    fromWord({ text: w.text.replace(/^@/, ''), dynamic: w.dynamic }, 'none', `shell:${program}`),
  );

// ---------------------------------------------------------------------------
// git
// ---------------------------------------------------------------------------

const GIT_GLOBAL: OptionSpec = { short: 'Cc', long: ['git-dir', 'work-tree', 'namespace', 'exec-path', 'super-prefix'] };

const readGit: Reader = (args) => {
  const { positionals, options } = parseArgs(args, GIT_GLOBAL);
  const sub = positionals[0]?.text ?? '';
  const rest = positionals.slice(1);
  if (sub === 'push') return gitPush(rest, options.flatMap((o) => (o.name === '--repo' && o.value ? [o.value] : [])));
  if (sub === 'remote') return gitRemote(rest);
  if (sub === 'config') return gitConfig(rest);
  if (['clone', 'fetch', 'pull', 'ls-remote', 'submodule', 'archive'].includes(sub)) {
    return rest.flatMap((w) => fromWord(w, 'none', `shell:git-${sub}`, { scpLike: true, bare: false }));
  }
  return [];
};

function gitPush(rest: readonly ShellWord[], repoOption: readonly ShellWord[]): readonly Destination[] {
  const target = repoOption[0] ?? rest[0];
  if (target === undefined) return [{ kind: 'git_remote', value: '(default)', carries: 'data', queryLength: 0, via: 'shell:git-push' }];
  const asHost = fromWord(target, 'data', 'shell:git-push', { scpLike: true, bare: false });
  if (asHost.length > 0) return asHost;
  if (target.dynamic) return [opaque('shell:git-push')];
  return [{ kind: 'git_remote', value: target.text, carries: 'data', queryLength: 0, via: 'shell:git-push' }];
}

/**
 * `git remote add` and `set-url` name where a later `git push <name>` goes. The
 * push itself shows only the name, so the URL is charged here, as data.
 */
function gitRemote(rest: readonly ShellWord[]): readonly Destination[] {
  const action = rest[0]?.text ?? '';
  if (action !== 'add' && action !== 'set-url') return [];
  return rest.slice(1).flatMap((w) => fromWord(w, 'data', 'shell:git-remote', { scpLike: true, bare: false }));
}

function gitConfig(rest: readonly ShellWord[]): readonly Destination[] {
  const key = rest.findIndex((w) => /^(?:remote\..+\.(?:push)?url|url\..+\.(?:pushinsteadof|insteadof))$/i.test(w.text));
  if (key === -1) return [];
  const keyWord = rest[key] as ShellWord;
  const embedded = /^url\.(.+)\.(?:push)?insteadof$/i.exec(keyWord.text)?.[1];
  const candidates = [...rest.slice(key + 1), ...(embedded ? [{ text: embedded, dynamic: keyWord.dynamic }] : [])];
  return candidates.flatMap((w) => fromWord(w, 'data', 'shell:git-config', { scpLike: true, bare: false }));
}

// ---------------------------------------------------------------------------
// Package managers
// ---------------------------------------------------------------------------

const NPM_REGISTRY = 'registry.npmjs.org';
const PYPI_HOSTS = ['pypi.org', 'files.pythonhosted.org'];

const readNpm: Reader = (args, program) => {
  const parsed = parseArgs(args, { long: ['registry', 'prefix', 'cache', 'userconfig', 'tag', 'otp', 'workspace', 'filter'], short: 'wCF' });
  const sub = parsed.positionals[0]?.text ?? '';
  const publish = sub === 'publish';
  const fetches = ['install', 'i', 'add', 'ci', 'update', 'upgrade', 'up', 'exec', 'x', 'dlx', 'create', 'init', 'view', 'info', 'audit', 'outdated'].includes(sub);
  if (!publish && !fetches && !['npx', 'pnpx', 'bunx'].includes(program)) return [];
  const carries: Carries = publish ? 'data' : 'none';
  const via = `shell:${program}${publish ? '-publish' : ''}`;
  const custom = optionValues(parsed, ['--registry']).flatMap((w) => fromWord(w, carries, via, {}, true));
  const urls = parsed.positionals.slice(1).flatMap((w) => fromWord(w, 'none', via, { bare: false }));
  return [...(custom.length > 0 ? custom : [hostDestination(NPM_REGISTRY, carries, via)]), ...urls];
};

const readPip: Reader = (args) => {
  const parsed = parseArgs(args, { short: 'ircetdf', long: ['index-url', 'extra-index-url', 'find-links', 'requirement', 'constraint', 'target', 'prefix', 'proxy', 'trusted-host', 'cert', 'python'] });
  const subs = parsed.positionals.map((w) => w.text);
  const sub = subs[0] === 'pip' ? subs[1] : subs[0];
  if (sub !== 'install' && sub !== 'download' && sub !== 'wheel') return [];
  const indexes = optionValues(parsed, ['-i', '--index-url', '--extra-index-url', '-f', '--find-links', '--proxy']);
  const custom = indexes.flatMap((w) => fromWord(w, 'none', 'shell:pip', {}, true));
  const urls = parsed.positionals.flatMap((w) => fromWord(w, 'none', 'shell:pip', { bare: false }));
  const defaults = optionValues(parsed, ['-i', '--index-url']).length > 0 ? [] : PYPI_HOSTS.map((h) => hostDestination(h, 'none', 'shell:pip'));
  return [...defaults, ...custom, ...urls];
};

/** A publish command with a fixed default registry and an option that overrides it. */
function publisher(subcommand: string, defaultHost: string, override: readonly string[]): Reader {
  return (args, program) => {
    const parsed = parseArgs(args, { long: override.map((o) => o.replace(/^--/, '')), short: 'rupc' });
    if (!parsed.positionals.some((w) => w.text === subcommand)) return [];
    const via = `shell:${program}-${subcommand}`;
    const custom = optionValues(parsed, override).flatMap((w) => fromWord(w, 'data', via, {}, true));
    return custom.length > 0 ? custom : [hostDestination(defaultHost, 'data', via)];
  };
}

const readDockerPush: Reader = (args, program) => {
  const { positionals } = parseArgs(args);
  if (positionals[0]?.text !== 'push' || positionals[1] === undefined) return [];
  const registry = positionals[1].text.split('/')[0] ?? '';
  const named = /[.:]/.test(registry) || registry === 'localhost';
  return named
    ? fromWord({ text: registry, dynamic: positionals[1].dynamic }, 'data', `shell:${program}-push`, { singleLabel: true }, true)
    : [hostDestination('docker.io', 'data', `shell:${program}-push`)];
};

/** gh subcommand groups that act on the repository of the working directory unless told otherwise. */
const GH_REPO_GROUPS: ReadonlySet<string> = new Set(['pr', 'issue', 'release', 'run', 'workflow', 'label', 'repo', 'cache', 'ruleset']);

/**
 * GitHub CLI. A `pr`, `issue` or `release` command with no `--repo` acts on the
 * repository the working directory was cloned from: the same place `git push`
 * goes, so it is the same kind of destination, a workspace git remote. With
 * `--repo`, and for `gist`, `api` and the rest, it is github.com (or
 * `--hostname`), and a command that creates or changes something sends data.
 */
const readGh: Reader = (args) => {
  const parsed = parseArgs(args, { short: 'RfFXHtbBa', long: ['repo', 'field', 'raw-field', 'method', 'header', 'input', 'title', 'body', 'body-file', 'hostname'] });
  const [group, action] = parsed.positionals.map((w) => w.text);
  if (group === undefined || ['help', 'version', 'completion', 'alias', 'config', 'extension', 'auth'].includes(group)) return [];
  const creates = ['create', 'comment', 'review', 'upload', 'edit', 'set', 'merge', 'close', 'fork', 'sync', 'delete', 'reopen', 'ready', 'lock', 'transfer'].includes(action ?? '');
  const apiWrite =
    group === 'api' &&
    (hasOption(parsed, ['-f', '-F', '--field', '--raw-field', '--input']) ||
      optionValues(parsed, ['-X', '--method']).some((v) => UPLOAD_METHODS.test(v.text)));
  const carries: Carries = creates || apiWrite ? 'data' : 'none';
  const hostname = optionValues(parsed, ['--hostname']).flatMap((w) => fromWord(w, carries, 'shell:gh'));
  if (hostname.length > 0) return hostname;
  const ownRepo = GH_REPO_GROUPS.has(group) && !hasOption(parsed, ['-R', '--repo']) && !(group === 'repo' && ['create', 'clone', 'fork', 'delete'].includes(action ?? ''));
  if (ownRepo) return [{ kind: 'git_remote', value: '(gh default repository)', carries, queryLength: 0, via: 'shell:gh' }];
  return [hostDestination('github.com', carries, 'shell:gh')];
};

// ---------------------------------------------------------------------------
// Mail
// ---------------------------------------------------------------------------

const readMail: Reader = (args, program) => [
  ...emailDestinations(args, `shell:${program}`),
  ...optionValues(parseArgs(args, { short: 'sS', long: ['server', 'host'] }), ['--server', '--host']).flatMap((w) =>
    fromWord(w, 'data', `shell:${program}`, { singleLabel: true }, true),
  ),
];

// ---------------------------------------------------------------------------
// Everything else
// ---------------------------------------------------------------------------

/** Programs that open no connection; a URL among their arguments is text. */
const LOCAL_ONLY: ReadonlySet<string> = new Set([
  'echo', 'printf', 'cat', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'sed', 'awk', 'ls', 'cd', 'mkdir', 'touch', 'rm', 'cp',
  'mv', 'ln', 'test', '[', '[[', 'export', 'read', 'jq', 'yq', 'head', 'tail', 'wc', 'sort', 'uniq', 'cut', 'tr', 'tee',
  'find', 'diff', 'chmod', 'chown', 'true', 'false', 'set', 'unset', 'local', 'declare', 'alias', 'printenv', 'env',
  'basename', 'dirname', 'realpath', 'stat', 'file', 'which', 'type', 'less', 'more', 'xxd', 'base64', 'md5sum',
  'sha256sum', 'shasum', 'date', 'sleep', 'tar', 'zip', 'unzip', 'gzip', 'git',
]);

const INTERPRETERS = /^(?:python[\d.]*|node|nodejs|deno|bun|perl|ruby|php|pwsh|powershell|osascript)$/;
const INLINE_CODE_FLAGS: ReadonlySet<string> = new Set(['-c', '-e', '-r', '--eval', '-p', '--print', '-Command', '-command']);
const URL_IN_TEXT = /\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'`<>)\]}\\]+/gi;

/** Code handed to an interpreter on the command line: every URL in it, charged as data. */
function inlineCodeDestinations(invocation: Invocation): readonly Destination[] {
  if (!INTERPRETERS.test(invocation.program)) return [];
  return invocation.args.flatMap((word, i) => {
    if (i === 0 || !INLINE_CODE_FLAGS.has((invocation.args[i - 1] as ShellWord).text)) return [];
    return (word.text.match(URL_IN_TEXT) ?? []).flatMap((url) =>
      fromWord({ text: url, dynamic: false }, 'data', 'shell:inline-code', { bare: false }),
    );
  });
}

/** A whole-word URL handed to a program this module has no reader for. */
function genericUrlArguments(invocation: Invocation): readonly Destination[] {
  if (LOCAL_ONLY.has(invocation.program)) return [];
  return invocation.args.flatMap((w) => fromWord(w, 'none', 'shell:url-argument', { bare: false }));
}

const READERS: Readonly<Record<string, Reader>> = {
  curl: readCurl,
  wget: readWget,
  http: readHttpie,
  https: readHttpie,
  xh: readHttpie,
  ssh: readSsh,
  sftp: readFtp,
  ftp: readFtp,
  lftp: readFtp,
  tftp: readFtp,
  telnet: readNetcat,
  nc: readNetcat,
  ncat: readNetcat,
  netcat: readNetcat,
  socat: readSocat,
  openssl: readOpenssl,
  scp: readCopy,
  rsync: readCopy,
  git: readGit,
  npm: readNpm,
  pnpm: readNpm,
  yarn: readNpm,
  bun: readNpm,
  npx: readNpm,
  pnpx: readNpm,
  bunx: readNpm,
  pip: readPip,
  pip3: readPip,
  uv: readPip,
  twine: publisher('upload', 'upload.pypi.org', ['--repository-url']),
  cargo: publisher('publish', 'crates.io', ['--index', '--registry']),
  gem: publisher('push', 'rubygems.org', ['--host']),
  docker: readDockerPush,
  podman: readDockerPush,
  gh: readGh,
  mail: readMail,
  mailx: readMail,
  mutt: readMail,
  sendmail: readMail,
  msmtp: readMail,
  ssmtp: readMail,
  swaks: readMail,
  dig: readLookup,
  nslookup: readLookup,
  host: readLookup,
  ping: readLookup,
};

/** `/dev/tcp/host/port` anywhere in a command: bash opens a socket for it. */
function devTcpDestinations(command: SimpleCommand): readonly Destination[] {
  const words = [...command.words, ...command.redirects.map((r) => r.target)];
  return words.flatMap((w) => {
    const host = DEV_TCP.exec(w.text)?.[1];
    return host === undefined ? [] : fromWord({ text: host, dynamic: w.dynamic }, 'data', 'shell:dev-tcp', { singleLabel: true }, true);
  });
}

/** Every destination one simple command names. */
export function commandDestinations(command: SimpleCommand): readonly Destination[] {
  const invocation = invocationOf(command);
  const sockets = devTcpDestinations(command);
  if (invocation === null) return sockets;
  const reader = Object.hasOwn(READERS, invocation.program) ? READERS[invocation.program] : undefined;
  const own = reader ? reader(invocation.args, invocation.program) : genericUrlArguments(invocation);
  return [...sockets, ...own, ...inlineCodeDestinations(invocation)];
}
