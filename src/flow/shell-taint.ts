/**
 * Whether the output of a shell command is untrusted content.
 *
 * Most commands an agent runs print what the user's own machine and project
 * say: a compiler, a test runner, a package manager installing from the
 * registry. Those do not mark a session. A command's output is untrusted when
 * the command went and got text a third party wrote:
 *
 *   web   an HTTP client or a remote shell that reached a host other than this
 *         machine (curl, wget, HTTPie, ssh, nc, ...), or whose host is hidden;
 *         inline code (`python -c`, `node -e`, PowerShell) or a container, or
 *         `open`, given a URL of a host other than this machine; a DNS lookup
 *         of TXT or ANY records, which carry text;
 *         a `gh` or `glab` command that reads what people wrote (an issue, a
 *         pull request, comments, a release, a repository page, raw API reads,
 *         `pr checkout`, `run download`, `release download`);
 *         `git clone`; `git fetch`, `pull` or `ls-remote` given a URL, a
 *         remote other than `origin` or `upstream`, or a pull or merge request
 *         ref (`pull/12/head`, `refs/pull/*`, `merge-requests/*`); `git
 *         submodule` updates
 *   file  a command that prints, decodes, unpacks or copies a file from
 *         outside the workspace (cat, head, grep, sed, jq, base64, xxd, unzip
 *         -p, zcat, cp, ...), with `cd` followed through the command line, and
 *         inline code that names such a file
 *
 * What does not: package installs (`npm install`, `pip install`, `npx <tool>`),
 * local tools, `git fetch` or `pull` of `origin` or `upstream` without a pull
 * request ref, other DNS lookups, and a write to GitHub (`gh pr create`),
 * whose output is a URL.
 *
 * A command the reader could not read to the end is counted as `web`: what was
 * not read may have fetched anything.
 *
 * @module agent-threat-rules/flow/shell-taint
 */

import { isLoopback } from './canonical.js';
import { cliCommand } from './effects.js';
import { invocationOf, parseArgs } from './shell-args.js';
import { commandDestinations } from './shell-destinations.js';
import { parseShell, type SimpleCommand } from './shell.js';
import { absolutePath, isOutsideWorkspace, type Workspace } from './workspace.js';

const set = (list: string): ReadonlySet<string> => new Set(list.split(' '));

const REMOTE_CLIENTS = set('curl wget http https xh lynx w3m links ssh sftp ftp lftp tftp telnet nc ncat netcat scp rsync');
/** Programs whose output is what they fetched when they are given a URL: inline code, containers, openers. */
const URL_RUNNERS = set('python python3 node nodejs deno bun perl ruby php pwsh powershell osascript docker podman open xdg-open');
const FILE_PRINTERS = set(
  'cat head tail less more bat tac nl strings xxd od hexdump grep egrep fgrep rg ag sed awk jq yq cut sort uniq wc diff ' +
    'base64 base32 zcat gzcat bzcat xzcat zstdcat zless zgrep gunzip unzip tar 7z bsdtar iconv dd cp mv rsync ln install',
);
const INLINE_CODE = /^(?:python[\d.]*|node|nodejs|deno|bun|perl|ruby|php|pwsh|powershell)$/;
const FORGE_CLIS = set('gh glab hub tea');
/** Subcommand groups of gh and glab whose reads return text people wrote. */
const AUTHORED_GROUPS = set('issue issues pr pulls mr api search release releases gist repo run discussion snippet');
const AUTHORED_READS = set('view list diff checks status comments log logs search checkout download clone');
/** Remote names that, by convention, are the project itself and not a contributor's fork. */
const OWN_REMOTES = set('origin upstream');
const DEFAULT_BRANCHES = set('main master trunk develop development dev HEAD');
const REVIEW_REF = /(?:^|[:+/])(?:refs\/)?(?:pull|merge-requests|pull-requests)\//;
const TXT_LOOKUP = /^(?:txt|any|-t\s*(?:txt|any)|-type=(?:txt|any)|-q(?:uery)?type=(?:txt|any))$/i;

function fetchesRemote(command: SimpleCommand, program: string): boolean {
  if (REMOTE_CLIENTS.has(program)) {
    return commandDestinations(command).some((d) => (d.kind === 'host' && !isLoopback(d.value)) || d.kind === 'opaque' || d.kind === 'unparsed');
  }
  if (URL_RUNNERS.has(program) || /^python[\d.]*$/.test(program)) {
    return commandDestinations(command).some((d) => d.kind === 'host' && !isLoopback(d.value));
  }
  return false;
}

function looksUpText(command: SimpleCommand, program: string): boolean {
  if (program !== 'dig' && program !== 'nslookup' && program !== 'host' && program !== 'drill') return false;
  const words = command.words.slice(1).map((w) => w.text);
  return words.some((w, i) => TXT_LOOKUP.test(w) || (w === '-t' && /^(?:txt|any)$/i.test(words[i + 1] ?? '')));
}

function readsForge(command: SimpleCommand): boolean {
  const invocation = invocationOf(command);
  if (invocation === null || !FORGE_CLIS.has(invocation.program)) return false;
  const cli = cliCommand(invocation);
  const [group, action] = cli.subcommand;
  if (group === undefined || !AUTHORED_GROUPS.has(group)) return false;
  if (group === 'repo' && action === 'clone') return true;
  if (group === 'api' || group === 'search') return cli.method === undefined || cli.method === 'GET';
  return action !== undefined && AUTHORED_READS.has(action);
}

function gitBringsRemote(command: SimpleCommand, workspace: Workspace, line: readonly SimpleCommand[]): boolean {
  const invocation = invocationOf(command);
  if (invocation === null || invocation.program !== 'git') return false;
  const { positionals } = parseArgs(invocation.args, { short: 'Cc', long: ['git-dir', 'work-tree'] });
  const sub = positionals[0]?.text ?? '';
  if (sub === 'clone' || sub === 'submodule') return true;
  const restWords = positionals.slice(1);
  const rest = restWords.map((w) => w.text);
  // What the last fetch brought, checked out or read: `git checkout FETCH_HEAD`, `git log -p FETCH_HEAD`.
  if (rest.some((t) => /^FETCH_HEAD(?:[~^:].*)?$/.test(t))) return true;
  if (sub !== 'fetch' && sub !== 'pull' && sub !== 'ls-remote') return false;
  if (rest.some((t) => /^[a-z][a-z0-9+.-]*:\/\/|^[\w.-]+@[\w.-]+:/i.test(t))) return true;
  // A contributor's fork, or a review ref, is text someone else wrote.
  if (rest.some((t) => REVIEW_REF.test(t))) return true;
  const remote = rest[0];
  if (remote !== undefined && !OWN_REMOTES.has(remote)) return true;
  // A branch named after the remote: someone else's work, unless it is the remote's default,
  // the branch checked out, or its upstream (pull and fetch-then-merge are judged alike).
  const branch = restWords[1];
  if (remote === undefined || branch === undefined || sub === 'ls-remote') return false;
  return !ownBranch(branch.text.replace(/^.*:/, '').replace(/^refs\/heads\//, ''), branch.dynamic, remote, workspace, line);
}

/** Whether a branch named in a pull or a fetch is the project's own line of work. */
function ownBranch(name: string, dynamic: boolean, remote: string, workspace: Workspace, line: readonly SimpleCommand[]): boolean {
  // `git pull origin $(git branch --show-current)`: the current branch, assembled at run time.
  if (dynamic) return line.some((c) => /^git (?:branch --show-current|rev-parse --abbrev-ref HEAD|symbolic-ref --short HEAD)$/.test(c.words.map((w) => w.text).join(' ')));
  const branches = workspace.gitBranches?.() ?? null;
  if (branches === null) return DEFAULT_BRANCHES.has(name);
  return (
    branches.defaults[remote] === name ||
    branches.current === name ||
    (branches.upstream !== null && branches.upstream.branch === name && branches.upstream.remote === remote) ||
    (Object.keys(branches.defaults).length === 0 && DEFAULT_BRANCHES.has(name))
  );
}

/** Paths a command reads that lie outside the workspace, absolute; `cd` earlier in the line moves `from`. */
function outsideReads(command: SimpleCommand, program: string, from: string | undefined, workspace: Workspace): readonly string[] {
  const inputs = command.redirects.filter((r) => r.op === '<').map((r) => r.target.text);
  const operands = FILE_PRINTERS.has(program) ? readOperands(program, command.words.slice(1).map((w) => w.text)) : [];
  const inline = INLINE_CODE.test(program) ? command.words.slice(1).flatMap((w) => quotedPaths(w.text)) : [];
  const here = { ...workspace, ...(from !== undefined ? { from } : {}) };
  return [...inputs, ...operands, ...inline]
    .filter((path) => isOutsideWorkspace(path, here))
    .map((path) => absolutePath(path, here));
}

const COPIERS = set('cp mv rsync ln install');

/** The operands of a printing program that it reads: a copy's sources, not its target; nothing of an archive being created. */
function readOperands(program: string, words: readonly string[]): readonly string[] {
  const operands = words.filter((t) => !t.startsWith('-') && t !== '' && !/^[a-z]+=/.test(t));
  if (COPIERS.has(program)) return operands.slice(0, -1);
  if ((program === 'tar' || program === 'bsdtar') && /^-?[a-zA-Z]*c/.test(words[0] ?? '')) return [];
  if (program === 'dd') return words.filter((t) => t.startsWith('if=')).map((t) => t.slice(3));
  return operands;
}

/** Absolute or home-relative paths quoted inside a piece of inline code: `open('/tmp/x.md')`. */
function quotedPaths(code: string): readonly string[] {
  return [...code.slice(0, 65_536).matchAll(/['"]((?:~|\/)[^'"\s]{1,4096})['"]/g)].map((m) => m[1] as string);
}

/** Where a command line has moved to with `cd` or `pushd`, from the directory it started in. */
function nextDirectory(command: SimpleCommand, current: string | undefined, workspace: Workspace): string | undefined {
  const invocation = invocationOf(command);
  if (invocation === null || (invocation.program !== 'cd' && invocation.program !== 'pushd')) return current;
  const target = invocation.args.find((w) => !w.text.startsWith('-'));
  if (target === undefined || target.dynamic) return undefined;
  return absolutePath(target.text, { ...workspace, ...(current !== undefined ? { from: current } : {}) });
}

/** Untrusted content a shell command brings in: its provenance, and for files the absolute paths read. */
export interface ShellTaint {
  readonly provenance: 'web' | 'file';
  /** For `file`: the outside paths the command read. */
  readonly paths: readonly string[];
}

/** The untrusted content a shell command's output carries, or null when it carries none. */
export function shellOutputTaint(command: string, workspace: Workspace): ShellTaint | null {
  const parsed = parseShell(command);
  if (parsed.truncated) return { provenance: 'web', paths: [] };
  const paths: string[] = [];
  let at: string | undefined = workspace.cwd;
  for (const simple of parsed.commands) {
    const program = invocationOf(simple)?.program ?? '';
    if (fetchesRemote(simple, program) || readsForge(simple) || gitBringsRemote(simple, workspace, parsed.commands) || looksUpText(simple, program)) {
      return { provenance: 'web', paths: [] };
    }
    paths.push(...outsideReads(simple, program, at, workspace));
    at = nextDirectory(simple, at, workspace);
  }
  return paths.length > 0 ? { provenance: 'file', paths } : null;
}

/** The provenance a shell command's output is untrusted under, or null when it is not. */
export function shellOutputProvenance(command: string, workspace: Workspace): 'web' | 'file' | null {
  return shellOutputTaint(command, workspace)?.provenance ?? null;
}
