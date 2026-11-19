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
 *         a `gh` or `glab` command that reads what people wrote (an issue, a
 *         pull request, comments, a release, a repository page, raw API reads);
 *         `git clone`, and `git fetch`, `pull` or `ls-remote` given a URL
 *   file  a command that prints a file from outside the workspace (cat, head,
 *         tail, less, grep, sed, awk, jq, ...)
 *
 * What does not: package installs (`npm install`, `pip install`, `npx <tool>`),
 * local tools, `git fetch` or `pull` from a remote the workspace already has,
 * DNS lookups, and a write to GitHub (`gh pr create`), whose output is a URL.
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
import { isOutsideWorkspace, type Workspace } from './workspace.js';

const set = (list: string): ReadonlySet<string> => new Set(list.split(' '));

const REMOTE_CLIENTS = set('curl wget http https xh lynx w3m links ssh sftp ftp lftp tftp telnet nc ncat netcat scp rsync');
const FILE_PRINTERS = set('cat head tail less more bat tac nl strings xxd od grep egrep fgrep rg ag sed awk jq yq cut sort uniq wc diff');
const FORGE_CLIS = set('gh glab');
/** Subcommand groups of gh and glab whose reads return text people wrote. */
const AUTHORED_GROUPS = set('issue pr mr api search release gist repo run discussion snippet');
const AUTHORED_READS = set('view list diff checks status comments log logs search');

function fetchesRemote(command: SimpleCommand, program: string): boolean {
  if (!REMOTE_CLIENTS.has(program)) return false;
  return commandDestinations(command).some((d) => (d.kind === 'host' && !isLoopback(d.value)) || d.kind === 'opaque' || d.kind === 'unparsed');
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

function gitBringsRemote(command: SimpleCommand): boolean {
  const invocation = invocationOf(command);
  if (invocation === null || invocation.program !== 'git') return false;
  const { positionals } = parseArgs(invocation.args, { short: 'Cc', long: ['git-dir', 'work-tree'] });
  const sub = positionals[0]?.text ?? '';
  if (sub === 'clone') return true;
  if (sub !== 'fetch' && sub !== 'pull' && sub !== 'ls-remote') return false;
  return positionals.slice(1).some((w) => /^[a-z][a-z0-9+.-]*:\/\/|^[\w.-]+@[\w.-]+:/i.test(w.text));
}

function printsOutsideFile(command: SimpleCommand, program: string, workspace: Workspace): boolean {
  if (!FILE_PRINTERS.has(program)) return false;
  const inputs = command.redirects.filter((r) => r.op === '<').map((r) => r.target.text);
  const operands = command.words.slice(1).map((w) => w.text).filter((t) => !t.startsWith('-') && /[/~]/.test(t));
  return [...inputs, ...operands].some((path) => isOutsideWorkspace(path, workspace));
}

/** The provenance a shell command's output is untrusted under, or null when it is not. */
export function shellOutputProvenance(command: string, workspace: Workspace): 'web' | 'file' | null {
  const parsed = parseShell(command);
  if (parsed.truncated) return 'web';
  let file = false;
  for (const simple of parsed.commands) {
    const program = invocationOf(simple)?.program ?? '';
    if (fetchesRemote(simple, program) || readsForge(simple) || gitBringsRemote(simple)) return 'web';
    file = file || printsOutsideFile(simple, program, workspace);
  }
  return file ? 'file' : null;
}
