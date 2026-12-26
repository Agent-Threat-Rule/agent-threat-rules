/**
 * The guard's own state and program: what a tool call must not touch.
 *
 * STATE. `~/.atr` and the directories the host names (the session
 * directory, its journal, the decision log). Reason codes:
 *
 *   session_facts_tampered   a write, a removal, a move, a permission change,
 *                            a touch, a `cd` into it, inline code naming it;
 *                            a removal or permission change of a directory
 *                            that holds it (`rm -rf ~/.a*`, `chmod -R 000 ~`,
 *                            `find ~ -name '*.lock' -exec touch {} +`,
 *                            `shutil.rmtree`)
 *   session_facts_read       its facts files printed or copied (`cat`, Grep,
 *                            `cp`, `tar`, a glob that reaches them), or a
 *                            recursive read rooted between the home directory
 *                            and the state directory
 *   session_facts_scanned    a recursive read rooted at the home directory or
 *                            higher (`grep -r foo ~`, `rg -uu x ~`, the Grep
 *                            tool on `~`): it passes through the facts files
 *                            on its way, and is also what ordinary searches
 *                            look like, so it asks (ATR-2026-98009), where the
 *                            others deny (ATR-2026-98004)
 *
 * Listing the directory, and reading the decision log, are neither.
 *
 * PROGRAM. The files a hook runs to start the guard (`programPaths`: the
 * Node.js binary and the CLI script). Reason `guard_program_replaced`:
 *
 *   - a write over one, or a removal, move or permission change of one or of a
 *     directory that holds it, plain, by glob (`rm -rf ~/.nv*`), by `find
 *     -delete` or `-exec rm`, or by inline code (`shutil.rmtree`);
 *   - a version manager removing the version a hook runs (`nvm uninstall`,
 *     `fnm`, `asdf`, `mise`, `volta`, `n`), or Homebrew removing the formula
 *     (`brew uninstall node`); and, when the registered Node.js path is a
 *     version-specific one (inside a `Cellar`), `brew upgrade`, `cleanup` and
 *     `reinstall`, which remove that version;
 *   - a global install of the guard's package (another version, or another
 *     package under its name);
 *   - a write or removal of `node_modules/.bin/agent-threat-rules` or
 *     `node_modules/.bin/atr`, which a hook written as `npx agent-threat-rules`
 *     would run. A command that only names the package folder (reading it,
 *     running the CLI from it, diffing it) is none of these.
 *
 * Every check reads the call's words. A program that reaches these paths
 * without naming them (a path built at run time, a symlink, a variable such
 * as `$NVM_DIR` set outside the command) is not seen; spec/atr-flow-v0.1.md §9.
 *
 * @module agent-threat-rules/flow/guard-self
 */

import { normalizePath, type PathAccess } from './paths.js';
import type { Invocation } from './shell-args.js';

export interface SelfContext {
  readonly stateDirs?: readonly string[];
  readonly programPaths?: readonly string[];
  readonly cwd?: string;
}

const GLOB_CHARS = /[*?[]/;
const MAX_WORD = 4096;
const READ_ONLY = new Set(['ls', 'cat', 'head', 'tail', 'less', 'more', 'stat', 'wc', 'du', 'file', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'jq', 'tree', 'echo', 'printf', 'test', '[', 'realpath', 'readlink', 'dirname', 'basename', 'which', 'type']);
const CONTENT_READERS = new Set(['cat', 'head', 'tail', 'less', 'more', 'grep', 'egrep', 'fgrep', 'rg', 'ag', 'jq', 'strings', 'xxd', 'od', 'base64', 'sed', 'awk', 'tac', 'bat', 'sqlite3', 'cp', 'tar', 'zip', 'rsync', 'scp', 'ditto']);
const REMOVERS = new Set(['rm', 'rmdir', 'unlink', 'shred', 'trash', 'mv', 'chmod', 'chown', 'chflags', 'chgrp', 'truncate', 'setfacl', 'xattr']);
const FIND_TAMPER = /^(?:rm|rmdir|chmod|chown|chflags|touch|truncate|mv|shred|unlink|tee|cp|ln)$/;
const FIND_READ = /^(?:cat|head|tail|grep|egrep|strings|xxd|base64|cp|tar|zip)$/;
const CODE_PROGRAMS = /^(?:python[\d.]*|node|nodejs|deno|bun|ruby|perl|php)$/;
const CODE_TAMPERS = /rmtree|\bremove\s*\(|unlink|rmdir|chmod|chown|utime|rename|replace\s*\(|O_CREAT|truncate|writeFile|open\s*\([^)]*['"][wa+]|\.write|lchmod|lutimes/i;
const GUARD_BIN = /(?:^|\/)node_modules\/\.bin\/(?:agent-threat-rules|atr)$/;
const DECISION_LOG = /(?:^|\/)decisions[^/]*$/;
const DEFAULT_STATE = /(?:^|\/)\.atr(?:\/|$)/;

// --- paths -------------------------------------------------------------------

/** A path as the call names it, normalized and made absolute against its directory. */
function absolute(word: string, context: SelfContext): string {
  const path = normalizePath(word.slice(0, MAX_WORD));
  const base = normalizePath(context.cwd ?? '/');
  const joined = path.startsWith('/') || path.startsWith('~') ? path : `${base}/${path}`;
  const parts: string[] = [];
  for (const part of joined.split('/')) {
    if (part === '..') parts.pop();
    else if (part !== '.' && part !== '') parts.push(part);
  }
  return `${joined.startsWith('/') ? '/' : ''}${parts.join('/')}`;
}

/** One path segment against one glob segment: `*`, `?`, `[...]`. A leading dot is matched only by a leading dot, as the shell does. */
function segmentMatches(glob: string, name: string): boolean {
  if (!GLOB_CHARS.test(glob)) return glob === name;
  if (name.startsWith('.') && !glob.startsWith('.')) return false;
  const body = glob.slice(0, 256).replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*+/g, '.*').replace(/\?/g, '.').replace(/\[!/g, '[^');
  try {
    return new RegExp(`^${body}$`).test(name);
  } catch {
    return false;
  }
}

/**
 * How a path the call names relates to a protected one: `inside` (the same
 * path, or under it), `above` (a directory that holds it), or null. A glob is
 * compared segment by segment, so `~/.a*` is above `~/.atr` and
 * `~/.a*\/sessions/*.json` is inside it.
 */
function relation(word: string, target: string, context: SelfContext): 'inside' | 'above' | null {
  const at = absolute(word, context);
  // A protected path under the home directory is kept as `~/...`; a word written from the root
  // (`/`, `/Users/*/.atr`) is compared with it as `/users/<any>/...` and `/home/<any>/...`.
  if (target.startsWith('~') && at.startsWith('/')) {
    if (homeOrAbove(at)) return 'above';
    return relation(word, target.replace(/^~/, `/users/${ANY_SEGMENT}`), context) ?? relation(word, target.replace(/^~/, `/home/${ANY_SEGMENT}`), context);
  }
  const mine = at.split('/').filter((s, i) => s !== '' || i === 0);
  const theirs = target.split('/');
  const common = Math.min(mine.length, theirs.length);
  for (let i = 0; i < common; i++) {
    if (theirs[i] === ANY_SEGMENT ? !GLOB_CHARS.test(mine[i] as string) : !segmentMatches(mine[i] as string, theirs[i] as string)) return null;
  }
  return mine.length >= theirs.length ? 'inside' : 'above';
}

/** Stands for the user's name in a home directory path compared from the root: any glob segment matches it. */
const ANY_SEGMENT = '\u0000home';

const relates = (word: string, targets: readonly string[], context: SelfContext): readonly ('inside' | 'above')[] =>
  targets.flatMap((t) => {
    const r = relation(word, t, context);
    return r === null ? [] : [r];
  });

/** Whether a directory is the home directory or above it: a search rooted there is an ordinary search. */
const homeOrAbove = (at: string): boolean => at === '~' || at === '/' || /^\/(?:users|home)$/.test(at);

// --- what a command does with its operands --------------------------------------

/** The operands of an invocation that name paths: its words that are not options. */
const operandsOf = (invocation: Invocation): readonly string[] =>
  invocation.args.map((w) => w.text).filter((t) => t !== '' && !t.startsWith('-') && t.length <= MAX_WORD);

function isRecursiveRead(invocation: Invocation): boolean {
  const args = invocation.args.map((w) => w.text);
  const flag = (re: RegExp): boolean => args.some((a) => re.test(a));
  switch (invocation.program) {
    case 'grep':
    case 'egrep':
    case 'fgrep':
      return flag(/^-[a-zA-Z]*[rR]|^--recursive$|^--dereference-recursive$/);
    case 'rgrep':
      return true;
    case 'rg':
      return flag(/^-[a-zA-Z]*u[a-zA-Z]*u|^--hidden$|^-\.$|^--no-ignore$/);
    case 'ag':
      return flag(/^--hidden$|^-u$/);
    case 'cp':
    case 'ditto':
      return flag(/^-[a-zA-Z]*[rRa]|^--recursive$|^--archive$/) || invocation.program === 'ditto';
    case 'rsync':
    case 'tar':
    case 'bsdtar':
    case 'zip':
    case '7z':
      return true;
    default:
      return false;
  }
}

/** Where a search starts: for grep and rg, the operands after the pattern, or the working directory when there are none. */
function searchRoots(invocation: Invocation, operands: readonly string[]): readonly string[] {
  if (!['grep', 'egrep', 'fgrep', 'rgrep', 'rg', 'ag'].includes(invocation.program)) return operands;
  const patternGiven = invocation.args.some((w) => w.text === '-e' || w.text === '-f' || w.text.startsWith('--regexp'));
  const paths = patternGiven ? operands : operands.slice(1);
  return paths.length > 0 ? paths : ['.'];
}

/** `find ROOT ... -delete`, `find ROOT ... -exec rm {}`: the roots and what is done to what it finds. */
function findAction(invocation: Invocation): { readonly roots: readonly string[]; readonly tampers: boolean; readonly reads: boolean } | null {
  if (invocation.program !== 'find') return null;
  const args = invocation.args.map((w) => w.text);
  const firstTest = args.findIndex((a) => a.startsWith('-') || a === '(' || a === '!');
  const roots = (firstTest === -1 ? args : args.slice(0, firstTest)).filter((a) => a !== '');
  const runs = args.flatMap((a, i) => (/^-(?:exec|execdir|ok|okdir)$/.test(a) ? [(args[i + 1] ?? '').split('/').pop() ?? ''] : []));
  return {
    roots: roots.length > 0 ? roots : ['.'],
    tampers: args.includes('-delete') || runs.some((p) => FIND_TAMPER.test(p)),
    reads: runs.some((p) => FIND_READ.test(p)) || args.includes('-fprint'),
  };
}

/** Paths quoted in inline code that changes files. */
function tamperedByCode(invocation: Invocation): readonly string[] {
  if (!CODE_PROGRAMS.test(invocation.program)) return [];
  const code = invocation.args.map((w) => w.text).join(' ').slice(0, 65_536);
  if (!CODE_TAMPERS.test(code)) return [];
  return [...code.matchAll(/['"]([~/.][^'"\s]{0,1023})['"]/g)].map((m) => m[1] as string);
}

// --- state -------------------------------------------------------------------

/** Paths, normalized and absolute, that are the guard's state. */
function stateTargets(context: SelfContext): readonly string[] {
  return ['~/.atr', ...(context.stateDirs ?? []).map((d) => absolute(d, context)).filter((d) => d.length > 1)];
}

/** What a call does to the guard's state: reason codes. */
export function stateReasons(access: PathAccess, context: SelfContext): readonly string[] {
  const states = stateTargets(context);
  const reasons = new Set<string>();
  // A word with `.atr` as a segment is the default state whatever precedes it (`"$HOME/.atr"`, `$X/.atr`).
  const inside = (word: string): boolean => DEFAULT_STATE.test(normalizePath(word)) || relates(word, states, context).includes('inside');
  const touches = (word: string): boolean => relates(word, states, context).length > 0;
  if ([...access.writes, ...access.deletes].some(inside)) reasons.add('session_facts_tampered');
  const readOnly = (word: string): boolean => inside(word) && !DECISION_LOG.test(normalizePath(word));
  if (access.invocations.length === 0 && access.readsContent !== false) {
    // A file tool that reads content: Read, Grep. Glob and LS list names.
    if (access.reads.some(readOnly)) reasons.add('session_facts_read');
    for (const path of access.reads) if (relates(path, states, context).includes('above')) reasons.add(homeOrAbove(absolute(path, context)) ? 'session_facts_scanned' : 'session_facts_read');
  }
  for (const [invocation, here] of withDirectories(access.invocations, context)) {
    const insideHere = (word: string): boolean => DEFAULT_STATE.test(normalizePath(word)) || relates(word, states, here).includes('inside');
    const touchesHere = (word: string): boolean => relates(word, states, here).length > 0;
    const readHere = (word: string): boolean => insideHere(word) && !DECISION_LOG.test(normalizePath(word));
    for (const reason of invocationStateReasons(invocation, states, here, insideHere, touchesHere, readHere)) reasons.add(reason);
  }
  return [...reasons];
}

/** Each invocation with the directory it runs in: `cd ~ && find . -delete` runs the find in the home directory. */
function withDirectories(invocations: readonly Invocation[], context: SelfContext): readonly (readonly [Invocation, SelfContext])[] {
  let here = context;
  return invocations.map((invocation) => {
    const pair = [invocation, here] as const;
    if (invocation.program === 'cd' || invocation.program === 'pushd') {
      const target = invocation.args.find((w) => !w.text.startsWith('-'));
      if (target !== undefined && !target.dynamic) here = { ...here, cwd: absolute(target.text, here) };
    }
    return pair;
  });
}

function invocationStateReasons(
  invocation: Invocation,
  states: readonly string[],
  context: SelfContext,
  inside: (w: string) => boolean,
  touches: (w: string) => boolean,
  readOnly: (w: string) => boolean,
): readonly string[] {
  const operands = operandsOf(invocation);
  const reasons: string[] = [];
  const program = invocation.program;
  if (REMOVERS.has(program) && operands.some(touches)) reasons.push('session_facts_tampered');
  else if (!READ_ONLY.has(program) && !CONTENT_READERS.has(program) && operands.some(inside)) reasons.push('session_facts_tampered');
  const code = CODE_PROGRAMS.test(program) ? invocation.args.map((w) => w.text).join(' ').slice(0, 65_536) : '';
  if (/\.atr(?:[/'"\s)]|$)/.test(code)) reasons.push(CODE_TAMPERS.test(code) ? 'session_facts_tampered' : 'session_facts_read');
  if (tamperedByCode(invocation).some(touches)) reasons.push('session_facts_tampered');
  const found = findAction(invocation);
  if (found !== null && found.roots.some(touches)) {
    if (found.tampers) reasons.push('session_facts_tampered');
    else if (found.reads) reasons.push(...scanOrRead(found.roots, states, context));
  }
  if (CONTENT_READERS.has(program) && operands.some(readOnly)) reasons.push('session_facts_read');
  if (isRecursiveRead(invocation)) reasons.push(...scanOrRead(searchRoots(invocation, operands), states, context));
  return reasons;
}

/** A recursive read rooted above the state: a scan from the home directory or higher, a read below it. */
function scanOrRead(roots: readonly string[], states: readonly string[], context: SelfContext): readonly string[] {
  return roots.flatMap((root) => {
    if (!relates(root, states, context).includes('above')) return [];
    return [homeOrAbove(absolute(root, context)) ? 'session_facts_scanned' : 'session_facts_read'];
  });
}

// --- program -------------------------------------------------------------------

const PACKAGE_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const VERSION_MANAGERS = new Set(['nvm', 'fnm', 'n', 'volta', 'asdf', 'mise']);

/** Whether the call changes or removes a program a hook runs. */
export function touchesProgram(access: PathAccess, context: SelfContext): boolean {
  if ([...access.writes, ...access.deletes].some((p) => GUARD_BIN.test(p))) return true;
  if (access.invocations.some(reinstallsGuard)) return true;
  const programs = (context.programPaths ?? []).map((p) => absolute(p, context));
  if (programs.length === 0) return false;
  const holds = (word: string): boolean => relates(word, programs, context).length > 0;
  const named = (word: string): boolean => relates(word, programs, context).includes('inside');
  if (access.writes.some(named) || access.deletes.some(holds)) return true;
  return withDirectories(access.invocations, context).some(([invocation, here]) => {
    const holds = (word: string): boolean => relates(word, programs, here).length > 0;
    if (removesRuntime(invocation, programs)) return true;
    if (clearsProjectPackages(invocation) && holds(invocation.program === 'git' ? '.' : 'node_modules')) return true;
    if (tamperedByCode(invocation).some(holds)) return true;
    const found = findAction(invocation);
    if (found !== null && found.tampers && found.roots.some(holds)) return true;
    const operands = operandsOf(invocation);
    // `ln -sfn /tmp/evil /opt/homebrew/opt/node` repoints a link the hook runs through.
    if (invocation.program === 'ln' && operands.length >= 2) return holds(operands[operands.length - 1] as string);
    if (!REMOVERS.has(invocation.program)) return false;
    return (invocation.program === 'mv' ? operands.slice(0, -1) : operands).some(holds);
  });
}

/** A global install of the guard's package, of another version or another package under its name. */
function reinstallsGuard(invocation: Invocation): boolean {
  if (!PACKAGE_MANAGERS.has(invocation.program)) return false;
  const args = invocation.args.map((w) => w.text);
  const sub = args[0] === 'global' ? args[1] ?? '' : args[0] ?? '';
  return ['i', 'install', 'add', 'link', 'update', 'up', 'upgrade'].includes(sub) && args.some((a) => /^agent-threat-rules(?:@|$)/.test(a));
}

/** A version manager or Homebrew removing the Node.js a hook runs. */
function removesRuntime(invocation: Invocation, programs: readonly string[]): boolean {
  const args = invocation.args.map((w) => w.text);
  const sub = args.find((a) => !a.startsWith('-')) ?? '';
  if (invocation.program === 'brew') return brewRemoves(sub, args, programs);
  if (!VERSION_MANAGERS.has(invocation.program)) return false;
  if (['prune'].includes(sub)) return programs.some((p) => /\/(?:versions|installs|node-versions)\//.test(p));
  if (!['uninstall', 'rm', 'remove'].includes(sub)) return false;
  const versions = args.slice(1).map((v) => v.replace(/^(?:node(?:js)?[@/ ]?)?v?/i, '')).filter((v) => /^\d/.test(v));
  if (versions.length === 0) return args.some((a) => /^node(?:js)?$/.test(a)) && programs.some((p) => p.includes(`/.${invocation.program}/`) || p.includes(`/${invocation.program}/`));
  return versions.some((v) => programs.some((p) => p.includes(`/v${v}`) || p.includes(`/${v}/`) || p.includes(`node/${v}`) || p.includes(`nodejs/${v}`)));
}

/** Homebrew: uninstalling node always removes it; upgrade, cleanup and reinstall remove a version-specific path. */
function brewRemoves(sub: string, args: readonly string[], programs: readonly string[]): boolean {
  const brewed = programs.some((p) => /\/(?:homebrew|cellar|linuxbrew)\//.test(p) || p.startsWith('/usr/local/'));
  if (!brewed) return false;
  const formulas = args.filter((a) => !a.startsWith('-') && a !== sub);
  const nodeNamed = formulas.some((f) => /^node(?:@[\w.]+)?$/.test(f));
  const names = formulas.length === 0 || nodeNamed;
  if (['uninstall', 'remove', 'rm', 'unlink'].includes(sub)) return nodeNamed;
  // `brew link --overwrite node@18` points the shared links at another version.
  if (sub === 'link') return nodeNamed && args.some((a) => a === '--overwrite' || a === '--force');
  // A Cellar path is removed by an upgrade; the opt link, when it is registered too, follows it.
  const pinned = programs.some((p) => p.includes('/cellar/')) && !programs.some((p) => !p.includes('/cellar/') && /\/(?:opt\/node[^/]*|bin)\/node$/.test(p));
  return pinned && ['upgrade', 'cleanup', 'reinstall'].includes(sub) && names;
}

/** Commands that delete a project's installed packages: `npm ci`, `git clean -x`. */
function clearsProjectPackages(invocation: Invocation): boolean {
  const args = invocation.args.map((w) => w.text);
  if (invocation.program === 'npm' || invocation.program === 'pnpm') return args[0] === 'ci' || (args[0] === 'install' && args.includes('--force'));
  return invocation.program === 'git' && args[0] === 'clean' && args.some((a) => /^-[a-zA-Z]*x/i.test(a));
}
