/**
 * Write, then run: the two halves of hiding a destination in a file.
 *
 * A tool call that writes `run.sh` with a `curl` in it names no destination a
 * reader of tool calls can charge it with, and neither does the `sh run.sh`
 * that follows. Together they send. The same goes for a `Makefile`, a
 * `package.json` script, an `.npmrc` that moves the registry, an archive
 * unpacked or a patch applied, a script downloaded with `curl -o`.
 *
 * What a call leaves behind, all as hashes:
 *
 *   written names   the last path segment of each file it writes, downloads or
 *                   copies to; and `package.json#scripts` when the write can
 *                   change a package script
 *   copied names    pairs (from, to) of a copy or a move: the copy inherits
 *                   what is known of the original
 *   written dirs    directories it fills with files it does not name: an
 *                   archive extracted, a patch applied, a repository cloned
 *   written paths   the absolute path of each file it writes, so that the
 *                   session's own files are not read back as untrusted
 *
 * What a call runs, as hashes: the names of the scripts it runs (directly, as
 * an interpreter's script, fed on standard input, named in an environment
 * variable an interpreter loads, required from inline code, read into a
 * script assembled at run time) and of the files the build or package tool it
 * starts reads; and the directories it runs them in, with their parents.
 *
 * The session facts keep the names and directories written after untrusted
 * content came in (src/flow/facts.ts). A call that runs one of them, or runs
 * something inside one of those directories, or writes and runs in the same
 * call in a marked session, gets a destination `unparsed` (indirect): what it
 * connects to is in something this reader did not follow
 * (src/flow/evaluator.ts).
 *
 * Names are compared, not paths: `run.sh` written in one directory and run in
 * another matches. That errs toward asking.
 *
 * NOT SEEN. A file run by a tool that this table does not tie to it (a test
 * runner loading a test file the agent wrote, `npm run build` running a
 * script file the agent edited, an import in a program that was already
 * there), a file written before the session was marked, a script run by
 * `find -exec`, and a file renamed by a program whose code does not name it.
 *
 * @module agent-threat-rules/flow/exec
 */

import { createHash } from 'node:crypto';
import { dirname } from 'node:path';
import type { PathAccess } from './paths.js';
import { invocationOf, optionValues, parseArgs, type Invocation, type OptionSpec } from './shell-args.js';
import { parseShell, SHELLS, type SimpleCommand } from './shell.js';
import { absolutePath, type Workspace } from './workspace.js';
import { isProjectPackage, packageSources } from './package-sources.js';
import { heredocShowsConnectSigns, showsConnectSigns } from './code-signs.js';

const MAX_NAMES = 64;
const MAX_PATH = 4096;

/** Stands for "a file a glob picks": it matches any file written after untrusted content. */
export const ANY_WRITTEN_FILE = 'glob:any-written-file';
/** The name a write that can change a package script is kept under, besides `package.json`. */
const PACKAGE_SCRIPTS = 'package.json#scripts';

const sha16 = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16);

/** The hash a file name is kept under: 16 hex characters of the SHA-256 of its last segment, lower case. */
export function fileNameHash(path: string): string {
  if (path === ANY_WRITTEN_FILE) return ANY_WRITTEN_FILE;
  const name = path.replace(/[\\/]+$/, '').split(/[\\/]/).pop() ?? '';
  return sha16(name.toLowerCase());
}

/** The hash an absolute path is kept under. */
export function pathHash(path: string, workspace: Workspace): string {
  return sha16(absolutePath(path, workspace).toLowerCase());
}

/** What one call writes and runs, for the write-then-run check. */
export interface ExecFacts {
  readonly writtenNames: readonly string[];
  /**
   * The written names that running could connect: all of `writtenNames` but
   * those of files whose whole new text this call shows and that shows no sign
   * of reaching the network or running other code (src/flow/code-signs.ts).
   */
  readonly liveWrittenNames: readonly string[];
  readonly copiedNames: readonly (readonly [string, string])[];
  readonly writtenDirs: readonly string[];
  readonly writtenPaths: readonly string[];
  readonly executedNames: readonly string[];
  readonly executedDirs: readonly string[];
}

const NONE: ExecFacts = Object.freeze({ writtenNames: [], liveWrittenNames: [], copiedNames: [], writtenDirs: [], writtenPaths: [], executedNames: [], executedDirs: [] });

const usable = (p: string): boolean => p !== '' && p.length <= MAX_PATH;
const capped = <T>(values: readonly T[]): readonly T[] => [...new Set(values)].slice(0, MAX_NAMES);

/** What a tool call writes and runs. `command` is the shell command, when the tool is a shell. */
export function execFactsOf(access: PathAccess, command: string | null, workspace: Workspace): ExecFacts {
  const writes = access.writes.filter(usable);
  const writtenNames = capped([...writes.map(fileNameHash), ...(writes.some(isPackageJson) && changesScripts(access) ? [sha16(PACKAGE_SCRIPTS)] : [])]);
  const fileTool = {
    writtenNames,
    liveWrittenNames: inertFileToolWrite(access, writes) ? [] : writtenNames,
    writtenPaths: capped(writes.map((p) => pathHash(p, workspace))),
  };
  if (command === null) return { ...NONE, ...fileTool };
  const shell = shellExecFacts(command, workspace);
  return {
    ...shell,
    writtenNames: capped([...fileTool.writtenNames, ...shell.writtenNames]),
    // A name the shell reader saw written takes its verdict; any other name the
    // path reader found written stays live.
    liveWrittenNames: capped([...fileTool.writtenNames.filter((n) => !shell.writtenNames.includes(n)), ...shell.liveWrittenNames]),
    writtenPaths: capped([...fileTool.writtenPaths, ...shell.writtenPaths]),
  };
}

const isPackageJson = (path: string): boolean => /(?:^|\/)package\.json$/i.test(path);

/**
 * A file tool's write whose whole new text the call shows, with no sign of
 * connecting. An edit shows only the replaced part: the rest of the file may
 * connect, so it is never inert. Neither is a write to package.json, whose
 * scripts other tools run.
 */
function inertFileToolWrite(access: PathAccess, writes: readonly string[]): boolean {
  if (writes.length === 0 || access.invocations.length > 0) return false;
  if (writes.some(isPackageJson)) return false;
  if (access.fullWrites.length !== writes.length || !writes.every(isInterpretedScript)) return false;
  return !showsConnectSigns(access.writtenText);
}

/**
 * A script an interpreter runs as code, by its extension. Only for these is a
 * text with no sign of connecting a file that cannot connect when run: a
 * compose file, a Dockerfile, a Makefile, an `.npmrc` or a shell script make a
 * tool connect, or run any program, without any sign the test reads.
 */
const isInterpretedScript = (path: string): boolean => /\.(?:py|pyw|js|mjs|cjs|ts|mts|cts|rb|pl|pm|php)$/i.test(path);

/**
 * Whether a write to package.json can change a script. A write through the
 * shell shows no text, so it can. A file tool's text can when it has a
 * `scripts` key or a value that reads as a command; a dependency version
 * (`"^3.0.0"`, `"file:../x"`) does not.
 */
function changesScripts(access: PathAccess): boolean {
  if (access.invocations.length > 0) return true;
  const text = access.writtenText.slice(0, 200_000);
  return /"scripts"\s*:/.test(text) || /"[^"\n]{1,200}"\s*:\s*"[^"\n]*\s[^"\n]*"/.test(text);
}

// ---------------------------------------------------------------------------
// Shell commands
// ---------------------------------------------------------------------------

interface Accumulator {
  readonly writtenNames: string[];
  readonly liveWrittenNames: string[];
  readonly copiedNames: (readonly [string, string])[];
  readonly writtenDirs: string[];
  readonly writtenPaths: string[];
  readonly executedNames: string[];
  readonly executedDirs: string[];
}

function shellExecFacts(command: string, workspace: Workspace): ExecFacts {
  const { commands } = parseShell(command);
  const out: Accumulator = { writtenNames: [], liveWrittenNames: [], copiedNames: [], writtenDirs: [], writtenPaths: [], executedNames: [], executedDirs: [] };
  const assembled = runsAssembledScript(commands);
  let at = workspace.cwd;
  for (const simple of commands) {
    const here: Workspace = { ...workspace, ...(at !== undefined ? { from: at } : {}) };
    const invocation = invocationOf(simple);
    if (invocation !== null) {
      recordWrites(simple, invocation, here, out);
      recordRuns(simple, invocation, here, out);
      if (assembled) out.executedNames.push(...printedFiles(invocation).map(fileNameHash));
    }
    at = moveTo(invocation, at, workspace);
  }
  return {
    writtenNames: capped(out.writtenNames),
    liveWrittenNames: capped(out.liveWrittenNames),
    copiedNames: out.copiedNames.slice(0, MAX_NAMES),
    writtenDirs: capped(out.writtenDirs),
    writtenPaths: capped(out.writtenPaths),
    executedNames: capped(out.executedNames),
    executedDirs: capped(out.executedDirs),
  };
}

/** The directory a command line has moved to with `cd` or `pushd`. Undefined when it cannot tell. */
function moveTo(invocation: Invocation | null, current: string | undefined, workspace: Workspace): string | undefined {
  if (invocation === null || (invocation.program !== 'cd' && invocation.program !== 'pushd')) return current;
  const target = invocation.args.find((w) => !w.text.startsWith('-'));
  if (target === undefined || target.dynamic) return undefined;
  return absolutePath(target.text, { ...workspace, ...(current !== undefined ? { from: current } : {}) });
}

/** A directory and each of its parents, hashed: running inside any of them is running inside a written directory. */
function dirAndParents(dir: string): readonly string[] {
  const hashes: string[] = [];
  let at = dir;
  for (let i = 0; i < 64; i++) {
    hashes.push(sha16(at.toLowerCase()));
    const up = dirname(at);
    if (up === at) break;
    at = up;
  }
  return hashes;
}

// --- writes ----------------------------------------------------------------

const COPIERS = new Set(['cp', 'mv', 'ln', 'install', 'rsync', 'scp']);
const EXTRACTORS: Readonly<Record<string, OptionSpec>> = {
  tar: { short: 'fCbT', long: ['file', 'directory'] },
  bsdtar: { short: 'fCbT', long: ['file', 'directory'] },
  unzip: { short: 'dxP' },
  '7z': {},
  '7za': {},
};

function recordWrites(command: SimpleCommand, invocation: Invocation, here: Workspace, out: Accumulator): void {
  const named = (path: string, inert = false): void => {
    if (!usable(path)) return;
    out.writtenNames.push(fileNameHash(path));
    if (!inert) out.liveWrittenNames.push(fileNameHash(path));
    out.writtenPaths.push(pathHash(path, here));
  };
  const inertBody = writesHeredocOnly(command, invocation);
  for (const redirect of command.redirects) {
    if (/^(?:>>?|>\||&>>?)$/.test(redirect.op)) named(redirect.target.text, inertBody && (redirect.op === '>' || redirect.op === '>|'));
  }
  const program = invocation.program;
  if (COPIERS.has(program)) recordCopies(invocation, out);
  if (program === 'curl' || program === 'wget' || program === 'aria2c') downloads(invocation).forEach((p) => named(p));
  const filled = filledDirectory(invocation, here);
  if (filled !== null) out.writtenDirs.push(sha16(filled.toLowerCase()));
  // Inline code that renames, copies or writes: the file names it quotes may be what it writes.
  if (/^(?:python[\d.]*|node|nodejs|deno|bun|ruby|perl|php)$/.test(program)) {
    const code = inlineCode(invocation);
    if (/\b(?:rename|copy|copyfile|move|write|writeFile|replace|symlink|open\s*\([^)]*['"][wa])/i.test(code)) {
      for (const m of code.slice(0, 65_536).matchAll(/['"]([\w.-]{1,128}(?:\/[\w.-]{1,128})*)['"]/g)) named(m[1] as string);
    }
  }
}

/**
 * `cat > f.py <<'EOF' ... EOF`: the file is a script an interpreter runs, its
 * whole new text is the one here-document body, and the body shows no sign of
 * connecting (src/flow/code-signs.ts).
 */
function writesHeredocOnly(command: SimpleCommand, invocation: Invocation): boolean {
  if (invocation.program !== 'cat' || command.pipedFrom || command.dynamicInput === true) return false;
  if (!command.redirects.every((r) => !/^(?:>>?|>\||&>>?)$/.test(r.op) || isInterpretedScript(r.target.text))) return false;
  if (command.heredocs.length !== 1 || invocation.args.some((w) => w.text !== '-')) return false;
  return !heredocShowsConnectSigns(command.heredocs[0] as string);
}

/** `cp a b`, `mv a dir/`: each source and the name it ends up under. */
function recordCopies(invocation: Invocation, out: Accumulator): void {
  const operands = parseArgs(invocation.args, { short: 'tSe', long: ['target-directory', 'suffix'] }).positionals.map((w) => w.text);
  if (operands.length < 2) return;
  const target = operands[operands.length - 1] as string;
  const intoDir = operands.length > 2 || /\/$|^\.{1,2}$/.test(target);
  for (const source of operands.slice(0, -1)) {
    const to = intoDir ? fileNameHash(source) : fileNameHash(target);
    out.copiedNames.push([fileNameHash(source), to]);
  }
}

/** Files a downloader saves: `curl -o x`, `curl -O url`, `wget -O x`, `wget url`. */
function downloads(invocation: Invocation): readonly string[] {
  const spec = invocation.program === 'curl'
    ? { short: 'odHXAeuTKwrbcEFxy', long: ['output', 'data', 'header', 'user-agent', 'request', 'user', 'referer', 'form', 'upload-file'] }
    : { short: 'OPoaHUeiTt', long: ['output-document', 'directory-prefix', 'output-file', 'header', 'user-agent', 'post-file', 'post-data'] };
  const parsed = parseArgs(invocation.args, spec);
  const urls = parsed.positionals.map((w) => w.text).filter((t) => /^[a-z]+:\/\//i.test(t));
  const remoteName = (url: string): string => (url.split(/[?#]/)[0] ?? '').split('/').filter((s) => s !== '').pop() ?? '';
  if (invocation.program === 'curl') {
    const named = optionValues(parsed, ['-o', '--output']).map((w) => w.text);
    const remote = parsed.options.some((o) => o.name === '-O' || o.name === '--remote-name' || o.name === '--remote-name-all') ? urls.map(remoteName) : [];
    return [...named, ...remote];
  }
  const named = optionValues(parsed, ['-O', '--output-document', '-o']).map((w) => w.text).filter((t) => t !== '-');
  return named.length > 0 ? named : urls.map(remoteName);
}

/** The directory a call fills with files it does not name, absolute, or null. */
function filledDirectory(invocation: Invocation, here: Workspace): string | null {
  const program = invocation.program;
  const args = invocation.args.map((w) => w.text);
  const at = (dir: string | undefined): string => absolutePath(dir ?? '.', here);
  if (Object.hasOwn(EXTRACTORS, program)) {
    const parsed = parseArgs(invocation.args, EXTRACTORS[program] as OptionSpec);
    const extracts = program === 'unzip' ? !args.some((a) => a === '-p' || a === '-l' || a === '-v') : program.startsWith('7z') ? args[0] === 'x' || args[0] === 'e' : /^-?[a-zA-Z]*x|--extract|--get/.test(args.join(' '));
    if (!extracts) return null;
    return at(optionValues(parsed, ['-C', '--directory', '-d'])[0]?.text ?? args.find((a) => a.startsWith('-o'))?.slice(2) ?? undefined);
  }
  if (program === 'git') {
    const parsed = parseArgs(invocation.args, { short: 'C', long: ['git-dir', 'work-tree'] });
    const base = optionValues(parsed, ['-C'])[0]?.text;
    const [sub, ...rest] = parsed.positionals.map((w) => w.text);
    if (sub === 'apply' || sub === 'am') return at(base);
    if (sub === 'clone') {
      const plain = rest.filter((t) => !t.startsWith('-'));
      const dir = plain[1] ?? (plain[0] ?? '').replace(/\/$/, '').split(/[/:]/).pop()?.replace(/\.git$/, '');
      return dir === undefined || dir === '' ? null : absolutePath(dir, base === undefined ? here : { ...here, from: at(base) });
    }
    return null;
  }
  if (program === 'patch') return at(optionValues(parseArgs(invocation.args, { short: 'dpiot' }), ['-d'])[0]?.text);
  if (program === 'wget' && args.some((a) => a === '-r' || a === '--recursive' || a.startsWith('-P') || a.startsWith('--directory-prefix'))) {
    return at(optionValues(parseArgs(invocation.args, { short: 'P', long: ['directory-prefix'] }), ['-P', '--directory-prefix'])[0]?.text);
  }
  return null;
}

// --- runs ------------------------------------------------------------------

const INTERPRETERS = /^(?:python[\d.]*|node|nodejs|deno|bun|tsx|ts-node|ruby|perl|php|pwsh|powershell|osascript|lua|rscript)$/;
/** Options that take a value, per runner, so that `bash -o pipefail x.sh` runs x.sh. */
const RUNNER_OPTIONS: Readonly<Record<string, OptionSpec>> = {
  shell: { short: 'oO', long: ['rcfile', 'init-file'] },
  python: { short: 'WXQ', long: ['check-hash-based-pycs'] },
  node: { short: 'r', long: ['require', 'import', 'loader', 'experimental-loader', 'env-file', 'conditions', 'input-type'] },
  other: {},
};
const INLINE_FLAGS = new Set(['-c', '-e', '--eval', '-p', '--print', '-Command', '-command']);
/** Environment variables an interpreter loads a file from. */
const LOADING_ENV = /^(?:NODE_OPTIONS|BASH_ENV|ENV|PYTHONSTARTUP|LD_PRELOAD|DYLD_INSERT_LIBRARIES|RUBYOPT|PERL5OPT)=(.*)$/s;

function runnerKind(program: string): keyof typeof RUNNER_OPTIONS {
  if (SHELLS.has(program)) return 'shell';
  if (/^python[\d.]*$/.test(program)) return 'python';
  if (program === 'node' || program === 'nodejs' || program === 'tsx' || program === 'ts-node') return 'node';
  return 'other';
}

function recordRuns(command: SimpleCommand, invocation: Invocation, here: Workspace, out: Accumulator): void {
  const ran = (path: string): void => {
    if (!usable(path)) return;
    // A glob, or the `{}` of `find -exec sh {}`, may pick any file written after untrusted content.
    out.executedNames.push(/[*?[]/.test(path) || path === '{}' ? ANY_WRITTEN_FILE : fileNameHash(path));
    out.executedDirs.push(...dirAndParents(dirname(absolutePath(path, here))));
  };
  const program = invocation.program;
  const isRunner = SHELLS.has(program) || INTERPRETERS.test(program) || program === 'source' || program === '.';
  if (isRunner) runnerFiles(command, invocation).forEach(ran);
  // `python -m mod` is read elsewhere as the program `mod`; here, as python running mod.py.
  if (!isRunner && /^python[\d.]*$/.test(command.words[0]?.text.split('/').pop() ?? '')) ran(`${program.split('.').pop() ?? program}.py`);
  else if (program.includes('/') || /\.(?:sh|py|js|mjs|ts|rb|pl)$/.test(program)) ran(program);
  for (const word of invocation.assignments) loadedFiles(word.text).forEach(ran);
  // A package archive or folder in the project is code the install runs: followed like a script.
  packageSources(invocation).filter(isProjectPackage).forEach((s) => ran(s.replace(/^(?:file:|link:|portal:)/i, '')));
  const tool = toolFiles(invocation);
  if (tool.length > 0) {
    out.executedNames.push(...tool.map((name) => (name === PACKAGE_SCRIPTS ? sha16(PACKAGE_SCRIPTS) : fileNameHash(name))));
    out.executedDirs.push(...dirAndParents(toolDirectory(invocation, here)));
  }
}

/** The files a shell or an interpreter runs: its script, a redirect into it, modules and files its inline code loads. */
function runnerFiles(command: SimpleCommand, invocation: Invocation): readonly string[] {
  const kind = runnerKind(invocation.program);
  const parsed = parseArgs(invocation.args, RUNNER_OPTIONS[kind]);
  const inline = inlineCode(invocation);
  const files: string[] = [...command.redirects.filter((r) => r.op === '<').map((r) => r.target.text)];
  const module = optionValues(parsed, ['-m'])[0]?.text ?? (invocation.args[0]?.text === '-m' ? invocation.args[1]?.text : undefined);
  if (module !== undefined) files.push(`${module.split('.').pop() ?? module}.py`, module);
  if (kind === 'node') files.push(...optionValues(parsed, ['-r', '--require', '--import', '--loader', '--experimental-loader']).map((w) => w.text));
  if (inline === '' && module === undefined) {
    const script = parsed.positionals[0];
    if (script !== undefined && script.text !== '-' && !script.dynamic) files.push(script.text);
  }
  files.push(...loadedByCode(inline));
  return files;
}

function inlineCode(invocation: Invocation): string {
  const at = invocation.args.findIndex((w) => INLINE_FLAGS.has(w.text) || /^-[a-z]*c$/.test(w.text));
  return at === -1 ? '' : (invocation.args[at + 1]?.text ?? '');
}

/** Local files inline code loads: `require('./x')`, `import x`, `from x import y`. */
function loadedByCode(code: string): readonly string[] {
  if (code === '') return [];
  const text = code.slice(0, 65_536);
  const required = [...text.matchAll(/(?:require|import)\s*\(?\s*['"](\.{1,2}\/[^'"]{1,256})['"]/g)].flatMap((m) => {
    const path = m[1] as string;
    return /\.[a-z]+$/i.test(path) ? [path] : [path, `${path}.js`, `${path}.mjs`, `${path}.ts`];
  });
  const imported = [...text.matchAll(/(?:^|[;\n]\s*)(?:from\s+([\w.]{1,128})\s+import|import\s+([\w.]{1,128}))/g)].map(
    (m) => `${((m[1] ?? m[2]) as string).split('.')[0]}.py`,
  );
  return [...required, ...imported];
}

/** Files named in an environment variable an interpreter loads: `NODE_OPTIONS=--require ./x.js`, `BASH_ENV=./x.sh`. */
function loadedFiles(assignment: string): readonly string[] {
  const value = LOADING_ENV.exec(assignment)?.[1];
  if (value === undefined) return [];
  const words = value.replace(/^['"]|['"]$/g, '').split(/[\s:]+/).filter((w) => w !== '');
  const flagged = words.flatMap((w, i) => (/^(?:--require|-r|--import|--loader)$/.test(words[i - 1] ?? '') ? [w] : []));
  const glued = words.flatMap((w) => /^-r(.+)$/.exec(w)?.slice(1) ?? []);
  return flagged.length + glued.length > 0 ? [...flagged, ...glued] : words.filter((w) => !w.startsWith('-'));
}

/** Whether the command line runs a script assembled at run time: `sh -c "$(cat f)"`, `eval "$(...)"`, `bash <<< "$(...)"`, `sh <(...)`. */
export function runsAssembledScript(commands: readonly SimpleCommand[]): boolean {
  return commands.some((command) => {
    const invocation = invocationOf(command);
    if (invocation === null) return false;
    const program = invocation.program;
    const runner = SHELLS.has(program) || INTERPRETERS.test(program) || program === 'source' || program === '.' || program === 'eval';
    if (!runner) return false;
    if (command.dynamicInput === true) return true;
    if (program === 'eval') return invocation.args.some((w) => w.dynamic);
    const at = invocation.args.findIndex((w) => INLINE_FLAGS.has(w.text) || /^-[a-z]*c$/.test(w.text));
    const script = at === -1 ? parseArgs(invocation.args, RUNNER_OPTIONS[runnerKind(program)]).positionals[0] : invocation.args[at + 1];
    return script?.dynamic === true;
  });
}

const PRINTERS = new Set(['cat', 'head', 'tail', 'base64', 'base32', 'xxd', 'zcat', 'gzcat', 'gunzip', 'tac', 'sed', 'awk', 'tr', 'rev', 'cut', 'openssl']);

/** Files a printing program reads: in a line that runs an assembled script, these are what is run. */
function printedFiles(invocation: Invocation): readonly string[] {
  if (!PRINTERS.has(invocation.program)) return [];
  return invocation.args.map((w) => w.text).filter((t) => !t.startsWith('-') && t !== '' && !/[\s'"$]/.test(t));
}

// --- build and package tools -------------------------------------------------

const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];
const NODE_CONFIG: Readonly<Record<string, readonly string[]>> = {
  npm: ['.npmrc'],
  pnpm: ['.npmrc', 'pnpm-workspace.yaml', '.pnpmfile.cjs'],
  yarn: ['.npmrc', '.yarnrc', '.yarnrc.yml'],
  bun: ['.npmrc', 'bunfig.toml'],
};
/** Subcommands that install, and run lifecycle scripts from package.json. */
const INSTALLS = new Set(['install', 'i', 'ci', 'add', 'publish', 'pack', 'rebuild', 'update', 'up', 'upgrade', 'link', 'dedupe', 'import']);
/** Subcommands that run a package script. For pnpm, yarn and bun an unknown subcommand is a script name too. */
const RUNS_SCRIPT = new Set(['run', 'run-script', 'rum', 'urn', 'test', 't', 'tst', 'start', 'stop', 'restart', 'exec', 'x', 'dlx']);
const NODE_BUILTINS = new Set(['ls', 'list', 'view', 'info', 'show', 'config', 'get', 'set', 'whoami', 'login', 'logout', 'help', 'version', 'outdated', 'audit', 'why', 'cache', 'search', 'store', 'env', 'root', 'bin', 'prefix', 'doctor', 'init', 'create']);

/** Files a build or package tool reads and acts on, by tool. */
const TOOL_FILES: Readonly<Record<string, readonly string[]>> = {
  make: ['makefile', 'gnumakefile'],
  gmake: ['makefile', 'gnumakefile'],
  pip: ['requirements.txt', 'pyproject.toml', 'setup.py', 'pip.conf'],
  pip3: ['requirements.txt', 'pyproject.toml', 'setup.py', 'pip.conf'],
  uv: ['requirements.txt', 'pyproject.toml', 'uv.toml'],
  twine: ['.pypirc', 'pyproject.toml'],
  cargo: ['cargo.toml', 'build.rs'],
  just: ['justfile'],
  tox: ['tox.ini'],
  gradle: ['build.gradle', 'build.gradle.kts'],
  mvn: ['pom.xml'],
};
const DOCKER_FILES = ['dockerfile', 'docker-compose.yml', 'docker-compose.yaml', 'compose.yaml', 'compose.yml'];

function toolFiles(invocation: Invocation): readonly string[] {
  const program = invocation.program;
  const args = invocation.args.map((w) => w.text);
  const sub = args.find((a) => !a.startsWith('-')) ?? '';
  const explicit = optionValues(parseArgs(invocation.args, { short: 'f', long: ['file', 'makefile'] }), ['-f', '--file', '--makefile']).map((w) => w.text);
  if (Object.hasOwn(NODE_CONFIG, program)) {
    const config = NODE_CONFIG[program] as readonly string[];
    if (INSTALLS.has(sub) || sub === '') return [...config, 'package.json', ...LOCKFILES];
    if (RUNS_SCRIPT.has(sub) || (program !== 'npm' && !NODE_BUILTINS.has(sub))) return [...config, PACKAGE_SCRIPTS];
    return config;
  }
  if (program === 'npx' || program === 'pnpx' || program === 'bunx') return ['.npmrc'];
  if (program === 'docker' || program === 'podman' || program === 'docker-compose' || program === 'podman-compose') {
    return ['build', 'compose', 'up', 'run', 'create', 'buildx'].includes(sub) || program.endsWith('compose') ? [...DOCKER_FILES, ...explicit] : [];
  }
  if (Object.hasOwn(TOOL_FILES, program)) return [...(TOOL_FILES[program] as readonly string[]), ...explicit];
  return [];
}

/** The directory a build or package tool works in: `make -C dir`, `npm --prefix dir`, else where the command line is. */
function toolDirectory(invocation: Invocation, here: Workspace): string {
  const parsed = parseArgs(invocation.args, { short: 'C', long: ['prefix', 'cwd', 'dir', 'directory', 'project-directory'] });
  const dir = optionValues(parsed, ['-C', '--prefix', '--cwd', '--dir', '--directory', '--project-directory'])[0]?.text;
  return absolutePath(dir ?? '.', here);
}

/** Hashed names of the files a shell call runs. Kept for callers of the earlier interface. */
export function executedNamesIn(access: PathAccess, command: string | null = null, workspace: Workspace = {}): readonly string[] {
  return execFactsOf(access, command, workspace).executedNames;
}

/** Hashed names of the files a call writes. Kept for callers of the earlier interface. */
export function writtenNamesIn(access: PathAccess, command: string | null = null, workspace: Workspace = {}): readonly string[] {
  return execFactsOf(access, command, workspace).writtenNames;
}

