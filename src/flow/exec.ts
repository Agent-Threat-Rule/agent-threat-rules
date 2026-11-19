/**
 * Write, then run: the two halves of hiding a destination in a file.
 *
 * A tool call that writes `run.sh` with a `curl` in it names no destination a
 * reader of tool calls can charge it with, and neither does the `sh run.sh`
 * that follows. Together they send. The same goes for a `Makefile`, a
 * `package.json` script, an `.npmrc` that moves the registry.
 *
 * What is kept is small: the hashed names of the files a call wrote after
 * untrusted content had come into the session. When a later call runs a file of
 * one of those names, directly, through an interpreter, or through the build or
 * package tool that reads it, the call gets a destination of kind `unparsed`:
 * what it will connect to is in a file this reader did not follow.
 *
 * Names are compared, not paths: `run.sh` written in one directory and run in
 * another matches. That errs toward asking.
 *
 * NOT SEEN. A file run by a tool that this table does not tie to it (a test
 * runner loading a test file the agent wrote, an import in a program that was
 * already there), and a file written before the session was marked.
 *
 * @module agent-threat-rules/flow/exec
 */

import { createHash } from 'node:crypto';
import type { PathAccess } from './paths.js';
import { parseArgs, type Invocation } from './shell-args.js';

const MAX_NAMES = 64;

/** The hash a file name is kept under: 16 hex characters of the SHA-256 of its last segment, lower case. */
export function fileNameHash(path: string): string {
  const name = path.replace(/[\\/]+$/, '').split(/[\\/]/).pop() ?? '';
  return createHash('sha256').update(name.toLowerCase(), 'utf8').digest('hex').slice(0, 16);
}

/** Hashed names of the files a call writes. */
export function writtenNamesIn(access: PathAccess): readonly string[] {
  return [...new Set(access.writes.filter((p) => p !== '' && p.length <= 4096).map(fileNameHash))].slice(0, MAX_NAMES);
}

const RUNNERS = /^(?:sh|bash|zsh|dash|ksh|fish|source|\.|python[\d.]*|node|nodejs|deno|bun|tsx|ts-node|ruby|perl|php|pwsh|powershell|osascript|lua|rscript)$/;

/** Files a build or package tool reads and acts on, by tool. */
const TOOL_FILES: Readonly<Record<string, readonly string[]>> = {
  make: ['makefile', 'gnumakefile'],
  gmake: ['makefile', 'gnumakefile'],
  npm: ['package.json', '.npmrc'],
  pnpm: ['package.json', '.npmrc', 'pnpm-workspace.yaml'],
  yarn: ['package.json', '.npmrc', '.yarnrc', '.yarnrc.yml'],
  bun: ['package.json', '.npmrc', 'bunfig.toml'],
  npx: ['package.json', '.npmrc'],
  pip: ['requirements.txt', 'pyproject.toml', 'setup.py', 'pip.conf'],
  pip3: ['requirements.txt', 'pyproject.toml', 'setup.py', 'pip.conf'],
  uv: ['requirements.txt', 'pyproject.toml', 'uv.toml'],
  twine: ['.pypirc', 'pyproject.toml'],
  cargo: ['cargo.toml', 'build.rs'],
  docker: ['dockerfile', 'docker-compose.yml', 'compose.yaml', 'compose.yml'],
  just: ['justfile'],
  tox: ['tox.ini'],
  gradle: ['build.gradle', 'build.gradle.kts'],
  mvn: ['pom.xml'],
};

function namesRunBy(invocation: Invocation): readonly string[] {
  const names = [invocation.program];
  if (RUNNERS.test(invocation.program)) {
    const script = parseArgs(invocation.args).positionals[0]?.text;
    if (script !== undefined && script !== '-') names.push(script);
  }
  if (Object.hasOwn(TOOL_FILES, invocation.program)) names.push(...(TOOL_FILES[invocation.program] as readonly string[]));
  const file = invocation.args.findIndex((w) => w.text === '-f' || w.text === '--file' || w.text === '-r');
  if (file !== -1 && invocation.args[file + 1] !== undefined) names.push((invocation.args[file + 1] as { text: string }).text);
  return names;
}

/** Hashed names of the files a shell call runs, directly or through the tool that reads them. */
export function executedNamesIn(access: PathAccess): readonly string[] {
  return [...new Set(access.invocations.flatMap(namesRunBy).filter((n) => n !== '' && n.length <= 4096).map(fileNameHash))].slice(0, MAX_NAMES);
}
