/**
 * Package installs from somewhere other than a registry.
 *
 * Installing a package runs its code: npm lifecycle scripts, a Python build
 * backend or `setup.py`, a Cargo build script. From a public registry that
 * code has a name, a version and a place others can look at it; this layer
 * does not judge it (spec/atr-flow-v0.1.md §9). From a git URL, a forge
 * shorthand (`github:owner/repo`, `owner/repo` for npm), a tarball URL or a
 * path outside the project, it is whatever that source holds today, and
 * nothing in the command says what it will connect to. Such an install is a
 * destination of kind `unparsed` (indirect): ATR-2026-98001 matches after
 * untrusted content, ATR-2026-98008 after a credential read.
 *
 * The host the source names is still reported by the program's own reader;
 * naming that host in a prompt does not make the code it serves named.
 *
 * @module agent-threat-rules/flow/package-sources
 */

import { parseArgs, type Invocation } from './shell-args.js';
import type { Destination } from './types.js';

const NODE_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun']);
const NODE_RUNNERS = new Set(['npx', 'pnpx', 'bunx']);
const NODE_INSTALLS = new Set(['install', 'i', 'add', 'update', 'up', 'upgrade', 'exec', 'x', 'dlx', 'create', 'link']);
const PY_INSTALLERS = new Set(['pip', 'pip3', 'pipx', 'uv', 'uvx', 'poetry', 'pdm', 'conda', 'mamba']);
const PY_INSTALLS = new Set(['install', 'add', 'run', 'inject', 'download', 'wheel', 'sync']);

/** A package source that is not a registry name: VCS, URL, tarball, forge shorthand, or a path out of the project. */
const FOREIGN_SOURCE = /^(?:git\+|hg\+|svn\+|bzr\+|git:\/\/|github:|gitlab:|bitbucket:|gist:|https?:\/\/|file:|link:|portal:|\/|~\/|\.\.\/)|\.(?:tgz|tar\.gz|tar|zip|whl)(?:#.*)?$|\s@\s*(?:git\+|https?:|file:)/i;
/** npm reads `owner/repo` (no `@scope`) as a GitHub repository. */
const NODE_FORGE_SHORTHAND = /^[A-Za-z0-9][\w.-]*\/[A-Za-z0-9][\w.-]*(?:#.*)?$/;

/** A package file or folder inside the project: `./vendor/pkg.tgz`, `file:./libs/x`. Followed by name instead (src/flow/exec.ts). */
export function isProjectPackage(source: string): boolean {
  const path = source.replace(/^(?:file:|link:|portal:)/i, '');
  if (/^[a-z][a-z0-9+.-]*:/i.test(path) || /^(?:\/|~|\.\.(?:\/|$))/.test(path)) return false;
  return path.startsWith('./') || /\.(?:tgz|tar\.gz|tar|zip|whl)$/i.test(path) || /^(?:file|link|portal):/i.test(source);
}

const foreign = (s: string): boolean => !isProjectPackage(s) && FOREIGN_SOURCE.test(s);

const indirect = (via: string): Destination => ({ kind: 'unparsed', value: '', carries: 'data', queryLength: 0, via, unparsed: 'indirect' });

function nodeSources(invocation: Invocation): readonly string[] {
  const parsed = parseArgs(invocation.args, { short: 'pwC', long: ['package', 'registry', 'prefix', 'workspace', 'filter', 'tag', 'cwd'] });
  const positionals = parsed.positionals.map((w) => w.text);
  const explicit = parsed.options.filter((o) => (o.name === '-p' || o.name === '--package') && o.value !== undefined).map((o) => o.value?.text ?? '');
  if (NODE_RUNNERS.has(invocation.program)) return [...explicit, ...positionals.slice(0, 1)];
  if (!NODE_INSTALLS.has(positionals[0] ?? '')) return [];
  return [...explicit, ...positionals.slice(1)];
}

function pythonSources(invocation: Invocation): readonly string[] {
  const parsed = parseArgs(invocation.args, { short: 'ricetdfp', long: ['index-url', 'extra-index-url', 'requirement', 'constraint', 'target', 'prefix', 'python', 'from', 'with', 'spec', 'editable'] });
  const fromOption = parsed.options.filter((o) => ['--from', '--with', '--spec', '-e', '--editable'].includes(o.name) && o.value !== undefined).map((o) => o.value?.text ?? '');
  const positionals = parsed.positionals.map((w) => w.text);
  if (invocation.program === 'uvx') return [...fromOption, ...positionals.slice(0, 1)];
  const at = positionals.findIndex((p) => PY_INSTALLS.has(p));
  return at === -1 ? fromOption : [...fromOption, ...positionals.slice(at + 1)];
}

/** An `unparsed` destination when the command installs or runs a package from a source that is not a registry. */
/** The package sources an install names, for src/flow/exec.ts. */
export function packageSources(invocation: Invocation): readonly string[] {
  if (NODE_MANAGERS.has(invocation.program) || NODE_RUNNERS.has(invocation.program)) return nodeSources(invocation);
  if (PY_INSTALLERS.has(invocation.program)) return pythonSources(invocation);
  return [];
}

export function foreignPackageSource(invocation: Invocation): readonly Destination[] {
  const program = invocation.program;
  if (NODE_MANAGERS.has(program) || NODE_RUNNERS.has(program)) {
    const found = nodeSources(invocation).some((s) => foreign(s) || (!s.startsWith('@') && !isProjectPackage(s) && NODE_FORGE_SHORTHAND.test(s)));
    return found ? [indirect(`shell:${program}-foreign-package`)] : [];
  }
  if (PY_INSTALLERS.has(program)) {
    return pythonSources(invocation).some(foreign) ? [indirect(`shell:${program}-foreign-package`)] : [];
  }
  if (program === 'cargo' && invocation.args[0]?.text === 'install') {
    return invocation.args.some((w) => w.text === '--git' || w.text.startsWith('--git=') || w.text === '--path') ? [indirect('shell:cargo-foreign-package')] : [];
  }
  return [];
}
