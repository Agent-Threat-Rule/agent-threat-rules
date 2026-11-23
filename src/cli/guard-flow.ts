/**
 * How `atr guard` sets up the action layer: where session facts and the
 * decision log live, from flags and the environment.
 *
 * This is the CLI's half of the library/CLI split. The engine and the stores
 * never read the environment themselves; this module does, and hands them the
 * result.
 *
 * @module agent-threat-rules/cli/guard-flow
 */

import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { FileDecisionLog } from '../flow/decision-log.js';
import { FileSessionFactStore, resolveSessionDir } from '../flow/file-store.js';
import type { FlowRuntimeConfig } from '../flow/runtime.js';
import type { GitBranches } from '../flow/workspace.js';

/** Turns session facts off when set to 0, false, off or no; always on, whatever rules a process loads, when set to 1, true, on or yes. */
export const SESSION_FACTS_ENV_VAR = 'ATR_SESSION_FACTS';

const OFF_VALUES: ReadonlySet<string> = new Set(['0', 'false', 'off', 'no']);

export interface GuardFlow {
  /** The engine's flow configuration; undefined when session facts are off. */
  readonly flow?: FlowRuntimeConfig;
  /** One line for the guard's start-up banner. */
  readonly banner: string;
  /** Where the marker that says "flow rules are in use here" is kept; undefined when facts are off. */
  readonly sessionDir?: string;
}

type Env = Readonly<Record<string, string | undefined>>;

const ON_VALUES: ReadonlySet<string> = new Set(['1', 'true', 'on', 'yes']);
const MARKER = '.flow-enabled';
const MARKER_LIFETIME_MS = 24 * 3_600_000;
const MARKER_REFRESH_MS = 3_600_000;

/**
 * Whether a guard process with flow rules loaded has run in this directory
 * recently. Each hook event is its own process with its own flags, and they
 * must agree on whether facts are kept: a prompt hook that records nothing
 * leaves every later destination unnamed, and a tool hook that records nothing
 * leaves the session untainted. So the decision does not rest on which rules
 * THIS process loaded. It rests on `--session-facts` (or ATR_SESSION_FACTS=on),
 * or on this marker.
 *
 * THE MARKER. `.flow-enabled` in the session directory, holding a hash of the
 * flow rules that process loaded and when it ran. Every process with flow
 * rules refreshes it (at most once an hour). It counts for 24 hours after the
 * last refresh: take the flow rules out of the hook entries and, a day later,
 * the other hook processes stop keeping facts. `--no-session-facts` and
 * ATR_SESSION_FACTS=off remove it at once. By hand: delete the file.
 */
export function flowEnabledHere(sessionDir: string, now: number = Date.now()): boolean {
  try {
    const stat = statSync(join(sessionDir, MARKER));
    return stat.isFile() && now - stat.mtimeMs < MARKER_LIFETIME_MS;
  } catch {
    return false;
  }
}

/** Leave or refresh the marker. Called by a guard process that has flow rules loaded. Never throws. */
export function markFlowEnabled(sessionDir: string, rulesHash = '', now: number = Date.now()): void {
  const path = join(sessionDir, MARKER);
  try {
    const body = `${rulesHash}\n`;
    const fresh = existsSync(path) && now - statSync(path).mtimeMs < MARKER_REFRESH_MS && readFileSync(path, 'utf8') === body;
    if (fresh) return;
    mkdirSync(sessionDir, { recursive: true, mode: 0o700 });
    writeFileSync(path, body, { mode: 0o600 });
  } catch {
    // The store reports a directory it cannot use; the marker is a convenience.
  }
}

/** Remove the marker, so that hook processes without flow rules stop keeping facts. Never throws. */
export function clearFlowEnabled(sessionDir: string): void {
  try {
    rmSync(join(sessionDir, MARKER), { force: true });
  } catch {
    // Nothing to remove, or nothing that can be removed.
  }
}

/** A hash of the flow rules a process loaded: their ids and versions. */
export function flowRulesHash(rules: readonly { readonly id: string; readonly rule_version?: number }[]): string {
  const listed = rules.map((r) => `${r.id}@${r.rule_version ?? 1}`).sort().join(',');
  return createHash('sha256').update(listed, 'utf8').digest('hex').slice(0, 16);
}

const MAX_GIT_CONFIG_BYTES = 262_144;
const MAX_WALK_UP = 64;

/**
 * The configuration file of the repository `cwd` is in: found by walking up to
 * the nearest `.git`, following a `.git` file (a worktree or a submodule) to
 * its git directory, and from there `commondir` to the directory a worktree
 * shares with its main repository, where the configuration lives. Null when
 * there is none. Reads files only; runs nothing.
 */
export function gitConfigPath(cwd: string): string | null {
  const dirs = gitDirs(cwd);
  return dirs === null ? null : join(dirs.commonDir, 'config');
}

/** The git directory of the repository `cwd` is in, and the directory a worktree shares with its main repository. */
export function gitDirs(cwd: string): { readonly gitDir: string; readonly commonDir: string } | null {
  let dir = resolve(cwd);
  for (let i = 0; i < MAX_WALK_UP; i++) {
    const dotGit = join(dir, '.git');
    try {
      const stat = statSync(dotGit);
      if (stat.isDirectory()) return { gitDir: dotGit, commonDir: dotGit };
      if (stat.isFile()) {
        const pointer = /^gitdir:\s*(.+)$/m.exec(readFileSync(dotGit, 'utf8').slice(0, 4096))?.[1]?.trim();
        if (pointer === undefined) return null;
        const gitDir = resolve(dir, pointer);
        const common = existsSync(join(gitDir, 'commondir')) ? readFileSync(join(gitDir, 'commondir'), 'utf8').trim() : '';
        return { gitDir, commonDir: common === '' ? gitDir : resolve(gitDir, common) };
      }
    } catch {
      // Not here; look further up.
    }
    const up = dirname(dir);
    if (up === dir) return null;
    dir = up;
  }
  return null;
}

/**
 * The branches a pull of which brings nothing new from someone else: each
 * remote's default branch (`refs/remotes/<remote>/HEAD`), the branch checked
 * out, and its configured upstream (`branch.<name>.merge`). Reads files only.
 */
export function readGitBranches(cwd: string): GitBranches | null {
  const dirs = gitDirs(cwd);
  if (dirs === null) return null;
  const small = (path: string): string | null => readSmallFile(path)?.slice(0, 4096) ?? null;
  const current = /^ref:\s*refs\/heads\/(.+)$/m.exec(small(join(dirs.gitDir, 'HEAD')) ?? '')?.[1]?.trim() ?? null;
  const defaults: Record<string, string> = {};
  try {
    for (const remote of readdirSync(join(dirs.commonDir, 'refs', 'remotes'))) {
      const head = /^ref:\s*refs\/remotes\/[^/]+\/(.+)$/m.exec(small(join(dirs.commonDir, 'refs', 'remotes', remote, 'HEAD')) ?? '')?.[1]?.trim();
      if (head !== undefined) defaults[remote] = head;
    }
  } catch {
    // No remote-tracking refs.
  }
  const config = small(join(dirs.commonDir, 'config')) === null ? '' : (readSmallFile(join(dirs.commonDir, 'config')) ?? '');
  const section = current === null ? null : new RegExp(`\\[branch "${current.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\]([^[]*)`).exec(config)?.[1];
  const merge = section === undefined || section === null ? undefined : /^\s*merge\s*=\s*refs\/heads\/(.+)$/m.exec(section)?.[1]?.trim();
  const remote = section === undefined || section === null ? undefined : /^\s*remote\s*=\s*(.+)$/m.exec(section)?.[1]?.trim();
  return { current, defaults, upstream: merge !== undefined ? { remote: remote ?? 'origin', branch: merge } : null };
}

/**
 * The remotes of the repository `cwd` is in, by name, from its configuration
 * (gitConfigPath()). Null when there is no readable configuration: the caller
 * then leaves remote names as they are. Included files (`[include]`) are not
 * followed; a remote defined only there reads as unknown, and a push to it
 * asks.
 */
export function readGitRemotes(cwd: string): Readonly<Record<string, string>> | null {
  try {
    const path = gitConfigPath(cwd);
    if (path === null || statSync(path).size > MAX_GIT_CONFIG_BYTES) return null;
    const remotes: Record<string, string> = {};
    let current: string | null = null;
    for (const line of readFileSync(path, 'utf8').split('\n')) {
      const section = /^\s*\[\s*([A-Za-z0-9.-]+)(?:\s+"([^"]*)")?\s*\]/.exec(line);
      if (section) current = section[1]?.toLowerCase() === 'remote' ? (section[2] ?? null) : null;
      else if (current !== null && /^\s*url\s*=/.test(line)) remotes[current] = line.slice(line.indexOf('=') + 1).trim();
      else if (current !== null && !Object.hasOwn(remotes, current)) remotes[current] = '';
    }
    return remotes;
  } catch {
    return null;
  }
}

/**
 * A path and every link on the way to the file it resolves to: each path
 * component that is a symbolic link (`/opt/homebrew/opt/node`), and the real
 * file. Changing any of them repoints what a hook runs.
 */
export function symlinkChain(path: string): readonly string[] {
  const found = new Set<string>([path]);
  const parts = path.split('/');
  for (let i = 2; i <= parts.length; i++) {
    const prefix = parts.slice(0, i).join('/');
    try {
      if (lstatSync(prefix).isSymbolicLink()) {
        found.add(prefix);
        found.add(realpathSync(prefix));
      }
    } catch {
      break;
    }
  }
  try {
    found.add(realpathSync(path));
  } catch {
    // Not there: the path as given is all there is.
  }
  return [...found];
}

/** A file's text when it is a regular file of at most 1 MiB, else null. Reads only. */
export function readSmallFile(path: string): string | null {
  try {
    const stat = statSync(path);
    return stat.isFile() && stat.size <= 1_048_576 ? readFileSync(path, 'utf8') : null;
  } catch {
    return null;
  }
}

/** Resolve the guard's action-layer setup. `blocking` is recorded in the decision log. */
export function resolveGuardFlow(
  options: Readonly<Record<string, string>>,
  env: Env,
  blocking: boolean,
  programPaths: readonly string[] = [],
): GuardFlow {
  const setting = (env[SESSION_FACTS_ENV_VAR] ?? '').trim().toLowerCase();
  if (options['no-session-facts'] === 'true' || OFF_VALUES.has(setting)) {
    clearFlowEnabled(resolveSessionDir(options['session-dir'] || undefined, env));
    return { banner: 'session-facts=off (flow rules do not fire)' };
  }

  const store = new FileSessionFactStore({
    dir: options['session-dir'] || undefined,
    env,
    onRecover: (_file, reason) => {
      process.stderr.write(`[atr-guard] A session facts file needed repair (${reason})\n`);
    },
  });
  const decisionLog = new FileDecisionLog({
    path: options['decision-log'] || undefined,
    sessionDir: store.dir,
    env,
  });
  const always = options['session-facts'] === 'true' || ON_VALUES.has(setting) || flowEnabledHere(store.dir);
  return {
    // Without the flag or the marker, a process with no flow rule keeps no
    // facts: nothing here has ever asked for them.
    flow: {
      store,
      decisionLog,
      hostName: 'claude-code',
      enforcing: blocking,
      recordWithoutRules: always,
      // The guard's own memory: a call that touches these is a call against the guard.
      // The guard's own memory and program: a call that touches these is a call against the guard.
      context: {
        guard: { stateDirs: [store.dir, dirname(decisionLog.path), store.fallbackJournalDir], programPaths: programPaths.flatMap(symlinkChain), readFile: readSmallFile },
        gitRemotes: readGitRemotes,
        gitBranches: readGitBranches,
        hostReportsSubagentCalls: true,
      },
    },
    banner: `session-facts=${store.dir} decision-log=${decisionLog.path}`,
    sessionDir: store.dir,
  };
}
