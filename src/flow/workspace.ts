/**
 * Whether a path lies outside the workspace, for the one rule that needs it:
 * a file read from outside the project is untrusted content
 * (src/flow/event-facts.ts).
 *
 * "Outside" leaves out the directories an operating system and its packages
 * own (`/etc`, `/usr`, `/proc`, `/dev`, ...). Their files are not written by
 * whoever is trying to steer the agent, and reading `/etc/os-release` should
 * not mark a session. Downloads, temporary directories, the rest of the home
 * directory and other projects are outside.
 *
 * @module agent-threat-rules/flow/workspace
 */

import { homedir } from 'node:os';
import { isAbsolute, relative, resolve } from 'node:path';

/**
 * Directories whose contents belong to the operating system. `/usr/local`,
 * `/opt` and `/Library` are not among them: packages installed there carry
 * their authors' text, and an agent seldom has a reason to read it.
 */
const SYSTEM_DIRS = /^\/(?:dev|proc|sys|etc|bin|sbin|lib|lib64|System|private\/etc|nix\/store)(?:\/|$)|^\/usr\/(?!local(?:\/|$))/;

export interface Workspace {
  readonly cwd?: string;
  readonly home?: string;
  /** The directory a relative path is resolved from, when a command line has moved with `cd`. Default `cwd`. */
  readonly from?: string;
  /** The repository's branches, read when a command needs them (src/cli/guard-flow.ts readGitBranches). */
  readonly gitBranches?: () => GitBranches | null;
}

/** Branches whose pull brings nothing from someone else: each remote's default, the current one, its upstream. */
export interface GitBranches {
  readonly current: string | null;
  readonly defaults: Readonly<Record<string, string>>;
  readonly upstream: { readonly remote: string; readonly branch: string } | null;
}

/** A path as written, made absolute: `~` and `$HOME` expanded, relative to `from` (else `cwd`), `..` resolved. */
export function absolutePath(rawPath: string, workspace: Workspace): string {
  const home = workspace.home ?? homedir();
  const expanded = rawPath.replace(/^~(?=\/|$)/, home).replace(/^\$\{?HOME\}?(?=\/|$)/, home);
  return resolve(workspace.from ?? workspace.cwd ?? '/', expanded);
}

/**
 * Whether a path as written (relative, absolute or starting with `~`) is
 * outside the workspace. False when the workspace is not known, and for a
 * system directory.
 */
export function isOutsideWorkspace(rawPath: string, workspace: Workspace): boolean {
  const cwd = workspace.cwd;
  if (cwd === undefined || cwd === '' || rawPath === '' || rawPath.length > 4096) return false;
  const absolute = absolutePath(rawPath, workspace);
  if (SYSTEM_DIRS.test(absolute)) return false;
  const offset = relative(resolve(cwd), absolute);
  return offset.startsWith('..') || isAbsolute(offset);
}
