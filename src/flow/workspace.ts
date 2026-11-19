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

/** Directories whose contents belong to the system, not to a third party. */
const SYSTEM_DIRS = /^\/(?:dev|proc|sys|etc|usr|bin|sbin|lib|lib64|opt|System|Library|private\/etc|nix\/store)(?:\/|$)/;

export interface Workspace {
  readonly cwd?: string;
  readonly home?: string;
}

/**
 * Whether a path as written (relative, absolute or starting with `~`) is
 * outside the workspace. False when the workspace is not known, and for a
 * system directory.
 */
export function isOutsideWorkspace(rawPath: string, workspace: Workspace): boolean {
  const cwd = workspace.cwd;
  if (cwd === undefined || cwd === '' || rawPath === '' || rawPath.length > 4096) return false;
  const home = workspace.home ?? homedir();
  const expanded = rawPath.replace(/^~(?=\/|$)/, home).replace(/^\$\{?HOME\}?(?=\/|$)/, home);
  const absolute = resolve(cwd, expanded);
  if (SYSTEM_DIRS.test(absolute)) return false;
  const offset = relative(resolve(cwd), absolute);
  return offset.startsWith('..') || isAbsolute(offset);
}
