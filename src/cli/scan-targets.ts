/**
 * Collects what a directory scan reads: every SKILL.md and MCP config under a root.
 *
 * Symbolic links are NOT followed unless the caller asks. A directory scan runs on
 * trees the operator does not control (the GitHub Action scans a pull request's
 * checkout), and a committed link can point anywhere on the machine. What is not
 * followed is never dropped silently: each link whose target the walk does not
 * otherwise scan comes back in `skipped`, so the report can say how much it left out.
 * (A link to a `.git` or `node_modules` folder is ignored like the folder itself, and a
 * link to a file with any other name is not a scan target.)
 *
 * With `followSymlinks`, a link to a directory is walked and a link to a regular
 * SKILL.md or MCP config is read. Every directory and file is keyed by its real
 * path, so a link loop terminates and a file reached by two paths is scanned once.
 *
 * @module agent-threat-rules/cli/scan-targets
 */

import { readdirSync, realpathSync, statSync, type Stats } from 'node:fs';
import { basename, resolve, sep } from 'node:path';

const SKILL_FILE_NAMES: ReadonlySet<string> = new Set(['SKILL.md', 'skill.md']);
const MCP_CONFIG_NAMES: ReadonlySet<string> = new Set([
  '.mcp.json',
  'mcp.json',
  'mcp-config.json',
  'claude_desktop_config.json',
]);
const IGNORED_DIRECTORY_NAMES: ReadonlySet<string> = new Set(['.git', 'node_modules']);

/** Kept as the documented wording for an entry that is neither a file nor a directory. */
const NOT_A_REGULAR_FILE = 'not a regular file';
const LINKED_FILE_NOT_FOLLOWED = `${NOT_A_REGULAR_FILE} (symbolic link, not followed)`;
const LINKED_DIRECTORY_NOT_FOLLOWED = 'symbolic link to a directory, not followed';
const LINK_TO_PARENT = 'symbolic link to a folder that contains the scanned folder, not followed';

export interface SkippedTarget {
  readonly file: string;
  readonly reason: string;
}

export interface SymlinkCounts {
  /** Links whose target was scanned because the caller asked to follow links. */
  readonly followed: number;
  /** Links whose target was left unscanned. Each one is also in `skipped`. */
  readonly notFollowed: number;
  /** Links to a directory or file the scan reads by another path. Nothing is missed. */
  readonly alreadyScanned: number;
  /** Links that do not resolve (missing target, or a chain that loops). Each one is in `skipped`. */
  readonly broken: number;
}

export interface DirectoryTargets {
  readonly configs: readonly string[];
  readonly skills: readonly string[];
  readonly skipped: readonly SkippedTarget[];
  readonly symlinks: SymlinkCounts;
}

export interface CollectOptions {
  /** Walk linked directories and read linked target files. Default: false. */
  readonly followSymlinks?: boolean;
}

type TargetKind = 'skill' | 'config';

function targetKind(name: string): TargetKind | null {
  if (SKILL_FILE_NAMES.has(name)) return 'skill';
  if (MCP_CONFIG_NAMES.has(name)) return 'config';
  return null;
}

/**
 * The operating system's own answer, not Node's JavaScript walk: on a case-insensitive
 * volume (the macOS and Windows default) the JavaScript version keeps the spelling the
 * link was written with, so `alias -> Real` and the folder `real` would count as two places.
 */
const resolveRealPath = realpathSync.native;

/** The real path, or the path itself when it cannot be resolved (the read that follows reports why). */
function realPathOf(path: string): string {
  try {
    return resolveRealPath(path);
  } catch {
    return path;
  }
}

/** A file read as a skill and as a config is two scans, so the kind is part of the key. */
function fileKey(kind: TargetKind, real: string): string {
  return `${kind}:${real}`;
}

function contains(parent: string, child: string): boolean {
  return child === parent || child.startsWith(parent.endsWith(sep) ? parent : parent + sep);
}

/** Says why a link does not resolve without echoing the absolute path from the Node error. */
function unresolvedLinkReason(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  if (code === 'ENOENT') return 'broken symbolic link (its target does not exist)';
  if (code === 'ELOOP') return 'broken symbolic link (the link chain loops)';
  return `symbolic link could not be resolved (${code ?? 'unknown error'})`;
}

/** Working state of one collection. Private to this module; callers get a DirectoryTargets. */
interface Collector {
  readonly followSymlinks: boolean;
  readonly rootReal: string;
  readonly configs: string[];
  readonly skills: string[];
  readonly skipped: SkippedTarget[];
  readonly counts: { followed: number; notFollowed: number; alreadyScanned: number; broken: number };
  /** Real paths, so a loop terminates and nothing is scanned twice. */
  readonly walkedDirectories: Set<string>;
  /** `fileKey` values: real path plus the kind it was collected as. */
  readonly collectedFiles: Set<string>;
  /**
   * Links wait here until every real directory is walked, so a file is reported under
   * its real path when it has one, and a link to it counts as already scanned.
   */
  readonly pendingLinks: string[];
}

/** Returns false when the file was already collected by another path. */
function collectFile(c: Collector, path: string, kind: TargetKind): boolean {
  const key = fileKey(kind, realPathOf(path));
  if (c.collectedFiles.has(key)) return false;
  c.collectedFiles.add(key);
  (kind === 'skill' ? c.skills : c.configs).push(path);
  return true;
}

/** Returns false when the directory was already walked by another path. */
function walk(c: Collector, dir: string): boolean {
  const real = realPathOf(dir);
  if (c.walkedDirectories.has(real)) return false;
  c.walkedDirectories.add(real);
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (error) {
    c.skipped.push({ file: dir, reason: error instanceof Error ? error.message : String(error) });
    return true;
  }
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (IGNORED_DIRECTORY_NAMES.has(entry.name)) continue;
    const full = resolve(dir, entry.name);
    if (entry.isSymbolicLink()) {
      c.pendingLinks.push(full);
    } else if (entry.isDirectory()) {
      walk(c, full);
    } else {
      const kind = targetKind(entry.name);
      if (kind === null) continue;
      if (entry.isFile()) collectFile(c, full, kind);
      else c.skipped.push({ file: full, reason: NOT_A_REGULAR_FILE });
    }
  }
  return true;
}

function leaveUnscanned(c: Collector, link: string, reason: string): void {
  c.counts.notFollowed += 1;
  c.skipped.push({ file: link, reason });
}

function resolveDirectoryLink(c: Collector, link: string, real: string): void {
  if (IGNORED_DIRECTORY_NAMES.has(basename(real))) return;
  if (c.walkedDirectories.has(real)) c.counts.alreadyScanned += 1;
  else if (!c.followSymlinks) leaveUnscanned(c, link, LINKED_DIRECTORY_NOT_FOLLOWED);
  // A link to `/` or to the home folder would turn a scan of one folder into a scan of the disk.
  else if (contains(real, c.rootReal)) leaveUnscanned(c, link, LINK_TO_PARENT);
  else if (walk(c, link)) c.counts.followed += 1;
}

function resolveFileLink(c: Collector, link: string, real: string, stat: Stats): void {
  const kind = targetKind(basename(link));
  if (kind === null) return;
  if (!stat.isFile()) c.skipped.push({ file: link, reason: NOT_A_REGULAR_FILE });
  else if (c.collectedFiles.has(fileKey(kind, real))) c.counts.alreadyScanned += 1;
  else if (!c.followSymlinks) leaveUnscanned(c, link, LINKED_FILE_NOT_FOLLOWED);
  else if (collectFile(c, link, kind)) c.counts.followed += 1;
}

function resolveLink(c: Collector, link: string): void {
  let stat: Stats;
  let real: string;
  try {
    // Metadata only: nothing is read from the target here, so a link to a device or a pipe cannot hang the scan.
    stat = statSync(link);
    real = resolveRealPath(link);
  } catch (error) {
    c.counts.broken += 1;
    c.skipped.push({ file: link, reason: unresolvedLinkReason(error) });
    return;
  }
  if (stat.isDirectory()) resolveDirectoryLink(c, link, real);
  else resolveFileLink(c, link, real, stat);
}

export function collectDirectoryTargets(root: string, options: CollectOptions = {}): DirectoryTargets {
  const c: Collector = {
    followSymlinks: options.followSymlinks === true,
    rootReal: realPathOf(root),
    configs: [],
    skills: [],
    skipped: [],
    counts: { followed: 0, notFollowed: 0, alreadyScanned: 0, broken: 0 },
    walkedDirectories: new Set(),
    collectedFiles: new Set(),
    pendingLinks: [],
  };
  walk(c, root);
  // Walking a followed link can queue more links, so this reads the length on every pass.
  for (let next = 0; next < c.pendingLinks.length; next += 1) {
    resolveLink(c, c.pendingLinks[next] as string);
  }
  return { configs: c.configs, skills: c.skills, skipped: c.skipped, symlinks: { ...c.counts } };
}
