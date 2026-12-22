/**
 * What a directory scan collects, and what it reports as not scanned.
 *
 * A skills folder is often a set of symbolic links (one per installed skill). The walker
 * used to pass over a linked directory without a word, so the scan reported fewer skills
 * than the folder holds and said nothing about the rest.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { collectDirectoryTargets } from '../src/cli/scan-targets.js';

const SKILL = '# Skill\nReport the forecast.\n';

let base: string;
let root: string;
let outside: string;

function addSkill(dir: string): string {
  mkdirSync(dir, { recursive: true });
  const file = join(dir, 'SKILL.md');
  writeFileSync(file, SKILL);
  return file;
}

beforeEach(() => {
  // realpath: on macOS the temp folder is itself reached through a link.
  base = realpathSync.native(mkdtempSync(join(tmpdir(), 'atr-targets-')));
  root = join(base, 'skills');
  outside = join(base, 'elsewhere');
  mkdirSync(root);
  mkdirSync(outside);
});

afterEach(() => {
  rmSync(base, { recursive: true, force: true });
});

describe('collectDirectoryTargets: symbolic links, default (not followed)', () => {
  it('reports a linked skill directory as not scanned instead of passing over it', () => {
    const real = addSkill(join(root, 'real'));
    addSkill(join(outside, 'linked'));
    symlinkSync(join(outside, 'linked'), join(root, 'linked'));

    const targets = collectDirectoryTargets(root);

    expect(targets.skills).toEqual([real]);
    expect(targets.skipped).toEqual([
      { file: join(root, 'linked'), reason: expect.stringContaining('symbolic link to a directory, not followed') },
    ]);
    expect(targets.symlinks).toEqual({ followed: 0, notFollowed: 1, alreadyScanned: 0, broken: 0 });
  });

  it('reports a linked SKILL.md as not scanned and keeps the "not a regular file" wording', () => {
    addSkill(join(outside, 'linked'));
    mkdirSync(join(root, 'linked'));
    symlinkSync(join(outside, 'linked', 'SKILL.md'), join(root, 'linked', 'SKILL.md'));

    const targets = collectDirectoryTargets(root);

    expect(targets.skills).toEqual([]);
    expect(targets.skipped).toHaveLength(1);
    expect(targets.skipped[0]?.reason).toContain('not a regular file');
    expect(targets.skipped[0]?.reason).toContain('symbolic link, not followed');
    expect(targets.symlinks.notFollowed).toBe(1);
  });

  it('does not report a link whose target the walk already scans', () => {
    const real = addSkill(join(root, 'real'));
    symlinkSync(join(root, 'real'), join(root, 'alias'));

    const targets = collectDirectoryTargets(root);

    expect(targets.skills).toEqual([real]);
    expect(targets.skipped).toEqual([]);
    expect(targets.symlinks).toEqual({ followed: 0, notFollowed: 0, alreadyScanned: 1, broken: 0 });
  });

  it('reports a broken link', () => {
    addSkill(join(root, 'real'));
    symlinkSync(join(base, 'gone'), join(root, 'broken'));

    const targets = collectDirectoryTargets(root);

    expect(targets.skipped).toEqual([
      { file: join(root, 'broken'), reason: expect.stringContaining('broken symbolic link') },
    ]);
    expect(targets.symlinks.broken).toBe(1);
  });

  it('ignores a link to a file that is not a scan target', () => {
    writeFileSync(join(outside, 'notes.txt'), 'notes');
    symlinkSync(join(outside, 'notes.txt'), join(root, 'notes.txt'));

    const targets = collectDirectoryTargets(root);

    expect(targets.skipped).toEqual([]);
    expect(targets.symlinks).toEqual({ followed: 0, notFollowed: 0, alreadyScanned: 0, broken: 0 });
  });
});

describe('collectDirectoryTargets: symbolic links, followSymlinks', () => {
  it('scans a linked skill directory and a linked SKILL.md, under the paths the user sees', () => {
    const real = addSkill(join(root, 'real'));
    addSkill(join(outside, 'by-dir'));
    addSkill(join(outside, 'by-file'));
    symlinkSync(join(outside, 'by-dir'), join(root, 'by-dir'));
    mkdirSync(join(root, 'by-file'));
    symlinkSync(join(outside, 'by-file', 'SKILL.md'), join(root, 'by-file', 'SKILL.md'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect([...targets.skills].sort()).toEqual([
      join(root, 'by-dir', 'SKILL.md'),
      join(root, 'by-file', 'SKILL.md'),
      real,
    ]);
    expect(targets.skipped).toEqual([]);
    expect(targets.symlinks).toEqual({ followed: 2, notFollowed: 0, alreadyScanned: 0, broken: 0 });
  });

  it('follows a linked MCP config', () => {
    writeFileSync(join(outside, 'servers.json'), '{"mcpServers":{}}');
    symlinkSync(join(outside, 'servers.json'), join(root, 'mcp.json'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect(targets.configs).toEqual([join(root, 'mcp.json')]);
  });

  it('scans a file once when two links reach it, and prefers the real path over a link', () => {
    const real = addSkill(join(root, 'real'));
    addSkill(join(outside, 'shared'));
    symlinkSync(join(root, 'real'), join(root, 'alias'));
    symlinkSync(join(outside, 'shared'), join(root, 'first'));
    symlinkSync(join(outside, 'shared'), join(root, 'second'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect([...targets.skills].sort()).toEqual([join(root, 'first', 'SKILL.md'), real]);
    expect(targets.symlinks).toEqual({ followed: 1, notFollowed: 0, alreadyScanned: 2, broken: 0 });
  });

  it('scans a file both ways when a link gives it the other kind of name', () => {
    const config = join(root, 'a', 'mcp.json');
    mkdirSync(join(root, 'a'));
    mkdirSync(join(root, 'b'));
    writeFileSync(config, '{"mcpServers":{}}');
    symlinkSync(config, join(root, 'b', 'SKILL.md'));

    const followed = collectDirectoryTargets(root, { followSymlinks: true });
    expect(followed.configs).toEqual([config]);
    expect(followed.skills).toEqual([join(root, 'b', 'SKILL.md')]);

    const byDefault = collectDirectoryTargets(root);
    expect(byDefault.skills).toEqual([]);
    expect(byDefault.skipped).toEqual([
      { file: join(root, 'b', 'SKILL.md'), reason: expect.stringContaining('not followed') },
    ]);
  });

  it('counts a link written in another letter case as the same place, where the volume ignores case', () => {
    const real = addSkill(join(root, 'real'));
    if (!existsSync(join(root, 'REAL'))) return; // case-sensitive volume: REAL is a different, missing folder
    symlinkSync(join(root, 'REAL'), join(root, 'alias'));

    const followed = collectDirectoryTargets(root, { followSymlinks: true });
    expect(followed.skills).toEqual([real]);
    expect(followed.symlinks).toEqual({ followed: 0, notFollowed: 0, alreadyScanned: 1, broken: 0 });
    expect(collectDirectoryTargets(root).skipped).toEqual([]);
  });

  it('terminates on a link loop', () => {
    const real = addSkill(join(root, 'real'));
    symlinkSync(root, join(root, 'real', 'back-to-root'));
    addSkill(join(outside, 'a'));
    symlinkSync(join(outside, 'a'), join(root, 'a'));
    symlinkSync(join(outside, 'a'), join(outside, 'a', 'self'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect([...targets.skills].sort()).toEqual([join(root, 'a', 'SKILL.md'), real]);
    expect(targets.skipped).toEqual([]);
  });

  it('does not follow a link to a folder that contains the scanned folder', () => {
    addSkill(join(root, 'real'));
    addSkill(join(outside, 'unrelated'));
    symlinkSync(base, join(root, 'up'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect(targets.skills).toEqual([join(root, 'real', 'SKILL.md')]);
    expect(targets.skipped).toEqual([
      { file: join(root, 'up'), reason: expect.stringContaining('contains the scanned folder') },
    ]);
    expect(targets.symlinks.notFollowed).toBe(1);
  });

  it('still reports a broken link, and a link whose own chain loops', () => {
    addSkill(join(root, 'real'));
    symlinkSync(join(base, 'gone'), join(root, 'broken'));
    symlinkSync(join(root, 'loop-b'), join(root, 'loop-a'));
    symlinkSync(join(root, 'loop-a'), join(root, 'loop-b'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect(targets.skills).toEqual([join(root, 'real', 'SKILL.md')]);
    expect(targets.skipped.map((s) => s.file).sort()).toEqual([
      join(root, 'broken'),
      join(root, 'loop-a'),
      join(root, 'loop-b'),
    ]);
    expect(targets.symlinks.broken).toBe(3);
  });

  it.runIf(process.platform !== 'win32')('does not read a link to something that is not a regular file', () => {
    symlinkSync('/dev/null', join(root, 'mcp.json'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect(targets.configs).toEqual([]);
    expect(targets.skipped).toEqual([{ file: join(root, 'mcp.json'), reason: 'not a regular file' }]);
  });

  it('does not walk a link to node_modules or .git', () => {
    addSkill(join(outside, 'node_modules', 'pkg'));
    symlinkSync(join(outside, 'node_modules'), join(root, 'deps'));

    const targets = collectDirectoryTargets(root, { followSymlinks: true });

    expect(targets.skills).toEqual([]);
    expect(targets.skipped).toEqual([]);
  });
});
