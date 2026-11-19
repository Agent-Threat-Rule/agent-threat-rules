/**
 * `atr init` (src/cli/init-hooks.ts): the guard is registered by absolute path
 * for UserPromptSubmit, PreToolUse, PostToolUse and PostToolUseFailure; the
 * three that only inform the guard run with --facts-only; running it again
 * changes nothing; other hooks and customised guard entries are left alone;
 * an entry in the old `npx` form is rewritten in place (review T1, D1, C4).
 */
import { realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { stableNodePath } from '../src/cli/init-hooks.js';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GUARD_HOOK_EVENTS, LEGACY_GUARD_COMMAND, guardCommand, hasGuardCommand, mergeGuardHooks, runsGuard } from '../src/cli/init-hooks.js';

const CLI = join(__dirname, '..', 'src', 'cli.ts');
const NODE = stableNodePath(process.execPath, (p) => {
  try {
    return realpathSync(p);
  } catch {
    return null;
  }
});
const BASE = guardCommand('/usr/local/bin/node', '/opt/tools/agent-threat-rules/dist/cli.js');
const OPTIONS = { command: BASE };
const hook = (command: string) => ({ type: 'command', command });
const legacyHook = hook(LEGACY_GUARD_COMMAND);

describe('the guard command', () => {
  it('is the absolute path of node and of the CLI, quoted, started without NODE_OPTIONS and NODE_PATH (S4)', () => {
    expect(BASE).toBe('env -u NODE_OPTIONS -u NODE_PATH "/usr/local/bin/node" "/opt/tools/agent-threat-rules/dist/cli.js" guard');
    expect(guardCommand('/Program Files/node', '/a b/dist/cli.js')).toBe('env -u NODE_OPTIONS -u NODE_PATH "/Program Files/node" "/a b/dist/cli.js" guard');
  });

  it('is recognised in the old form and by path, with or without flags', () => {
    for (const command of [LEGACY_GUARD_COMMAND, `${LEGACY_GUARD_COMMAND} --blocking`, 'atr guard', BASE, `${BASE} --facts-only`]) {
      expect(runsGuard(command), command).toBe(true);
    }
    for (const command of ['echo agent-threat-rules guardian', 'node /x/cli.js scan', 'lint.sh', 42]) expect(runsGuard(command)).toBe(false);
  });
});

describe('mergeGuardHooks', () => {
  it('registers the four events on empty settings; only PreToolUse judges with pattern rules', () => {
    const { settings, added, present, upgraded, changed } = mergeGuardHooks({}, OPTIONS);
    expect(added).toEqual(['UserPromptSubmit', 'PreToolUse', 'PostToolUse', 'PostToolUseFailure']);
    expect([present, upgraded, changed]).toEqual([[], [], true]);
    expect(settings['hooks']).toEqual({
      UserPromptSubmit: [{ hooks: [hook(`${BASE} --facts-only`)] }],
      PreToolUse: [{ matcher: '', hooks: [hook(BASE)] }],
      PostToolUse: [{ matcher: '', hooks: [hook(`${BASE} --facts-only`)] }],
      PostToolUseFailure: [{ matcher: '', hooks: [hook(`${BASE} --facts-only`)] }],
    });
  });

  it('D1 --scan-all-events writes the extra entries without --facts-only', () => {
    const { settings } = mergeGuardHooks({}, { ...OPTIONS, scanAllEvents: true });
    expect(JSON.stringify(settings)).not.toContain('--facts-only');
  });

  it('is idempotent', () => {
    const once = mergeGuardHooks({}, OPTIONS);
    const twice = mergeGuardHooks(once.settings, OPTIONS);
    expect(twice.changed).toBe(false);
    expect(twice.present).toEqual([...GUARD_HOOK_EVENTS]);
    expect(twice.settings).toBe(once.settings);
  });

  it('does not change its input', () => {
    const input = { hooks: { PreToolUse: [{ matcher: '', hooks: [legacyHook] }] }, model: 'x' };
    const snapshot = JSON.stringify(input);
    mergeGuardHooks(input, OPTIONS);
    expect(JSON.stringify(input)).toBe(snapshot);
  });

  it('T1 rewrites an old npx entry to the absolute path in place, and adds what is missing', () => {
    const legacy = { hooks: { PreToolUse: [{ matcher: '', hooks: [legacyHook] }] } };
    const { settings, added, upgraded } = mergeGuardHooks(legacy, OPTIONS);
    expect(upgraded).toEqual(['PreToolUse']);
    expect(added).toEqual(['UserPromptSubmit', 'PostToolUse', 'PostToolUseFailure']);
    const hooks = settings['hooks'] as Record<string, unknown[]>;
    expect(hooks['PreToolUse']).toEqual([{ matcher: '', hooks: [hook(BASE)] }]);
    expect(JSON.stringify(settings)).not.toContain('npx');
  });

  it('T1 keeps the flags and the matcher of an old entry, and the flat form', () => {
    const custom = { matcher: 'Bash', hooks: [hook(`${LEGACY_GUARD_COMMAND} --blocking --lane enforce`)] };
    const flat = { command: LEGACY_GUARD_COMMAND };
    const { settings } = mergeGuardHooks({ hooks: { PreToolUse: [custom], PostToolUse: [flat] } }, OPTIONS);
    const hooks = settings['hooks'] as Record<string, unknown[]>;
    expect(hooks['PreToolUse']).toEqual([{ matcher: 'Bash', hooks: [hook(`${BASE} --blocking --lane enforce`)] }]);
    expect(hooks['PostToolUse']).toEqual([{ command: BASE }]);
  });

  it('C4 new entries take the flags of the PreToolUse guard entry, so every hook process agrees', () => {
    const custom = { matcher: '', hooks: [hook(`${BASE} --blocking --lane enforce --extra-rules /r/flow`)] };
    const { settings } = mergeGuardHooks({ hooks: { PreToolUse: [custom] } }, OPTIONS);
    const hooks = settings['hooks'] as Record<string, Array<{ hooks: Array<{ command: string }> }>>;
    for (const event of ['UserPromptSubmit', 'PostToolUse', 'PostToolUseFailure']) {
      expect(hooks[event]?.[0]?.hooks[0]?.command).toBe(`${BASE} --blocking --lane enforce --extra-rules /r/flow --facts-only`);
    }
    expect(hooks['PreToolUse']).toEqual([custom]);
  });

  it('keeps other hooks, other events and other settings', () => {
    const other = { matcher: 'Bash', hooks: [hook('lint.sh')] };
    const input = {
      model: 'opus',
      permissions: { allow: ['Read'] },
      hooks: { PreToolUse: [other], Stop: [{ hooks: [hook('notify.sh')] }], PostToolUse: 'not-a-list' },
    };
    const { settings } = mergeGuardHooks(input, OPTIONS);
    const hooks = settings['hooks'] as Record<string, unknown[]>;
    expect(settings['model']).toBe('opus');
    expect(settings['permissions']).toEqual({ allow: ['Read'] });
    expect(hooks['Stop']).toEqual(input.hooks.Stop);
    expect(hooks['PreToolUse']).toEqual([other, { matcher: '', hooks: [hook(BASE)] }]);
    expect(hooks['PostToolUse']).toEqual([{ matcher: '', hooks: [hook(`${BASE} --facts-only`)] }]);
  });

  it('recognises a guard entry the user customised, and does not add a second one', () => {
    const custom = { matcher: 'Bash', hooks: [hook(`${BASE} --blocking`)] };
    expect(hasGuardCommand(custom)).toBe(true);
    expect(hasGuardCommand({ command: LEGACY_GUARD_COMMAND })).toBe(true);
    expect(hasGuardCommand({ hooks: [hook('echo agent-threat-rules guardian')] })).toBe(false);
    const { settings, added } = mergeGuardHooks({ hooks: { PreToolUse: [custom] } }, OPTIONS);
    expect(added).not.toContain('PreToolUse');
    expect((settings['hooks'] as Record<string, unknown[]>)['PreToolUse']).toEqual([custom]);
  });
});

describe('atr init', () => {
  let project: string;
  const settingsFile = (): string => join(project, '.claude', 'settings.local.json');
  const init = (...args: string[]) => spawnSync('npx', ['tsx', CLI, 'init', ...args], { cwd: project, encoding: 'utf8', timeout: 120_000 });
  type Written = { hooks: Record<string, Array<{ hooks: Array<{ command: string }> }>> } & Record<string, unknown>;
  const written = (): Written => JSON.parse(readFileSync(settingsFile(), 'utf8')) as Written;

  beforeEach(() => {
    project = mkdtempSync(join(tmpdir(), 'atr-init-'));
    mkdirSync(join(project, '.claude'));
  });
  afterEach(() => {
    rmSync(project, { recursive: true, force: true });
  });

  it('T1 writes the four hooks by absolute path, then reports nothing to do', () => {
    const first = init();
    expect(first.status).toBe(0);
    const hooks = written().hooks;
    expect(Object.keys(hooks).sort()).toEqual(['PostToolUse', 'PostToolUseFailure', 'PreToolUse', 'UserPromptSubmit']);
    const pre = hooks['PreToolUse']?.[0]?.hooks[0]?.command ?? '';
    expect(pre).toBe(`env -u NODE_OPTIONS -u NODE_PATH "${NODE}" "${CLI}" guard`);
    expect(pre).not.toContain('npx');
    expect(hooks['UserPromptSubmit']?.[0]?.hooks[0]?.command).toBe(`${pre} --facts-only`);
    const before = readFileSync(settingsFile(), 'utf8');

    const second = init();
    expect(second.status).toBe(0);
    expect(second.stdout).toContain('already configured');
    expect(readFileSync(settingsFile(), 'utf8')).toBe(before);
  });

  it('T1 upgrades settings from an earlier init without touching what else is there', () => {
    const legacy = {
      env: { FOO: '1' },
      hooks: { PreToolUse: [{ matcher: '', hooks: [legacyHook] }, { matcher: 'Bash', hooks: [hook('lint.sh')] }] },
    };
    writeFileSync(settingsFile(), JSON.stringify(legacy, null, 2));
    const run = init();
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('rewritten from "npx agent-threat-rules guard" to the absolute path: PreToolUse');
    const out = written();
    expect(out['env']).toEqual({ FOO: '1' });
    expect(out.hooks['PreToolUse']?.[1]).toEqual(legacy.hooks.PreToolUse[1]);
    expect(out.hooks['PreToolUse']?.[0]?.hooks[0]?.command).toBe(`env -u NODE_OPTIONS -u NODE_PATH "${NODE}" "${CLI}" guard`);
    expect(JSON.stringify(out)).not.toContain('npx');
  });

  it('D1 --scan-all-events is the opt-in', () => {
    expect(init('--scan-all-events').status).toBe(0);
    expect(readFileSync(settingsFile(), 'utf8')).not.toContain('--facts-only');
  });

  it('refuses to overwrite settings it cannot parse', () => {
    writeFileSync(settingsFile(), '{ not json');
    const run = init();
    expect(run.status).toBe(1);
    expect(readFileSync(settingsFile(), 'utf8')).toBe('{ not json');
  });
});
