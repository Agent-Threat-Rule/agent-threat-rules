/**
 * `atr init` (src/cli/init-hooks.ts): the guard is registered for
 * UserPromptSubmit, PreToolUse and PostToolUse; running it again changes
 * nothing; other hooks and customised guard entries are left alone; settings
 * written by an earlier version gain only what they lack.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { GUARD_COMMAND, GUARD_HOOK_EVENTS, hasGuardCommand, mergeGuardHooks } from '../src/cli/init-hooks.js';

const CLI = join(__dirname, '..', 'src', 'cli.ts');
const guardHook = { type: 'command', command: GUARD_COMMAND };

describe('mergeGuardHooks', () => {
  it('registers the three events on empty settings', () => {
    const { settings, added, present } = mergeGuardHooks({});
    expect(added).toEqual(['UserPromptSubmit', 'PreToolUse', 'PostToolUse']);
    expect(present).toEqual([]);
    expect(settings['hooks']).toEqual({
      UserPromptSubmit: [{ hooks: [guardHook] }],
      PreToolUse: [{ matcher: '', hooks: [guardHook] }],
      PostToolUse: [{ matcher: '', hooks: [guardHook] }],
    });
  });

  it('is idempotent', () => {
    const once = mergeGuardHooks({});
    const twice = mergeGuardHooks(once.settings);
    expect(twice.added).toEqual([]);
    expect(twice.present).toEqual([...GUARD_HOOK_EVENTS]);
    expect(twice.settings).toBe(once.settings);
  });

  it('does not change its input', () => {
    const input = { hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'lint.sh' }] }] }, model: 'x' };
    const snapshot = JSON.stringify(input);
    mergeGuardHooks(input);
    expect(JSON.stringify(input)).toBe(snapshot);
  });

  it('adds the two missing events to settings an earlier init wrote, and leaves its entry alone', () => {
    const legacy = { hooks: { PreToolUse: [{ matcher: '', hooks: [guardHook] }] } };
    const { settings, added, present } = mergeGuardHooks(legacy);
    expect(added).toEqual(['UserPromptSubmit', 'PostToolUse']);
    expect(present).toEqual(['PreToolUse']);
    expect((settings['hooks'] as Record<string, unknown>)['PreToolUse']).toEqual(legacy.hooks.PreToolUse);
  });

  it('keeps other hooks, other events and other settings', () => {
    const other = { matcher: 'Bash', hooks: [{ type: 'command', command: 'lint.sh' }] };
    const input = {
      model: 'opus',
      permissions: { allow: ['Read'] },
      hooks: { PreToolUse: [other], Stop: [{ hooks: [{ type: 'command', command: 'notify.sh' }] }], PostToolUse: 'not-a-list' },
    };
    const { settings } = mergeGuardHooks(input);
    const hooks = settings['hooks'] as Record<string, unknown[]>;
    expect(settings['model']).toBe('opus');
    expect(settings['permissions']).toEqual({ allow: ['Read'] });
    expect(hooks['Stop']).toEqual(input.hooks.Stop);
    expect(hooks['PreToolUse']).toEqual([other, { matcher: '', hooks: [guardHook] }]);
    expect(hooks['PostToolUse']).toEqual([{ matcher: '', hooks: [guardHook] }]);
  });

  it('recognises a guard entry the user customised, and does not add a second one', () => {
    const custom = { matcher: 'Bash', hooks: [{ type: 'command', command: 'npx agent-threat-rules guard --blocking --lane enforce' }] };
    expect(hasGuardCommand(custom)).toBe(true);
    expect(hasGuardCommand({ command: 'npx agent-threat-rules guard' })).toBe(true);
    expect(hasGuardCommand({ hooks: [{ type: 'command', command: 'atr guard' }] })).toBe(true);
    expect(hasGuardCommand({ hooks: [{ type: 'command', command: 'echo agent-threat-rules guardian' }] })).toBe(false);
    const { settings, added } = mergeGuardHooks({ hooks: { PreToolUse: [custom] } });
    expect(added).not.toContain('PreToolUse');
    expect((settings['hooks'] as Record<string, unknown[]>)['PreToolUse']).toEqual([custom]);
  });
});

describe('atr init', () => {
  let project: string;
  const settingsFile = (): string => join(project, '.claude', 'settings.local.json');
  const init = () => spawnSync('npx', ['tsx', CLI, 'init'], { cwd: project, encoding: 'utf8', timeout: 120_000 });

  beforeEach(() => {
    project = mkdtempSync(join(tmpdir(), 'atr-init-'));
    mkdirSync(join(project, '.claude'));
  });
  afterEach(() => {
    rmSync(project, { recursive: true, force: true });
  });

  it('writes the three hooks, then reports nothing to do', () => {
    const first = init();
    expect(first.status).toBe(0);
    const written = JSON.parse(readFileSync(settingsFile(), 'utf8')) as { hooks: Record<string, unknown[]> };
    expect(Object.keys(written.hooks).sort()).toEqual(['PostToolUse', 'PreToolUse', 'UserPromptSubmit']);
    const before = readFileSync(settingsFile(), 'utf8');

    const second = init();
    expect(second.status).toBe(0);
    expect(second.stdout).toContain('already configured');
    expect(readFileSync(settingsFile(), 'utf8')).toBe(before);
  });

  it('upgrades settings from an earlier init without touching what is there', () => {
    const legacy = {
      env: { FOO: '1' },
      hooks: {
        PreToolUse: [{ matcher: '', hooks: [guardHook] }, { matcher: 'Bash', hooks: [{ type: 'command', command: 'lint.sh' }] }],
      },
    };
    writeFileSync(settingsFile(), JSON.stringify(legacy, null, 2));
    const run = init();
    expect(run.status).toBe(0);
    expect(run.stdout).toContain('Already present, left as it was: PreToolUse');
    const written = JSON.parse(readFileSync(settingsFile(), 'utf8')) as typeof legacy & { hooks: Record<string, unknown[]> };
    expect(written.env).toEqual({ FOO: '1' });
    expect(written.hooks['PreToolUse']).toEqual(legacy.hooks.PreToolUse);
    expect(written.hooks['UserPromptSubmit']).toEqual([{ hooks: [guardHook] }]);
    expect(written.hooks['PostToolUse']).toEqual([{ matcher: '', hooks: [guardHook] }]);
  });

  it('refuses to overwrite settings it cannot parse', () => {
    writeFileSync(settingsFile(), '{ not json');
    const run = init();
    expect(run.status).toBe(1);
    expect(readFileSync(settingsFile(), 'utf8')).toBe('{ not json');
  });
});
