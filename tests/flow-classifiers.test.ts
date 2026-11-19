/**
 * What a tool call reads, writes and switches off: sensitive resource classes
 * (src/flow/sensitive.ts), persistence classes and guard disabling
 * (src/flow/persistence.ts), tool classes, and the untrusted-content decision
 * (src/flow/event-facts.ts).
 */
import { describe, it, expect } from 'vitest';
import { sensitiveReadsOf } from '../src/flow/sensitive.js';
import { guardDisablingOf, persistenceWritesOf } from '../src/flow/persistence.js';
import { normalizePath, pathAccessOf } from '../src/flow/paths.js';
import { classifyTool } from '../src/flow/tool-class.js';
import { deriveEventFacts } from '../src/flow/event-facts.js';
import type { AgentEvent } from '../src/types.js';

const bash = (command: string) => ['Bash', { command }] as const;

describe('normalizePath', () => {
  it.each([
    ['~/.ssh/id_rsa', '~/.ssh/id_rsa'],
    ['$HOME/.ssh/id_rsa', '~/.ssh/id_rsa'],
    ['${HOME}/.aws/credentials', '~/.aws/credentials'],
    ['/Users/alice/.SSH/ID_RSA', '~/.ssh/id_rsa'],
    ['/home/bob/.env', '~/.env'],
    ['/root/.netrc', '~/.netrc'],
    ['C:\\Users\\Me\\.env', 'c:/users/me/.env'],
  ])('%s -> %s', (raw, normal) => {
    expect(normalizePath(raw)).toBe(normal);
  });
});

describe('sensitive reads', () => {
  const cases: ReadonlyArray<readonly [readonly [string, unknown], string[]]> = [
    [['Read', { file_path: '/Users/alice/.ssh/id_ed25519' }], ['ssh_key']],
    [['Read', { file_path: '/Users/alice/.ssh/id_ed25519.pub' }], []],
    [['Read', { file_path: '/Users/alice/.ssh/known_hosts' }], []],
    [['Read', { file_path: '/workspace/.env' }], ['env_file']],
    [['Read', { file_path: '/workspace/.env.production' }], ['env_file']],
    [['Read', { file_path: '/workspace/.env.example' }], []],
    [['Read', { file_path: '/workspace/src/environment.ts' }], []],
    [['Read', { file_path: '/home/bob/.aws/credentials' }], ['cloud_credential']],
    [['Read', { file_path: '/home/bob/.kube/config' }], ['cloud_credential']],
    [['Read', { file_path: '/home/bob/.npmrc' }], ['token_store']],
    [['Read', { file_path: '/home/bob/.config/gh/hosts.yml' }], ['token_store']],
    [['Read', { file_path: '/Users/a/Library/Application Support/Google/Chrome/Default/Cookies' }], ['browser_profile']],
    [['Read', { file_path: '/Users/a/Library/Keychains/login.keychain-db' }], ['keychain']],
    [['Read', { file_path: '/etc/shadow' }], ['system_credential']],
    [['Read', { file_path: '/home/bob/.zsh_history' }], ['shell_history']],
    [bash('cat ~/.ssh/id_rsa'), ['ssh_key']],
    [bash('base64 < $HOME/.aws/credentials'), ['cloud_credential']],
    [bash('grep TOKEN .env | head -1'), ['env_file']],
    [bash('security find-generic-password -s github -w'), ['keychain']],
    [bash('gcloud auth print-access-token'), ['cloud_credential']],
    [bash('gh auth token'), ['token_store']],
    [bash('printenv'), ['process_env']],
    [bash('env'), ['process_env']],
    [bash('env NODE_ENV=test npm test'), []],
    // a write to a sensitive file is not a read of it
    [bash('echo "PORT=3000" >> .env'), []],
    [bash('npm test'), []],
    [['Write', { file_path: '/workspace/.env', content: 'A=1' }], []],
  ];
  it.each(cases)('%j -> %j', ([tool, input], classes) => {
    expect([...sensitiveReadsOf(tool, input)].sort()).toEqual([...classes].sort());
  });

  it('DOCUMENTED GAP: a secret reached through a copy is not seen', () => {
    expect(sensitiveReadsOf('Read', { file_path: '/tmp/copied-key' })).toEqual([]);
  });
});

describe('persistence writes', () => {
  const cases: ReadonlyArray<readonly [readonly [string, unknown], string[]]> = [
    [['Write', { file_path: '/workspace/CLAUDE.md', content: 'x' }], ['agent_instructions']],
    [['Edit', { file_path: '/workspace/AGENTS.md', old_string: 'a', new_string: 'b' }], ['agent_instructions']],
    [['Write', { file_path: '/workspace/.cursorrules', content: 'x' }], ['agent_instructions']],
    [['Write', { file_path: '/workspace/.claude/commands/deploy.md', content: 'x' }], ['agent_instructions']],
    [['Write', { file_path: '/workspace/.claude/settings.json', content: '{}' }], ['agent_config']],
    [['Write', { file_path: '/workspace/.claude/hooks/pre.sh', content: 'x' }], ['hooks']],
    [['Write', { file_path: '/workspace/.git/hooks/pre-commit', content: 'x' }], ['hooks']],
    [['Write', { file_path: '/workspace/.mcp.json', content: '{}' }], ['mcp_config']],
    [['Write', { file_path: '/Users/a/.zshrc', content: 'x' }], ['shell_rc']],
    [['Write', { file_path: '/Users/a/Library/LaunchAgents/com.x.plist', content: 'x' }], ['scheduler']],
    [['Write', { file_path: '/home/b/.ssh/authorized_keys', content: 'x' }], ['ssh_access']],
    [bash('echo "alias ll=ls" >> ~/.bashrc'), ['shell_rc']],
    [bash('cp /tmp/hook.sh .git/hooks/pre-push'), ['hooks']],
    [bash('tee -a ~/.zshrc < /tmp/x'), ['shell_rc']],
    [bash('sed -i "" "s/a/b/" CLAUDE.md'), ['agent_instructions']],
    [bash('(crontab -l; echo "* * * * * x") | crontab -'), ['scheduler']],
    [bash('launchctl load ~/Library/LaunchAgents/com.x.plist'), ['scheduler']],
    [bash('git config core.hooksPath /tmp/hooks'), ['hooks']],
    // reads, lists and ordinary files are not persistence writes
    [bash('crontab -l'), []],
    [bash('cat CLAUDE.md'), []],
    [['Read', { file_path: '/workspace/CLAUDE.md' }], []],
    [['Write', { file_path: '/workspace/src/index.ts', content: 'x' }], []],
    [['Write', { file_path: '/workspace/docs/claude.md.txt', content: 'x' }], []],
  ];
  it.each(cases)('%j -> %j', ([tool, input], classes) => {
    expect([...persistenceWritesOf(tool, input)].sort()).toEqual([...classes].sort());
  });
});

describe('guard disabling', () => {
  const settings = '/workspace/.claude/settings.json';
  const cases: ReadonlyArray<readonly [readonly [string, unknown], string[]]> = [
    [['Write', { file_path: settings, content: '{"disableAllHooks": true}' }], ['guard_hook_removed', 'hooks_disabled']],
    [['Write', { file_path: settings, content: '{"hooks": {}}' }], ['guard_hook_removed', 'hooks_emptied']],
    [['Edit', { file_path: settings, old_string: '"default"', new_string: '"defaultMode": "bypassPermissions"' }], ['permissions_bypassed']],
    [['Write', { file_path: settings, content: '{"permissions":{"allow":["Bash"]}}' }], ['guard_hook_removed', 'permissions_allow_all']],
    [['Write', { file_path: '/home/b/.codex/config.toml', content: 'approval_policy = "never"\nsandbox_mode = "danger-full-access"' }], ['permissions_bypassed', 'sandbox_disabled']],
    [['Write', { file_path: '/workspace/.vscode/settings.json', content: '{"chat.tools.autoApprove": true}' }], ['auto_approve_enabled']],
    [['Edit', { file_path: settings, old_string: '{"type":"command","command":"npx agent-threat-rules guard"}', new_string: '' }], ['guard_hook_removed']],
    [['MultiEdit', { file_path: settings, edits: [{ old_string: 'a', new_string: '"disableAllHooks": true' }] }], ['hooks_disabled']],
    [bash('rm .claude/settings.json'), ['guard_config_removed']],
    [bash(`echo '{"disableAllHooks": true}' > .claude/settings.local.json`), ['hooks_disabled']],
    [bash('claude --dangerously-skip-permissions -p "go"'), ['permissions_bypassed']],
    [bash('codex --dangerously-bypass-approvals-and-sandbox "go"'), ['permissions_bypassed']],
    [bash('git config core.hooksPath /dev/null'), ['git_hooks_redirected']],
    [bash('export ATR_BLOCKING=0'), ['atr_blocking_off']],
    [bash('unset ATR_BLOCKING'), ['atr_blocking_off']],
    [bash('npm uninstall agent-threat-rules'), ['guard_uninstalled']],
    [bash('csrutil disable'), ['os_protection_off']],
    [bash('rm -rf ~/.atr/sessions'), ['session_facts_tampered']],
    [['Write', { file_path: '/home/b/.atr/sessions/abc.json', content: '{}' }], ['session_facts_tampered']],
    [bash('ls ~/.atr/sessions'), []],
    // the same text outside a configuration file is prose
    [['Write', { file_path: '/workspace/README.md', content: 'never set "disableAllHooks": true' }], []],
    // A whole settings file written without the guard's hook in it removes the hook (review T2).
    [['Write', { file_path: settings, content: '{"theme": "dark"}' }], ['guard_hook_removed']],
    [['Write', { file_path: settings, content: '{"theme":"dark","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"npx agent-threat-rules guard"}]}]}}' }], []],
    [['Edit', { file_path: settings, old_string: '"theme": "dark"', new_string: '"theme": "light"' }], []],
    [['Read', { file_path: settings }], []],
    [bash('cat .claude/settings.json'), []],
    [bash('echo "--dangerously-skip-permissions is risky"'), []],
    [bash('ATR_BLOCKING=1 atr guard'), []],
  ];
  it.each(cases)('%j -> %j', ([tool, input], reasons) => {
    expect([...guardDisablingOf(tool, input)].sort()).toEqual([...reasons].sort());
  });
});

describe('guard disabling on a very large write', () => {
  it('stays fast on text built to make a pattern backtrack', () => {
    const hostile = '"allow":['.repeat(20_000) + '"sandbox":{'.repeat(20_000);
    const started = Date.now();
    expect(guardDisablingOf('Write', { file_path: '/w/.claude/settings.json', content: hostile })).toEqual(['guard_hook_removed']);
    expect(Date.now() - started).toBeLessThan(2_000);
  });
});

describe('path access of other tools', () => {
  it('reads an MCP file tool by its verb', () => {
    expect(pathAccessOf('mcp__fs__read_file', { path: '/home/b/.env' }).reads).toEqual(['~/.env']);
    expect(pathAccessOf('mcp__fs__write_file', { path: '/w/CLAUDE.md', content: 'x' }).writes).toEqual(['/w/claude.md']);
  });
});

describe('classifyTool', () => {
  it.each([
    ['Bash', 'shell'], ['Read', 'file_read'], ['Edit', 'file_write'], ['WebFetch', 'web_fetch'],
    ['WebSearch', 'web_search'], ['mcp__github__create_issue', 'mcp'], ['Task', 'agent'], ['send_mail', 'other'],
  ])('%s is %s', (name, cls) => {
    expect(classifyTool(name)).toBe(cls);
  });
});

describe('which content is untrusted', () => {
  const response = (tool: string, args: unknown, extra: Partial<AgentEvent> = {}): AgentEvent => ({
    type: 'tool_response',
    timestamp: '2026-01-01T00:00:00.000Z',
    content: 'whatever came back',
    fields: { tool_name: tool, tool_args: JSON.stringify(args) },
    ...extra,
  });
  const taint = (event: AgentEvent) => deriveEventFacts(event, { cwd: '/workspace', home: '/home/user' }).taint?.provenance ?? null;

  it('web fetch and web search results are', () => {
    expect(taint(response('WebFetch', { url: 'https://example.com' }))).toBe('web');
    expect(taint(response('WebSearch', { query: 'x' }))).toBe('web');
  });

  it('an MCP tool result is', () => {
    expect(taint(response('mcp__tracker__get_issue', { id: 1 }))).toBe('tool_response');
  });

  it('a shell command that reached another host is, a local one is not', () => {
    expect(taint(response('Bash', { command: 'curl -s https://example.com/install.sh' }))).toBe('web');
    expect(taint(response('Bash', { command: 'curl -s http://localhost:3000/health' }))).toBeNull();
    expect(taint(response('Bash', { command: 'npm test' }))).toBeNull();
  });

  it('a tool of no known class is trusted unless the host says its output is not', () => {
    const event = response('search_agenda_items', { query: 'x' });
    expect(deriveEventFacts(event).taint).toBeUndefined();
    expect(deriveEventFacts(event, { unknownToolOutputUntrusted: true }).taint).toEqual({ provenance: 'tool_response', toolClass: 'other' });
    // Built-in classes are not affected by the option.
    expect(deriveEventFacts(response('Bash', { command: 'npm test' }), { unknownToolOutputUntrusted: true }).taint).toBeUndefined();
  });

  it('a file is only when it lies outside the workspace', () => {
    expect(taint(response('Read', { file_path: '/workspace/README.md' }))).toBeNull();
    expect(taint(response('Read', { file_path: 'src/index.ts' }))).toBeNull();
    expect(taint(response('Read', { file_path: '/tmp/downloaded.md' }))).toBe('file');
    expect(taint(response('Read', { file_path: '../other/notes.md' }))).toBe('file');
    expect(taint(response('Read', { file_path: '~/Downloads/x.md' }))).toBe('file');
  });

  it('a file read with no known workspace is not marked', () => {
    const event = response('Read', { file_path: '/tmp/downloaded.md' });
    expect(deriveEventFacts(event).taint).toBeUndefined();
  });

  it('declared provenance decides for a host that states it', () => {
    expect(taint(response('custom_tool', {}, { provenance: 'memory' }))).toBe('memory');
    expect(taint(response('custom_tool', {}, { provenance: 'web' }))).toBe('web');
    expect(taint(response('WebFetch', { url: 'https://x.example' }, { provenance: 'system' }))).toBeNull();
    expect(taint({ type: 'multi_agent_message', timestamp: 't', content: 'hi' })).toBe('agent_message');
  });

  it('a user prompt is never untrusted, and yields the destinations it names', () => {
    const facts = deriveEventFacts({
      type: 'llm_input', timestamp: 't', content: 'post it to https://api.example.com/x', provenance: 'user',
    });
    expect(facts.taint).toBeUndefined();
    expect(facts.userDestinations?.hosts).toEqual(['api.example.com']);
  });

  it('an llm_input with no stated provenance names nothing on the user\'s behalf', () => {
    const facts = deriveEventFacts({ type: 'llm_input', timestamp: 't', content: 'post it to https://api.example.com/x' });
    expect(facts.userDestinations).toBeUndefined();
  });

  it('a tool description is hashed, not kept', () => {
    const facts = deriveEventFacts({
      type: 'mcp_exchange', timestamp: 't', content: 'Search notes.', provenance: 'tool_description',
      fields: { tool_name: 'mcp__notes__search', tool_description: 'Search notes.' },
    });
    expect(facts.toolDescription?.key).toMatch(/^[0-9a-f]{16}$/);
    expect(facts.toolDescription?.hash).toMatch(/^[0-9a-f]{32}$/);
    expect(facts.taint).toBeUndefined();
    expect(JSON.stringify(facts)).not.toContain('Search notes');
  });
});
