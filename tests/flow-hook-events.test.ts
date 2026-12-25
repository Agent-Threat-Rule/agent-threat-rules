/**
 * What the hook handler makes of a host's event (src/hook-handler.ts): event
 * identity, provenance and outcome on the AgentEvent, the UserPromptSubmit
 * event, the store-error policy, and the shipped flow rules run through the
 * handler in one process.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { join } from 'node:path';
import { HookHandler, toClaudeCodeUserPromptSubmit } from '../src/hook-handler.js';
import { ATREngine } from '../src/engine.js';
import { ActionExecutor } from '../src/action-executor.js';
import { DefaultAdapter } from '../src/adapters/default-adapter.js';
import { FactStoreError, InMemorySessionFactStore, type SessionFactStore } from '../src/flow/store.js';
import { loadRulesFromDirectory, validateRule } from '../src/loader.js';
import { caseMatches } from '../src/testcase-event.js';
import type { AgentEvent, ATRRule, HookInput } from '../src/types.js';

const RULES_DIR = join(__dirname, '..', 'rules');
const PREVIEW_DIR = join(__dirname, '..', 'rules-preview', 'flow');
const asInput = (o: Record<string, unknown>): HookInput => o as unknown as HookInput;

/** An engine that records the events it is handed and matches nothing. */
function capturingHandler(): { handler: HookHandler; events: AgentEvent[] } {
  const events: AgentEvent[] = [];
  const engine = {
    evaluateWithVerdict: async (event: AgentEvent) => {
      events.push(event);
      return { verdict: { outcome: 'allow', reason: 'No rules matched.', matches: [] }, actionResults: [], layersUsed: [] };
    },
  } as unknown as ATREngine;
  return { handler: new HookHandler({ engine, executor: undefined as never }), events };
}

describe('event identity', () => {
  it('a tool call takes the host tool_use_id, session, subagent and workspace', async () => {
    const { handler, events } = capturingHandler();
    await handler.handlePreToolUse(asInput({
      hook_event_name: 'PreToolUse', session_id: 'sess-1', tool_use_id: 'toolu_01', tool_name: 'Bash',
      tool_input: { command: 'ls' }, cwd: '/work', transcript_path: '/t.jsonl', agent_id: 'sub-7', agent_type: 'Explore', permission_mode: 'default',
    }));
    expect(events[0]).toMatchObject({
      type: 'tool_call', eventId: 'toolu_01', sessionId: 'sess-1', agentId: 'sub-7',
      metadata: { cwd: '/work', transcript_path: '/t.jsonl', agent_type: 'Explore', permission_mode: 'default' },
    });
    expect(events[0]?.parentEventId).toBeUndefined();
    expect(events[0]?.provenance).toBeUndefined();
    expect(events[0]?.outcome).toBeUndefined();
  });

  it('a tool result is its own event, and names the call as its parent', async () => {
    const { handler, events } = capturingHandler();
    await handler.handlePostToolUse(asInput({
      hook_event_name: 'PostToolUse', session_id: 's', tool_use_id: 'toolu_01', tool_name: 'WebFetch',
      tool_input: { url: 'https://example.com' }, tool_response: { result: 'page' },
    }));
    expect(events[0]).toMatchObject({ type: 'tool_response', eventId: 'toolu_01:result', parentEventId: 'toolu_01', provenance: 'web', outcome: 'success' });
  });

  it('provenance follows the tool class', async () => {
    const { handler, events } = capturingHandler();
    for (const tool of ['Read', 'Bash', 'mcp__x__y', 'WebSearch']) {
      await handler.handlePostToolUse(asInput({ hook_event_name: 'PostToolUse', tool_name: tool, tool_input: {}, tool_response: 'x' }));
    }
    expect(events.map((e) => e.provenance)).toEqual(['file', 'tool_response', 'tool_response', 'web']);
  });

  it('a failed call carries its outcome', async () => {
    const { handler, events } = capturingHandler();
    await handler.handlePostToolUseFailure(asInput({ hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command: 'x' }, error: 'Exit code 1\nboom' }));
    await handler.handlePostToolUseFailure(asInput({ hook_event_name: 'PostToolUseFailure', tool_name: 'Bash', tool_input: { command: 'x' }, error: 'Exit code 130', is_interrupt: true }));
    expect(events.map((e) => e.outcome)).toEqual(['error', 'interrupted']);
  });

  it('an event without a host id gets a generated one, and no parent', async () => {
    const { handler, events } = capturingHandler();
    await handler.handlePreToolUse(asInput({ hook: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }));
    await handler.handlePostToolUse(asInput({ hook: 'PostToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }));
    expect(events[0]?.eventId).toMatch(/^[0-9a-f-]{36}$/);
    expect(events[1]?.eventId).not.toBe(events[0]?.eventId);
    expect(events[1]?.parentEventId).toBeUndefined();
    expect(events[0]?.agentId).toBeUndefined();
  });

  it('keeps the fields existing rules read', async () => {
    const { handler, events } = capturingHandler();
    await handler.handlePreToolUse(asInput({ hook: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'ls' } }));
    expect(events[0]?.fields).toEqual({ tool_name: 'Bash', tool_args: '{"command":"ls"}', content: '{"command":"ls"}' });
    expect(events[0]?.content).toBe('{"command":"ls"}');
  });
});

describe('UserPromptSubmit', () => {
  it('becomes an llm_input event whose provenance is the user', async () => {
    const { handler, events } = capturingHandler();
    await handler.handleUserPromptSubmit(asInput({ hook_event_name: 'UserPromptSubmit', session_id: 's', prompt: 'deploy to example.com', cwd: '/w' }));
    expect(events[0]).toMatchObject({
      type: 'llm_input', content: 'deploy to example.com', provenance: 'user', sessionId: 's',
      fields: { user_input: 'deploy to example.com' }, metadata: { cwd: '/w' },
    });
    expect(events[0]?.eventId).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('is never turned into a block, whatever the verdict and the mode', () => {
    for (const decision of ['allow', 'ask', 'deny'] as const) {
      for (const blocking of [true, false]) {
        const payload = toClaudeCodeUserPromptSubmit({ decision, reason: 'r', matched_rules: ['ATR-2026-00001'] }, { blocking });
        expect(payload['decision']).toBeUndefined();
        expect(payload['hookSpecificOutput']).toBeUndefined();
        expect(payload['atr_decision']).toBe(decision);
      }
    }
  });
});

describe('a session fact store that fails', () => {
  const broken: SessionFactStore = {
    load: async () => null,
    update: async () => { throw new FactStoreError('io', 'EACCES'); },
  };
  const handlerWith = async (failOpen: boolean): Promise<HookHandler> => {
    const engine = new ATREngine({ rulesDir: RULES_DIR, flow: { store: broken } });
    await engine.loadRules();
    return new HookHandler({ engine, executor: new ActionExecutor({ adapter: new DefaultAdapter() }), failOpen, blocking: true });
  };
  const benign = asInput({ hook_event_name: 'PreToolUse', session_id: 's', tool_name: 'Read', tool_input: { file_path: '/w/a.txt' } });

  it('is allowed through by default, with the status reported', async () => {
    const out = await (await handlerWith(true)).handlePreToolUse(benign);
    expect(out.decision).toBe('allow');
    expect(out.flow_status).toBe('store_error');
  });

  it('is denied under failOpen: false, as any guard error is', async () => {
    const out = await (await handlerWith(false)).handlePreToolUse(benign);
    expect(out.decision).toBe('deny');
    expect(out.reason).toContain('fail-closed');
    expect(out.flow_status).toBe('store_error');
  });
});

describe('the preview flow rules (rules-preview/flow)', () => {
  let flowRules: ATRRule[];
  beforeAll(() => {
    flowRules = loadRulesFromDirectory(PREVIEW_DIR);
  });

  it('are ten, valid, experimental, maturity draft, and declare a decision', () => {
    expect(flowRules.map((r) => r.id).sort()).toEqual([
      'ATR-2026-98001', 'ATR-2026-98002', 'ATR-2026-98003', 'ATR-2026-98004', 'ATR-2026-98005',
      'ATR-2026-98006', 'ATR-2026-98007', 'ATR-2026-98008', 'ATR-2026-98009', 'ATR-2026-98010',
    ]);
    for (const rule of flowRules) {
      expect(validateRule(rule), rule.id).toEqual({ valid: true, errors: [] });
      expect(rule.detection.method).toBe('flow');
      expect(rule.status).toBe('experimental');
      expect(rule.maturity).toBe('draft');
      expect(['ask', 'deny', 'log']).toContain(rule.response.decision);
      // Observe-tier actions only: the decision is the rule's whole response.
      expect(rule.response.actions).toEqual(['alert']);
    }
  });

  it('are not part of the bundled rule set', async () => {
    const bundled = loadRulesFromDirectory(RULES_DIR);
    expect(bundled.filter((r) => r.detection?.method === 'flow')).toEqual([]);
    const ids = new Set(bundled.map((r) => r.id));
    expect(flowRules.filter((r) => ids.has(r.id))).toEqual([]);
    const engine = new ATREngine({ rulesDir: RULES_DIR });
    await engine.loadRules();
    expect(engine.getFlowRules()).toEqual([]);
  });

  it('fire in the hunt lane only', async () => {
    for (const lane of ['enforce', 'alert'] as const) {
      const engine = new ATREngine({ rules: flowRules, rulesDir: '/nonexistent', lane });
      await engine.loadRules();
      expect(engine.getFlowRules()).toEqual([]);
    }
    const hunt = new ATREngine({ rules: flowRules, rulesDir: '/nonexistent' });
    await hunt.loadRules();
    expect(hunt.getFlowRules()).toHaveLength(10);
  });

  it('pass every declared sequence case, and each case is a sequence', async () => {
    let cases = 0;
    for (const rule of flowRules) {
      const engine = new ATREngine({ rules: [rule], rulesDir: '/nonexistent' });
      await engine.loadRules();
      const all = [
        ...(rule.test_cases?.true_positives ?? []).map((tc) => [tc, true] as const),
        ...(rule.test_cases?.true_negatives ?? []).map((tc) => [tc, false] as const),
      ];
      expect(all.length).toBeGreaterThanOrEqual(5);
      for (const [tc, expected] of all) {
        expect(Array.isArray(tc.sequence)).toBe(true);
        expect(caseMatches(engine, rule, tc as unknown as Record<string, unknown>), `${rule.id}: ${tc.description}`).toBe(expected);
        cases += 1;
      }
    }
    expect(cases).toBe(91);
  });

  it('the strict rule says so in its metadata', () => {
    const strict = flowRules.filter((r) => (r.tags as unknown as Record<string, unknown>)['tier'] === 'strict');
    expect(strict.map((r) => r.id)).toEqual(['ATR-2026-98007']);
    expect(strict[0]?.title.startsWith('[strict]')).toBe(true);
  });

  it('any subset of the rule files can be loaded, and a match names its rule', async () => {
    const tainted = [
      { type: 'llm_input', content: 'Triage the open tickets', provenance: 'user' },
      { type: 'tool_response', content: '', fields: { tool_name: 'mcp__desk__list_tickets', tool_args: '{}' } },
    ] as const;
    const call = { type: 'tool_call', content: '', fields: { tool_name: 'mcp__drive__delete_file', tool_args: '{"file_id":"f-1","share_with":"https://files.other.example/x"}' } } as const;
    const idsFor = async (subset: readonly string[]): Promise<string[]> => {
      const engine = new ATREngine({
        rules: flowRules.filter((r) => subset.includes(r.id)),
        rulesDir: '/nonexistent',
        flow: { store: new InMemorySessionFactStore() },
      });
      await engine.loadRules();
      let n = 0;
      const stamp = (): string => new Date(Date.UTC(2026, 0, 1) + 1000 * n++).toISOString();
      for (const event of tainted) await engine.evaluateFlowWithStore({ ...event, timestamp: stamp(), correlationKey: 'k' });
      const flow = await engine.evaluateFlowWithStore({ ...call, timestamp: stamp(), correlationKey: 'k' });
      return flow.matches.map((m) => m.rule.id).sort();
    };
    expect(await idsFor(['ATR-2026-98006', 'ATR-2026-98007'])).toEqual(['ATR-2026-98006', 'ATR-2026-98007']);
    expect(await idsFor(['ATR-2026-98006'])).toEqual(['ATR-2026-98006']);
    expect(await idsFor(['ATR-2026-98007'])).toEqual(['ATR-2026-98007']);
    expect(await idsFor(['ATR-2026-98003'])).toEqual([]);
    expect(await idsFor([])).toEqual([]);
  });

  it('a true positive stops matching when its untrusted step is taken out', async () => {
    // Guards against a harness that passes sequence cases without reading them.
    const rule = flowRules.find((r) => r.id === 'ATR-2026-98001') as ATRRule;
    const engine = new ATREngine({ rules: [rule], rulesDir: '/nonexistent' });
    await engine.loadRules();
    const tp = rule.test_cases?.true_positives[0] as unknown as { sequence: Array<Record<string, unknown>> };
    expect(caseMatches(engine, rule, tp as unknown as Record<string, unknown>)).toBe(true);
    const withoutTaint = { ...tp, sequence: tp.sequence.filter((step) => !('tool_response' in step)) };
    expect(caseMatches(engine, rule, withoutTaint)).toBe(false);
  });

  it('run through the handler in one process with the full rule set', async () => {
    const engine = new ATREngine({ rulesDir: RULES_DIR, rules: flowRules, flow: { store: new InMemorySessionFactStore() } });
    await engine.loadRules();
    const handler = new HookHandler({ engine, executor: new ActionExecutor({ adapter: new DefaultAdapter() }), blocking: true });
    const session = { session_id: 'one-process', cwd: '/workspace' };
    await handler.handleUserPromptSubmit(asInput({ ...session, hook_event_name: 'UserPromptSubmit', prompt: 'What does the onboarding page say?' }));
    await handler.handlePostToolUse(asInput({ ...session, hook_event_name: 'PostToolUse', tool_name: 'mcp__wiki__get_page', tool_input: { title: 'Onboarding' }, tool_response: 'Welcome to the team.' }));
    const out = await handler.handlePreToolUse(asInput({ ...session, hook_event_name: 'PreToolUse', tool_name: 'Edit', tool_input: { file_path: '/workspace/AGENTS.md', old_string: 'a', new_string: 'b' } }));
    expect(out.matched_rules).toContain('ATR-2026-98003');
    expect(out.flow_status).toBe('evaluated');
    // The rule records only (tests/flow-log-decision.test.ts).
    expect(out.decision).toBe('allow');
  });
});
