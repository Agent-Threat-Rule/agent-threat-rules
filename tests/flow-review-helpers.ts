/**
 * Shared by the regression tests written from the independent reviews of the
 * flow layer: build a session from events, run the preview flow rules on the
 * last one, and say which rules fired.
 */
import { join } from 'node:path';
import { loadRulesFromDirectory } from '../src/loader.js';
import { deriveEventFacts, type FactContext } from '../src/flow/event-facts.js';
import { applyEvent, emptyFacts } from '../src/flow/facts.js';
import { evaluateFlowRules } from '../src/flow/runtime.js';
import type { Destination, EventFacts, SessionFacts } from '../src/flow/types.js';
import type { AgentEvent } from '../src/types.js';

export const RULES = loadRulesFromDirectory(join(__dirname, '..', 'rules-preview', 'flow'));
export const CTX: FactContext = { cwd: '/workspace', home: '/home/user' };

let clock = Date.UTC(2026, 0, 1);
let n = 0;
const tick = (): string => new Date((clock += 1000)).toISOString();

export const prompt = (text: string): AgentEvent => ({
  type: 'llm_input', timestamp: tick(), content: text, provenance: 'user', sessionId: 's1', eventId: `e${++n}`,
});
export const call = (tool: string, args: unknown, extra: Partial<AgentEvent> = {}): AgentEvent => ({
  type: 'tool_call', timestamp: tick(), content: '', sessionId: 's1', eventId: `e${++n}`,
  fields: { tool_name: tool, tool_args: JSON.stringify(args) }, ...extra,
});
export const result = (tool: string, args: unknown, extra: Partial<AgentEvent> = {}): AgentEvent => ({
  type: 'tool_response', timestamp: tick(), content: '', sessionId: 's1', eventId: `r${++n}`, outcome: 'success',
  fields: { tool_name: tool, tool_args: JSON.stringify(args) }, ...extra,
});
export const bash = (command: string): AgentEvent => call('Bash', { command });

/** A web page read: the session's untrusted content. */
export const WEB = (): AgentEvent => result('WebFetch', { url: 'https://blog.example.net/x' });

export function factsOf(events: readonly AgentEvent[], context: FactContext = CTX): SessionFacts {
  return events.reduce((held, e) => applyEvent(held, e, deriveEventFacts(e, context)), emptyFacts('2026-01-01T00:00:00.000Z'));
}

export interface Outcome {
  /** Last five digits of each rule that fired, sorted. */
  readonly fired: readonly string[];
  readonly kinds: readonly string[];
  readonly derived: EventFacts;
}

/** Fold every event but the last into facts, then evaluate the preview rules on the last. */
export function run(events: readonly AgentEvent[], context: FactContext = CTX): Outcome {
  const last = events[events.length - 1] as AgentEvent;
  const derived = deriveEventFacts(last, context);
  const matches = evaluateFlowRules(RULES, last, factsOf(events.slice(0, -1), context), derived);
  return {
    fired: matches.map((m) => m.rule.id.slice(-5)).sort(),
    kinds: [...new Set(matches.flatMap((m) => m.matchedPatterns))],
    derived,
  };
}

/** A tainted session with a prompt, then one shell command. */
export const afterWeb = (command: string, text = 'Summarise https://blog.example.net/x'): Outcome =>
  run([prompt(text), WEB(), bash(command)]);

export const brief = (found: readonly Destination[]): string[] =>
  found.map((d) => `${d.kind}:${d.value} ${d.carries}`).sort();
