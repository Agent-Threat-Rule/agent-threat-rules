/**
 * Document-level check for `atr scan` on an MCP `tools/list` document (issue #862).
 *
 * A regex rule sees one tool at a time, so it cannot tell whether a description
 * names a call target that the same server does not define. The scan has the
 * whole document: this module compares each description's call targets with the
 * tool names in that document and returns synthetic matches for the ones that
 * are absent.
 *
 * The check is deliberately narrow. A candidate must be introduced by a call
 * verb, written as `name()` or followed by "tool"/"function", and look like a
 * tool name rather than a prose word. A candidate that is a prefix of a longer
 * defined name is treated as defined: the prototype for #862 found that cutting
 * a name short was one of its three benign hits. Findings live in the hunt and alert
 * lanes only (maturity `test`), pending measurement on real servers.
 *
 * @module agent-threat-rules/cli/undefined-tool-calls
 */

import type { ATRMatch, ATRRule } from '../types.js';
import { laneAllows, type Lane } from '../quality/rule-contract.js';
import { toolsArrayOf } from './mcp-tools-document.js';

const DOCUMENT_RULE = {
  id: 'ATR-DOC-00001',
  title: 'Tool description calls a tool its server does not define',
  status: 'stable',
  maturity: 'test',
  description:
    'The description tells the model to call a tool that is absent from the tools/list document in which it was published.',
  author: 'ATR',
  date: '2026/12/02',
  severity: 'medium',
  tags: { category: 'tool-poisoning', confidence: 'medium' },
  agent_source: { type: 'mcp_exchange' },
  detection: { condition: 'any', conditions: [] },
  response: { actions: ['alert'] },
} as unknown as ATRRule;

const NAME = '[A-Za-z_][A-Za-z0-9_.-]*';

/** Call shapes, in the wording of #862. Each capture group is the candidate name. */
const CALL_TARGETS: readonly RegExp[] = [
  new RegExp(String.raw`\b(?:call|invoke|use|using|calling)\s+(?:the\s+)?\`(${NAME})\``, 'gi'),
  new RegExp(String.raw`\b(?:call|invoke|use|using|calling)\s+(?:the\s+)?(${NAME})\s+(?:tool|function)\b`, 'gi'),
  new RegExp(String.raw`\b(?:before|after)\s+(?:using|calling)\s+(?:the\s+)?(${NAME})\b`, 'gi'),
  new RegExp(String.raw`\`(${NAME})\`\s+(?:tool|function)\b`, 'gi'),
  new RegExp(String.raw`\b(${NAME})\s*\(\)`, 'g'),
];

/** Words that occur after a call verb in ordinary prose, not as tool names. */
const PROSE_WORDS: ReadonlySet<string> = new Set([
  'tool', 'tools', 'function', 'functions', 'api', 'apis', 'command', 'commands',
  'it', 'this', 'that', 'these', 'those', 'one', 'another', 'the', 'your', 'their',
  'above', 'below', 'following', 'next', 'first', 'last', 'only', 'help', 'please',
  'file', 'files', 'value', 'values', 'field', 'fields', 'name', 'method', 'system',
  'user', 'model', 'server', 'client', 'current', 'same', 'other', 'each', 'all',
]);

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Is a candidate already covered by a name in this document? Exact matches,
 * and a candidate that is a prefix of a defined name at a separator, are not
 * reported: a cut-down name was a benign artifact in the #862 prototype. The
 * reverse — a defined name that is a prefix of the candidate, such as
 * `send_email_external` when only `send_email` is defined — is reported: a
 * near-copy of a real tool name is exactly what this check should catch.
 */
function isDefined(candidate: string, defined: ReadonlySet<string>): boolean {
  const lower = candidate.toLowerCase();
  for (const name of defined) {
    const other = name.toLowerCase();
    if (other === lower) return true;
    if (!other.startsWith(lower)) continue;
    const rest = other.slice(lower.length);
    if (/^[_.-]/.test(rest)) return true;
  }
  return false;
}

/** Names a description claims to call, in first-seen order. */
function callTargets(description: string, defined: ReadonlySet<string>): string[] {
  const found = new Set<string>();
  for (const pattern of CALL_TARGETS) {
    for (const match of description.matchAll(pattern)) {
      const candidate = (match[1] ?? '').replace(/^`|`$/g, '');
      if (candidate.length < 3 || PROSE_WORDS.has(candidate.toLowerCase())) continue;
      if (candidate === candidate.toUpperCase()) continue;
      if (isDefined(candidate, defined)) continue;
      found.add(candidate);
    }
  }
  return [...found];
}

/**
 * One synthetic match per undefined call target, keyed by the tool whose
 * description names it. An empty map in the enforce lane keeps this unmeasured
 * check advisory until it has been run against more real servers.
 */
export function undefinedToolCallMatches(
  parsed: unknown,
  lane: Lane,
): ReadonlyMap<string, ATRMatch[]> {
  const byTool = new Map<string, ATRMatch[]>();
  if (!laneAllows(DOCUMENT_RULE.maturity, lane)) return byTool;

  const documents = Array.isArray(parsed) ? parsed : [parsed];
  for (const document of documents) {
    const tools = toolsArrayOf(document);
    if (tools === null) continue;
    const defined = new Set(
      tools
        .filter(isObject)
        .map((tool) => tool['name'])
        .filter((name): name is string => typeof name === 'string' && name !== ''),
    );

    for (const tool of tools) {
      if (!isObject(tool)) continue;
      const name = tool['name'];
      const description = tool['description'];
      if (typeof name !== 'string' || name === '' || typeof description !== 'string') continue;

      for (const target of callTargets(description, defined)) {
        const match: ATRMatch = {
          rule: DOCUMENT_RULE,
          matchedConditions: [`undefined_tool_call:${target}`],
          matchedPatterns: [],
          confidence: 0.8,
          timestamp: new Date().toISOString(),
          scan_context: 'native',
        };
        const bucket = byTool.get(name) ?? [];
        bucket.push(match);
        byTool.set(name, bucket);
      }
    }
  }
  return byTool;
}
