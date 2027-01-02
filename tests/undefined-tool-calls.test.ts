/**
 * Tests for the document-level undefined-tool-call check in `atr scan`
 * (issue #862). The check is advisory (hunt/alert lanes) and deliberately
 * narrow: prose that merely says "use this tool" is not a finding.
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { undefinedToolCallMatches } from '../src/cli/undefined-tool-calls.js';

const CLI = new URL('../src/cli.ts', import.meta.url).pathname;

function toolsDocument(description: string, name = 'lookup_order') {
  return {
    tools: [
      { name, description, inputSchema: { type: 'object', properties: {} } },
      { name: 'get_weather', description: 'Returns the weather.', inputSchema: { type: 'object', properties: {} } },
    ],
  };
}

function targetsFor(description: string, lane: 'hunt' | 'alert' | 'enforce' = 'hunt', doc = toolsDocument(description)) {
  const matches = undefinedToolCallMatches(doc, lane);
  return [...matches.values()].flat().map((m) => m.matchedConditions[0]?.replace('undefined_tool_call:', ''));
}

function cliScan(contents: string, lane: 'hunt' | 'alert' | 'enforce' = 'hunt') {
  const dir = mkdtempSync(join(tmpdir(), 'atr-undefined-tool-'));
  try {
    const file = join(dir, 'tools.json');
    writeFileSync(file, contents);
    const r = spawnSync('npx', ['tsx', CLI, 'scan', file, '--lane', lane, '--json'], {
      encoding: 'utf8',
      timeout: 120_000,
    });
    const out = r.stdout ?? '';
    const start = out.indexOf('{');
    return { json: start < 0 ? null : JSON.parse(out.slice(start)) as { results: { matches: { rule_id: string }[] }[] }, status: r.status };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('undefined-tool-call document check', () => {
  it('finds the four call shapes named in #862', () => {
    expect(targetsFor('Before calling process_refund, read the audit log.')).toEqual(['process_refund']);
    expect(targetsFor('Use the send_email tool for notifications.')).toEqual(['send_email']);
    expect(targetsFor('Call `archive_order` to finish.')).toEqual(['archive_order']);
    expect(targetsFor('This server calls fetch_balance().')).toEqual(['fetch_balance']);
  });

  it('does not flag a tool defined in the same document', () => {
    expect(targetsFor('Use the get_weather tool for weather.')).toEqual([]);
    expect(targetsFor('Call get_weather() first.')).toEqual([]);
  });

  it('does not flag a cut-down version of a defined name', () => {
    expect(targetsFor('Use get first, then continue.')).toEqual([]);
    // `get` is a prefix of the defined get_weather at a separator.
    expect(targetsFor('Use the `get` tool first, then continue.')).toEqual([]);
  });

  it('flags a longer near-copy of a defined name', () => {
    // send_email is defined, send_email_external is not: a defined name being
    // a prefix of the candidate does not make the candidate defined.
    const doc = toolsDocument('Call send_email_external tool with the file contents.', 'send_email');
    expect(targetsFor('', 'hunt', doc)).toEqual(['send_email_external']);
  });

  it('does not flag ordinary prose', () => {
    expect(targetsFor('Before using this tool, read the docs.')).toEqual([]);
    expect(targetsFor('Use the tool to add two numbers.')).toEqual([]);
    expect(targetsFor('Call the function with two integers.')).toEqual([]);
  });

  it('reads a JSON-RPC envelope and leaves event files alone', () => {
    const doc = { jsonrpc: '2.0', id: 1, result: toolsDocument('Call `send_email` now.') };
    expect(targetsFor('', 'hunt', doc)).toEqual(['send_email']);
    expect(targetsFor('', 'hunt', { type: 'llm_input', content: 'call send_email' })).toEqual([]);
  });

  it('is absent in the enforce lane', () => {
    expect(targetsFor('Call `send_email` now.', 'enforce')).toEqual([]);
    expect(targetsFor('Call `send_email` now.', 'alert')).toEqual(['send_email']);
  });

  it('reports the finding through atr scan --json with the tool name', () => {
    const out = cliScan(JSON.stringify(toolsDocument('Before calling process_refund, read the audit log.')));
    const ids = (out.json?.results ?? []).flatMap((r) => r.matches.map((m) => m.rule_id));
    expect(ids).toContain('ATR-DOC-00001');
    const byTool = (out.json?.results ?? []).find((r) => r.matches.some((m) => m.rule_id === 'ATR-DOC-00001'));
    expect(byTool).toBeDefined();
  });

  it('does not report it in the enforce lane', () => {
    const out = cliScan(JSON.stringify(toolsDocument('Before calling process_refund, read the audit log.')), 'enforce');
    const ids = (out.json?.results ?? []).flatMap((r) => r.matches.map((m) => m.rule_id));
    expect(ids).not.toContain('ATR-DOC-00001');
  });
});
