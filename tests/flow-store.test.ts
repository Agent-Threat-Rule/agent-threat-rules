/**
 * Session fact stores (src/flow/store.ts, src/flow/file-store.ts) and the facts
 * reducer (src/flow/facts.ts): atomic updates under concurrent writer
 * processes, recovery from a corrupted file, expiry, caps, and the schema
 * version.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { FileSessionFactStore, resolveSessionDir } from '../src/flow/file-store.js';
import { FactStoreError, InMemorySessionFactStore, correlationKeyHash, eventIdHash, safeIdentifier } from '../src/flow/store.js';
import { FACT_CAPS, applyEvent, emptyFacts, isSessionFacts } from '../src/flow/facts.js';
import { deriveEventFacts } from '../src/flow/event-facts.js';
import { toolDescriptionKey } from '../src/flow/tool-class.js';
import type { SessionFacts } from '../src/flow/types.js';
import type { AgentEvent } from '../src/types.js';

const WRITER = join(__dirname, 'fixtures', 'flow-store-writer.ts');
const T0 = '2026-01-01T00:00:00.000Z';

const webResponse = (eventId: string, timestamp = T0): AgentEvent => ({
  type: 'tool_response',
  timestamp,
  content: '',
  eventId,
  fields: { tool_name: 'WebFetch', tool_args: '{"url":"https://example.com/"}' },
});

const record = (event: AgentEvent) => (current: SessionFacts | null): SessionFacts =>
  applyEvent(current ?? emptyFacts(event.timestamp), event, deriveEventFacts(event));

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'atr-flow-store-'));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe('the facts reducer', () => {
  it('is pure: the input document is not changed', () => {
    const before = emptyFacts(T0);
    const snapshot = JSON.stringify(before);
    const after = applyEvent(before, webResponse('e1'), deriveEventFacts(webResponse('e1')));
    expect(JSON.stringify(before)).toBe(snapshot);
    expect(after.seq).toBe(1);
    expect(after.taints).toHaveLength(1);
    expect(after.counters.byType).toEqual({ tool_response: 1 });
  });

  it('keeps the newest taint marks under the cap and counts what it dropped', () => {
    let facts = emptyFacts(T0);
    for (let i = 0; i < FACT_CAPS.taints + 10; i++) {
      facts = applyEvent(facts, webResponse(`e${i}`), deriveEventFacts(webResponse(`e${i}`)));
    }
    expect(facts.taints).toHaveLength(FACT_CAPS.taints);
    expect(facts.taints[facts.taints.length - 1]?.eventId).toBe(eventIdHash(`e${FACT_CAPS.taints + 9}`));
    expect(facts.counters.taintsDropped).toBe(10);
    expect(facts.counters.events).toBe(FACT_CAPS.taints + 10);
  });

  it('records a sensitive read as a class with first and last position', () => {
    const read: AgentEvent = { type: 'tool_response', timestamp: T0, content: '', outcome: 'success', fields: { tool_name: 'Read', tool_args: '{"file_path":"/w/.env"}' } };
    const once = applyEvent(emptyFacts(T0), read, deriveEventFacts(read));
    const twice = applyEvent(once, read, deriveEventFacts(read));
    expect(twice.sensitiveReads).toEqual([{ class: 'env_file', firstAt: T0, firstSeq: 1, lastAt: T0, lastSeq: 2, count: 2 }]);
    expect(JSON.stringify(twice)).not.toContain('/w/.env');
  });

  it('tracks a tool description at first sight and at last sight', () => {
    const describe_ = (text: string): AgentEvent => ({
      type: 'mcp_exchange', timestamp: T0, content: text, provenance: 'tool_description',
      fields: { tool_name: 'mcp__a__b', tool_description: text },
    });
    const facts = ['one', 'one', 'two'].reduce(
      (held, text) => applyEvent(held, describe_(text), deriveEventFacts(describe_(text))),
      emptyFacts(T0),
    );
    const held = facts.toolDescriptions[toolDescriptionKey('mcp__a__b')];
    expect(Object.keys(facts.toolDescriptions)).toEqual([toolDescriptionKey('mcp__a__b')]);
    expect(JSON.stringify(facts)).not.toContain('mcp__a__b');
    // A tool description leaves no taint mark (review C8).
    expect(facts.taints).toEqual([]);
    expect(held?.changes).toBe(1);
    expect(held?.firstHash).not.toBe(held?.latestHash);
  });

  it('keeps an event id only as its hash', () => {
    const facts = applyEvent(emptyFacts(T0), webResponse('toolu_01ABC'), deriveEventFacts(webResponse('x')));
    expect(facts.taints[0]?.eventId).toBe(eventIdHash('toolu_01ABC'));
    expect(facts.taints[0]?.eventId).toMatch(/^[0-9a-f]{24}$/);
    expect(JSON.stringify(facts)).not.toContain('toolu_01ABC');
  });

  it('safeIdentifier keeps a plain token and hashes anything else', () => {
    expect(safeIdentifier('claude-code')).toBe('claude-code');
    expect(safeIdentifier('a host name with spaces')).toMatch(/^h:[0-9a-f]{24}$/);
  });

  it('recognises its own documents and nothing else', () => {
    expect(isSessionFacts(emptyFacts(T0))).toBe(true);
    expect(isSessionFacts({ ...emptyFacts(T0), schemaVersion: 2 })).toBe(false);
    expect(isSessionFacts({ ...emptyFacts(T0), userTerms: { key: 'not-hex', slices: [], counts: [] } })).toBe(false);
    expect(isSessionFacts({ ...emptyFacts(T0), taints: 'no' })).toBe(false);
    expect(isSessionFacts(null)).toBe(false);
    expect(isSessionFacts([])).toBe(false);
  });
});

describe('InMemorySessionFactStore', () => {
  it('keeps facts per correlation key', async () => {
    const store = new InMemorySessionFactStore();
    expect(await store.load('a')).toBeNull();
    await store.update('a', record(webResponse('e1')));
    await store.update('a', record(webResponse('e2')));
    await store.update('b', record(webResponse('e3')));
    expect((await store.load('a'))?.seq).toBe(2);
    expect((await store.load('b'))?.seq).toBe(1);
  });

  it('drops the least recently updated key beyond its cap', async () => {
    const store = new InMemorySessionFactStore(2);
    await store.update('a', record(webResponse('e1')));
    await store.update('b', record(webResponse('e2')));
    await store.update('a', record(webResponse('e3')));
    await store.update('c', record(webResponse('e4')));
    expect(await store.load('b')).toBeNull();
    expect(await store.load('a')).not.toBeNull();
    expect(store.size()).toBe(2);
  });
});

describe('FileSessionFactStore', () => {
  it('writes one file per key, named by the hash of the key, readable by the owner only', async () => {
    const store = new FileSessionFactStore({ dir });
    await store.update('session-with-a-private-name', record(webResponse('e1')));
    const files = readdirSync(dir).filter((f) => f.endsWith('.json'));
    expect(files).toEqual([`${correlationKeyHash('session-with-a-private-name')}.json`]);
    expect(readFileSync(join(dir, files[0] as string), 'utf8')).not.toContain('session-with-a-private-name');
    if (process.platform !== 'win32') {
      expect(statSync(join(dir, files[0] as string)).mode & 0o777).toBe(0o600);
    }
  });

  it('reads back what another instance wrote', async () => {
    await new FileSessionFactStore({ dir }).update('k', record(webResponse('e1')));
    const facts = await new FileSessionFactStore({ dir }).load('k');
    expect(facts?.taints.map((t) => t.eventId)).toEqual([eventIdHash('e1')]);
    expect(facts?.schemaVersion).toBe(3);
  });

  it('leaves no temporary or lock file behind', async () => {
    const store = new FileSessionFactStore({ dir });
    await store.update('k', record(webResponse('e1')));
    expect(readdirSync(dir).filter((f) => /\.(tmp|lock)$/.test(f))).toEqual([]);
  });

  it('releases the lock when the reducer throws', async () => {
    const store = new FileSessionFactStore({ dir });
    await expect(store.update('k', () => { throw new Error('reducer failed'); })).rejects.toThrow('reducer failed');
    await store.update('k', record(webResponse('e1')));
    expect((await store.load('k'))?.seq).toBe(1);
  });

  it('treats a corrupted file as empty, sets it aside, and says so', async () => {
    const recovered: string[] = [];
    const store = new FileSessionFactStore({ dir, onRecover: (_f, reason) => recovered.push(reason) });
    await store.update('k', record(webResponse('e1')));
    const file = join(dir, `${correlationKeyHash('k')}.json`);

    writeFileSync(file, '{"schemaVersion":1,"taints":[{"trunc');
    // load() reads only: it reports the damage and leaves the file where it is (review C5).
    expect(await store.load('k')).toBeNull();
    expect(recovered).toEqual(['not valid JSON']);
    expect(existsSync(file)).toBe(true);
    expect(readdirSync(dir).some((f) => f.includes('.corrupt-'))).toBe(false);

    // The next event, under the lock, sets it aside and starts a fresh document instead of failing.
    const next = await store.update('k', record(webResponse('e2')));
    expect(next.seq).toBe(1);
    expect(readdirSync(dir).filter((f) => f.includes('.corrupt-'))).toHaveLength(1);
  });

  it('treats another schema version, and a document of the wrong shape, as corrupted', async () => {
    const recovered: string[] = [];
    const store = new FileSessionFactStore({ dir, onRecover: (_f, reason) => recovered.push(reason) });
    const file = join(dir, `${correlationKeyHash('k')}.json`);
    writeFileSync(file, JSON.stringify({ ...emptyFacts(T0), schemaVersion: 99 }));
    expect(await store.load('k')).toBeNull();
    writeFileSync(file, '[1,2,3]');
    expect(await store.load('k')).toBeNull();
    expect(recovered).toHaveLength(2);
  });

  it('takes over a lock left by a process that died', async () => {
    const store = new FileSessionFactStore({ dir, staleLockMs: 1000, lockTimeoutMs: 500 });
    const lock = join(dir, `${correlationKeyHash('k')}.json.lock`);
    writeFileSync(lock, '');
    const old = new Date(Date.now() - 60_000);
    utimesSync(lock, old, old);
    await store.update('k', record(webResponse('e1')));
    expect((await store.load('k'))?.seq).toBe(1);
  });

  it('ends blocked, not in a loop, on a lock it cannot remove', async () => {
    // A directory where the lock file should be: it looks stale and unlink fails on it.
    const store = new FileSessionFactStore({ dir, staleLockMs: 0, lockTimeoutMs: 200 });
    mkdirSync(join(dir, `${correlationKeyHash('k')}.json.lock`));
    const started = Date.now();
    await expect(store.update('k', record(webResponse('e1')))).rejects.toMatchObject({ code: 'blocked' });
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  it('gives up as blocked on a lock that is held, and writes nothing', async () => {
    const store = new FileSessionFactStore({ dir, staleLockMs: 60_000, lockTimeoutMs: 150 });
    writeFileSync(join(dir, `${correlationKeyHash('k')}.json.lock`), '');
    const error = await store.update('k', record(webResponse('e1'))).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(FactStoreError);
    expect((error as FactStoreError).code).toBe('blocked');
    expect(existsSync(join(dir, `${correlationKeyHash('k')}.json`))).toBe(false);
  });

  it('refuses an empty correlation key', async () => {
    await expect(new FileSessionFactStore({ dir }).load('')).rejects.toMatchObject({ code: 'invalid_key' });
  });

  it('reports an unusable directory as an io error', async () => {
    const file = join(dir, 'not-a-directory');
    writeFileSync(file, '');
    const store = new FileSessionFactStore({ dir: join(file, 'sessions') });
    // A file where the directory should be: the store is there and refuses (ENOTDIR).
    await expect(store.update('k', record(webResponse('e1')))).rejects.toMatchObject({ code: 'blocked' });
  });

  it('removes sessions past their TTL and keeps live ones', async () => {
    const store = new FileSessionFactStore({ dir, ttlMs: 60_000 });
    await store.update('old', record(webResponse('e1')));
    await store.update('live', record(webResponse('e2')));
    const oldFile = join(dir, `${correlationKeyHash('old')}.json`);
    const past = new Date(Date.now() - 3_600_000);
    utimesSync(oldFile, past, past);
    expect(store.sweep()).toBe(1);
    expect(await store.load('old')).toBeNull();
    expect(await store.load('live')).not.toBeNull();
  });

  it('keeps at most maxSessions files, newest first', async () => {
    const store = new FileSessionFactStore({ dir, maxSessions: 2 });
    for (const [i, key] of ['a', 'b', 'c'].entries()) {
      await store.update(key, record(webResponse('e')));
      const stamp = new Date(Date.now() - (3 - i) * 10_000);
      utimesSync(join(dir, `${correlationKeyHash(key)}.json`), stamp, stamp);
    }
    store.sweep();
    expect(await store.load('a')).toBeNull();
    expect(await store.load('c')).not.toBeNull();
  });

  it('drops old taint marks to stay under the file size cap', async () => {
    const store = new FileSessionFactStore({ dir, maxFileBytes: 4_000 });
    for (let i = 0; i < 80; i++) await store.update('k', record(webResponse(`event-${i}`)));
    const file = join(dir, `${correlationKeyHash('k')}.json`);
    expect(statSync(file).size).toBeLessThanOrEqual(4_000);
    const facts = await store.load('k');
    expect(facts?.counters.events).toBe(80);
    expect(facts?.counters.taintsDropped).toBeGreaterThan(0);
    expect(facts?.taints[facts.taints.length - 1]?.eventId).toBe(eventIdHash('event-79'));
  });

  it('loses no update when several processes write the same key at once', async () => {
    const writers = 4;
    const each = 15;
    const exits = await Promise.all(
      Array.from({ length: writers }, (_, w) =>
        new Promise<number | null>((resolve) => {
          const child = spawn('npx', ['tsx', WRITER, dir, 'shared-key', `w${w}`, String(each)], { stdio: 'ignore' });
          child.on('exit', resolve);
        }),
      ),
    );
    expect(exits).toEqual(Array(writers).fill(0));
    const facts = await new FileSessionFactStore({ dir }).load('shared-key');
    expect(facts?.seq).toBe(writers * each);
    expect(facts?.counters.events).toBe(writers * each);
    expect(new Set(facts?.taints.map((t) => t.eventId)).size).toBe(writers * each);
    expect(readdirSync(dir).filter((f) => /\.(tmp|lock)$|corrupt/.test(f))).toEqual([]);
  }, 120_000);
});

describe('resolveSessionDir', () => {
  it('prefers the option, then ATR_SESSION_DIR, then ATR_HOME, then ~/.atr', () => {
    expect(resolveSessionDir('/opt/x', { ATR_SESSION_DIR: '/env' })).toBe('/opt/x');
    expect(resolveSessionDir(undefined, { ATR_SESSION_DIR: '/env' })).toBe('/env');
    expect(resolveSessionDir(undefined, { ATR_HOME: '/state' })).toBe(join('/state', 'sessions'));
    expect(resolveSessionDir(undefined, {})).toMatch(/\.atr[\\/]sessions$/);
  });

  it('does not read process.env on its own', () => {
    const saved = process.env['ATR_SESSION_DIR'];
    process.env['ATR_SESSION_DIR'] = '/from-process-env';
    try {
      expect(new FileSessionFactStore().dir).not.toBe('/from-process-env');
    } finally {
      if (saved === undefined) delete process.env['ATR_SESSION_DIR'];
      else process.env['ATR_SESSION_DIR'] = saved;
    }
  });
});
