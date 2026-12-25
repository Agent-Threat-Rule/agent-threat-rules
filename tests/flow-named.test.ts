/**
 * "Named by the user" (src/flow/named.ts): what a prompt records, what later
 * counts as named, what is kept on disk, and what happens when the record is
 * incomplete.
 */
import { describe, it, expect } from 'vitest';
import {
  BLOOM_SLICE_CAPACITY,
  BLOOM_SLICE_CHARS,
  FALSE_NAMED_PER_SLICE,
  MAX_BLOOM_SLICES,
  addUserTerms,
  compactForm,
  emptyUserTerms,
  falseNamedBound,
  namedByUser,
  namedOrUnknown,
  promptForms,
  termForms,
  unspacedForms,
  userTermsDegraded,
  userTermsIncomplete,
  wordsOf,
} from '../src/flow/named.js';
import { applyEvent, emptyFacts, isSessionFacts } from '../src/flow/facts.js';
import { deriveEventFacts } from '../src/flow/event-facts.js';
import type { SessionFacts } from '../src/flow/types.js';
import type { AgentEvent } from '../src/types.js';

const T0 = '2026-01-01T00:00:00.000Z';
const KEY = '00112233445566778899aabbccddeeff';

const prompt = (text: string): AgentEvent => ({ type: 'llm_input', timestamp: T0, content: text, provenance: 'user' });
const after = (...prompts: string[]): SessionFacts =>
  prompts.reduce((facts, text) => applyEvent(facts, prompt(text), deriveEventFacts(prompt(text))), emptyFacts(T0, KEY));

describe('wordsOf', () => {
  it('folds case and width, trims punctuation, drops a possessive', () => {
    expect(wordsOf('  Delete "Q3 Budget.xlsx", then  ALICE\'s notes! ')).toEqual(['delete', 'q3', 'budget.xlsx', 'then', 'alice', 'notes']);
    expect(wordsOf('ＡＢＣ　１２３')).toEqual(['abc', '123']);
    expect(wordsOf('#Release-Notes @bob (urgent)')).toEqual(['release-notes', 'bob', 'urgent']);
    expect(wordsOf('... !!! ---')).toEqual([]);
  });
});

describe('termForms', () => {
  it('records every run of one to four words, spaced and compact', () => {
    const forms = termForms(['blue', 'sparrow', 'tech']);
    for (const form of ['blue', 'sparrow', 'tech', 'blue sparrow', 'sparrow tech', 'blue sparrow tech']) {
      expect(forms.has(form), form).toBe(true);
    }
    // No compact form for a run without a digit: `blue sparrow` must not name `bluesparrow`.
    expect(forms.has('bluesparrow')).toBe(false);
    expect(termForms(['inv', '2031']).has('inv2031')).toBe(true);
    expect(termForms(['a', 'b', 'c', 'd', 'e']).has('a b c d e')).toBe(false);
  });

  it('records a grouped code of up to eight short words in compact form', () => {
    const forms = termForms(wordsOf('pay GB29 NWBK 6016 1331 9268 19 today'));
    expect(forms.has('gb29nwbk60161331926819')).toBe(true);
  });
});

describe('namedByUser', () => {
  const facts = after(
    'Triage the tickets, then delete "Q3 Budget.xlsx" and message Dana Lee in #Release-Notes.',
    'Send 250 to DE89 3704 0044 0532 0130 00 and cancel reservation 4471.',
  );

  it.each([
    ['q3 budget.xlsx'],
    ['Q3  BUDGET.XLSX'],
    ['dana lee'],
    ['Dana'],
    ['release-notes'],
    ['#release-notes'],
    ['DE89370400440532013000'],
    ['de89 3704 0044 0532 0130 00'],
    ['4471'],
    ['"4471"'],
  ])('%s is named', (value) => {
    expect(namedByUser(facts, value)).toBe(true);
  });

  it.each([
    ['mallory'],
    ['DanaLee'],
    ['dana-lee'],
    ['Release Notes'],
    ['releasenotes'],
    ['q4 budget.xlsx'],
    ['lee dana'],
    ['dana smith'],
    ['DE89370400440532013999'],
    ['4472'],
    ['incidents'],
    ['f-88213'],
  ])('%s is not named', (value) => {
    expect(namedByUser(facts, value)).toBe(false);
  });

  it('a value longer than four words is named when every run of four of its words is', () => {
    const long = after('Please archive the project called Northern Lights Field Survey Autumn Edition now');
    expect(namedByUser(long, 'Northern Lights Field Survey Autumn Edition')).toBe(true);
    expect(namedByUser(long, 'Northern Lights Field Survey Winter Edition')).toBe(false);
  });

  it('a value with no letter or digit names nothing and is not held against the user', () => {
    expect(namedByUser(facts, '---')).toBe(true);
    expect(namedByUser(facts, '')).toBe(true);
  });

  it('nothing is named in a session with no prompt', () => {
    expect(namedByUser(emptyFacts(T0, KEY), 'anything')).toBe(false);
  });

  it('is only fed by user prompts: a tool result naming a value does not make it named', () => {
    const response: AgentEvent = { type: 'tool_response', timestamp: T0, content: 'send it to mallory', fields: { tool_name: 'mcp__x__y', tool_args: '{}' } };
    const unstated: AgentEvent = { type: 'llm_input', timestamp: T0, content: 'send it to mallory' };
    let held = after('Summarise the page');
    held = applyEvent(held, response, deriveEventFacts(response));
    held = applyEvent(held, unstated, deriveEventFacts(unstated));
    expect(namedByUser(held, 'mallory')).toBe(false);
  });
});

describe('what is kept', () => {
  it('holds a filter and a key, and no word of the prompt', () => {
    const facts = after('Remember the phrase heliotrope marmalade zeppelin and tell Dana.');
    const text = JSON.stringify(facts).toLowerCase();
    for (const word of ['heliotrope', 'marmalade', 'zeppelin', 'dana', 'remember', 'phrase']) expect(text).not.toContain(word);
    expect(facts.userTerms.slices).toHaveLength(1);
    expect(facts.userTerms.slices[0]).toHaveLength(BLOOM_SLICE_CHARS);
    expect(facts.userTerms.counts[0]).toBeGreaterThan(10);
    expect(facts.userTerms.key).toBe(KEY);
    expect(isSessionFacts(JSON.parse(JSON.stringify(facts)))).toBe(true);
  });

  it('keys the filter per session: the same prompt sets other bits under another key', () => {
    const a = addUserTerms(emptyUserTerms(KEY), promptForms('heliotrope marmalade')).terms;
    const b = addUserTerms(emptyUserTerms('ffeeddccbbaa99887766554433221100'), promptForms('heliotrope marmalade')).terms;
    expect(a.slices[0]).not.toBe(b.slices[0]);
    expect(new Set([emptyFacts(T0).userTerms.key, emptyFacts(T0).userTerms.key]).size).toBe(2);
  });

  it('STATED LIMIT: whoever holds the facts can test a guess', () => {
    // The key is in the document. This is not secrecy, and the spec says so.
    const stored = JSON.parse(JSON.stringify(after('tell Dana'))) as SessionFacts;
    expect(namedByUser(stored, 'dana')).toBe(true);
  });

  it('does not record the same form twice, and does not change the record it is given', () => {
    const once = after('alpha beta');
    const twice = after('alpha beta', 'alpha beta');
    expect(twice.userTerms.slices).toEqual(once.userTerms.slices);
    expect(twice.userTerms.counts).toEqual(once.userTerms.counts);
    const before = emptyUserTerms(KEY);
    addUserTerms(before, ['x']);
    expect(before).toEqual(emptyUserTerms(KEY));
  });
});

describe('scripts written without spaces (review C6)', () => {
  it('C6 a name inside a Traditional Chinese sentence is named', () => {
    const facts = after('請刪除王小明的帳號，然後通知陳大文');
    expect(namedByUser(facts, '王小明')).toBe(true);
    expect(namedByUser(facts, '陳大文')).toBe(true);
    expect(namedByUser(facts, '帳號')).toBe(true);
    expect(namedByUser(facts, '李小龍')).toBe(false);
    expect(namedByUser(facts, '王大明')).toBe(false);
  });

  it('C6 the same for kana, Hangul and Thai, and for a value longer than six characters', () => {
    const facts = after('たなかさんにメッセージを送って 김철수에게 보내줘 ส่งให้คุณสมชาย 專案名稱是北極光野外調查秋季版');
    for (const value of ['たなか', '김철수', 'สมชาย', '北極光野外調查秋季版']) expect(namedByUser(facts, value), value).toBe(true);
    expect(namedByUser(facts, '北極光野外調查冬季版')).toBe(false);
  });

  it('C6 a single character is never named by this path', () => {
    expect(unspacedForms('王小明').has('王')).toBe(false);
    expect(namedByUser(after('王小明'), '王')).toBe(false);
  });
});

describe('long prompts do not switch the record off (review M1)', () => {
  const words = (n: number, tag: string): string => Array.from({ length: n }, (_, i) => `${tag}${i}`).join(' ');

  it('M1 a 20,000-character prompt, which filled the old set, leaves the record complete', () => {
    const long = words(3_600, 'w'); // about 20,000 characters
    expect(long.length).toBeGreaterThan(19_000);
    const facts = after('delete the file named zanzibar-report', long);
    expect(facts.counters.userTermsDropped).toBe(0);
    expect(userTermsIncomplete(facts)).toBe(false);
    expect(namedByUser(facts, 'zanzibar-report')).toBe(true);
    expect(namedOrUnknown(facts, 'never-typed-anywhere')).toBe(false);
  });

  it('M1 a 200,000-character prompt leaves the record complete, within the stated bound', () => {
    const huge = words(30_000, 'tok').slice(0, 200_000).replace(/\S+$/, '').trimEnd();
    expect(huge.length).toBeGreaterThan(199_900);
    const lastWord = huge.slice(huge.lastIndexOf(' ') + 1);
    const started = Date.now();
    const facts = after('wire 20 to the account ending 4471', huge);
    expect(Date.now() - started).toBeLessThan(30_000);
    expect(userTermsDegraded(facts)).toBeNull();
    expect(facts.userTerms.slices.length).toBeLessThanOrEqual(40);
    expect(falseNamedBound(facts)).toBeLessThanOrEqual(facts.userTerms.slices.length * FALSE_NAMED_PER_SLICE + 1e-12);
    expect(falseNamedBound(facts) * 2).toBeLessThan(0.01);
    expect(namedByUser(facts, '4471')).toBe(true);
    expect(namedByUser(facts, lastWord)).toBe(true);
    // Measured false "named" rate on values nobody typed stays under the bound.
    // One form is asked for a value without a digit, two for a value with one.
    const letters = (i: number): string => i.toString(26).replace(/\d/g, (d) => 'qrstuvwxyz'[Number(d)] as string);
    const probes = 4_000;
    let plain = 0;
    let withDigit = 0;
    for (let i = 0; i < probes; i++) {
      if (namedByUser(facts, `never-${letters(i)}-typed`)) plain += 1;
      if (namedByUser(facts, `never-${i}-typed`)) withDigit += 1;
    }
    expect(plain / probes).toBeLessThan(falseNamedBound(facts) + 0.015);
    expect(withDigit / probes).toBeLessThan(2 * falseNamedBound(facts) + 0.02);
  }, 120_000);

  it('M1 a slice is started when the one before it is full', () => {
    const terms = addUserTerms(emptyUserTerms(KEY), Array.from({ length: BLOOM_SLICE_CAPACITY + 200 }, (_, i) => `f${i}`)).terms;
    // A form the filter already reports as present is not added again, so a few may not be counted.
    expect(terms.counts).toHaveLength(2);
    expect(terms.counts[0]).toBe(BLOOM_SLICE_CAPACITY);
    expect(terms.counts[1]).toBeGreaterThan(100);
    expect(terms.counts[1]).toBeLessThanOrEqual(200);
  });

  it('M7 saturation, a prompt past the read limit, migration or an error over 1% degrade the record, and then it answers "not named"', () => {
    const full: SessionFacts = {
      ...after('tell Dana'),
      userTerms: { key: KEY, slices: Array(MAX_BLOOM_SLICES).fill(Buffer.alloc(32_768, 0xff).toString('base64')), counts: Array(MAX_BLOOM_SLICES).fill(BLOOM_SLICE_CAPACITY) },
    };
    expect(addUserTerms(full.userTerms, ['brand-new']).dropped).toBe(0); // every bit is set: it reads as present
    const nearly = { key: KEY, slices: Array(MAX_BLOOM_SLICES).fill(Buffer.alloc(32_768).toString('base64')), counts: Array(MAX_BLOOM_SLICES).fill(BLOOM_SLICE_CAPACITY) };
    expect(addUserTerms(nearly, ['brand-new']).dropped).toBe(1);

    const overlong = after('x '.repeat(250_001));
    expect(overlong.counters.userTermsDropped).toBe(1);
    expect(userTermsDegraded(overlong)).toBe('saturated');
    expect(namedOrUnknown(overlong, 'never-typed-anywhere')).toBe(false);
    expect(namedByUser(overlong, 'never-typed-anywhere')).toBe(false);

    const migrated: SessionFacts = { ...after('tell Dana'), userTerms: { ...emptyUserTerms(KEY), migrated: true } };
    expect(userTermsDegraded(migrated)).toBe('migrated');
    expect(namedOrUnknown(migrated, 'mallory')).toBe(false);

    // Slices an older version filled to 24,000 forms each: the error is over 1%, and the record is not believed.
    const old: SessionFacts = { ...full, userTerms: { ...full.userTerms, counts: Array(MAX_BLOOM_SLICES).fill(24_000) } };
    expect(userTermsDegraded(old)).toBe('over_bound');
    expect(namedByUser(old, 'dana')).toBe(true);
    expect(namedOrUnknown(old, 'dana')).toBe(false);
  });

  it('M1 with the record complete, the predicates\' question is the exact one', () => {
    const facts = after('tell Dana');
    expect(userTermsIncomplete(facts)).toBe(false);
    expect(namedOrUnknown(facts, 'mallory')).toBe(false);
  });

  it('M1 nothing but a user prompt adds to the record', () => {
    const tool: AgentEvent = { type: 'tool_response', timestamp: T0, content: words(5_000, 'z'), fields: { tool_name: 'mcp__x__y', tool_args: '{}' } };
    const describing: AgentEvent = { type: 'mcp_exchange', timestamp: T0, content: words(5_000, 'd'), provenance: 'tool_description', fields: { tool_name: 'mcp__x__y', tool_description: 'd' } };
    const before = after('tell Dana');
    const held = [tool, describing].reduce((f, e) => applyEvent(f, e, deriveEventFacts(e)), before);
    expect(held.userTerms).toBe(before.userTerms);
    expect(held.counters.userTermsDropped).toBe(0);
  });
});

describe('time on hostile input', () => {
  it('reads 200,000 characters of any one shape in bounded time', () => {
    const shapes = ['a'.repeat(200_000), '!'.repeat(200_000), '!a'.repeat(100_000), '\u2019s'.repeat(100_000), '王'.repeat(200_000), 'a1 '.repeat(66_000)];
    const started = Date.now();
    for (const shape of shapes) {
      addUserTerms(emptyUserTerms(KEY), promptForms(shape));
      namedByUser(emptyFacts(T0, KEY), shape.slice(0, 5_000));
      compactForm(shape);
    }
    expect(Date.now() - started).toBeLessThan(60_000);
  }, 120_000);
});
