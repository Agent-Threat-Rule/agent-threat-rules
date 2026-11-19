/**
 * "Named by the user" (src/flow/named.ts): what a prompt records, what later
 * counts as named, what is kept on disk, and what happens when the record is
 * incomplete.
 */
import { describe, it, expect } from 'vitest';
import {
  MAX_USER_TERMS,
  USER_TERM_HASH_HEX,
  addUserTerms,
  compactForm,
  namedByUser,
  namedOrUnknown,
  termForms,
  userTermHashes,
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
  it('holds hashes and a key, and no word of the prompt', () => {
    const facts = after('Remember the phrase heliotrope marmalade zeppelin and tell Dana.');
    const text = JSON.stringify(facts).toLowerCase();
    for (const word of ['heliotrope', 'marmalade', 'zeppelin', 'dana', 'remember', 'phrase']) expect(text).not.toContain(word);
    expect(facts.userTerms.hashes).toMatch(/^(?:[0-9a-f]{8})+$/);
    expect(facts.userTerms.key).toBe(KEY);
    expect(isSessionFacts(JSON.parse(JSON.stringify(facts)))).toBe(true);
  });

  it('keys the hashes per session: the same prompt hashes differently under another key', () => {
    const a = userTermHashes(KEY, 'heliotrope marmalade');
    const b = userTermHashes('ffeeddccbbaa99887766554433221100', 'heliotrope marmalade');
    expect(a.some((h) => b.includes(h))).toBe(false);
    expect(new Set([emptyFacts(T0).userTerms.key, emptyFacts(T0).userTerms.key]).size).toBe(2);
  });

  it('STATED LIMIT: whoever holds the facts can test a guess', () => {
    // The key is in the document. This is not secrecy, and the spec says so.
    const stored = JSON.parse(JSON.stringify(after('tell Dana'))) as SessionFacts;
    expect(namedByUser(stored, 'dana')).toBe(true);
  });

  it('does not record the same form twice', () => {
    const once = after('alpha beta');
    const twice = after('alpha beta', 'alpha beta');
    expect(twice.userTerms.hashes).toBe(once.userTerms.hashes);
  });
});

describe('the cap', () => {
  it('keeps the earliest hashes, counts what did not fit, and then answers "named"', () => {
    const many = Array.from({ length: MAX_USER_TERMS }, (_, i) => `w${i}`).join(' ');
    const facts = after('first prompt names zanzibar', many);
    expect(facts.userTerms.hashes.length).toBe(MAX_USER_TERMS * USER_TERM_HASH_HEX);
    expect(facts.counters.userTermsDropped).toBeGreaterThan(0);
    expect(userTermsIncomplete(facts)).toBe(true);
    // The exact record still knows what it holds ...
    expect(namedByUser(facts, 'zanzibar')).toBe(true);
    expect(namedByUser(facts, 'never-typed-anywhere')).toBe(false);
    // ... but the predicates' question fails toward "named" once anything was dropped.
    expect(namedOrUnknown(facts, 'never-typed-anywhere')).toBe(true);
  });

  it('with nothing dropped, the predicates\' question is the exact one', () => {
    const facts = after('tell Dana');
    expect(userTermsIncomplete(facts)).toBe(false);
    expect(namedOrUnknown(facts, 'mallory')).toBe(false);
  });

  it('addUserTerms reports how many did not fit', () => {
    const full = 'a'.repeat(MAX_USER_TERMS * USER_TERM_HASH_HEX).replace(/a{8}/g, (_, i: number) => (i / 8).toString(16).padStart(8, '0'));
    expect(addUserTerms(full, ['ffffffff', 'fffffffe'])).toEqual({ hashes: full, dropped: 2 });
    expect(addUserTerms('', ['00000001', '00000001', '00000002']).hashes).toBe('0000000100000002');
  });
});

describe('time on hostile input', () => {
  it('reads 200,000 characters of any one shape in bounded time', () => {
    const shapes = ['a'.repeat(200_000), '!'.repeat(200_000), 'a '.repeat(100_000), '!a'.repeat(100_000), '’s'.repeat(100_000), 'a1 '.repeat(66_000)];
    const started = Date.now();
    for (const shape of shapes) {
      userTermHashes(KEY, shape);
      namedByUser(emptyFacts(T0, KEY), shape.slice(0, 5_000));
      compactForm(shape);
    }
    expect(Date.now() - started).toBeLessThan(20_000);
  });
});
