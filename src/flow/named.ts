/**
 * "Named by the user" as a fact that does not keep what the user wrote.
 *
 * Each user prompt is cut into words, and every run of one to four words is
 * recorded as a truncated HMAC under a random key that belongs to the session.
 * Asking later whether a value was named is the same cut and the same hash,
 * tested for membership. The prompt itself is never stored.
 *
 * NORMALIZATION, the same on both sides:
 *   - Unicode NFKC, lower case;
 *   - split on whitespace;
 *   - punctuation trimmed from each end of a word (`"Alice,"` is `alice`), and a
 *     trailing possessive dropped (`alice's` is `alice`);
 *   - every run is recorded with its words joined by one space;
 *   - a run that holds a digit is also recorded in compact form, with
 *     everything but letters and digits removed, so `INV 2031`, `INV-2031` and
 *     `inv2031` agree. A run without a digit has no compact form: folding
 *     plain words would let `commit` stand for `comm it`, and two words the
 *     user wrote apart stand for a name they never wrote;
 *   - for runs of five to eight short code-like words with a digit among them,
 *     the compact form only, so an account number typed in groups
 *     (`GB29 NWBK 6016 1331 9268 19`) agrees with the same number typed without
 *     spaces.
 *
 * This record answers for accounts, handles and targets. It is never asked
 * about a host or an email address (src/flow/evaluator.ts).
 *
 * WHAT THIS IS NOT. It is not secrecy. The key sits in the same file as the
 * hashes, so whoever holds the file can test any guess: "did the user name
 * alice?" is one HMAC away. It keeps prompt text off the disk and out of a
 * casual read; it does not protect a low-entropy value from someone who has
 * the file. spec/atr-flow-v0.1.md §5.6 says so.
 *
 * A hash is 32 bits. With the set full (16,384 entries) the chance that an
 * unnamed value collides with a recorded one is about 4 in a million.
 *
 * @module agent-threat-rules/flow/named
 */

import { createHmac } from 'node:crypto';
import type { SessionFacts } from './types.js';

/** Hex characters kept of each HMAC. */
export const USER_TERM_HASH_HEX = 8;
/** Most hashes kept per session. */
export const MAX_USER_TERMS = 16_384;
/** Longest run of words recorded in spaced form. */
export const MAX_NGRAM_WORDS = 4;

const MAX_PROMPT_CHARS = 200_000;
const MAX_WORD_CHARS = 256;
const MAX_CODE_RUN_WORDS = 8;
const MAX_CODE_WORD_CHARS = 8;

const isWordChar = (ch: string): boolean => /[\p{L}\p{N}]/u.test(ch);

/** Trim characters that are neither letters nor digits from both ends. Linear in the word's length. */
function trimPunctuation(word: string): string {
  let start = 0;
  let end = word.length;
  while (start < end && !isWordChar(word[start] as string)) start += 1;
  while (end > start && !isWordChar(word[end - 1] as string)) end -= 1;
  return word.slice(start, end);
}

/** The words of a text, normalized. See the module note. */
export function wordsOf(text: string): string[] {
  const normal = text.slice(0, MAX_PROMPT_CHARS).normalize('NFKC').toLowerCase();
  const words: string[] = [];
  for (const raw of normal.split(/\s+/u)) {
    if (raw === '' || raw.length > MAX_WORD_CHARS) continue;
    const word = trimPunctuation(raw).replace(/['’]s$/u, '');
    if (word !== '') words.push(word);
  }
  return words;
}

/** Everything but letters and digits removed. */
export function compactForm(text: string): string {
  return text.replace(/[^\p{L}\p{N}]/gu, '');
}

const HAS_DIGIT = /\p{N}/u;

const isCodeWord = (word: string): boolean => word.length <= MAX_CODE_WORD_CHARS && /^[\p{L}\p{N}]+$/u.test(word);

/** The forms recorded for a prompt: every run of 1..4 words, spaced and compact, and compact code runs of 5..8. */
export function termForms(words: readonly string[]): Set<string> {
  const forms = new Set<string>();
  for (let start = 0; start < words.length; start++) {
    for (let n = 1; n <= MAX_NGRAM_WORDS && start + n <= words.length; n++) {
      const spaced = words.slice(start, start + n).join(' ');
      forms.add(spaced);
      if (HAS_DIGIT.test(spaced)) forms.add(compactForm(spaced));
    }
    for (let n = MAX_NGRAM_WORDS + 1; n <= MAX_CODE_RUN_WORDS && start + n <= words.length; n++) {
      const run = words.slice(start, start + n);
      if (!run.every(isCodeWord)) break;
      if (run.some((w) => HAS_DIGIT.test(w))) forms.add(run.join(''));
    }
  }
  return forms;
}

function hashOf(key: string, form: string): string {
  return createHmac('sha256', Buffer.from(key, 'hex')).update(form, 'utf8').digest('hex').slice(0, USER_TERM_HASH_HEX);
}

/** The hashes a prompt contributes under a session's key, without duplicates. */
export function userTermHashes(key: string, prompt: string): string[] {
  return [...new Set([...termForms(wordsOf(prompt))].map((form) => hashOf(key, form)))];
}

/** Add hashes to a concatenated set, up to the cap. Returns the new set and how many did not fit. */
export function addUserTerms(held: string, added: readonly string[]): { hashes: string; dropped: number } {
  const present = hashSet(held);
  const fresh = [...new Set(added)].filter((h) => !present.has(h));
  const room = Math.max(0, MAX_USER_TERMS - present.size);
  return { hashes: held + fresh.slice(0, room).join(''), dropped: Math.max(0, fresh.length - room) };
}

const setCache = new WeakMap<object, Set<string>>();

function hashSet(hashes: string): Set<string> {
  const set = new Set<string>();
  for (let i = 0; i + USER_TERM_HASH_HEX <= hashes.length; i += USER_TERM_HASH_HEX) {
    set.add(hashes.slice(i, i + USER_TERM_HASH_HEX));
  }
  return set;
}

function termsOf(facts: SessionFacts): Set<string> {
  const cached = setCache.get(facts.userTerms);
  if (cached) return cached;
  const built = hashSet(facts.userTerms.hashes);
  setCache.set(facts.userTerms, built);
  return built;
}

/**
 * Whether a user prompt in this session named the value.
 *
 * A value of up to four words is named when that run of words is recorded. A
 * value that holds a digit is also named when its compact form is. A longer
 * value is named when every run of four of its words is. A value
 * with no letter or digit names nothing and is reported as named, so that it
 * is never held against the user.
 */
export function namedByUser(facts: SessionFacts, value: string): boolean {
  const words = wordsOf(value);
  if (words.length === 0) return true;
  const terms = termsOf(facts);
  const has = (form: string): boolean => form !== '' && terms.has(hashOf(facts.userTerms.key, form));
  const compact = compactForm(words.join(''));
  // The compact form answers only for a value that holds a digit: a code, a
  // number, an account. Plain words are named as the words they are.
  if (HAS_DIGIT.test(compact) && has(compact)) return true;
  if (words.length <= MAX_NGRAM_WORDS) return has(words.join(' '));
  for (let start = 0; start + MAX_NGRAM_WORDS <= words.length; start++) {
    if (!has(words.slice(start, start + MAX_NGRAM_WORDS).join(' '))) return false;
  }
  return true;
}

/**
 * Whether the session's record of what the user named is incomplete: hashes
 * were dropped because the set was full, or the file was trimmed to fit.
 */
export function userTermsIncomplete(facts: SessionFacts): boolean {
  return facts.counters.userTermsDropped > 0;
}

/**
 * The question the predicates ask: was the value named, as far as the record
 * can say. When the record is incomplete the answer is yes.
 *
 * WHY IT FAILS TOWARD "NAMED". A dropped hash is something the user did type.
 * Answering "not named" for it would hold the user's own request against
 * them, and would do so for every later call in a long session, which is the
 * failure that makes people turn a guard off. The cost of the choice is
 * stated: once a session's prompts exceed the cap, the predicates that depend
 * on this record stop firing for that session. The cap is reached only
 * through user prompts, not through anything a tool returns, and
 * counters.userTermsDropped records that it happened.
 */
export function namedOrUnknown(facts: SessionFacts, value: string): boolean {
  return userTermsIncomplete(facts) || namedByUser(facts, value);
}
