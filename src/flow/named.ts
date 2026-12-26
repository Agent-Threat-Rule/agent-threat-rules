/**
 * "Named by the user" as a fact that does not keep what the user wrote.
 *
 * Each user prompt is cut into words, and every run of one to four words is
 * added to a Bloom filter under a random key that belongs to the session.
 * Asking later whether a value was named is the same cut, tested for
 * membership. The prompt itself is never stored.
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
 *     spaces;
 *   - text in a script written without spaces (Han, kana, Hangul, Thai) is
 *     also recorded as runs of two to six characters, so a name inside a
 *     sentence can be found.
 *
 * This record answers for accounts, handles and targets. It is never asked
 * about a host or an email address (src/flow/evaluator.ts).
 *
 * STORAGE. A scalable Bloom filter: slices of 2^18 bits, seven probes per
 * form derived from one HMAC-SHA-256, a new slice when the current one holds
 * 10,000 forms, at most 64 slices (640,000 forms). A slice costs 32 KiB
 * (44 KiB as base64), whether it holds one form or 10,000.
 *
 *   False "named" probability per form asked: the sum over slices in use of
 *   (1 - e^(-7n/2^18))^7, n the slice's forms; 0.0039% for a full slice. A
 *   lookup asks one form, or two for a value of several words with a digit.
 *   Measured on 40,000 values nobody typed (scratch measurement, 2026-11-18):
 *
 *     slices   forms     bound per form   one form   two forms
 *          1    10,000          0.004%      0.003%      0.007%
 *          8    80,000          0.031%      0.013%      0.077%
 *         32   320,000          0.124%      0.128%      0.258%
 *         64   640,000          0.247%      0.290%      0.498%
 *
 *   So a lookup is wrong toward "named" less than 1% of the time even with
 *   every slice full. A prompt of about 20,000 characters fills well under one
 *   slice; one of 200,000 characters in which no word repeats, about 38 (in
 *   prose and logs, where words repeat, fewer). There are no false "not named"
 *   answers.
 *
 *   The record is reported as degraded when the 64 slices are full, when one
 *   prompt is longer than what is read of it (500,000 characters, or 250,000
 *   characters of unspaced script), when the facts were written by an older
 *   version, or when slices an older version filled push the error over 1%.
 *   Each fails toward asking (namedOrUnknown()).
 *
 * WHO CAN FILL IT. Only events whose provenance is `user`. Nothing a tool
 * returns, no tool description and no size limit of a store adds to, removes
 * from or degrades this record.
 *
 * WHAT THIS IS NOT. It is not secrecy. The key sits in the same file as the
 * filter, so whoever holds the file can test any guess: "did the user name
 * alice?" is one HMAC away. It keeps prompt text off the disk and out of a
 * casual read; it does not protect a low-entropy value from someone who has
 * the file. spec/atr-flow-v0.1.md §5.6 says so.
 *
 * @module agent-threat-rules/flow/named
 */

import { createHmac } from 'node:crypto';
import type { SessionFacts, UserTerms } from './types.js';

/** Bits in one slice of the filter. A power of two. */
export const BLOOM_SLICE_BITS = 1 << 18;
/**
 * Forms a slice takes before a new one is started. Chosen so that a full
 * filter, every slice full, answers "named" for a value nobody typed with
 * probability under 1% per lookup (two forms asked): 64 x 2 x 0.0039%.
 */
export const BLOOM_SLICE_CAPACITY = 10_000;
/** Probes per form. */
export const BLOOM_PROBES = 7;
/** Most slices a session keeps. */
export const MAX_BLOOM_SLICES = 64;
/** False "named" probability per form asked of one full slice: (1 - e^(-k n / m))^k. */
export const FALSE_NAMED_PER_SLICE = sliceFalsePositive(BLOOM_SLICE_CAPACITY);
/**
 * The most a lookup may be wrong toward "named" before the record stops being
 * believed. Past it, the account, handle and target checks treat every value
 * as not named, and ask.
 */
export const MAX_FALSE_NAMED_PER_LOOKUP = 0.01;
/** Forms one lookup asks at most: the words, and the compact form of a value with a digit. */
const FORMS_PER_LOOKUP = 2;

/** The false-positive probability of one slice holding `forms` forms. */
function sliceFalsePositive(forms: number): number {
  return (1 - Math.exp((-BLOOM_PROBES * forms) / BLOOM_SLICE_BITS)) ** BLOOM_PROBES;
}
/** Longest run of words recorded in spaced form. */
export const MAX_NGRAM_WORDS = 4;

const SLICE_BYTES = BLOOM_SLICE_BITS / 8;
/** Length of a slice as stored: base64 of SLICE_BYTES bytes. */
export const BLOOM_SLICE_CHARS = Math.ceil(SLICE_BYTES / 3) * 4;

const MAX_PROMPT_CHARS = 500_000;
const MAX_WORD_CHARS = 256;
const MAX_CODE_RUN_WORDS = 8;
const MAX_CODE_WORD_CHARS = 8;
const MIN_UNSPACED_GRAM = 2;
const MAX_UNSPACED_GRAM = 6;
/** Characters of unspaced script read per prompt. Past it the prompt is only partly recorded, and that is counted. */
const MAX_UNSPACED_CHARS = 250_000;

const WORD_CHAR = /[\p{L}\p{N}]/u;
const HAS_DIGIT = /\p{N}/u;
/** Runs of a script that is written without spaces between words. */
const UNSPACED_RUN = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Thai}]+/gu;
const UNSPACED_ONLY = /^[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Thai}]+$/u;

/** Trim characters that are neither letters nor digits from both ends. Linear in the word's length. */
function trimPunctuation(word: string): string {
  let start = 0;
  let end = word.length;
  while (start < end && !WORD_CHAR.test(word[start] as string)) start += 1;
  while (end > start && !WORD_CHAR.test(word[end - 1] as string)) end -= 1;
  return word.slice(start, end);
}

const normalize = (text: string): string => text.slice(0, MAX_PROMPT_CHARS).normalize('NFKC').toLowerCase();

/** The words of a text, normalized. See the module note. */
export function wordsOf(text: string): string[] {
  const words: string[] = [];
  for (const raw of normalize(text).split(/\s+/u)) {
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

const isCodeWord = (word: string): boolean => word.length <= MAX_CODE_WORD_CHARS && /^[\p{L}\p{N}]+$/u.test(word);

/** The forms recorded for a list of words: every run of 1..4, a compact form for runs with a digit, compact code runs of 5..8. */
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

/** Runs of two to six characters of every stretch of unspaced script in a text. */
export function unspacedForms(text: string): Set<string> {
  const forms = new Set<string>();
  let budget = MAX_UNSPACED_CHARS;
  for (const run of normalize(text).match(UNSPACED_RUN) ?? []) {
    const chars = [...run].slice(0, budget);
    budget -= chars.length;
    for (let start = 0; start < chars.length; start++) {
      for (let n = MIN_UNSPACED_GRAM; n <= MAX_UNSPACED_GRAM && start + n <= chars.length; n++) {
        forms.add(chars.slice(start, start + n).join(''));
      }
    }
  }
  return forms;
}

/** Every form a prompt records. */
export function promptForms(prompt: string): Set<string> {
  return new Set([...termForms(wordsOf(prompt)), ...unspacedForms(prompt)]);
}

/**
 * Whether a prompt is longer than what is read of it: more than 500,000
 * characters, or more than 250,000 characters of unspaced script. Such a
 * prompt is only partly recorded, and the record must say so.
 */
export function promptExceedsLimits(prompt: string): boolean {
  if (prompt.length > MAX_PROMPT_CHARS) return true;
  let unspaced = 0;
  for (const run of prompt.match(UNSPACED_RUN) ?? []) unspaced += run.length;
  return unspaced > MAX_UNSPACED_CHARS;
}

// ---------------------------------------------------------------------------
// The filter
// ---------------------------------------------------------------------------

/** The record of a session no prompt has been read for. */
export function emptyUserTerms(key: string): UserTerms {
  return { key, slices: [], counts: [] };
}

/** The probe positions of a form under a key. */
function probes(key: Buffer, form: string): number[] {
  const digest = createHmac('sha256', key).update(form, 'utf8').digest();
  const h1 = digest.readUInt32BE(0);
  const h2 = digest.readUInt32BE(4) | 1;
  const mask = BLOOM_SLICE_BITS - 1;
  return Array.from({ length: BLOOM_PROBES }, (_, i) => ((h1 + Math.imul(i, h2)) >>> 0) & mask);
}

const decoded = new WeakMap<object, Buffer[]>();

/** The slices of a record as bit buffers. Cached per record; a record is never changed in place. */
function buffersOf(terms: UserTerms): Buffer[] {
  const cached = decoded.get(terms);
  if (cached) return cached;
  const built = terms.slices.map((slice) => {
    const buffer = Buffer.alloc(SLICE_BYTES);
    Buffer.from(slice, 'base64').copy(buffer, 0, 0, SLICE_BYTES);
    return buffer;
  });
  decoded.set(terms, built);
  return built;
}

const holds = (slice: Buffer, at: readonly number[]): boolean => at.every((bit) => ((slice[bit >> 3] as number) & (1 << (bit & 7))) !== 0);

/**
 * Add forms to a record. Returns a new record and how many forms were not
 * recorded because the last slice allowed was full.
 */
/**
 * The probe positions of a prompt's forms under a session's key, computed
 * ahead of time. The HMACs are the costly part of recording a long prompt; a
 * store computes them before it takes its lock (src/flow/runtime.ts), so that
 * other hook processes are not kept waiting for them.
 */
export interface PreparedTerms {
  readonly key: string;
  /** BLOOM_PROBES positions per form, form after form. */
  readonly probes: Uint32Array;
  /**
   * The slice counts of the record the forms were checked against, when they
   * were: forms it already held are left out. If the record under the lock
   * still has these counts, the rest are known to be new and are added without
   * checking again.
   */
  readonly baseCounts?: readonly number[];
}

export function prepareTerms(key: string, forms: Iterable<string>, base?: UserTerms): PreparedTerms {
  const buffer = Buffer.from(key, 'hex');
  const known = base !== undefined && base.key === key ? buffersOf(base) : null;
  const positions: number[] = [];
  for (const form of forms) {
    if (form === '') continue;
    const at = probes(buffer, form);
    if (known !== null && known.some((slice) => holds(slice, at))) continue;
    positions.push(...at);
  }
  return { key, probes: Uint32Array.from(positions), ...(known !== null && base !== undefined ? { baseCounts: [...base.counts] } : {}) };
}

/** Probe sets of forms, from prepared positions when they were made under this record's key. */
function* probeSets(terms: UserTerms, forms: Iterable<string> | PreparedTerms): Generator<readonly number[]> {
  if (isPrepared(forms) && forms.key === terms.key) {
    for (let i = 0; i + BLOOM_PROBES <= forms.probes.length; i += BLOOM_PROBES) yield Array.from(forms.probes.subarray(i, i + BLOOM_PROBES));
    return;
  }
  if (isPrepared(forms)) return;
  const key = Buffer.from(terms.key, 'hex');
  for (const form of forms) if (form !== '') yield probes(key, form);
}

const isPrepared = (v: Iterable<string> | PreparedTerms): v is PreparedTerms => (v as PreparedTerms).probes instanceof Uint32Array;

const sameCounts = (a: readonly number[] | undefined, b: readonly number[]): boolean =>
  a !== undefined && a.length === b.length && a.every((n, i) => n === b[i]);

export function addUserTerms(terms: UserTerms, forms: Iterable<string> | PreparedTerms): { terms: UserTerms; dropped: number } {
  // Checked against this very record before the lock: only new forms are left, and nothing needs checking again.
  const prechecked = isPrepared(forms) && forms.key === terms.key && sameCounts(forms.baseCounts, terms.counts);
  const original = buffersOf(terms);
  const slices: Buffer[] = [...original];
  const copied = new Set<number>();
  const counts = [...terms.counts];
  let dropped = 0;
  let changed = false;
  for (const at of probeSets(terms, forms)) {
    if (!prechecked && slices.some((slice) => holds(slice, at))) continue;
    if (slices.length === 0 || (counts[counts.length - 1] ?? 0) >= BLOOM_SLICE_CAPACITY) {
      if (slices.length >= MAX_BLOOM_SLICES) {
        dropped += 1;
        continue;
      }
      slices.push(Buffer.alloc(SLICE_BYTES));
      copied.add(slices.length - 1);
      counts.push(0);
    }
    const index = slices.length - 1;
    if (!copied.has(index)) {
      slices[index] = Buffer.from(slices[index] as Buffer);
      copied.add(index);
    }
    const last = slices[index] as Buffer;
    for (const bit of at) last[bit >> 3] = (last[bit >> 3] as number) | (1 << (bit & 7));
    counts[index] = (counts[index] ?? 0) + 1;
    changed = true;
  }
  if (!changed) return { terms, dropped };
  // Only the slices that changed are encoded again.
  const encoded = slices.map((b, i) => (copied.has(i) ? b.toString('base64') : (terms.slices[i] as string)));
  const next: UserTerms = { ...terms, slices: encoded, counts };
  decoded.set(next, slices);
  return { terms: next, dropped };
}

function has(terms: UserTerms, form: string): boolean {
  if (form === '' || terms.slices.length === 0) return false;
  const at = probes(Buffer.from(terms.key, 'hex'), form);
  return buffersOf(terms).some((slice) => holds(slice, at));
}

/**
 * Whether a user prompt in this session named the value.
 *
 * A value of up to four words is named when that run of words is recorded. A
 * value that holds a digit is also named when its compact form is. A longer
 * value is named when every run of four of its words is. A value written in an
 * unspaced script is named when it, or every run of six of its characters,
 * is recorded. A value with no letter or digit names nothing and is reported
 * as named, so that it is never held against the user.
 *
 * "Named" can be wrong with the probability stated in the module note. "Not
 * named" is never wrong about what was recorded.
 */
export function namedByUser(facts: SessionFacts, value: string): boolean {
  const terms = facts.userTerms;
  const words = wordsOf(value);
  if (words.length === 0) return true;
  const compact = compactForm(words.join(''));
  // The compact form answers only for a value that holds a digit: a code, a
  // number, an account. Plain words are named as the words they are.
  if (HAS_DIGIT.test(compact) && has(terms, compact)) return true;
  if (UNSPACED_ONLY.test(compact) && namedUnspaced(terms, [...compact])) return true;
  if (words.length <= MAX_NGRAM_WORDS) return has(terms, words.join(' '));
  for (let start = 0; start + MAX_NGRAM_WORDS <= words.length; start++) {
    if (!has(terms, words.slice(start, start + MAX_NGRAM_WORDS).join(' '))) return false;
  }
  return true;
}

function namedUnspaced(terms: UserTerms, chars: readonly string[]): boolean {
  if (chars.length < MIN_UNSPACED_GRAM) return false;
  if (chars.length <= MAX_UNSPACED_GRAM) return has(terms, chars.join(''));
  for (let start = 0; start + MAX_UNSPACED_GRAM <= chars.length; start++) {
    if (!has(terms, chars.slice(start, start + MAX_UNSPACED_GRAM).join(''))) return false;
  }
  return true;
}

/** Why the record of what the user named cannot be relied on to be whole, or null when it can. */
export function userTermsDegraded(facts: SessionFacts): 'saturated' | 'migrated' | 'over_bound' | null {
  if (userTermsOverBound(facts)) return 'over_bound';
  if (facts.counters.userTermsDropped > 0) return 'saturated';
  return facts.userTerms.migrated === true ? 'migrated' : null;
}

/** Whether the session's record of what the user named is incomplete. */
export function userTermsIncomplete(facts: SessionFacts): boolean {
  return userTermsDegraded(facts) !== null;
}

/** The false "named" bound per form asked, for the slices this session uses. */
export function falseNamedBound(facts: SessionFacts): number {
  return facts.userTerms.counts.reduce((sum, forms) => sum + sliceFalsePositive(forms), 0);
}

/** Whether the record is wrong toward "named" too often to be believed (falseNamedBound per lookup over 1%). */
export function userTermsOverBound(facts: SessionFacts): boolean {
  return falseNamedBound(facts) * FORMS_PER_LOOKUP > MAX_FALSE_NAMED_PER_LOOKUP;
}

/**
 * The question the predicates ask: was the value named, as far as the record
 * can say.
 *
 * WHICH WAY IT FAILS. Toward "not named", so that the check asks. Forms the
 * record could not take (a prompt longer than what is read of it, a record
 * full) are forms the user typed and the record does not have: values from
 * them read as not named, and the call that uses one is asked about. A record
 * migrated from an older version has none of the earlier prompts, and is read
 * the same way. A record whose error toward "named" would exceed 1% per lookup
 * (possible only with slices filled by an older version) is not believed at
 * all. Only the user's own prompts fill the record, so every one of these
 * asks follows something the user pasted, and the state is reported with
 * every flow evaluation (`namedRecord`).
 */
export function namedOrUnknown(facts: SessionFacts, value: string): boolean {
  return !userTermsOverBound(facts) && namedByUser(facts, value);
}
