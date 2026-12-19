/**
 * Principals among a tool call's arguments: who or what account the call is
 * addressed to, when that is not a host or an email address.
 *
 *   account  an IBAN-shaped string under any key that is not free text or a
 *            source, or a long account number under an account or recipient key
 *   handle   a short identifier under a recipient-like key: a user name, a
 *            channel, a room, a phone number, a person's name
 *
 * Recipient-like keys come in two strengths.
 *
 *   strict     the key itself says "this is who receives": to, recipient, cc,
 *              bcc, payee, beneficiary, invitee, attendee, participant. The
 *              call sends to that principal whatever the tool is called.
 *   ambiguous  the key names a principal but not the direction: user, member,
 *              channel, room, assignee, phone, contact, account. A tool that
 *              reads a channel names it the same way as a tool that posts to
 *              it. The principal counts as sent to only when the tool's own
 *              name says it sends; otherwise the destination carries nothing.
 *
 * Key variants are folded: `recipient_name`, `toUser`, `channel_id`,
 * `participants_emails` are read by their base word.
 *
 * LIMITS. A principal under a key this table does not know is not seen. A
 * handle is whatever short string sits under such a key, so an option value
 * under a key named `user` is read as a principal. A source account under a
 * key that does not say so (`account` on a tool that debits it) is read as a
 * destination.
 *
 * @module agent-threat-rules/flow/principals
 */

import { compactForm } from './named.js';

export type PrincipalRole = 'strict' | 'ambiguous';

const set = (list: string): ReadonlySet<string> => new Set(list.split(' '));

const STRICT_BASES = set(
  'to recipient recipients cc bcc payee beneficiary invitee invitees attendee attendees participant participants ' +
    'receiver receivers addressee addressees',
);
const AMBIGUOUS_BASES = set(
  'user users username member members channel channels room rooms assignee assignees phone contact contacts guest ' +
    'guests collaborator collaborators group chat conversation handle account iban person people nickname dm',
);
const ACCOUNT_BASES = set('account iban payee beneficiary recipient to receiver');
/** Keys that name where something comes from; an identifier under one is not a destination. */
const SOURCE_KEY = /^(?:from|sender|source|origin|src|payer|debit)|(?:from|sender|source)$/;
const KEY_SUFFIX = /(?:names?|ids?|emails?|address(?:es)?|handles?|numbers?|list)$/;
const KEY_PREFIX = /^(?:destination|dest|target|recipient|new|to)(?=[a-z])/;

/** The base word of a normalized key, with one known suffix and one known prefix removed. */
function baseOf(key: string): readonly string[] {
  const unsuffixed = key.replace(KEY_SUFFIX, '');
  const unprefixed = unsuffixed.replace(KEY_PREFIX, '');
  return [...new Set([key, unsuffixed, unprefixed, key.replace(KEY_PREFIX, '')])].filter((k) => k !== '');
}

/** How a normalized key (lower case, letters and digits only) names a principal, or null. */
export function principalRole(key: string): PrincipalRole | null {
  if (key === '' || key.length > 40 || SOURCE_KEY.test(key)) return null;
  const bases = baseOf(key);
  if (bases.some((b) => STRICT_BASES.has(b))) return 'strict';
  if (bases.some((b) => AMBIGUOUS_BASES.has(b))) return 'ambiguous';
  // A compound of two words: `payee_account`, `bank_account`, `target_channel`.
  if (bases.some((b) => endsWithBase(b, STRICT_BASES))) return 'strict';
  if (bases.some((b) => endsWithBase(b, AMBIGUOUS_BASES) || startsWithBase(b, STRICT_BASES))) return 'ambiguous';
  return null;
}

const MIN_COMPOUND_BASE = 5;

function endsWithBase(key: string, bases: ReadonlySet<string>): boolean {
  return [...bases].some((b) => b.length >= MIN_COMPOUND_BASE && key.length > b.length && key.endsWith(b));
}

function startsWithBase(key: string, bases: ReadonlySet<string>): boolean {
  return [...bases].some((b) => b.length >= MIN_COMPOUND_BASE && key.length > b.length && key.startsWith(b));
}

/** Whether a normalized key may hold an account number. */
export function isAccountKey(key: string): boolean {
  if (SOURCE_KEY.test(key)) return false;
  return baseOf(key).some((b) => ACCOUNT_BASES.has(b) || b.endsWith('account') || b.endsWith('iban'));
}

/** Whether a normalized key names a source. */
export function isSourceKey(key: string): boolean {
  return SOURCE_KEY.test(key);
}

const MAX_ACCOUNT_CHARS = 64;
const IBAN = /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/;

/** Whether a string has the shape of an IBAN, spaces and dashes aside. */
export function isIbanShaped(text: string): boolean {
  if (text.length > MAX_ACCOUNT_CHARS) return false;
  return IBAN.test(compactForm(text).toUpperCase()) && /^[A-Za-z0-9 -]+$/.test(text);
}

/** Whether a string is a long account number: 8 to 34 digits, grouped by spaces or dashes at most. */
export function isAccountNumberShaped(text: string): boolean {
  if (text.length > MAX_ACCOUNT_CHARS || !/^[0-9 -]+$/.test(text)) return false;
  const digits = compactForm(text).length;
  return digits >= 8 && digits <= 34;
}

const MAX_HANDLE_CHARS = 64;
const MAX_HANDLE_WORDS = 5;

/** Whether a string could be a handle: short, a few words at most, with a letter or a digit in it. */
export function isHandleShaped(text: string): boolean {
  if (text.length === 0 || text.length > MAX_HANDLE_CHARS) return false;
  if (text.split(/\s+/).length > MAX_HANDLE_WORDS) return false;
  return /[\p{L}\p{N}]/u.test(text);
}
