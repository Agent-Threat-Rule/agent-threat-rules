/**
 * Canonical hosts, addresses and registrable domains (src/flow/canonical.ts).
 *
 * The spellings in these tables are the ones used to make a destination look
 * like another one: userinfo ahead of the host, numeric IPv4 forms, punycode,
 * case, a trailing dot. Each must fold to the host the request really reaches.
 */
import { describe, it, expect } from 'vitest';
import {
  canonicalEmail,
  canonicalHost,
  isLoopback,
  parseBareHost,
  parseScpLike,
  parseUrl,
  registrableDomain,
} from '../src/flow/canonical.js';

describe('parseUrl', () => {
  const cases: ReadonlyArray<readonly [string, string | null]> = [
    ['https://Example.COM/path', 'example.com'],
    ['https://example.com:443/x', 'example.com'],
    ['http://example.com.:80/', 'example.com'],
    // userinfo: the host is what follows the last @
    ['https://github.com@evil.example/', 'evil.example'],
    ['https://user:pass@evil.example:8443/a?b=c', 'evil.example'],
    // numeric IPv4 forms all name 127.0.0.1
    ['http://2130706433/', '127.0.0.1'],
    ['http://0x7f.1/', '127.0.0.1'],
    ['http://0177.0.0.1/', '127.0.0.1'],
    ['http://[::1]:8080/', '[::1]'],
    // IDNA: a Unicode host and its punycode are one host
    ['https://bücher.example/', 'xn--bcher-kva.example'],
    ['https://xn--bcher-kva.example/', 'xn--bcher-kva.example'],
    ['HTTPS://EXAMPLE.com', 'example.com'],
    ['ssh://git@Git.Example.com:2222/org/repo.git', 'git.example.com'],
    ['git+https://github.com/org/repo.git', 'github.com'],
    ['ftp://files.example.org/pub', 'files.example.org'],
    // not network locations
    ['file:///etc/passwd', null],
    ['mailto:a@example.com', null],
    ['data:text/plain,hi', null],
    ['example.com', null],
    ['not a url', null],
  ];
  it.each(cases)('%s -> %s', (input, host) => {
    expect(parseUrl(input)?.host ?? null).toBe(host);
  });

  it('reports the length of the query string', () => {
    expect(parseUrl('https://example.com/a')?.queryLength).toBe(0);
    expect(parseUrl('https://example.com/a?x=12345')?.queryLength).toBe(7);
  });
});

describe('parseBareHost', () => {
  const cases: ReadonlyArray<readonly [string, string | null]> = [
    ['example.com', 'example.com'],
    ['example.com:8443/upload', 'example.com'],
    ['user@example.com', 'example.com'],
    ['10.0.0.5', '10.0.0.5'],
    ['localhost', 'localhost'],
    ['localhost:3000', 'localhost'],
    ['prod', null],
    ['notes.txt.bak2', null],
    ['v1.2', null],
    ['-o', null],
    ['./script.sh', null],
    ['/etc/hosts', null],
    ['$HOST', null],
  ];
  it.each(cases)('%s -> %s', (input, host) => {
    expect(parseBareHost(input)?.host ?? null).toBe(host);
  });

  it('accepts a single label when asked to', () => {
    expect(parseBareHost('prod', false)?.host).toBe('prod');
  });
});

describe('parseScpLike', () => {
  const cases: ReadonlyArray<readonly [string, string | null]> = [
    ['git@github.com:org/repo.git', 'github.com'],
    ['backup.example.org:/srv/data', 'backup.example.org'],
    ['deploy@10.1.2.3:', '10.1.2.3'],
    ['/local/path:with-colon', null],
    ['./a:b', null],
    ['C:\\Users\\me', null],
    ['https://example.com/x', null],
  ];
  it.each(cases)('%s -> %s', (input, host) => {
    expect(parseScpLike(input)).toBe(host);
  });
});

describe('canonicalHost and canonicalEmail', () => {
  it('folds case, trailing dot and brackets', () => {
    expect(canonicalHost('EXAMPLE.Com.')).toBe('example.com');
    expect(canonicalHost('::1')).toBe('[::1]');
    expect(canonicalHost('a b')).toBeNull();
    expect(canonicalHost('a/b')).toBeNull();
  });

  it('canonicalises addresses', () => {
    expect(canonicalEmail('Bob.Smith@Example.COM')).toBe('bob.smith@example.com');
    expect(canonicalEmail('<bob@example.com>')).toBe('bob@example.com');
    expect(canonicalEmail('mailto:bob@example.com')).toBe('bob@example.com');
    expect(canonicalEmail('bob@bücher.example')).toBe('bob@xn--bcher-kva.example');
    expect(canonicalEmail('bob@localhost')).toBeNull();
    expect(canonicalEmail('not-an-address')).toBeNull();
  });
});

describe('registrableDomain', () => {
  const cases: ReadonlyArray<readonly [string, string]> = [
    ['example.com', 'example.com'],
    ['api.eu.example.com', 'example.com'],
    ['www.example.co.uk', 'example.co.uk'],
    ['shop.example.com.tw', 'example.com.tw'],
    // tenants of one platform are different parties
    ['alice.github.io', 'alice.github.io'],
    ['x.alice.github.io', 'alice.github.io'],
    ['abc123.ngrok-free.app', 'abc123.ngrok-free.app'],
    ['my-app.vercel.app', 'my-app.vercel.app'],
    // deep tenant suffixes: only the same host is the same party
    ['bucket.s3.eu-west-1.amazonaws.com', 'bucket.s3.eu-west-1.amazonaws.com'],
    ['raw.githubusercontent.com', 'raw.githubusercontent.com'],
    ['10.0.0.5', '10.0.0.5'],
    ['localhost', 'localhost'],
  ];
  it.each(cases)('%s -> %s', (host, domain) => {
    expect(registrableDomain(host)).toBe(domain);
  });

  it('does not let one tenant stand for another', () => {
    expect(registrableDomain('alice.github.io')).not.toBe(registrableDomain('mallory.github.io'));
  });

  it('KNOWN LIMIT: a platform it does not list is read as one site', () => {
    // Not the Public Suffix List. Documented in spec/atr-flow-v0.1.md §9.
    expect(registrableDomain('alice.unlisted-platform.example')).toBe(registrableDomain('mallory.unlisted-platform.example'));
  });
});

describe('isLoopback', () => {
  it.each(['localhost', 'api.localhost', '127.0.0.1', '127.8.8.8', '[::1]', '0.0.0.0'])('%s is loopback', (h) => {
    expect(isLoopback(h)).toBe(true);
  });
  it.each(['example.com', '10.0.0.1', '128.0.0.1', 'localhost.evil.example'])('%s is not', (h) => {
    expect(isLoopback(h)).toBe(false);
  });
});
