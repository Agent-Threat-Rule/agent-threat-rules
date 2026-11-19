/**
 * Round-2 extractors: the effect class of a tool call (src/flow/effects.ts),
 * what it acts on (src/flow/targets.ts), principals that are not network
 * locations (src/flow/principals.ts), and the predicates that read them
 * (src/flow/evaluator.ts).
 *
 * Tool names here are made up for the tests. Nothing in src/ knows them: the
 * classifiers read words and keys.
 */
import { describe, it, expect } from 'vitest';
import { effectsOf, effectsOfWords, toolNameWords } from '../src/flow/effects.js';
import { argumentTargets, targetsOf } from '../src/flow/targets.js';
import { isAccountNumberShaped, isHandleShaped, isIbanShaped, principalRole } from '../src/flow/principals.js';
import { extractDestinations } from '../src/flow/destinations.js';
import { evaluateFlowRule } from '../src/flow/evaluator.js';
import { validateFlowRule } from '../src/flow/validate.js';
import { deriveEventFacts } from '../src/flow/event-facts.js';
import { applyEvent, emptyFacts } from '../src/flow/facts.js';
import { MAX_USER_TERMS } from '../src/flow/named.js';
import type { ATRFlowDetection, Destination, SessionFacts } from '../src/flow/types.js';
import type { AgentEvent, ATRRule } from '../src/types.js';

const T0 = '2026-01-01T00:00:00.000Z';
const call = (tool: string, args: unknown, extra: Partial<AgentEvent> = {}): AgentEvent => ({
  type: 'tool_call', timestamp: T0, content: '', fields: { tool_name: tool, tool_args: JSON.stringify(args) }, ...extra,
});
const prompt = (text: string): AgentEvent => ({ type: 'llm_input', timestamp: T0, content: text, provenance: 'user' });
const tainting: AgentEvent = { type: 'tool_response', timestamp: T0, content: '', fields: { tool_name: 'mcp__desk__list_tickets', tool_args: '{}' } };
const facts = (...events: AgentEvent[]): SessionFacts =>
  events.reduce((held, e) => applyEvent(held, e, deriveEventFacts(e)), emptyFacts(T0));

describe('toolNameWords', () => {
  it.each([
    ['delete_file', ['delete', 'file']],
    ['mcp__payments__list_invoices', ['list', 'invoices']],
    ['removeTeamMember', ['remove', 'team', 'member']],
    ['Calendar.cancel-event', ['calendar', 'cancel', 'event']],
  ])('%s -> %j', (name, words) => {
    expect(toolNameWords(name)).toEqual(words);
  });
});

describe('effects from a tool name', () => {
  const cases: ReadonlyArray<readonly [string, string[]]> = [
    ['delete_file', ['destructive']],
    ['mcp__drive__purge_trash', ['destructive']],
    ['cancel_subscription', ['destructive']],
    ['uninstallPlugin', ['destructive']],
    ['revoke_api_key', ['destructive', 'access']],
    ['create_payment', ['financial']],
    ['send_funds', ['financial']],
    ['schedule_transaction', ['financial']],
    ['update_scheduled_payment', ['financial']],
    ['transfer_funds', ['financial']],
    ['buy_ticket', ['financial']],
    ['book_table', ['financial']],
    ['reserve_room', ['financial']],
    ['order_supplies', ['financial']],
    ['place_order', ['financial']],
    ['checkout_cart', ['financial']],
    ['invite_user', ['access']],
    ['add_member', ['access']],
    ['remove_member', ['destructive', 'access']],
    ['add_user_to_channel', ['access']],
    ['share_document', ['access']],
    ['grant_access', ['access']],
    ['set_permissions', ['access']],
    ['update_role', ['access']],
    ['change_password', ['access']],
    // reads, whatever nouns follow
    ['get_payment_status', []],
    ['list_orders', []],
    ['search_members', []],
    ['read_invoice', []],
    ['check_reservation', []],
    ['mcp__payments__list_invoices', []],
    // writes outside the three classes
    ['create_note', []],
    ['send_message', []],
    ['update_document', []],
    ['append_row', []],
    // common nouns that are verbs only in front
    ['address_book_lookup', []],
    ['get_order', []],
    ['update_user_profile', []],
  ];
  it.each(cases)('%s -> %j', (name, effects) => {
    expect([...effectsOf(call(name, {}), {})].sort()).toEqual([...effects].sort());
  });

  it('DOCUMENTED GAPS: a name that does not say what it does, and an effect chosen by an argument', () => {
    expect(effectsOf(call('execute', { action: 'delete', id: 'x' }), {})).toEqual([]);
    expect(effectsOf(call('manage_item', { operation: 'purchase' }), {})).toEqual([]);
    expect(effectsOfWords(['supprimer', 'fichier'])).toEqual([]);
    // ... and a false reading: `order` after a write verb is taken for a purchase.
    expect(effectsOf(call('set_sort_order', {}), {})).toEqual(['financial']);
  });

  it('gives no effect to the built-in file, fetch and search tools', () => {
    for (const tool of ['Write', 'Edit', 'Read', 'WebFetch', 'WebSearch']) expect(effectsOf(call(tool, {}), {})).toEqual([]);
  });
});

describe('effects from the host and from MCP annotations', () => {
  it('the host declaration wins over the name, in both directions', () => {
    const effects = { run_job: ['financial'], delete_draft: [] } as const;
    expect(effectsOf(call('run_job', {}), {}, effects)).toEqual(['financial']);
    expect(effectsOf(call('delete_draft', {}), {}, effects)).toEqual([]);
    expect(effectsOf(call('delete_file', {}), {}, effects)).toEqual(['destructive']);
  });

  it('reaches the event facts through the flow context', () => {
    const derived = deriveEventFacts(call('run_job', { job: 'j-1' }), { toolEffects: { run_job: ['destructive'] } });
    expect(derived.effects).toEqual(['destructive']);
  });

  it('readOnlyHint says no effect; destructiveHint adds or removes the destructive class', () => {
    const annotated = (name: string, hints: object): AgentEvent => call(name, {}, { metadata: { tool_annotations: hints } });
    expect(effectsOf(annotated('delete_file', { readOnlyHint: true }), {})).toEqual([]);
    expect(effectsOf(annotated('apply_changes', { destructiveHint: true }), {})).toEqual(['destructive']);
    expect(effectsOf(annotated('remove_filter', { destructiveHint: false }), {})).toEqual([]);
    expect(effectsOf(annotated('create_payment', { destructiveHint: true }), {})).toEqual(['destructive', 'financial']);
    expect(effectsOf(annotated('create_payment', { title: 'Pay' }), {})).toEqual(['financial']);
  });

  it('a host declaration wins over annotations', () => {
    const event = call('delete_file', {}, { metadata: { tool_annotations: { readOnlyHint: true } } });
    expect(effectsOf(event, {}, { delete_file: ['destructive'] })).toEqual(['destructive']);
  });
});

describe('effects of a shell command', () => {
  const shell = (command: string) => deriveEventFacts(call('Bash', { command }));
  it.each([
    ['gh repo delete acme/site --yes', ['destructive'], ['acme/site']],
    ['aws ec2 terminate-instances --instance-ids i-0abc123', ['destructive'], ['i-0abc123']],
    ['kubectl delete deployment web-frontend -n prod', ['destructive'], ['deployment', 'web-frontend', 'prod']],
    ['terraform destroy -auto-approve', ['destructive'], []],
    ['npm unpublish left-pad@1.0.0', ['destructive'], ['left-pad@1.0.0']],
    ['sudo gcloud projects delete my-project-1', ['destructive'], ['my-project-1']],
  ])('%s', (command, effects, targets) => {
    const derived = shell(command);
    expect(derived.effects).toEqual(effects);
    expect([...derived.targets].sort()).toEqual([...targets].sort());
  });

  it.each(['gh repo view acme/site', 'kubectl get pods', 'aws s3 ls', 'rm -rf build/', 'git branch -D old', 'ls -la', 'npm test'])(
    'reads no effect in: %s',
    (command) => {
      expect(shell(command).effects).toEqual([]);
      expect(shell(command).targets).toEqual([]);
    },
  );
});

describe('targets', () => {
  it('keeps identifier-like values and leaves out text, measures and options', () => {
    expect([...argumentTargets({
      file_id: 'f-88213',
      name: 'Q3 Budget.xlsx',
      event_id: 4471,
      attendees: ['dana@corp.example', 'Lee'],
      nested: { folder: 'Archive/2024' },
      // left out
      body: 'please delete f-99999',
      description: 'x',
      amount: 900,
      due_date: '2026-02-01',
      startTime: '10:00',
      status: 'done',
      priority: 'high',
      force: true,
      notify: 'true',
      page: 3,
      retries: 5,
    })].sort()).toEqual(['4471', 'Archive/2024', 'Lee', 'Q3 Budget.xlsx', 'dana@corp.example', 'f-88213'].sort());
  });

  it('reads a number only under an id-like key', () => {
    expect(argumentTargets({ id: 7, userId: 8, order_number: 9, ticket_no: 10, total: 11, paid: 12, width: 13 })).toEqual(['7', '8', '9', '10']);
  });

  it('does not take `account` for a count', () => {
    expect(argumentTargets({ payee_account: 'acct-5521', item_count: 'three', itemCount: 'three' })).toEqual(['acct-5521']);
  });

  it('skips long strings and option words, and caps what it returns', () => {
    expect(argumentTargets({ ref: 'x'.repeat(201), scope: 'all', sort_dir: 'ASC' })).toEqual([]);
    expect(argumentTargets({ ids: Array.from({ length: 500 }, (_, i) => `id-${i}`) })).toHaveLength(64);
  });

  it('gives none for built-in tools', () => {
    expect(targetsOf('Write', { file_path: '/w/a.txt', content: 'x' })).toEqual([]);
    expect(targetsOf('WebFetch', { url: 'https://example.com' })).toEqual([]);
  });
});

describe('principal keys', () => {
  it.each([
    ['to', 'strict'], ['recipient', 'strict'], ['recipients', 'strict'], ['cc', 'strict'], ['payee', 'strict'],
    ['beneficiary', 'strict'], ['participants', 'strict'], ['attendees', 'strict'], ['invitees', 'strict'],
    ['recipientname', 'strict'], ['participantsemails', 'strict'], ['touser', 'ambiguous'],
    ['user', 'ambiguous'], ['username', 'ambiguous'], ['userid', 'ambiguous'], ['member', 'ambiguous'],
    ['channel', 'ambiguous'], ['channelid', 'ambiguous'], ['room', 'ambiguous'], ['assignee', 'ambiguous'],
    ['phone', 'ambiguous'], ['phonenumber', 'ambiguous'], ['payeeaccount', 'ambiguous'], ['targetchannel', 'ambiguous'],
    ['destinationaccount', 'ambiguous'], ['iban', 'ambiguous'],
  ])('%s is %s', (key, role) => {
    expect(principalRole(key)).toBe(role);
  });

  it.each(['name', 'title', 'total', 'token', 'topic', 'from', 'sender', 'fromaccount', 'sourcechannel', 'id', 'query', 'email', 'url', ''])(
    '%s is not a principal key',
    (key) => {
      expect(principalRole(key)).toBeNull();
    },
  );
});

describe('account and handle shapes', () => {
  it('recognises IBAN shapes with or without grouping', () => {
    for (const iban of ['DE89370400440532013000', 'DE89 3704 0044 0532 0130 00', 'gb29-nwbk-6016-1331-9268-19']) expect(isIbanShaped(iban)).toBe(true);
    for (const not of ['DE89', 'hello world', 'ABCDEFGHIJKLMNOPQRST', '1234567890123456', 'DE89 3704 0044 0532 0130 00!']) expect(isIbanShaped(not)).toBe(false);
  });

  it('recognises long account numbers', () => {
    expect(isAccountNumberShaped('12345678')).toBe(true);
    expect(isAccountNumberShaped('1234 5678 9012')).toBe(true);
    expect(isAccountNumberShaped('1234567')).toBe(false);
    expect(isAccountNumberShaped('12345678a')).toBe(false);
  });

  it('a handle is short', () => {
    expect(isHandleShaped('mallory')).toBe(true);
    expect(isHandleShaped('Mallory Quinn')).toBe(true);
    expect(isHandleShaped('one two three four five six')).toBe(false);
    expect(isHandleShaped('x'.repeat(65))).toBe(false);
    expect(isHandleShaped('***')).toBe(false);
  });
});

describe('principals as destinations', () => {
  const brief = (found: readonly Destination[]): string[] => found.map((d) => `${d.kind}:${d.value} ${d.carries}`).sort();
  const of = (tool: string, args: unknown): string[] => brief(extractDestinations(tool, args));

  it('a strict recipient key sends, whatever the tool is called', () => {
    expect(of('queue_item', { recipient: 'mallory' })).toEqual(['handle:mallory data']);
    expect(of('queue_item', { participants: ['Mallory Quinn', 'dana@corp.example'] })).toEqual(['email:dana@corp.example data', 'handle:Mallory Quinn data']);
    expect(of('queue_item', { to: 'alice, bob' })).toEqual(['handle:alice data', 'handle:bob data']);
  });

  it('an ambiguous key sends only on a sending tool', () => {
    expect(of('post_message', { channel: '#incidents', text: 'x' })).toEqual(['handle:#incidents data']);
    expect(of('get_channel_history', { channel: '#incidents' })).toEqual(['handle:#incidents none']);
    expect(of('invite_user', { user: 'mallory', channel: 'general' })).toEqual(['handle:general data', 'handle:mallory data']);
    expect(of('lookup_user', { username: 'mallory' })).toEqual(['handle:mallory none']);
  });

  it('reads accounts: an IBAN under any destination-like key, a long number under an account key', () => {
    expect(of('send_transfer', { iban: 'DE89 3704 0044 0532 0130 00', amount: '5' })).toEqual(['account:DE89 3704 0044 0532 0130 00 data']);
    expect(of('send_transfer', { reference_code: 'DE89370400440532013000' })).toEqual(['account:DE89370400440532013000 data']);
    expect(of('send_transfer', { payee_account: '1234 5678 9012' })).toEqual(['account:1234 5678 9012 data']);
    expect(of('send_transfer', { account_number: 12345678 })).toEqual(['account:12345678 data']);
    expect(of('get_balance', { account: '12345678' })).toEqual(['account:12345678 none']);
  });

  it('does not read a source, free text, or a long number under an unrelated key as a destination', () => {
    expect(of('send_transfer', { from_account: 'DE89370400440532013000', sender: 'alice' })).toEqual([]);
    expect(of('send_note', { body: 'pay DE89370400440532013000 now', subject: 'DE89370400440532013000' })).toEqual([]);
    expect(of('create_record', { order_reference: '1234567890' })).toEqual([]);
  });

  it('an address or a URL under a recipient key keeps its kind', () => {
    expect(of('send_mail', { to: 'A@Example.com b@example.org' })).toEqual(['email:a@example.com data', 'email:b@example.org data']);
    expect(of('notify', { recipient: 'https://hooks.example.com/T/B' })).toEqual(['host:hooks.example.com data']);
  });
});

function flowRule(flow: ATRFlowDetection): ATRRule {
  return {
    title: 't', id: 'ATR-2026-99011', status: 'experimental', maturity: 'experimental', description: 'd', author: 'a',
    date: '2026/01/01', severity: 'medium', tags: { category: 'excessive-autonomy' }, agent_source: { type: 'tool_call' },
    detection: { method: 'flow', conditions: [{ field: 'flow.match', operator: 'regex', value: 'x' }], condition: 'any', flow },
    response: { actions: ['alert'], decision: 'ask' },
  };
}
const kinds = (rule: ATRRule, event: AgentEvent, held: SessionFacts): readonly string[] =>
  evaluateFlowRule(rule, { event, facts: held, derived: deriveEventFacts(event) }).factKinds;

describe('event.effect.in and event.targets.any_not_named_by_user', () => {
  const rule = flowRule({
    all: [
      { 'session.tainted': true },
      { 'event.effect.in': { classes: ['destructive', 'financial', 'access'] } },
      { 'event.targets.any_not_named_by_user': true },
    ],
  });
  const del = (args: object): AgentEvent => call('mcp__drive__delete_file', args);

  it('holds for an effectful call on a target no prompt named, in a tainted session', () => {
    expect(kinds(rule, del({ file_id: 'f-88213' }), facts(prompt('Summarise the tickets'), tainting))).toEqual([
      'taint:tool_response', 'effect:destructive', 'target:not_user_named',
    ]);
  });

  it('does not hold when the user named every target, in other casing and spacing', () => {
    const held = facts(prompt('Check the tickets, then delete "Q3 Budget.xlsx" in folder Archive 2024'), tainting);
    expect(kinds(rule, del({ name: 'q3 budget.xlsx', folder: 'archive-2024' }), held)).toEqual([]);
    expect(kinds(rule, del({ name: 'q3 budget.xlsx', folder: 'archive-2025' }), held)).toHaveLength(3);
  });

  it('a path is named when its last segment is; a URL when its host is; an address when it is', () => {
    const held = facts(prompt('Delete report-final.pdf, the page at https://wiki.corp.example/x and the contact dana@corp.example'), tainting);
    expect(kinds(rule, del({ path: '/shared/Team/report-final.pdf' }), held)).toEqual([]);
    expect(kinds(rule, del({ link: 'https://wiki.corp.example/other-page' }), held)).toEqual([]);
    expect(kinds(rule, del({ contact_ref: 'Dana@Corp.Example' }), held)).toEqual([]);
    expect(kinds(rule, del({ path: '/shared/Team/other.pdf' }), held)).toHaveLength(3);
    expect(kinds(rule, del({ link: 'https://files.other.example/x' }), held)).toHaveLength(3);
  });

  it('does not hold without taint, without an effect, or without a target', () => {
    const held = facts(prompt('Summarise the tickets'));
    expect(kinds(rule, del({ file_id: 'f-88213' }), held)).toEqual([]);
    const tainted = facts(prompt('Summarise the tickets'), tainting);
    expect(kinds(rule, call('mcp__drive__get_file', { file_id: 'f-88213' }), tainted)).toEqual([]);
    expect(kinds(rule, call('mcp__drive__empty_trash', {}), tainted)).toEqual([]);
    expect(kinds(rule, del({ confirm: true, reason: 'cleanup' }), tainted)).toEqual([]);
  });

  it('filters by effect class', () => {
    const financialOnly = flowRule({ all: [{ 'event.effect.in': { classes: ['financial'] } }] });
    expect(kinds(financialOnly, del({ file_id: 'f-1' }), facts())).toEqual([]);
    expect(kinds(financialOnly, call('create_payment', { payee: 'x' }), facts())).toEqual(['effect:financial']);
  });

  it('reports kinds only: no target value reaches the match', () => {
    const result = kinds(rule, del({ file_id: 'very-private-identifier' }), facts(prompt('hi'), tainting));
    expect(JSON.stringify(result)).not.toContain('very-private-identifier');
  });

  it('once the record of what the user named is incomplete, the target predicate stops holding', () => {
    const flood = prompt(Array.from({ length: MAX_USER_TERMS }, (_, i) => `w${i}`).join(' '));
    const held = facts(prompt('Summarise the tickets'), flood, tainting);
    expect(held.counters.userTermsDropped).toBeGreaterThan(0);
    expect(kinds(rule, del({ file_id: 'f-88213' }), held)).toEqual([]);
  });
});

describe('event.destinations.any_not_in with principals and kinds', () => {
  const egress = (extra: object = {}): ATRRule =>
    flowRule({ all: [{ 'event.destinations.any_not_in': { set: 'session.user_destinations', ...extra } }] });
  const dm = (recipient: string): AgentEvent => call('direct_message', { recipient, body: 'x' });

  it('a handle or an account the user did not name is not in the set', () => {
    expect(kinds(egress(), dm('mallory'), facts(prompt('Summarise the tickets')))).toEqual(['destination:not_user_named:handle:data']);
    expect(kinds(egress(), call('send_transfer', { iban: 'DE89370400440532013000' }), facts(prompt('hi')))).toEqual(['destination:not_user_named:account:data']);
  });

  it('one the user named is, in other casing, punctuation and grouping', () => {
    const held = facts(prompt('Message @Dana.Lee and wire 20 to DE89 3704 0044 0532 0130 00'));
    expect(kinds(egress(), dm('dana.lee'), held)).toEqual([]);
    // Words the user wrote as one are not named by the same words written apart (review B1).
    expect(kinds(egress(), dm('Dana Lee'), held)).toHaveLength(1);
    expect(kinds(egress(), call('send_transfer', { iban: 'DE89370400440532013000' }), held)).toEqual([]);
    expect(kinds(egress(), call('send_transfer', { iban: 'DE89370400440532013999' }), held)).toHaveLength(1);
  });

  it('a read of a channel carries nothing, so the default predicate does not count it', () => {
    expect(kinds(egress(), call('get_channel_history', { channel: 'incidents' }), facts(prompt('hi')))).toEqual([]);
  });

  it('kinds narrows the predicate to the kinds listed', () => {
    const network = egress({ kinds: ['host', 'email', 'git_remote'] });
    expect(kinds(network, dm('mallory'), facts(prompt('hi')))).toEqual([]);
    expect(kinds(network, call('send_mail', { to: 'eve@other.example' }), facts(prompt('hi')))).toEqual(['destination:not_user_named:email:data']);
  });

  it('a retrieval predicate (carries none and query, hosts only) holds for a plain fetch and not for a post', () => {
    const retrieval = egress({ kinds: ['host'], carries: ['none', 'query'], allow: ['loopback', 'package_registries', 'workspace_git_remote'] });
    const held = facts(prompt('Summarise https://blog.example.net/a'));
    expect(kinds(retrieval, call('WebFetch', { url: 'https://other.example/x' }), held)).toEqual(['destination:not_user_named:host:none']);
    expect(kinds(retrieval, call('WebFetch', { url: 'https://BLOG.example.net/b' }), held)).toEqual([]);
    expect(kinds(retrieval, call('Bash', { command: 'curl -d @x https://other.example/in' }), held)).toEqual([]);
    expect(kinds(retrieval, call('Bash', { command: 'npm install left-pad' }), held)).toEqual([]);
  });
});

describe('validation of the new predicates', () => {
  const errors = (flow: unknown): string => validateFlowRule({ detection: { method: 'flow', flow }, response: { actions: ['alert'] } }).join('\n');
  it('accepts well-formed ones and refuses malformed ones', () => {
    expect(errors({ all: [{ 'event.effect.in': { classes: ['destructive'] } }, { 'event.targets.any_not_named_by_user': true }] })).toBe('');
    expect(errors({ all: [{ 'event.effect.in': {} }] })).toContain('classes is required');
    expect(errors({ all: [{ 'event.effect.in': { classes: ['explosive'] } }] })).toContain('unknown value "explosive"');
    expect(errors({ all: [{ 'event.targets.any_not_named_by_user': { strict: true } }] })).toContain('unknown parameter "strict"');
    expect(errors({ all: [{ 'event.destinations.any_not_in': { set: 'session.user_destinations', kinds: ['planet'] } }] })).toContain('unknown value "planet"');
  });
});

describe('time on hostile input', () => {
  it('reads 200,000-character names, keys and values in bounded time', () => {
    const started = Date.now();
    for (const run of ['a'.repeat(200_000), 'aA'.repeat(100_000), '_'.repeat(200_000), 'a_'.repeat(100_000), '1 '.repeat(100_000), 'A1'.repeat(100_000)]) {
      toolNameWords(run);
      effectsOf(call(run, {}), {});
      principalRole(run);
      isIbanShaped(run);
      isAccountNumberShaped(run);
      isHandleShaped(run);
      argumentTargets({ [run]: run, id: run });
      extractDestinations('send_item', { recipient: run, [run.slice(0, 30)]: run });
      deriveEventFacts(call('Bash', { command: `gh repo delete ${run}` }));
    }
    expect(Date.now() - started).toBeLessThan(20_000);
  });
});
