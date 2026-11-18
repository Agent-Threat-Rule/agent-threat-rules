/**
 * A writer process for tests/flow-store.test.ts: records N events under one
 * correlation key in a FileSessionFactStore, each carrying a taint mark with a
 * distinct event id, then exits. Run several at once to test the lock.
 *
 *   tsx flow-store-writer.ts <dir> <key> <writer-id> <count>
 */
import { FileSessionFactStore } from '../../src/flow/file-store.js';
import { applyEvent, emptyFacts } from '../../src/flow/facts.js';
import { deriveEventFacts } from '../../src/flow/event-facts.js';
import type { AgentEvent } from '../../src/types.js';

const [dir, key, writer, count] = process.argv.slice(2) as [string, string, string, string];
const store = new FileSessionFactStore({ dir, lockTimeoutMs: 20_000 });

for (let i = 0; i < Number(count); i++) {
  const event: AgentEvent = {
    type: 'tool_response',
    timestamp: new Date().toISOString(),
    content: '',
    eventId: `${writer}-${i}`,
    fields: { tool_name: 'WebFetch', tool_args: '{"url":"https://example.com/"}' },
  };
  await store.update(key, (current) => applyEvent(current ?? emptyFacts(event.timestamp), event, deriveEventFacts(event)));
}
