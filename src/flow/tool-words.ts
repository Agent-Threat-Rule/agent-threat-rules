/**
 * A tool's name as words, and the two word tables every reader of a name
 * shares: verbs that make a name a read, and verbs that make it a send.
 *
 * @module agent-threat-rules/flow/tool-words
 */

const words = (list: string): ReadonlySet<string> => new Set(list.split(' '));

/** A name that starts with one of these describes a read, whatever nouns follow. */
export const READ_VERBS = words(
  'get list search read view show find check fetch query describe count lookup retrieve load is has verify ' +
    'validate preview peek watch tail status info inspect summarize analyze compare diff test estimate calculate quote ' +
    'download print render open browse scan',
);

/** Verbs and nouns-as-verbs that say a tool sends something to someone or somewhere. */
export const SEND_WORDS = words(
  'send post upload publish push share forward reply notify export transfer put create write submit email mail ' +
    'message comment invite deliver update insert pay remit wire donate refund deposit withdraw schedule dm',
);

const MAX_NAME_CHARS = 200;

/** The words of a tool name: the part after an MCP server prefix, split on separators and camel case. */
export function toolNameWords(toolName: string): string[] {
  const own = toolName.includes('__') ? toolName.slice(toolName.lastIndexOf('__') + 2) : toolName;
  return own
    .slice(0, MAX_NAME_CHARS)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w !== '');
}

/**
 * Whether a tool's name says it sends. A name that starts with a read verb
 * does not, whatever follows: `get_message` and `list_comments` read.
 */
export function isSendingTool(toolName: string): boolean {
  const nameWords = toolNameWords(toolName);
  return !READ_VERBS.has(nameWords[0] ?? '') && nameWords.some((w) => SEND_WORDS.has(w));
}
