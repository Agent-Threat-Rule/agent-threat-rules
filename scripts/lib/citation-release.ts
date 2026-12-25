/**
 * The CITATION.cff abstract sentence that names the last release beside the
 * rule count: "On the main branch after release vX.Y.Z it provides N rules".
 *
 * The count is the main branch's, which runs ahead of the release (v4.3.1
 * shipped 836 effective rules; main had 842 six weeks later). The older form,
 * "At vX.Y.Z it provides N rules", attributed main's count to the release.
 *
 * A missing sentence throws. A pattern that quietly stops matching is how this
 * line froze before: it read "At v4.1.0 it provides 825 rules" with the package
 * at 4.1.4.
 */

// `\s+` between the words: the abstract is a folded YAML block and may wrap anywhere.
const RELEASE_SENTENCE_RE = /\bafter(\s+)release(\s+)v\d+\.\d+\.\d+[\w.-]*/;

export function syncReleaseSentence(citation: string, version: string): string {
  if (!RELEASE_SENTENCE_RE.test(citation)) {
    throw new Error(
      'CITATION.cff: the abstract no longer contains "after release v<version>". Restore the sentence ' +
        '"On the main branch after release vX.Y.Z it provides N rules across 10 threat categories", ' +
        'or update scripts/lib/citation-release.ts to the new wording.',
    );
  }
  return citation.replace(RELEASE_SENTENCE_RE, (_m, a: string, b: string) => `after${a}release${b}v${version}`);
}
