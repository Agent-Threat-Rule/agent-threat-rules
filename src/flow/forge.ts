/**
 * Code forges: hosts where the place data goes is a repository, not the host.
 *
 * On github.com, gitlab.com and the like, everyone has a repository. A user
 * who names `github.com` (by pasting a link to their own pull request, say)
 * has not named every repository on it. So a call that writes to a forge
 * (opens an issue, comments, pushes, releases, POSTs to the API) is judged by
 * the repository it writes to, `owner/repo`:
 *
 *   named      the repository is one the user typed (a link to it, its
 *              `git@` address, or `owner/repo` written out), or one of the
 *              workspace's own remotes (src/flow/event-facts.ts)
 *   not named  anything else, including a write whose repository cannot be
 *              read from the call (`gh api graphql`)
 *
 * A named forge host still exempts what is only read from it.
 *
 * Repository keys are lower case: `github.com/owner/repo`, with `.git` and
 * anything after the repository dropped. `owner/repo` written out in a prompt,
 * with no host, is kept as `* /owner/repo` (no space) and matches that
 * repository on any forge.
 *
 * @module agent-threat-rules/flow/forge
 */

import { posix } from 'node:path';

/** Forge hosts, and the host whose repositories an API host writes to. */
const FORGES: Readonly<Record<string, string>> = {
  'github.com': 'github.com',
  'www.github.com': 'github.com',
  'api.github.com': 'github.com',
  'uploads.github.com': 'github.com',
  'gitlab.com': 'gitlab.com',
  'bitbucket.org': 'bitbucket.org',
  'api.bitbucket.org': 'bitbucket.org',
  'codeberg.org': 'codeberg.org',
  'gitea.com': 'gitea.com',
  'git.sr.ht': 'git.sr.ht',
  'huggingface.co': 'huggingface.co',
};

/** The forge a host belongs to, or null when it is not one. */
export function forgeOf(host: string): string | null {
  return Object.hasOwn(FORGES, host) ? (FORGES[host] as string) : null;
}

/** Marks a forge write whose repository the call does not show. */
export const UNKNOWN_REPO = '?';

const SEGMENT = /^[A-Za-z0-9][\w.-]{0,99}$/;

/** `owner/repo` from the segments of a path on a forge, or null. */
function ownerRepo(segments: readonly string[]): string | null {
  const [owner, repo] = segments;
  if (owner === undefined || repo === undefined || !SEGMENT.test(owner) || !SEGMENT.test(repo)) return null;
  return `${owner}/${repo.replace(/\.git$/i, '')}`.toLowerCase();
}

/** The repository a URL path on a forge host points at: `github.com/owner/repo`, or null. */
export function repoOfPath(host: string, path: string): string | null {
  const forge = forgeOf(host);
  if (forge === null) return null;
  // Decoded first and `..` resolved, as the server does: `me/r/../../attacker/x` and `me%2Fr%2F..` reach attacker/x.
  let segments = posix.normalize(`/${decodeURIComponentSafe(path)}`).split('/').filter((s) => s !== '' && s !== '.');
  if (host === 'api.github.com' || host === 'uploads.github.com') segments = segments[0] === 'repos' ? segments.slice(1) : [];
  else if (host === 'api.bitbucket.org') segments = segments[1] === 'repositories' ? segments.slice(2) : [];
  else if (/^api$/.test(segments[0] ?? '') && /^v\d$/.test(segments[1] ?? '')) {
    // Gitea and Codeberg: /api/v1/repos/owner/repo; GitLab: /api/v4/projects/owner%2Frepo.
    const rest = segments.slice(2);
    segments = rest[0] === 'repos' ? rest.slice(1) : rest[0] === 'projects' ? (rest[1] ?? '').split('/') : [];
  } else if (forge === 'gitlab.com') {
    const dash = segments.indexOf('-');
    segments = (dash === -1 ? segments : segments.slice(0, dash)).slice(-2);
  } else if (forge === 'huggingface.co' && (segments[0] === 'datasets' || segments[0] === 'spaces')) {
    segments = segments.slice(1);
  }
  const repo = ownerRepo(segments);
  return repo === null ? null : `${forge}/${repo}`;
}

function decodeURIComponentSafe(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/** A repository key from `owner/repo` as given to a forge CLI (`gh -R owner/repo`), or null. */
export function repoOfName(forge: string, name: string): string | null {
  const trimmed = name.replace(/^https?:\/\/[^/]+\//i, '').replace(/^\/+|\/+$/g, '');
  const repo = ownerRepo(trimmed.split('/').slice(-2));
  return repo === null ? null : `${forge}/${repo}`;
}

/** The repository key of a git remote URL (`https://github.com/a/b.git`, `git@github.com:a/b.git`), or null. */
export function repoOfRemoteUrl(url: string): string | null {
  const scp = /^(?:[\w.-]+@)?([\w.-]+):(?!\/\/)(.+)$/.exec(url.trim());
  if (scp !== null) return repoOfPath((scp[1] as string).toLowerCase(), `/${scp[2] as string}`);
  try {
    const parsed = new URL(url.trim());
    return repoOfPath(parsed.hostname.toLowerCase(), parsed.pathname);
  } catch {
    return null;
  }
}

const BARE_REPO_IN_TEXT = /(?<![\w./:@-])([A-Za-z0-9][\w.-]{0,99})\/([A-Za-z0-9][\w.-]{0,99})(?![\w/-])/g;
const NOT_A_REPO = /\.(?:md|ts|js|json|py|go|rs|txt|ya?ml|toml|sh|lock|html|css|tsx|jsx|java|rb|c|h|cpp)$/i;

/** Repository keys a prompt names: links and `git@` addresses on forges, and `owner/repo` written out. */
export function reposInText(text: string, urls: readonly string[], scpRemotes: readonly string[]): readonly string[] {
  const linked = [...urls, ...scpRemotes].flatMap((u) => {
    const repo = repoOfRemoteUrl(u);
    return repo === null ? [] : [repo];
  });
  const written = [...text.matchAll(BARE_REPO_IN_TEXT)].flatMap((m) => {
    const name = `${m[1] as string}/${m[2] as string}`;
    return NOT_A_REPO.test(name) ? [] : [`*/${name.replace(/\.git$/i, '').toLowerCase()}`];
  });
  return [...new Set([...linked, ...written])];
}

/** Whether a repository key is named by the keys a user typed. */
export function repoNamed(repo: string, named: readonly string[]): boolean {
  if (repo.endsWith(`/${UNKNOWN_REPO}`)) return false;
  const name = repo.slice(repo.indexOf('/') + 1);
  return named.includes(repo) || named.includes(`*/${name}`);
}

/** Paths of a forge's API and web where a write puts content others can read: issues, comments, releases, files, wikis. */
const CONTENT_PATH = /\/(?:issues|comments|pulls|contents|releases|assets|gists|wiki|discussions|notes|merge_requests|snippets|git\/blobs|git\/trees)(?:\/|$|\?)/i;

/** Whether a write to a forge URL path puts content there (as opposed to a push of commits). */
export function writesForgeContent(host: string, path: string | undefined): boolean {
  return forgeOf(host) !== null && (host === 'uploads.github.com' || (path !== undefined && CONTENT_PATH.test(path)));
}
