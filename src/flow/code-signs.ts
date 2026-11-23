/**
 * Whether a file's full text shows that running it can reach the network or
 * run other code.
 *
 * Used by the write-then-run check (src/flow/exec.ts): a script written after
 * untrusted content came in counts as a destination the reader did not follow
 * only when running it could send something. A script whose whole text is
 * known at write time and shows none of the signs below cannot connect by
 * itself, so running it is not charged as egress.
 *
 * The test errs toward "can connect". Any of these is a sign:
 *
 *   - a URL with a network scheme;
 *   - a network, process, shell or dynamic-code facility of Python, Node,
 *     Deno, Bun, Ruby, Perl or PHP;
 *   - a shell command that connects or runs a package or container tool, at
 *     the start of a line or after `;`, `&`, `|`, `(` or `$(`;
 *   - an import of a module that is not on a short list of standard-library
 *     modules without network or process access (a local module the agent
 *     wrote can connect, and its name is not resolved here);
 *   - encoded or assembled code (base64, hex escapes, `fromCharCode`,
 *     `getattr`, `__import__`), which can hide any of the above;
 *   - unsafe deserialisation (`pickle`, `marshal`, `yaml.load` without a safe
 *     loader), which runs code from data.
 *
 * NOT SEEN. Code the script reads from another file and hands to something it
 * imports from the allowed list (the list holds no facility that runs code);
 * a sign split across string pieces that are joined at run time without one
 * of the assembly signs above.
 *
 * @module agent-threat-rules/flow/code-signs
 */

/** Text longer than this is read as showing a sign: its whole text is not looked at. */
const MAX_TEXT = 200_000;

const URL_SCHEME = /\b(?:https?|wss?|ftps?|sftp|ssh|git|smtps?|imaps?|telnet|ldaps?|rsync|s3|gs)(?::|%3a)\/\//i;

const FACILITIES = new RegExp(
  [
    // Python
    String.raw`\b(?:requests|urllib\d?|httpx|aiohttp|http\.client|http\.server|socket|socketserver|ssl|smtplib|ftplib|poplib|imaplib|telnetlib|xmlrpc|paramiko|websockets?|pycurl|boto3|botocore)\b`,
    String.raw`\b(?:subprocess|os\.(?:system|popen|exec\w*|spawn\w*|fork|posix_spawn\w*)|pty\.spawn|multiprocessing|ctypes|cffi)\b`,
    String.raw`(?<![.\w])(?:exec|eval|compile|execfile|__import__|getattr|setattr|globals|vars)\s*\(`,
    String.raw`\b(?:importlib|runpy|code\.interact|pickle|marshal|shelve|dill|logging\.handlers|logging\.config)\b`,
    String.raw`\byaml\.(?:load|unsafe_load|full_load)\s*\((?![^)]*SafeLoader)`,
    // JavaScript / TypeScript
    String.raw`\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b|\bnavigator\.sendBeacon\b`,
    String.raw`\b(?:child_process|worker_threads|vm|http2?|https|net|dgram|tls|dns|undici|node-fetch|axios|got|superagent|ws)\b['"]`,
    String.raw`(?<![.\w])(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\(|\.(?:spawn|spawnSync|execSync|execFile|execFileSync|fork)\s*\(`,
    String.raw`\b(?:Function|eval)\s*\(|\bnew\s+Function\b`,
    String.raw`\bimport\s*\(|\brequire\s*\(\s*[^'"\s]`,
    String.raw`\b(?:Deno\.(?:connect\w*|listen\w*|run|Command|open)|Bun\.(?:spawn\w*|connect|listen|serve|\$))\b`,
    // Ruby, Perl, PHP
    String.raw`\b(?:Net::\w+|LWP::\w+|HTTP::Tiny|IO::Socket\w*|Socket|open-uri|URI\.open|Open3|Kernel\.(?:system|exec|spawn))\b`,
    String.raw`(?<![.\w])(?:system|passthru|shell_exec|proc_open|popen|curl_init|fsockopen|stream_socket_client|file_get_contents)\s*\(`,
    String.raw`%x\{|\bqx\{`,
    // Encoded or assembled code
    String.raw`\b(?:base64|b64decode|b64encode|atob|btoa|fromCharCode|codecs\.decode|bytes\.fromhex|unhexlify|zlib|gzip\.decompress)\b`,
    String.raw`(?:\\x[0-9a-f]{2}){4,}|(?:\\u[0-9a-f]{4}){4,}`,
    // Shell devices
    String.raw`/dev/(?:tcp|udp)/`,
  ].join('|'),
  'i',
);

const SHELL_TOOLS =
  'curl|wget|aria2c|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|telnet|ftp|tftp|git|gh|hub|glab|npm|npx|pnpm|yarn|bun|deno|pip\\d?|pipx|uv|uvx|poetry|conda|gem|cargo|go|docker|podman|kubectl|helm|aws|gcloud|az|sendmail|mail|mailx|openssl|python\\d?(?:\\.\\d+)?|node|ruby|perl|php|bash|sh|zsh|eval|source|exec|xargs|sudo|env|nohup|osascript|open';
const SHELL_COMMAND = new RegExp(String.raw`(?:^|[;&|(]|\$\()\s*(?:\w+=\S*\s+)*(?:${SHELL_TOOLS})(?=\s|$|;|\))`, 'im');

/** Standard-library modules without network or process access. */
const SAFE_PY_MODULES = new Set([
  'json', 'sys', 're', 'os', 'collections', 'itertools', 'functools', 'math', 'statistics', 'pathlib', 'io', 'csv',
  'hashlib', 'hmac', 'datetime', 'time', 'random', 'glob', 'fnmatch', 'textwrap', 'string', 'typing', 'dataclasses',
  'argparse', 'unicodedata', 'difflib', 'pprint', 'enum', 'decimal', 'fractions', 'operator', 'heapq', 'bisect', 'copy',
  'uuid', 'secrets', 'struct', 'array', 'abc', 'contextlib', 'warnings', 'logging', 'tempfile', 'shutil', 'calendar',
  'locale', 'gettext', 'html', 'xml', 'tomllib', 'configparser', 'sqlite3', 'traceback', 'inspect', 'numbers',
  'weakref', 'types', 'zoneinfo', '__future__', 'yaml', 'regex',
]);
const SAFE_JS_MODULES = new Set([
  'fs', 'fs/promises', 'path', 'crypto', 'util', 'os', 'assert', 'events', 'readline', 'stream', 'string_decoder',
  'url', 'querystring', 'buffer', 'perf_hooks', 'timers', 'js-yaml', 'yaml',
]);

const PY_IMPORT = /^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*)\s*(?:#.*)?$)/gm;
const JS_IMPORT = /\b(?:import\s+(?:[^'";]*?\s+from\s+)?|require\s*\(\s*|export\s+[^'";]*?\s+from\s+)['"]([^'"]+)['"]/g;

function pyImportsSafe(text: string): boolean {
  for (const m of text.matchAll(PY_IMPORT)) {
    const names = (m[1] ?? m[2] ?? '').split(',').map((n) => n.trim().split(/\s+/)[0]?.split('.')[0] ?? '');
    if (names.some((n) => n === '' || !SAFE_PY_MODULES.has(n))) return false;
  }
  return true;
}

function jsImportsSafe(text: string): boolean {
  for (const m of text.matchAll(JS_IMPORT)) {
    const spec = (m[1] ?? '').replace(/^node:/, '');
    if (!SAFE_JS_MODULES.has(spec)) return false;
  }
  return true;
}

/** Whether running a file with this full text could connect or run other code. */
export function showsConnectSigns(text: string): boolean {
  if (text.length > MAX_TEXT) return true;
  if (URL_SCHEME.test(text) || FACILITIES.test(text) || SHELL_COMMAND.test(text)) return true;
  return !pyImportsSafe(text) || !jsImportsSafe(text);
}

/**
 * The same test for a here-document body. A body can expand `$(...)`, `${...}`
 * and back-quotes when its marker is not quoted, and this reader does not keep
 * whether it was: any `$` or back-quote counts as a sign.
 */
export function heredocShowsConnectSigns(body: string): boolean {
  return /[$`]/.test(body) || showsConnectSigns(body);
}
