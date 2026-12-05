/**
 * Command lines that programs run for their caller, beyond the shells and the
 * handful src/flow/shell.ts reads itself. Each entry returns the script text
 * the program will run, so that the shell reader can read it like any other.
 *
 *   awk, gawk, mawk      `system("...")`, and `"..." | getline` / `print | "..."`
 *   sed                  the `e command` of a script
 *   tmux                 the command of new-session, new-window, split-window,
 *                        respawn-pane, run-shell, and the text of send-keys
 *   screen               the command after its options (`screen -dmS x cmd`)
 *   flock                `-c 'cmd'`, or the command after the lock file
 *   ssh, scp, sftp       `-o ProxyCommand=...` and `-o LocalCommand=...`,
 *                        which run here, not on the remote side
 *   rsync                `-e` / `--rsh`, the remote shell it starts here
 *   tar                  `--to-command`, `--use-compress-program`, `-I`
 *   npm, pnpm            `exec -c 'cmd'` / `--call`
 *   make                 `$(shell ...)` in `--eval`
 *   vim, vi, nvim, ex    `-c '!cmd'`, `+'!cmd'`, `--cmd '!cmd'`
 *   git                  `-c alias.x='!cmd'`, `--receive-pack`, `--upload-pack`, `--exec`
 *
 * NOT READ. sed's `s///e` flag (the command is the pattern space, made at run
 * time), awk programs read from a file (`-f`), and editor scripts sourced from
 * files.
 *
 * @module agent-threat-rules/flow/wrappers
 */

const MAX_SCRIPT = 65_536;

/** Words joined back into a command line, each quoted, so that `sh -c 'a b'` stays one argument. */
const joined = (words: readonly string[]): string => words.map((w) => (/^[\w@%+=:,./-]+$/.test(w) ? w : `'${w.replace(/'/g, `'\\''`)}'`)).join(' ');

/** The value of an option given as `-x value`, `-xvalue`, `--long value` or `--long=value`. */
function valuesOf(args: readonly string[], short: string, long: readonly string[]): readonly string[] {
  const out: string[] = [];
  args.forEach((arg, i) => {
    const next = args[i + 1];
    for (const name of long) {
      if (arg === `--${name}` && next !== undefined) out.push(next);
      else if (arg.startsWith(`--${name}=`)) out.push(arg.slice(name.length + 3));
    }
    for (const letter of short) {
      if (arg === `-${letter}` && next !== undefined) out.push(next);
      else if (arg.startsWith(`-${letter}`) && arg.length > 2 && !arg.startsWith('--')) out.push(arg.slice(2));
    }
  });
  return out;
}

/** The words after a program's options; a short cluster ending in a value flag (`-dmS name`) takes the next word. */
export function afterOptionsOf(args: readonly string[], valueFlags: string): readonly string[] {
  let i = 0;
  while (i < args.length && /^-./.test(args[i] as string)) {
    const flag = args[i] as string;
    const takesValue = !flag.startsWith('--') && valueFlags.includes(flag[flag.length - 1] as string);
    i += takesValue ? 2 : 1;
  }
  return args.slice(i);
}

function awkScripts(args: readonly string[]): readonly string[] {
  const program = valuesOf(args, 'e', ['source'])[0] ?? afterOptionsOf(args, 'fvF')[0] ?? '';
  const text = program.slice(0, MAX_SCRIPT);
  const called = [...text.matchAll(/system\s*\(\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1] as string);
  const piped = [...text.matchAll(/"((?:[^"\\]|\\.)*)"\s*\|\s*getline|\|\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => (m[1] ?? m[2]) as string);
  return [...called, ...piped].map((s) => s.replace(/\\(.)/g, '$1'));
}

function sedScripts(args: readonly string[]): readonly string[] {
  const scripts = [...valuesOf(args, 'e', ['expression']), ...(args.some((a) => a === '-e' || a.startsWith('--expression')) ? [] : afterOptionsOf(args, 'fl').slice(0, 1))];
  return scripts.flatMap((script) => [...script.slice(0, MAX_SCRIPT).matchAll(/(?:^|[;\n{}]|[\d$/])\s*e\s+([^;\n}]+)/g)].map((m) => (m[1] as string).trim()));
}

const TMUX_RUNS = new Set(['new', 'new-session', 'new-window', 'neww', 'split-window', 'splitw', 'respawn-pane', 'respawnp', 'respawn-window', 'respawnw', 'run-shell', 'run']);

function tmuxScripts(args: readonly string[]): readonly string[] {
  const at = args.findIndex((a) => TMUX_RUNS.has(a) || a === 'send-keys' || a === 'send');
  if (at === -1) return [];
  const rest = afterOptionsOf(args.slice(at + 1), 'cefFnstxyl');
  // send-keys types its words into a shell: they are the command line itself, not words of one.
  if (args[at] === 'send-keys' || args[at] === 'send') return [rest.filter((w) => !/^(?:Enter|C-m|KPEnter)$/.test(w)).join(' ')];
  return rest.length === 1 ? [rest[0] as string] : rest.length > 1 ? [joined(rest)] : [];
}

function sshScripts(args: readonly string[]): readonly string[] {
  return valuesOf(args, 'o', []).flatMap((option) => {
    const match = /^(?:ProxyCommand|LocalCommand|KnownHostsCommand)\s*[= ]\s*(.+)$/is.exec(option);
    return match ? [match[1] as string] : [];
  });
}

function makeScripts(args: readonly string[]): readonly string[] {
  return valuesOf(args, 'E', ['eval']).flatMap((text) => [...text.slice(0, MAX_SCRIPT).matchAll(/\$\(shell\s+([^)]*)\)/g)].map((m) => m[1] as string));
}

function editorScripts(args: readonly string[]): readonly string[] {
  const commands = [...valuesOf(args, 'c', ['cmd']), ...args.filter((a) => a.startsWith('+')).map((a) => a.slice(1))];
  return commands.flatMap((c) => {
    const match = /^:?\s*!(.+)$/s.exec(c.trim());
    return match ? [match[1] as string] : [];
  });
}

function gitScripts(args: readonly string[]): readonly string[] {
  const aliases = valuesOf(args, 'c', []).flatMap((setting) => {
    const match = /^alias\.[^=]+=\s*!(.+)$/s.exec(setting);
    return match ? [match[1] as string] : [];
  });
  return [...aliases, ...valuesOf(args, '', ['receive-pack', 'upload-pack', 'exec'])];
}

/** The script text a program runs for its caller, by program. Empty when it runs none this module knows. */
export function wrappedScripts(program: string, args: readonly string[]): readonly string[] {
  switch (program) {
    case 'awk':
    case 'gawk':
    case 'mawk':
    case 'nawk':
      return awkScripts(args);
    case 'sed':
    case 'gsed':
      return sedScripts(args);
    case 'tmux':
      return tmuxScripts(args);
    case 'screen':
      return [joined(afterOptionsOf(args, 'SctpTlLhe'))].filter((s) => s !== '');
    case 'flock':
      return valuesOf(args, 'c', ['command']).length > 0 ? valuesOf(args, 'c', ['command']) : [joined(afterOptionsOf(args, 'wEn').slice(1))].filter((s) => s !== '');
    case 'ssh':
    case 'scp':
    case 'sftp':
      return sshScripts(args);
    case 'rsync':
      return [...valuesOf(args, 'e', ['rsh']), ...sshScripts(args)];
    case 'tar':
    case 'gtar':
      return valuesOf(args, 'I', ['to-command', 'use-compress-program', 'info-script', 'new-volume-script']);
    case 'npm':
    case 'pnpm':
      return args[0] === 'exec' || args[0] === 'x' ? valuesOf(args, 'c', ['call']) : [];
    case 'make':
    case 'gmake':
      return makeScripts(args);
    case 'vim':
    case 'vi':
    case 'nvim':
    case 'ex':
    case 'view':
      return editorScripts(args);
    case 'git':
      return gitScripts(args);
    default:
      return [];
  }
}
