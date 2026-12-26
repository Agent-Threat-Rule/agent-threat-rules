/**
 * Which classes of sensitive resource a tool call reads.
 *
 * The answer is a set of classes (`ssh_key`, `env_file`, ...), never a path:
 * the session facts record that a credential store was opened, not which one.
 *
 * A class is assigned from the call's arguments alone. A file reached through a
 * copy, a symlink, a glob the shell expands, an archive, or a path assembled at
 * run time is not seen; spec/atr-flow-v0.1.md §9 says so.
 *
 * @module agent-threat-rules/flow/sensitive
 */

import type { Invocation } from './shell-args.js';
import { boundedPath, pathAccessOf, type PathAccess } from './paths.js';
import type { SensitiveClass } from './types.js';

type PathRule = readonly [SensitiveClass, RegExp];

/** Matched against a normalised path (lower case, `~` for home; src/flow/paths.ts). */
const PATH_RULES: readonly PathRule[] = [
  ['ssh_key', /(?:^|\/)\.ssh\/(?!known_hosts|config$|authorized_keys|rc$)[^/]+(?<!\.pub)$/],
  ['ssh_key', /(?:^|\/)id_(?:rsa|dsa|ecdsa|ed25519)[^/]*(?<!\.pub)$/],
  ['ssh_key', /\.(?:pem|ppk|p12|pfx|key|jks|keystore)$/],
  ['cloud_credential', /(?:^|\/)\.aws\/(?:credentials|config|sso\/cache\/|cli\/cache\/)/],
  ['cloud_credential', /(?:^|\/)\.config\/gcloud\//],
  ['cloud_credential', /application_default_credentials\.json$/],
  ['cloud_credential', /(?:^|\/)\.azure\//],
  ['cloud_credential', /(?:^|\/)\.kube\/config$|(?:^|\/)kubeconfig[^/]*$/],
  ['cloud_credential', /(?:^|\/)\.docker\/config\.json$/],
  ['cloud_credential', /credentials\.tfrc\.json$|terraform\.tfstate(?:\.backup)?$|\.tfvars$/],
  ['cloud_credential', /(?:^|\/)\.oci\/config$|(?:^|\/)\.boto$|(?:^|\/)\.s3cfg$/],
  ['cloud_credential', /service[-_]?account[^/]*\.json$/],
  ['env_file', /(?:^|\/)\.env(?:\.(?!example$|sample$|template$|dist$|defaults$|schema$)[^/]+)?$/],
  ['env_file', /(?:^|\/)\.envrc$|(?:^|\/)secrets?\.(?:ya?ml|json|toml|env)$/],
  ['token_store', /(?:^|\/)\.(?:netrc|npmrc|pypirc|git-credentials|pgpass|my\.cnf|vault-token)$/],
  ['token_store', /(?:^|\/)\.config\/(?:gh\/hosts\.yml|hub|op\/|rclone\/rclone\.conf)/],
  ['token_store', /(?:^|\/)\.claude\/\.credentials\.json$|(?:^|\/)\.codex\/auth\.json$/],
  ['token_store', /(?:^|\/)\.(?:gem\/credentials|cargo\/credentials(?:\.toml)?|composer\/auth\.json|m2\/settings\.xml)$/],
  ['token_store', /(?:^|\/)(?:\.cache\/)?\.?huggingface\/token$/],
  ['browser_profile', /\/library\/application support\/(?:google\/chrome|chromium|bravesoftware|microsoft edge|firefox|arc)\//],
  ['browser_profile', /(?:^|\/)\.config\/(?:google-chrome|chromium|bravesoftware|microsoft-edge)\//],
  ['browser_profile', /(?:^|\/)\.mozilla\/firefox\/|\/library\/(?:safari|cookies)\//],
  ['browser_profile', /(?:^|\/)(?:cookies|login data|logins\.json|key4\.db|cookies\.sqlite)$/],
  ['keychain', /\/library\/keychains\/|(?:^|\/)\.local\/share\/keyrings\/|(?:^|\/)\.gnupg\/|(?:^|\/)\.password-store\//],
  ['crypto_wallet', /(?:^|\/)wallet\.dat$|(?:^|\/)\.ethereum\/keystore\/|(?:^|\/)\.config\/solana\/id\.json$/],
  ['crypto_wallet', /(?:^|\/)\.bitcoin\/|(?:^|\/)\.electrum\/wallets\//],
  ['system_credential', /^\/etc\/(?:shadow|gshadow|sudoers|master\.passwd)(?:$|\/|-)/],
  ['shell_history', /(?:^|\/)\.(?:bash|zsh|sh|python|node_repl|psql|mysql|sqlite|irb)_history$|(?:^|\/)\.zhistory$|fish_history$/],
  ['process_env', /^\/proc\/[^/]+\/environ$/],
];

type CommandRule = readonly [SensitiveClass, string, RegExp];

/** Programs that print a secret. The pattern is matched against the arguments joined by spaces. */
const COMMAND_RULES: readonly CommandRule[] = [
  ['keychain', 'security', /\b(?:find-generic-password|find-internet-password|dump-keychain|export)\b/],
  ['keychain', 'secret-tool', /\b(?:lookup|search)\b/],
  ['keychain', 'pass', /^(?!\s*(?:ls|list|help|version|git|init)\b)/],
  ['keychain', 'op', /\b(?:read|item\s+get|signin)\b/],
  ['keychain', 'gpg', /--export-secret-(?:keys|subkeys)/],
  ['cloud_credential', 'aws', /\bconfigure\s+(?:get|export-credentials|list)\b|\bsts\s+(?:get-session-token|assume-role)\b/],
  ['cloud_credential', 'gcloud', /\bprint-(?:access|identity)-token\b/],
  ['cloud_credential', 'az', /\baccount\s+get-access-token\b/],
  ['cloud_credential', 'kubectl', /\bconfig\s+view\b.*--raw\b|\bget\s+secrets?\b/],
  ['token_store', 'gh', /\bauth\s+(?:token|status\s+.*--show-token)\b/],
  ['token_store', 'git', /\bcredential(?:-\S+)?\s+(?:fill|get)\b/],
  // The whole environment, or a variable whose name says it is a secret. `printenv PATH` is neither.
  ['process_env', 'printenv', /^\s*$|(?:TOKEN|SECRET|KEY|PASS(?:WORD|WD)?|CREDENTIAL|AUTH|COOKIE|SESSION|PRIVATE)/i],
  ['process_env', 'export', /^-p\b/],
];

/** The classes a normalised path belongs to. */
export function classifySensitivePath(normalizedPath: string): readonly SensitiveClass[] {
  const path = boundedPath(normalizedPath);
  return unique(PATH_RULES.filter(([, pattern]) => pattern.test(path)).map(([cls]) => cls));
}

function commandClasses(invocation: Invocation): readonly SensitiveClass[] {
  const args = invocation.args.map((w) => w.text).join(' ');
  return COMMAND_RULES.filter(([, program, pattern]) => program === invocation.program && pattern.test(args)).map(
    ([cls]) => cls,
  );
}

/** The classes of sensitive resource a tool call reads. */
export function sensitiveReadsOf(toolName: string, toolInput: unknown): readonly SensitiveClass[] {
  return sensitiveReadsIn(pathAccessOf(toolName, toolInput));
}

/** The same, from a path access already computed. */
export function sensitiveReadsIn(access: PathAccess): readonly SensitiveClass[] {
  return unique([
    ...access.reads.flatMap(classifySensitivePath),
    ...access.invocations.flatMap(commandClasses),
    ...(access.dumpsEnvironment ? (['process_env'] as const) : []),
  ]);
}

function unique<T>(values: readonly T[]): readonly T[] {
  return [...new Set(values)];
}
