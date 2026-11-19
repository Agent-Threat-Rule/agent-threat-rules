/**
 * How `atr guard` sets up the action layer: where session facts and the
 * decision log live, from flags and the environment.
 *
 * This is the CLI's half of the library/CLI split. The engine and the stores
 * never read the environment themselves; this module does, and hands them the
 * result.
 *
 * @module agent-threat-rules/cli/guard-flow
 */

import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { FileDecisionLog } from '../flow/decision-log.js';
import { FileSessionFactStore } from '../flow/file-store.js';
import type { FlowRuntimeConfig } from '../flow/runtime.js';

/** Turns session facts off when set to 0, false, off or no; always on, whatever rules a process loads, when set to 1, true, on or yes. */
export const SESSION_FACTS_ENV_VAR = 'ATR_SESSION_FACTS';

const OFF_VALUES: ReadonlySet<string> = new Set(['0', 'false', 'off', 'no']);

export interface GuardFlow {
  /** The engine's flow configuration; undefined when session facts are off. */
  readonly flow?: FlowRuntimeConfig;
  /** One line for the guard's start-up banner. */
  readonly banner: string;
  /** Where the marker that says "flow rules are in use here" is kept; undefined when facts are off. */
  readonly sessionDir?: string;
}

type Env = Readonly<Record<string, string | undefined>>;

const ON_VALUES: ReadonlySet<string> = new Set(['1', 'true', 'on', 'yes']);
const MARKER = '.flow-enabled';

/**
 * Whether this directory has been used by a guard process that had flow rules
 * loaded. Each hook event is its own process with its own flags, and they must
 * agree on whether facts are kept: a prompt hook that records nothing leaves
 * every later destination unnamed, and a tool hook that records nothing leaves
 * the session untainted. So the decision does not rest on which rules THIS
 * process loaded. It rests on `--session-facts` (or ATR_SESSION_FACTS=on), or
 * on this marker, which the first process with flow rules leaves behind.
 */
export function flowEnabledHere(sessionDir: string): boolean {
  return existsSync(join(sessionDir, MARKER));
}

/** Leave the marker. Called by a guard process that has flow rules loaded. Never throws. */
export function markFlowEnabled(sessionDir: string): void {
  try {
    if (flowEnabledHere(sessionDir)) return;
    mkdirSync(sessionDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(sessionDir, MARKER), '', { mode: 0o600 });
  } catch {
    // The store reports a directory it cannot use; the marker is a convenience.
  }
}

/** Resolve the guard's action-layer setup. `blocking` is recorded in the decision log. */
export function resolveGuardFlow(options: Readonly<Record<string, string>>, env: Env, blocking: boolean): GuardFlow {
  const setting = (env[SESSION_FACTS_ENV_VAR] ?? '').trim().toLowerCase();
  if (options['no-session-facts'] === 'true' || OFF_VALUES.has(setting)) {
    return { banner: 'session-facts=off (flow rules do not fire)' };
  }

  const store = new FileSessionFactStore({
    dir: options['session-dir'] || undefined,
    env,
    onRecover: (_file, reason) => {
      process.stderr.write(`[atr-guard] A session facts file needed repair (${reason})\n`);
    },
  });
  const decisionLog = new FileDecisionLog({
    path: options['decision-log'] || undefined,
    sessionDir: store.dir,
    env,
  });
  const always = options['session-facts'] === 'true' || ON_VALUES.has(setting) || flowEnabledHere(store.dir);
  return {
    // Without the flag or the marker, a process with no flow rule keeps no
    // facts: nothing here has ever asked for them.
    flow: {
      store,
      decisionLog,
      hostName: 'claude-code',
      enforcing: blocking,
      recordWithoutRules: always,
      // The guard's own memory: a call that touches these is a call against the guard.
      context: { guard: { stateDirs: [store.dir, dirname(decisionLog.path)] } },
    },
    banner: `session-facts=${store.dir} decision-log=${decisionLog.path}`,
    sessionDir: store.dir,
  };
}
