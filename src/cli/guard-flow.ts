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

import { FileDecisionLog } from '../flow/decision-log.js';
import { FileSessionFactStore } from '../flow/file-store.js';
import type { FlowRuntimeConfig } from '../flow/runtime.js';

/** Turns session facts off when set to 0, false, off or no. */
export const SESSION_FACTS_ENV_VAR = 'ATR_SESSION_FACTS';

const OFF_VALUES: ReadonlySet<string> = new Set(['0', 'false', 'off', 'no']);

export interface GuardFlow {
  /** The engine's flow configuration; undefined when session facts are off. */
  readonly flow?: FlowRuntimeConfig;
  /** One line for the guard's start-up banner. */
  readonly banner: string;
}

type Env = Readonly<Record<string, string | undefined>>;

/** Resolve the guard's action-layer setup. `blocking` is recorded in the decision log. */
export function resolveGuardFlow(options: Readonly<Record<string, string>>, env: Env, blocking: boolean): GuardFlow {
  const disabled =
    options['no-session-facts'] === 'true' || OFF_VALUES.has((env[SESSION_FACTS_ENV_VAR] ?? '').trim().toLowerCase());
  if (disabled) return { banner: 'session-facts=off (flow rules do not fire)' };

  const store = new FileSessionFactStore({
    dir: options['session-dir'] || undefined,
    env,
    onRecover: (_file, reason) => {
      process.stderr.write(`[atr-guard] A session facts file was unreadable (${reason}); set aside, starting empty\n`);
    },
  });
  const decisionLog = new FileDecisionLog({
    path: options['decision-log'] || undefined,
    sessionDir: store.dir,
    env,
  });
  return {
    // With no flow rule loaded the guard keeps no facts: nothing would read them.
    flow: { store, decisionLog, hostName: 'claude-code', enforcing: blocking, recordWithoutRules: false },
    banner: `session-facts=${store.dir} decision-log=${decisionLog.path}`,
  };
}
