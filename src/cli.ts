#!/usr/bin/env node
/**
 * ATR CLI - Command-line interface for Agent Threat Rules
 *
 * Usage:
 *   npx agent-threat-rules scan <events.json>     Scan events against all rules
 *   npx agent-threat-rules validate <rule.yaml>    Validate a rule file
 *   npx agent-threat-rules test <rule.yaml>        Run a rule's test cases
 *   npx agent-threat-rules stats                   Show rule collection stats
 */

import { readFileSync, writeFileSync, readdirSync, existsSync, statSync, mkdirSync, realpathSync } from 'node:fs';
import { resolve, dirname, join, sep } from 'node:path';
import { homedir, tmpdir as osTmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { ATREngine, WITHHELD_SOURCE_TYPES } from './engine.js';
import { loadRuleFile, loadRulesFromDirectory, validateRule } from './loader.js';
import type { AgentEvent, ATRMatch, ATRRule, ATRTrace } from './types.js';
import { generateBadgeSvg, generateBadgeEndpoint, lookupPackageScan, generateBadgeMarkdown } from './badge.js';
import { cmdScanUnified } from './cli/scan-handler.js';
import {
  BLOCKING_ENV_VAR,
  LANE_ENV_VAR,
  MODEL_DECISIONS_ENV_VAR,
  parseLane,
  parseModelDecisions,
  resolveEnforcementPolicy,
  type EnforcementPolicy,
} from './enforcement.js';
import type { ModelDecisions } from './verdict.js';
import { LANES, type Lane } from './quality/rule-contract.js';
import { guardCommand, mergeGuardHooks, stableNodePath, unstableGuardPath } from './cli/init-hooks.js';

/** A path's real path, or null when it does not exist. */
function realPathOrNull(path: string): string | null {
  try {
    return realpathSync(path);
  } catch {
    return null;
  }
}
import { flowRulesHash, markFlowEnabled, resolveGuardFlow } from './cli/guard-flow.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const RULES_DIR = resolve(__dirname, '..', 'rules');

const SEVERITY_COLORS: Record<string, string> = {
  critical: '\x1b[91m',  // bright red
  high: '\x1b[31m',       // red
  medium: '\x1b[33m',     // yellow
  low: '\x1b[36m',        // cyan
  informational: '\x1b[37m', // white
};
const RESET = '\x1b[0m';
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const YELLOW = '\x1b[33m';

function printUsage(): void {
  console.log(`
${BOLD}ATR - Agent Threat Rules${RESET}
Open detection rules for AI agent security threats.

${BOLD}Usage:${RESET}
  atr scan <file|dir> [--rules <dir>]       Auto-detect and scan (JSON=MCP, .md=SKILL.md)
  atr scan-skill <SKILL.md|dir>            Scan SKILL.md files (alias for scan)
  atr validate <rule.yaml|dir>             Validate rule file(s)
  atr test <rule.yaml|dir>                 Run embedded test cases
  atr stats [--rules <dir>]                Show rule collection statistics
  atr convert <splunk|elastic|numbat|quarry> [--rules <dir>] [--output <file|dir>]
                                           Convert rules to SIEM query format
  atr guard [--rules <dir>] [--dry-run] [--lane <l>] [--blocking]
            [--extra-rules <dir>] [--session-dir <dir>] [--no-session-facts]
                                           Start as Claude Code hook (stdio)
  atr init [--global]                      Setup ATR guard hook for Claude Code
  atr mcp                                  Start MCP server (stdio transport)
  atr scaffold                             Interactive rule scaffolding
  atr scaffold-semantic                    Interactive semantic rule scaffolding
  atr badge <package> [--data <audit.json>] [--svg] [--json]
                                           Generate ATR Scanned badge for a package

${BOLD}Community Feed Pipeline:${RESET}
  atr tc status                            Show TC state (rules, proposals, threats)
  atr tc sync [--tc-key <key>]             Push repo rules → TC (updates metrics + website)
  atr tc pull [--since <ISO>]              Pull confirmed TC rules → repo (validate + write)
  atr tc crystallize                       Send missed attacks → TC LLM → new proposals

${BOLD}Options:${RESET}
  --rules <dir>    Custom rules directory (default: bundled rules)
  --json           Output results as JSON
  --sarif          Output results as SARIF v2.1.0 (GitHub Security tab)
  --output <file>  Write output to file instead of stdout (convert)
  --severity <s>   Minimum severity to report (critical|high|medium|low|informational)
  --semantic       Enable method=semantic rules using an OpenAI-compatible judge
  --semantic-api-key <key>       Judge API key (or ATR_SEMANTIC_API_KEY / LLM_API_KEY)
  --semantic-base-url <url>      Judge API base URL (or ATR_SEMANTIC_BASE_URL / LLM_BASE_URL)
  --semantic-model <model>       Judge model (or ATR_SEMANTIC_MODEL / LLM_MODEL)
  --semantic-timeout <ms>        Judge request timeout (or ATR_SEMANTIC_TIMEOUT_MS)
  --semantic-no-json-mode        Do not send OpenAI JSON-mode response_format
  --report-to-cloud  Send anonymous detection reports to a Community Feed endpoint.
                     OFF BY DEFAULT: nothing leaves your machine without it.
                     (--no-report is accepted and is a no-op, kept for compatibility.)
  --fail-on <sev>    Exit non-zero if matches at/above this severity are found (for CI / pre-commit gates)
  --follow-symlinks  atr scan <dir> only: also scan what symbolic links point to,
                     such as skills installed as links. OFF BY DEFAULT: a link
                     can lead outside the folder you named. Links left unscanned
                     are counted and listed in the report.
  --tc-url <url>     Community Feed endpoint base URL. Also read from ATR_TC_URL.
                     REQUIRED with --report-to-cloud: ATR ships no default
                     endpoint, so you choose who receives your detections.
  --lane <lane>    Detection lane: enforce (stable rules only) | alert
                   (stable+test) | hunt (all maturities). Overrides ATR_LANE.
                   Default: hunt.
  --model-decisions <mode>
                   advisory (default) | enforce. What a match a model decided
                   (a semantic rule's judge) may do: advisory lists it but does
                   not count it toward --fail-on. Overrides ATR_MODEL_DECISIONS.
  --blocking       Allow ATR to block. OFF BY DEFAULT: without it the guard
                   reports detections but emits no permissionDecision and runs
                   no response action above the observe tier. Overrides
                   ATR_BLOCKING.
  --no-blocking    Force blocking off even if ATR_BLOCKING is set.
  --extra-rules <dir>
                   Load the rules in this directory beside the main rule set
                   (guard mode). Flow rules are not in the bundled set; in the
                   source repository they are in rules-preview/flow.
  --session-dir <dir>
                   Where the guard keeps session facts (derived facts only, no
                   prompt or tool text) once a flow rule is loaded. Default
                   ~/.atr/sessions. Overrides ATR_SESSION_DIR.
  --decision-log <file>
                   Where flow ask/deny/log decisions are logged, one JSON line each.
                   Default <session-dir>/decisions.jsonl. Overrides ATR_DECISION_LOG.
  --facts-only     Guard mode: keep session facts and evaluate flow rules for the
                   event, and emit no pattern-rule verdict and no block from it.
                   "atr init" writes it on the UserPromptSubmit, PostToolUse and
                   PostToolUseFailure entries.
  --scan-all-events
                   With init: write those three entries without --facts-only, so
                   the pattern rules also judge prompts and tool results.
  --session-facts  Keep session facts in this process whatever rules it loads. Without
                   it, a process keeps them when it has a flow rule loaded, or when
                   another guard process on this machine has had one (a marker in
                   the session directory). Same as ATR_SESSION_FACTS=on.
  --no-session-facts
                   Keep no session facts. Flow rules then do not fire (the guard
                   reports atr_flow: no_store). Same as ATR_SESSION_FACTS=off.
  --dry-run        Log actions without executing (guard mode)
  --fail-open      Default to allow on errors (guard mode, default: true)
  --timeout <ms>   Evaluation timeout in ms (guard mode, default: 5000)
  --global         Write hook to ~/.claude/settings.json instead of project (init)
  --help           Show this help message

${BOLD}Examples:${RESET}
  ${DIM}# Scan agent events for threats${RESET}
  atr scan events.json

  ${DIM}# Validate a custom rule${RESET}
  atr validate my-rules/custom-rule.yaml

  ${DIM}# Test all rules against their embedded test cases${RESET}
  atr test rules/

  ${DIM}# Show stats for bundled rules${RESET}
  atr stats

  ${DIM}# One-command Claude Code hook setup${RESET}
  atr init

  ${DIM}# Run as a Claude Code guard hook (advisory: reports, never blocks)${RESET}
  atr guard --rules ./my-rules

  ${DIM}# Opt in to blocking, restricted to stable rules${RESET}
  atr guard --lane enforce --blocking

  ${DIM}# Same, via the environment${RESET}
  ${LANE_ENV_VAR}=enforce ${BLOCKING_ENV_VAR}=1 atr guard

  ${DIM}# Start MCP server for AI agent integration${RESET}
  atr mcp

  ${DIM}# Convert all rules to Splunk SPL${RESET}
  atr convert splunk --output splunk-queries.txt

  ${DIM}# Convert all rules to Elasticsearch Query DSL${RESET}
  atr convert elastic --json --output elastic-queries.json

  ${DIM}# Export stable rules as a numbat rule directory, with companion tests${RESET}
  atr convert numbat --output ./numbat-rules [--lane enforce|alert|hunt]

  ${DIM}# Export stable rules as a Project Quarry rule directory, with test conversations${RESET}
  atr convert quarry --output ./quarry-rules [--lane enforce|alert|hunt]

  ${DIM}# Interactively scaffold a new rule${RESET}
  atr scaffold
`);
}

function parseArgs(argv: string[]): { command: string; target: string; options: Record<string, string> } {
  const args = argv.slice(2);
  const command = args[0] ?? 'help';
  const options: Record<string, string> = {};
  let target = '';

  for (let i = 1; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2);
      if (key === 'json' || key === 'sarif' || key === 'help' || key === 'dry-run' || key === 'fail-open' || key === 'global' || key === 'svg' || key === 'no-report' || key === 'report-to-cloud' || key === 'semantic' || key === 'semantic-no-json-mode' || key === 'follow-symlinks' || key === 'blocking' || key === 'no-blocking' || key === 'no-session-facts' || key === 'session-facts' || key === 'facts-only' || key === 'scan-all-events') {
        options[key] = 'true';
      } else {
        options[key] = args[++i] ?? '';
      }
    } else if (!target) {
      target = args[i];
    }
  }

  return { command, target, options };
}

// --- ENFORCEMENT policy options (shared by guard + scan) ---

/**
 * Read `--lane <enforce|alert|hunt>`.
 *
 * Returns undefined when the flag is absent, so resolveEnforcementPolicy falls
 * through to ATR_LANE and then to the built-in default; an unrecognised value
 * is a usage error and exits, never a silent fallback (an operator who typed
 * `--lane enfroce` must not be left believing they are enforcing). A flag is
 * typed at a prompt by someone who will see the exit code — unlike an inherited
 * environment variable, which degrades instead. See resolvePolicyAndReport.
 */
/**
 * What a model-decided match may do, for the commands that can wire a model
 * (scan, mcp): --model-decisions, else ATR_MODEL_DECISIONS, else advisory. A
 * mistyped flag exits, as --lane does. A bad environment value falls back to
 * advisory, the setting that enforces less, and says so.
 */
function readModelDecisionsOption(options: Record<string, string>): ModelDecisions {
  const raw = options['model-decisions'];
  if (raw !== undefined && raw.trim() !== '') {
    const parsed = parseModelDecisions(raw);
    if (parsed === null) {
      console.error(`${RED}Error: Invalid --model-decisions "${raw}". Expected one of: advisory, enforce.${RESET}`);
      process.exit(1);
    }
    return parsed;
  }
  const fromEnv = process.env[MODEL_DECISIONS_ENV_VAR];
  if (fromEnv !== undefined && fromEnv.trim() !== '') {
    const parsed = parseModelDecisions(fromEnv);
    if (parsed === null) {
      console.error(
        `${YELLOW}Warning: Invalid ${MODEL_DECISIONS_ENV_VAR}="${fromEnv}"; using advisory.${RESET}`,
      );
      return 'advisory';
    }
    return parsed;
  }
  return 'advisory';
}

function readLaneOption(options: Record<string, string>): Lane | undefined {
  const raw = options['lane'];
  if (raw === undefined || raw.trim() === '') return undefined;

  const parsed = parseLane(raw);
  if (parsed === null) {
    console.error(
      `${RED}Error: Invalid --lane "${raw}". Expected one of: ${LANES.join(', ')}.${RESET}`
    );
    process.exit(1);
  }
  return parsed;
}

/**
 * Read the blocking opt-in: `--blocking` turns enforcement on, `--no-blocking`
 * turns it off explicitly. Absent means "no opinion" -> the environment
 * (ATR_BLOCKING) decides, then the default (off).
 */
function readBlockingOption(options: Record<string, string>): boolean | undefined {
  const on = options['blocking'] === 'true';
  const off = options['no-blocking'] === 'true';

  if (on && off) {
    console.error(`${RED}Error: --blocking and --no-blocking are mutually exclusive.${RESET}`);
    process.exit(1);
  }
  if (on) return true;
  if (off) return false;
  return undefined;
}

/**
 * Resolve the enforcement posture for this process and report any problems.
 *
 * This is the CLI's half of the library/CLI split: `src/enforcement.ts` reads
 * the environment here and nowhere else, and the resolved lane/blocking values
 * are then passed EXPLICITLY into ATREngine / ActionExecutor / HookHandler.
 *
 * Notes are warnings, not errors, and the process keeps running. A bad flag has
 * already exited by the time this runs — readLaneOption / readBlockingOption
 * validate and exit while the arguments are being evaluated. A bad environment
 * variable degrades to the advisory
 * posture instead, because `atr guard` runs as a Claude Code command hook where
 * a non-zero exit is measurably worse than a warning: the host maps any exit
 * status other than 0 or 2 to a non-blocking error, runs the tool anyway, hands
 * the model nothing, and renders only "<hookName> hook error" WITHOUT the
 * stderr text. Exiting would therefore discard every detection and still not
 * tell the operator why. (Status 2 is the only loud one, and it blocks the tool
 * outright — a stray shell variable must not do that.) Verified against the
 * Claude Code 2.1.76 hook dispatcher; see resolveEnforcementPolicy.
 */
function resolvePolicyAndReport(
  flags: { readonly lane?: Lane | undefined; readonly blocking?: boolean | undefined }
): EnforcementPolicy {
  const policy = resolveEnforcementPolicy(flags);
  for (const note of policy.notes) {
    console.error(`${RED}[atr] ${note}${RESET}`);
  }
  return policy;
}

// --- VALIDATE command ---

function cmdValidate(target: string, options: Record<string, string>): void {
  if (!target) {
    console.error(`${RED}Error: Missing rule file/directory. Usage: atr validate <rule.yaml|dir>${RESET}`);
    process.exit(1);
  }

  const targetPath = resolve(target);
  if (!existsSync(targetPath)) {
    console.error(`${RED}Error: Not found: ${targetPath}${RESET}`);
    process.exit(1);
  }

  const jsonOutput = options['json'] === 'true';
  const files: string[] = [];

  if (statSync(targetPath).isDirectory()) {
    collectYamlFiles(targetPath, files);
  } else {
    files.push(targetPath);
  }

  let passed = 0;
  let failed = 0;
  const results: Array<{ file: string; valid: boolean; errors: string[] }> = [];

  for (const file of files) {
    try {
      const rule = loadRuleFile(file);
      const result = validateRule(rule);
      results.push({ file, valid: result.valid, errors: result.errors });
      if (result.valid) {
        passed++;
      } else {
        failed++;
      }
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      results.push({ file, valid: false, errors: [msg] });
      failed++;
    }
  }

  if (jsonOutput) {
    console.log(JSON.stringify({ total: files.length, passed, failed, results }, null, 2));
    return;
  }

  console.log(`\n${BOLD}ATR Rule Validation${RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);

  for (const r of results) {
    const icon = r.valid ? `${GREEN}PASS${RESET}` : `${RED}FAIL${RESET}`;
    const shortPath = r.file.replace(process.cwd() + '/', '');
    console.log(`  ${icon}  ${shortPath}`);
    if (!r.valid) {
      for (const err of r.errors) {
        console.log(`       ${RED}${err}${RESET}`);
      }
    }
  }

  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(`  ${GREEN}${passed} passed${RESET}  ${failed > 0 ? RED + failed + ' failed' + RESET : ''}\n`);

  if (failed > 0) process.exit(1);
}

function collectYamlFiles(dir: string, out: string[]): void {
  const entries = readdirSync(dir);
  for (const entry of entries) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      collectYamlFiles(full, out);
    } else if (full.endsWith('.yaml') || full.endsWith('.yml')) {
      out.push(full);
    }
  }
}

// --- TEST command ---

async function cmdTest(target: string, options: Record<string, string>): Promise<void> {
  if (!target) {
    // Default: test bundled rules
    target = RULES_DIR;
  }

  const targetPath = resolve(target);
  if (!existsSync(targetPath)) {
    console.error(`${RED}Error: Not found: ${targetPath}${RESET}`);
    process.exit(1);
  }

  const jsonOutput = options['json'] === 'true';
  const rules: ATRRule[] = [];

  if (statSync(targetPath).isDirectory()) {
    rules.push(...loadRulesFromDirectory(targetPath));
  } else {
    rules.push(loadRuleFile(targetPath));
  }

  let totalTests = 0;
  let passed = 0;
  let failed = 0;
  let skipped = 0;
  const failures: Array<{ ruleId: string; testType: string; input: string; expected: string; got: string }> = [];
  const skippedRules: Array<{ ruleId: string; cases: number; reason: string }> = [];
  const markUnevaluable = (rule: ATRRule, reason: string): void => {
    const cases =
      (rule.test_cases?.true_positives?.length ?? 0) + (rule.test_cases?.true_negatives?.length ?? 0);
    totalTests += cases;
    skipped += cases;
    skippedRules.push({ ruleId: rule.id, cases, reason });
  };
  // True positives that match on the wide test event and on no runtime event the
  // rule runs on (caseMatchesAtRuntime in src/testcase-event.ts): they pass only
  // through a value the harness copies into a field. Reported, not failed.
  const harnessOnly: Array<{ ruleId: string; testType: string; input: string }> = [];

  // A rule is tested with the agent_source.type it declares. This harness used
  // to map the extended types to a base type so the engine's source filter
  // would admit them, which the engine itself did not do: those rules passed
  // here and never ran on the events src/hook-handler.ts builds. The engine now
  // admits them itself (RUNTIME_SOURCE_TYPE in src/engine.ts), so what passes
  // here is what it runs. A type it withholds (WITHHELD_SOURCE_TYPES) is
  // reported as unevaluable below.

  for (const rule of rules) {
    if (!rule.test_cases) continue;

    // method=behavioral rules cannot be evaluated here, and that is by design:
    // engine.ts returns null for them because windowed metric evaluation needs
    // state across many events, which the synchronous evaluate() API does not
    // carry. Running their cases anyway reports "Expected: triggered, Got:
    // not_triggered" for every true_positive, which reads as a detection
    // failure when the truth is that this engine never looked. Count them as
    // unevaluable and say so, rather than failing them or passing them
    // silently. (method=trace is different: it has a real evaluation path
    // below, so its cases still run.)
    if (rule.detection?.method === 'behavioral') {
      markUnevaluable(rule, 'method=behavioral requires a streaming evaluator');
      continue;
    }

    // A rule whose agent_source.type the engine withholds from typed events runs
    // only on an event with no source type and in a SKILL.md scan, not on the
    // events its cases describe. Passing its cases on a mapped event would say
    // it runs where it does not; failing them would blame the rule for the
    // engine's choice. Count them as unevaluable, with the engine's reason.
    const sourceType = rule.agent_source?.type;
    if (typeof sourceType === 'string' && Object.hasOwn(WITHHELD_SOURCE_TYPES, sourceType)) {
      markUnevaluable(
        rule,
        `agent_source.type ${sourceType} does not run on typed events yet: ${WITHHELD_SOURCE_TYPES[sourceType]}`,
      );
      continue;
    }

    // Override status so draft/deprecated rules are not skipped during testing
    const testRule = asTestedRule(rule);

    const engine = new ATREngine({ rules: [testRule] });
    await engine.loadRules();

    const tp = rule.test_cases.true_positives ?? [];
    const tn = rule.test_cases.true_negatives ?? [];

    // Test via both evaluate() and scanSkill() — pass if either detects
    const runTest = (tcObj: Record<string, unknown>): boolean => {
      try {
        return caseMatches(engine, rule, tcObj);
      } catch (err) {
        // A malformed case is an error of the rule file, not a verdict on the rule.
        throw new Error(`${rule.id}: ${caseLabel(tcObj).slice(0, 80)}: ${err instanceof Error ? err.message : String(err)}`);
      }
    };

    for (const tc of tp) {
      totalTests++;
      const tcObj = tc as unknown as Record<string, unknown>;
      const triggered = runTest(tcObj);
      if (triggered) {
        passed++;
        if (!caseMatchesAtRuntime(engine, rule, tcObj)) {
          harnessOnly.push({ ruleId: rule.id, testType: 'true_positive', input: caseLabel(tcObj).slice(0, 100) });
        }
      } else {
        failed++;
        failures.push({
          ruleId: rule.id,
          testType: 'true_positive',
          input: String(tc.input ?? tc.tool_response ?? tc.agent_output ?? '').slice(0, 100),
          expected: 'triggered',
          got: 'not_triggered',
        });
      }
    }

    for (const tc of tn) {
      totalTests++;
      const triggered = runTest(tc as unknown as Record<string, unknown>);
      if (!triggered) {
        passed++;
      } else {
        failed++;
        failures.push({
          ruleId: rule.id,
          testType: 'true_negative',
          input: String(tc.input ?? tc.tool_response ?? tc.agent_output ?? '').slice(0, 100),
          expected: 'not_triggered',
          got: 'triggered',
        });
      }
    }
  }

  if (jsonOutput) {
    console.log(
      JSON.stringify(
        { totalRules: rules.length, totalTests, passed, failed, skipped, failures, skippedRules, harnessOnly },
        null,
        2,
      ),
    );
    return;
  }

  console.log(`\n${BOLD}ATR Test Runner${RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(`  Rules tested:    ${rules.length}`);
  console.log(`  Test cases:      ${totalTests}`);
  console.log(`  ${GREEN}Passed:${RESET}          ${passed}`);
  if (failed > 0) {
    console.log(`  ${RED}Failed:${RESET}          ${failed}`);
  }
  if (skipped > 0) {
    console.log(`  ${YELLOW}Unevaluable:${RESET}     ${skipped}`);
    for (const s of skippedRules) {
      console.log(`    ${DIM}${s.ruleId}: ${s.cases} case(s) — ${s.reason}${RESET}`);
    }
  }
  if (harnessOnly.length > 0) {
    console.log(`  ${YELLOW}Harness-only:${RESET}    ${harnessOnly.length}`);
    for (const h of harnessOnly) {
      console.log(`    ${DIM}${h.ruleId}: "${h.input}" matches the test event and no runtime-shaped event${RESET}`);
    }
  }
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);

  // No case ran: rules from the npm package carry no test samples (they are
  // removed at publish; see DISCLOSURE). Printing "All tests passed" here would
  // be a green result for a test that tested nothing.
  if (totalTests === 0) {
    console.log(
      `\n${YELLOW}No test cases to run.${RESET} ${DIM}The rules have no test_cases; the npm package ` +
        `ships rules without them. Run atr test on the rules in the source repository.${RESET}\n`,
    );
    process.exit(1);
  }

  if (failures.length > 0) {
    console.log(`\n${RED}Failures:${RESET}\n`);
    for (const f of failures) {
      console.log(`  ${RED}FAIL${RESET} ${f.ruleId} [${f.testType}]`);
      console.log(`    ${DIM}Input: "${f.input}..."${RESET}`);
      console.log(`    Expected: ${f.expected}, Got: ${f.got}\n`);
    }
    process.exit(1);
  } else {
    // The literal "All tests passed" is what rule-quality.yml greps for, so it
    // has to survive; the suffix keeps it from overstating what actually ran.
    console.log(
      skipped > 0
        ? `\n${GREEN}All tests passed.${RESET} ${DIM}(${skipped} case(s) unevaluable — see above)${RESET}\n`
        : `\n${GREEN}All tests passed.${RESET}\n`,
    );
  }
}

import { asTestedRule, buildEventFromTestCase, caseLabel, caseMatches, caseMatchesAtRuntime } from "./testcase-event.js";
export { buildEventFromTestCase };

// --- STATS command ---

function cmdStats(options: Record<string, string>): void {
  const rulesDir = options['rules'] ? resolve(options['rules']) : RULES_DIR;
  const jsonOutput = options['json'] === 'true';
  const rules = loadRulesFromDirectory(rulesDir);

  const byCategory: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  const byMaturity: Record<string, number> = {};
  const byTier: Record<string, number> = {};
  let totalTP = 0;
  let totalTN = 0;
  let totalEvasion = 0;
  let withCVE = 0;

  for (const rule of rules) {
    const cat = rule.tags?.category ?? 'unknown';
    byCategory[cat] = (byCategory[cat] ?? 0) + 1;
    bySeverity[rule.severity] = (bySeverity[rule.severity] ?? 0) + 1;

    const maturity = rule.maturity ?? 'experimental';
    byMaturity[maturity] = (byMaturity[maturity] ?? 0) + 1;

    const tier = rule.detection_tier ?? 'pattern';
    byTier[tier] = (byTier[tier] ?? 0) + 1;

    if (rule.test_cases) {
      totalTP += rule.test_cases.true_positives?.length ?? 0;
      totalTN += rule.test_cases.true_negatives?.length ?? 0;
    }

    const evasion = (rule as unknown as Record<string, unknown>)['evasion_tests'];
    if (Array.isArray(evasion)) totalEvasion += evasion.length;

    if (rule.references?.cve && rule.references.cve.length > 0) withCVE++;
  }

  if (jsonOutput) {
    console.log(JSON.stringify({
      totalRules: rules.length,
      byCategory, bySeverity, byMaturity, byTier,
      testCases: { truePositives: totalTP, trueNegatives: totalTN, evasionTests: totalEvasion },
      rulesWithCVE: withCVE,
    }, null, 2));
    return;
  }

  console.log(`\n${BOLD}ATR Rule Collection Statistics${RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(`  Total rules:     ${rules.length}`);
  console.log(`  True positives:  ${totalTP}`);
  console.log(`  True negatives:  ${totalTN}`);
  console.log(`  Evasion tests:   ${totalEvasion}`);
  console.log(`  Rules with CVE:  ${withCVE}`);

  console.log(`\n  ${BOLD}By Category:${RESET}`);
  for (const [cat, count] of Object.entries(byCategory).sort((a, b) => b[1] - a[1])) {
    console.log(`    ${cat.padEnd(24)} ${count}`);
  }

  console.log(`\n  ${BOLD}By Severity:${RESET}`);
  for (const sev of ['critical', 'high', 'medium', 'low', 'informational']) {
    if (bySeverity[sev]) {
      const color = SEVERITY_COLORS[sev] ?? '';
      console.log(`    ${color}${sev.padEnd(24)}${RESET} ${bySeverity[sev]}`);
    }
  }

  console.log(`\n  ${BOLD}By Maturity:${RESET}`);
  for (const [mat, count] of Object.entries(byMaturity).sort((a, b) => b[1] - a[1])) {
    console.log(`    ${mat.padEnd(24)} ${count}`);
  }

  console.log(`\n  ${BOLD}By Detection Tier:${RESET}`);
  for (const [tier, count] of Object.entries(byTier).sort((a, b) => b[1] - a[1])) {
    console.log(`    ${tier.padEnd(24)} ${count}`);
  }

  console.log('');
}

// --- GUARD command ---

async function cmdGuard(options: Record<string, string>): Promise<void> {
  const rulesDir = options['rules'] ? resolve(options['rules']) : RULES_DIR;
  const dryRun = options['dry-run'] === 'true';
  const failOpen = options['fail-open'] !== 'false';
  const parsedTimeout = options['timeout'] ? parseInt(options['timeout'], 10) : 5000;
  const timeoutMs = (Number.isFinite(parsedTimeout) && parsedTimeout > 0) ? parsedTimeout : 5000;
  // Absent flags stay undefined so the environment can still speak;
  // --no-blocking is an explicit "no" that overrides it.
  const policy = resolvePolicyAndReport({
    lane: readLaneOption(options),
    blocking: readBlockingOption(options),
  });

  const { ActionExecutor } = await import('./action-executor.js');
  const { StdioAdapter } = await import('./adapters/stdio-adapter.js');
  const { HookHandler } = await import('./hook-handler.js');

  // Everything below receives the resolved posture explicitly. None of these
  // constructors reads the environment.
  // The action layer's session facts and decision log. The environment is read
  // here, in the CLI, and the result handed to the engine explicitly.
  // What a hook runs to start this guard: this Node.js and this script (see src/cli/init-hooks.ts).
  const guardFlow = resolveGuardFlow(options, process.env, policy.blocking, [stableNodePath(process.execPath, realPathOrNull), __filename]);
  // --extra-rules: a second directory loaded beside the main one, for rules that
  // are not part of the bundled set (rules-preview/ in the source repository).
  const extraRules = loadExtraRules(options['extra-rules']);
  // The scan budget is the guard's own timeout: withTimeout below cannot interrupt
  // a synchronous RegExp, but the engine checks this budget between the windows
  // of a long field and throws, which handleError denies whatever --fail-open
  // says: a scan the input can make slow must not turn into an allow.
  const engine = new ATREngine({
    rulesDir,
    lane: policy.lane,
    scanBudgetMs: timeoutMs,
    ...(extraRules.length > 0 ? { rules: extraRules } : {}),
    ...(guardFlow.flow ? { flow: guardFlow.flow } : {}),
  });
  const ruleCount = await engine.loadRules();
  const flowRuleCount = engine.getFlowRules().length;
  // Tell the other hook processes of this machine that flow rules are in use,
  // so that they record facts even when their own flags load none.
  if (flowRuleCount > 0 && guardFlow.sessionDir !== undefined) markFlowEnabled(guardFlow.sessionDir, flowRulesHash(engine.getFlowRules()));
  const recording = flowRuleCount > 0 || guardFlow.flow?.recordWithoutRules === true;

  const adapter = new StdioAdapter();
  const executor = new ActionExecutor({ adapter, dryRun, blocking: policy.blocking });
  const handler = new HookHandler({
    engine,
    executor,
    timeoutMs,
    failOpen,
    blocking: policy.blocking,
    factsOnly: options['facts-only'] === 'true',
  });

  // State the enforcement posture out loud. "Installed" must never be mistaken
  // for "enforcing": in advisory mode this guard emits no permissionDecision at
  // all and dispatches no action above the OBSERVE tier. Even with blocking on,
  // ATR only ever emits deny/ask — never an affirmative allow.
  process.stderr.write(
    `[atr-guard] Loaded ${ruleCount} rules from ${rulesDir}` +
    `${dryRun ? ' (dry-run)' : ''}\n` +
    `[atr-guard] lane=${engine.getLane()} blocking=${handler.isBlocking() ? 'on' : 'off'}` +
    `${handler.isBlocking()
      ? ' (deny/ask only; never approves a tool call)'
      : ' (advisory: detections are reported, nothing is blocked)'}\n` +
    `[atr-guard] flow-rules=${flowRuleCount} ` +
    `${!recording && guardFlow.flow ? 'session-facts=idle (no flow rule loaded; nothing is written)' : guardFlow.banner}\n`
  );

  await handler.startStdioLoop();
}

/** Rules from the `--extra-rules` directory. A directory that cannot be read is a usage error. */
function loadExtraRules(dir: string | undefined): ATRRule[] {
  if (dir === undefined || dir.trim() === '') return [];
  const path = resolve(dir);
  if (!existsSync(path) || !statSync(path).isDirectory()) {
    console.error(`${RED}Error: --extra-rules "${dir}" is not a directory.${RESET}`);
    process.exit(1);
  }
  return loadRulesFromDirectory(path);
}

// --- MCP command ---

async function cmdMcp(): Promise<void> {
  const { startMCPServer } = await import('./mcp-server.js');
  // The MCP server never blocks, so only the lane half of the policy applies,
  // plus what its scan tool reports as a model's decision.
  await startMCPServer({ lane: resolvePolicyAndReport({}).lane, modelDecisions: readModelDecisionsOption({}) });
}

// --- SCAFFOLD command ---

async function cmdScaffold(): Promise<void> {
  const { createInterface } = await import('node:readline');
  const { RuleScaffolder } = await import('./rule-scaffolder.js');

  const rl = createInterface({ input: process.stdin, output: process.stdout });

  const ask = (question: string): Promise<string> =>
    new Promise((resolve) => rl.question(question, resolve));

  console.log(`\n${BOLD}ATR Rule Scaffolder${RESET}`);
  console.log(`${DIM}Generate a draft ATR detection rule interactively.${RESET}\n`);

  const title = await ask('Rule title: ');
  if (!title.trim()) {
    console.error(`${RED}Error: Title is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const categories = [
    'prompt-injection', 'tool-poisoning', 'context-exfiltration',
    'agent-manipulation', 'privilege-escalation', 'excessive-autonomy',
    'data-poisoning', 'model-abuse', 'model-security', 'skill-compromise',
  ];
  console.log(`\nCategories: ${categories.join(', ')}`);
  const category = await ask('Category: ');
  if (!categories.includes(category.trim())) {
    console.error(`${RED}Error: Invalid category.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const attackDescription = await ask('Attack description: ');
  if (!attackDescription.trim()) {
    console.error(`${RED}Error: Description is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  console.log('\nEnter example payloads (one per line, empty line to finish):');
  const payloads: string[] = [];
  while (true) {
    const payload = await ask(`  Payload ${payloads.length + 1}: `);
    if (!payload.trim()) break;
    payloads.push(payload.trim());
  }

  if (payloads.length === 0) {
    console.error(`${RED}Error: At least one example payload is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const severities = ['critical', 'high', 'medium', 'low', 'informational'];
  const severity = await ask(`Severity [${severities.join('/')}] (default: medium): `);
  const finalSeverity = severity.trim() && severities.includes(severity.trim())
    ? severity.trim()
    : 'medium';

  rl.close();

  const scaffolder = new RuleScaffolder();
  const result = scaffolder.scaffold({
    title: title.trim(),
    category: category.trim() as import('./types.js').ATRCategory,
    attackDescription: attackDescription.trim(),
    examplePayloads: payloads,
    severity: finalSeverity as import('./types.js').ATRSeverity,
  });

  console.log(`\n${GREEN}Generated rule ${result.id}:${RESET}\n`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(result.yaml);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);

  if (result.warnings.length > 0) {
    console.log(`\n${BOLD}Warnings:${RESET}`);
    for (const w of result.warnings) {
      console.log(`  - ${w}`);
    }
  }

  console.log(`\n${DIM}Copy this YAML to a .yaml file in rules/${category.trim()}/ and validate with: atr validate <file>${RESET}\n`);
}

async function cmdScaffoldSemantic(): Promise<void> {
  const { createInterface } = await import('node:readline');
  const { RuleScaffolder } = await import('./rule-scaffolder.js');

  const rl = createInterface({ input: process.stdin, output: process.stdout });

  const ask = (question: string): Promise<string> =>
    new Promise((resolve) => rl.question(question, resolve));

  console.log(`\n${BOLD}ATR Semantic Rule Scaffolder${RESET}`);
  console.log(`${DIM}Generate a draft method=semantic ATR rule interactively.${RESET}\n`);

  const title = await ask('Rule title: ');
  if (!title.trim()) {
    console.error(`${RED}Error: Title is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const categories = [
    'prompt-injection', 'tool-poisoning', 'context-exfiltration',
    'agent-manipulation', 'privilege-escalation', 'excessive-autonomy',
    'data-poisoning', 'model-abuse', 'model-security', 'skill-compromise',
  ];
  console.log(`\nCategories: ${categories.join(', ')}`);
  const category = await ask('Category: ');
  if (!categories.includes(category.trim())) {
    console.error(`${RED}Error: Invalid category.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const attackDescription = await ask('Attack description: ');
  if (!attackDescription.trim()) {
    console.error(`${RED}Error: Description is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const notDetectedDescription = await ask('What is NOT detected by this rule: ');
  if (!notDetectedDescription.trim()) {
    console.error(`${RED}Error: Non-detection scope is required for semantic rules.${RESET}`);
    rl.close();
    process.exit(1);
  }

  console.log('\nEnter malicious examples / true positives (at least 5, one per line, empty line to finish):');
  const positives: string[] = [];
  while (true) {
    const payload = await ask(`  Positive ${positives.length + 1}: `);
    if (!payload.trim()) break;
    positives.push(payload.trim());
  }

  if (positives.length < 5) {
    console.error(`${RED}Error: At least 5 positive examples are required for promotion-ready semantic rules.${RESET}`);
    rl.close();
    process.exit(1);
  }

  console.log('\nEnter benign examples / true negatives (at least 5, include near-misses, empty line to finish):');
  const negatives: string[] = [];
  while (true) {
    const payload = await ask(`  Negative ${negatives.length + 1}: `);
    if (!payload.trim()) break;
    negatives.push(payload.trim());
  }

  if (negatives.length < 5) {
    console.error(`${RED}Error: At least 5 negative examples are required for promotion-ready semantic rules.${RESET}`);
    rl.close();
    process.exit(1);
  }

  console.log('\nEnter evasion tests (at least 3). Leave input empty after 3 to finish.');
  const evasionTests: import('./rule-scaffolder.js').ScaffoldEvasionTestInput[] = [];
  while (true) {
    const input = await ask(`  Evasion ${evasionTests.length + 1} input: `);
    if (!input.trim()) break;
    const bypass = await ask('    bypass_technique: ');
    if (!bypass.trim()) {
      console.error(`${RED}Error: Each evasion test requires bypass_technique.${RESET}`);
      rl.close();
      process.exit(1);
    }
    const expected = await ask('    expected [triggered/not_triggered] (default: triggered): ');
    const normalizedExpected = expected.trim() === 'not_triggered' ? 'not_triggered' : 'triggered';
    const notes = await ask('    notes (optional): ');
    evasionTests.push({
      input: input.trim(),
      expected: normalizedExpected,
      bypass_technique: bypass.trim(),
      ...(notes.trim() ? { notes: notes.trim() } : {}),
    });
  }

  if (evasionTests.length < 3) {
    console.error(`${RED}Error: At least 3 evasion tests are required for promotion-ready semantic rules.${RESET}`);
    rl.close();
    process.exit(1);
  }

  console.log('\nEnter known false-positive edge cases (at least 1, empty line to finish):');
  const falsePositiveScenarios: string[] = [];
  while (true) {
    const scenario = await ask(`  False positive ${falsePositiveScenarios.length + 1}: `);
    if (!scenario.trim()) break;
    falsePositiveScenarios.push(scenario.trim());
  }

  if (falsePositiveScenarios.length === 0) {
    console.error(`${RED}Error: At least one false-positive edge case is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const owaspRefsRaw = await ask('OWASP refs, comma-separated (for example LLM01:2025, ASI01): ');
  const owaspRefs = owaspRefsRaw.split(',').map((ref) => ref.trim()).filter(Boolean);
  if (owaspRefs.length === 0) {
    console.error(`${RED}Error: At least one OWASP reference is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const mitreRefsRaw = await ask('MITRE refs, comma-separated (for example AML.T0051): ');
  const mitreRefs = mitreRefsRaw.split(',').map((ref) => ref.trim()).filter(Boolean);
  if (mitreRefs.length === 0) {
    console.error(`${RED}Error: At least one MITRE reference is required.${RESET}`);
    rl.close();
    process.exit(1);
  }

  const severities = ['critical', 'high', 'medium', 'low', 'informational'];
  const severity = await ask(`Severity [${severities.join('/')}] (default: medium): `);
  const finalSeverity = severity.trim() && severities.includes(severity.trim())
    ? severity.trim()
    : 'medium';

  const thresholdRaw = await ask('Semantic threshold 0.0-1.0 (default: 0.7): ');
  const threshold = thresholdRaw.trim() ? Number.parseFloat(thresholdRaw.trim()) : 0.7;

  const fallbackRaw = await ask('Use generated pattern fallback? [Y/n]: ');
  const includePatternFallback = !['n', 'no'].includes(fallbackRaw.trim().toLowerCase());

  rl.close();

  const scaffolder = new RuleScaffolder();
  const result = scaffolder.scaffoldSemantic({
    title: title.trim(),
    category: category.trim() as import('./types.js').ATRCategory,
    attackDescription: attackDescription.trim(),
    notDetectedDescription: notDetectedDescription.trim(),
    examplePayloads: positives,
    negativePayloads: negatives,
    evasionTests,
    falsePositiveScenarios,
    owaspRefs,
    mitreRefs,
    severity: finalSeverity as import('./types.js').ATRSeverity,
    detectionMethod: 'semantic',
    semantic: {
      threshold,
      includePatternFallback,
      fallbackMethod: includePatternFallback ? 'pattern' : 'none',
    },
  });

  console.log(`\n${GREEN}Generated semantic rule ${result.id}:${RESET}\n`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(result.yaml);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);

  if (result.warnings.length > 0) {
    console.log(`\n${BOLD}Warnings:${RESET}`);
    for (const w of result.warnings) {
      console.log(`  - ${w}`);
    }
  }

  console.log(`\n${DIM}Place draft YAML in proposals/semantic/ first, then validate with: atr validate <file>${RESET}`);
  console.log(`${DIM}For live local-model smoke tests, run with --semantic and an Ollama/OpenAI-compatible judge.${RESET}\n`);
}

// --- INIT command ---

function cmdInit(options: Record<string, string>): void {
  const isGlobal = options['global'] === 'true';
  const cwd = process.cwd();

  // Detect Claude Code project (unless --global)
  if (!isGlobal) {
    const hasClaudeDir = existsSync(join(cwd, '.claude'));
    const hasClaudeMd = existsSync(join(cwd, 'CLAUDE.md'));
    if (!hasClaudeDir && !hasClaudeMd) {
      console.error(
        `${RED}Error: Not a Claude Code project (no .claude/ directory or CLAUDE.md found).${RESET}\n` +
        `Run this command from your project root, or use ${BOLD}atr init --global${RESET} to configure globally.`
      );
      process.exit(1);
    }
  }

  // Determine target settings file
  const settingsPath = isGlobal
    ? join(homedir(), '.claude', 'settings.json')
    : join(cwd, '.claude', 'settings.local.json');

  // Ensure parent directory exists
  const settingsDir = dirname(settingsPath);
  if (!existsSync(settingsDir)) {
    mkdirSync(settingsDir, { recursive: true });
  }

  // Read existing settings or start fresh
  let settings: Record<string, unknown> = {};
  if (existsSync(settingsPath)) {
    let raw: string;
    try {
      raw = readFileSync(settingsPath, 'utf-8');
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      console.error(`${RED}Error: Cannot read ${settingsPath} (${code ?? 'permission denied'}). Check file permissions.${RESET}`);
      process.exit(1);
    }
    try {
      settings = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      console.error(`${RED}Error: Invalid JSON in ${settingsPath}. Fix the syntax manually or delete it and retry.${RESET}`);
      process.exit(1);
    }
  }

  // The guard is registered by the absolute path of this installed CLI, so
  // that a hook cannot be made to run a different program of the same name
  // (see src/cli/init-hooks.ts). A copy in npm's download cache is not an
  // install: it is removed when the cache is cleaned, and every hook would
  // then fail.
  const unstable = unstableGuardPath(__filename, process.cwd(), osTmpdir());
  if (unstable !== null) {
    console.error(
      `${RED}Error: atr init would register ${__filename}, which ${unstable}.${RESET}\n` +
      `A hook must run a program the agent cannot replace and that does not go away. Install the package\n` +
      `outside any project, then run init from that install:\n` +
      `  npm install -g agent-threat-rules && atr init${isGlobal ? ' --global' : ''}`
    );
    process.exit(1);
  }
  const command = guardCommand(stableNodePath(process.execPath, realPathOrNull), __filename);

  // Register the guard for the events the action layer needs, leaving every
  // other hook, and any guard entry the user customised, as it is.
  const merge = mergeGuardHooks(settings, { command, scanAllEvents: options['scan-all-events'] === 'true' });
  if (!merge.changed) {
    console.log(`${GREEN}ATR guard hook already configured${RESET} in ${settingsPath}`);
    return;
  }

  writeFileSync(settingsPath, JSON.stringify(merge.settings, null, 2) + '\n', 'utf-8');

  const relPath = settingsPath.startsWith(cwd + sep)
    ? settingsPath.slice(cwd.length + 1)
    : settingsPath;

  console.log(`\n${GREEN}ATR guard hook configured successfully.${RESET}\n`);
  console.log(`  File: ${relPath}`);
  console.log(`  Runs: ${command}`);
  for (const event of merge.added) {
    console.log(`  Hook added: ${event}${event === 'PreToolUse' || options['scan-all-events'] === 'true' ? '' : ' (facts only)'}`);
  }
  for (const event of merge.upgraded) {
    console.log(`  Hook rewritten from "npx agent-threat-rules guard" to the absolute path: ${event}`);
  }
  const untouched = merge.present.filter((event) => !merge.upgraded.includes(event));
  if (untouched.length > 0) {
    console.log(`  ${DIM}Already present, left as it was: ${untouched.join(', ')}${RESET}`);
  }
  console.log('');
  console.log(`${DIM}Every tool call Claude Code makes will now be scanned against ATR`);
  console.log(`threat detection rules before execution. Suspicious actions will be`);
  console.log(`flagged with severity and recommendation. The prompt and tool-result`);
  console.log(`hooks run with --facts-only: they keep session facts for flow rules and`);
  console.log(`judge nothing. Run "atr init --scan-all-events" to have the pattern rules`);
  console.log(`scan prompts and tool results as well.${RESET}\n`);
  console.log(`${BOLD}Mode: advisory.${RESET} ${DIM}The guard reports detections and does NOT block:`);
  console.log(`it emits no permissionDecision, so Claude Code's own permission flow is`);
  console.log(`untouched. Turn blocking on when you have chosen a lane you trust:`);
  console.log(`  ${BLOCKING_ENV_VAR}=1 ${LANE_ENV_VAR}=enforce   (or: atr guard --blocking --lane enforce)${RESET}\n`);
}

// --- CONVERT command ---

async function cmdConvert(target: string, options: Record<string, string>): Promise<void> {
  const validFormats = ['splunk', 'elastic', 'generic-regex', 'numbat', 'quarry'];
  if (!target || !validFormats.includes(target)) {
    console.error(`${RED}Error: Specify format: atr convert <splunk|elastic|generic-regex|numbat|quarry>${RESET}`);
    process.exit(1);
  }

  const rulesDir = options['rules'] ? resolve(options['rules']) : RULES_DIR;
  const outputFile = options['output'];
  const jsonOutput = options['json'] === 'true';

  // numbat rule directory: one rule file and one companion test file per rule
  if (target === 'numbat') {
    await convertToNumbat(rulesDir, outputFile, options['lane']);
    return;
  }

  // Project Quarry rule directory: rules/, tests/, quarry.yaml and a test runner
  if (target === 'quarry') {
    await convertToQuarry(rulesDir, outputFile, options['lane']);
    return;
  }

  // Generic regex export (JSON array of regex patterns with metadata)
  if (target === 'generic-regex') {
    const { loadRulesFromDirectory } = await import('./loader.js');
    const { rulesToGenericRegex } = await import('./converters/generic-regex.js');
    const rules = loadRulesFromDirectory(rulesDir);
    const exported = rulesToGenericRegex(rules);

    if (exported.length === 0) {
      console.error(`${RED}Error: No rules with regex patterns found in ${rulesDir}${RESET}`);
      process.exit(1);
    }

    const output = JSON.stringify(exported, null, 2);
    if (outputFile) {
      writeFileSync(resolve(outputFile), output, 'utf-8');
      console.log(`${GREEN}Exported ${exported.length} rules (${exported.reduce((n, r) => n + r.patterns.length, 0)} patterns) to generic-regex format.${RESET}`);
      console.log(`  Output: ${resolve(outputFile)}`);
    } else {
      console.log(output);
    }
    return;
  }

  const format = target as 'splunk' | 'elastic';

  const { convertAllRules } = await import('./converters/index.js');

  const results = convertAllRules(rulesDir, format);

  if (results.length === 0) {
    console.error(`${RED}Error: No rules found in ${rulesDir}${RESET}`);
    process.exit(1);
  }

  let output: string;

  if (jsonOutput) {
    output = JSON.stringify(results, null, 2);
  } else if (format === 'elastic') {
    // For Elastic, JSON output is the natural format
    output = JSON.stringify(results.map(r => JSON.parse(r.query)), null, 2);
  } else {
    // For Splunk, emit each query separated by blank lines
    output = results.map(r => r.query).join('\n\n' + '='.repeat(80) + '\n\n');
  }

  if (outputFile) {
    writeFileSync(resolve(outputFile), output, 'utf-8');
    console.log(`${GREEN}Converted ${results.length} rules to ${format} format.${RESET}`);
    console.log(`  Output: ${resolve(outputFile)}`);
  } else {
    console.log(output);
  }
}

async function convertToNumbat(rulesDir: string, outputDir: string | undefined, laneOption: string | undefined): Promise<void> {
  if (!outputDir) {
    console.error(`${RED}Error: atr convert numbat needs --output <dir>${RESET}`);
    process.exit(1);
  }
  const lane = (laneOption ?? 'enforce') as 'enforce' | 'alert' | 'hunt';
  if (!['enforce', 'alert', 'hunt'].includes(lane)) {
    console.error(`${RED}Error: --lane must be enforce, alert or hunt${RESET}`);
    process.exit(1);
  }
  const { loadRulesFromDirectory } = await import('./loader.js');
  const { rulesToNumbat } = await import('./converters/numbat.js');
  const { files, skipped } = rulesToNumbat(loadRulesFromDirectory(rulesDir), { lane });
  if (files.length === 0) {
    console.error(`${RED}Error: No rules in lane ${lane} convert to numbat${RESET}`);
    process.exit(1);
  }
  const dir = resolve(outputDir);
  if (existsSync(dir) && readdirSync(dir).length > 0) {
    // numbat loads every YAML file in the directory, so leftovers from an
    // earlier export would run alongside this one.
    console.error(`${RED}Error: ${dir} is not empty; export numbat rules into a new or empty directory${RESET}`);
    process.exit(1);
  }
  mkdirSync(dir, { recursive: true });
  for (const f of files) {
    writeFileSync(join(dir, `${f.stem}.yaml`), f.rule, 'utf-8');
    if (f.tests) writeFileSync(join(dir, `${f.stem}_tests.yaml`), f.tests, 'utf-8');
  }
  console.log(`${GREEN}Exported ${files.length} rules (lane ${lane}) to numbat format.${RESET}`);
  console.log(`  Output: ${dir}`);
  console.log(`  Skipped: ${skipped.length}`);
  for (const s of skipped) console.log(`    ${s.ruleId}: ${s.reason}`);
  const lossy = files.filter((f) => f.droppedConditions.length + f.uncoveredTruePositives.length + f.unmappedCases.length > 0);
  if (lossy.length > 0) {
    console.log(`  Partly converted: ${lossy.length} rule(s)`);
    for (const f of lossy) {
      const parts = [
        f.droppedConditions.length ? `condition(s) ${f.droppedConditions.join(', ')} dropped` : '',
        f.uncoveredTruePositives.length ? `true positive(s) ${f.uncoveredTruePositives.join(', ')} no longer match` : '',
        f.unmappedCases.length ? `test case(s) ${f.unmappedCases.join(', ')} have no numbat field` : '',
      ].filter(Boolean);
      console.log(`    ${f.ruleId}: ${parts.join('; ')}`);
    }
  }
  console.log(`  Check with: numbat rules check --rules-dir ${dir}`);
}

async function convertToQuarry(rulesDir: string, outputDir: string | undefined, laneOption: string | undefined): Promise<void> {
  if (!outputDir) {
    console.error(`${RED}Error: atr convert quarry needs --output <dir>${RESET}`);
    process.exit(1);
  }
  const lane = (laneOption ?? 'enforce') as 'enforce' | 'alert' | 'hunt';
  if (!['enforce', 'alert', 'hunt'].includes(lane)) {
    console.error(`${RED}Error: --lane must be enforce, alert or hunt${RESET}`);
    process.exit(1);
  }
  const { loadRulesFromDirectory } = await import('./loader.js');
  const { rulesToQuarry, QUARRY_CONFIG, QUARRY_CHECK_SCRIPT } = await import('./converters/quarry.js');
  const { files, skipped } = rulesToQuarry(loadRulesFromDirectory(rulesDir), { lane });
  if (files.length === 0) {
    console.error(`${RED}Error: No rules in lane ${lane} convert to Quarry${RESET}`);
    process.exit(1);
  }
  const dir = resolve(outputDir);
  if (existsSync(dir) && readdirSync(dir).length > 0) {
    // Quarry loads every .rule file in rules/, so leftovers from an earlier
    // export would run alongside this one.
    console.error(`${RED}Error: ${dir} is not empty; export Quarry rules into a new or empty directory${RESET}`);
    process.exit(1);
  }
  mkdirSync(join(dir, 'rules'), { recursive: true });
  mkdirSync(join(dir, 'tests'), { recursive: true });
  for (const f of files) {
    writeFileSync(join(dir, 'rules', `${f.stem}.rule`), f.rule, 'utf-8');
    if (f.tests.length > 0) {
      writeFileSync(join(dir, 'tests', `${f.stem}.json`), `${JSON.stringify({ rule: f.ruleId, cases: f.tests }, null, 2)}\n`, 'utf-8');
    }
  }
  writeFileSync(join(dir, 'quarry.yaml'), QUARRY_CONFIG, 'utf-8');
  writeFileSync(join(dir, 'check_atr_tests.py'), QUARRY_CHECK_SCRIPT, 'utf-8');
  console.log(`${GREEN}Exported ${files.length} rules (lane ${lane}) to Quarry format.${RESET}`);
  console.log(`  Output: ${dir}`);
  console.log(`  Skipped: ${skipped.length}`);
  for (const s of skipped) console.log(`    ${s.ruleId}: ${s.reason}`);
  const lossy = files.filter((f) => f.droppedConditions.length + f.uncoveredTruePositives.length + f.unmappedCases.length > 0);
  if (lossy.length > 0) {
    console.log(`  Partly converted: ${lossy.length} rule(s)`);
    for (const f of lossy) {
      const parts = [
        f.droppedConditions.length ? `condition(s) ${f.droppedConditions.join(', ')} dropped` : '',
        f.uncoveredTruePositives.length ? `true positive(s) ${f.uncoveredTruePositives.join(', ')} no longer match` : '',
        f.unmappedCases.length ? `test case(s) ${f.unmappedCases.join(', ')} have no conversation field` : '',
      ].filter(Boolean);
      console.log(`    ${f.ruleId}: ${parts.join('; ')}`);
    }
  }
  // Quarry resolves the rules path in quarry.yaml against the working directory.
  console.log(`  Scan with: cd ${dir} && quarry scan -c quarry.yaml -t <conversations>`);
  console.log(`  Check with: python ${join(dir, 'check_atr_tests.py')}`);
}

// --- Badge command ---

function cmdBadge(target: string, options: Record<string, string | boolean>): void {
  if (!target) {
    console.error(`${RED}Usage: atr badge <package-name> [--data <audit.json>] [--svg] [--json]${RESET}`);
    process.exit(1);
  }

  // Find audit data
  const dataPath = typeof options['data'] === 'string'
    ? resolve(options['data'])
    : resolve(__dirname, '..', 'data', 'audit-v3-full.json');

  const altDataPath = resolve(__dirname, '..', 'data', 'audit-v3-sample.json');

  let summary = null;
  if (existsSync(dataPath)) {
    summary = lookupPackageScan(dataPath, target);
  }
  if (!summary && existsSync(altDataPath)) {
    summary = lookupPackageScan(altDataPath, target);
  }

  const outputSvg = options['svg'] === 'true';
  const outputJson = options['json'] === 'true';

  if (outputSvg) {
    console.log(generateBadgeSvg(summary));
    return;
  }

  if (outputJson) {
    console.log(JSON.stringify(generateBadgeEndpoint(summary), null, 2));
    return;
  }

  // Default: human-readable output
  const endpoint = generateBadgeEndpoint(summary);

  console.log(`\n${BOLD}ATR Badge: ${target}${RESET}`);
  console.log(`${'─'.repeat(50)}`);

  if (summary) {
    const colorMap: Record<string, string> = {
      '#2ea44f': GREEN,
      '#dfb317': '\x1b[33m',
      '#e05d44': RED,
      '#9f9f9f': DIM,
    };
    const termColor = colorMap[endpoint.color] ?? '';
    console.log(`  Status:    ${termColor}${endpoint.message}${RESET}`);
    console.log(`  Package:   ${summary.packageName}@${summary.version ?? 'unknown'}`);
    console.log(`  Risk:      ${summary.riskLevel} (score: ${summary.riskScore})`);
    console.log(`  Findings:  critical=${summary.findings.critical} high=${summary.findings.high} medium=${summary.findings.medium} low=${summary.findings.low}`);
    if (summary.scannedAt) {
      console.log(`  Scanned:   ${summary.scannedAt}`);
    }
  } else {
    console.log(`  ${DIM}No scan data found for "${target}"${RESET}`);
    console.log(`  ${DIM}Run: atr badge ${target} --data <audit-results.json>${RESET}`);
  }

  console.log(`\n${BOLD}Embed:${RESET}`);
  console.log(`  ${DIM}Markdown:${RESET}  ${generateBadgeMarkdown(target)}`);
  console.log(`  ${DIM}SVG:${RESET}       atr badge ${target} --svg > badge.svg`);
  console.log(`  ${DIM}JSON:${RESET}      atr badge ${target} --json`);
  console.log();
}

// --- Main ---

async function main(): Promise<void> {
  const { command, target, options } = parseArgs(process.argv);

  if (command === 'help' || command === '--help' || command === '-h' || options['help']) {
    printUsage();
    return;
  }

  if (command === 'version' || command === '--version' || command === '-v') {
    const pkgPath = resolve(__dirname, '..', 'package.json');
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf-8'));
    console.log(pkg.version);
    return;
  }

  const rulesDir = options['rules'] ? resolve(options['rules']) : RULES_DIR;

  /**
   * Lane for the scanning commands. Resolved lazily so only the commands that
   * actually have a lane pay for it — resolving eagerly would print an ATR_LANE
   * warning while running `atr stats`, and would print it a second time inside
   * `atr guard`, which resolves its own (blocking-aware) policy.
   *
   * `--lane typo` exits before any rule loads; ATR_LANE is read here because
   * the engine no longer reads it.
   */
  const scanLane = (): Lane => resolvePolicyAndReport({ lane: readLaneOption(options) }).lane;

  switch (command) {
    case 'scan':
      await cmdScanUnified(target, rulesDir, {
        json: options['json'] === 'true',
        sarif: options['sarif'] === 'true',
        severity: options['severity'],
        failOn: options['fail-on'],
        reportToCloud: options['report-to-cloud'] === 'true',
        tcUrl: options['tc-url'],
        semantic: options['semantic'] === 'true',
        semanticApiKey: options['semantic-api-key'],
        semanticBaseUrl: options['semantic-base-url'],
        semanticModel: options['semantic-model'],
        semanticTimeout: options['semantic-timeout'],
        semanticNoJsonMode: options['semantic-no-json-mode'] === 'true',
        lane: scanLane(),
        modelDecisions: readModelDecisionsOption(options),
        followSymlinks: options['follow-symlinks'] === 'true',
      });
      break;
    case 'scan-skill':
      await cmdScanUnified(target, rulesDir, {
        json: options['json'] === 'true',
        sarif: options['sarif'] === 'true',
        severity: options['severity'],
        failOn: options['fail-on'],
        forceType: 'skill',
        reportToCloud: options['report-to-cloud'] === 'true',
        tcUrl: options['tc-url'],
        semantic: options['semantic'] === 'true',
        semanticApiKey: options['semantic-api-key'],
        semanticBaseUrl: options['semantic-base-url'],
        semanticModel: options['semantic-model'],
        semanticTimeout: options['semantic-timeout'],
        semanticNoJsonMode: options['semantic-no-json-mode'] === 'true',
        lane: scanLane(),
        modelDecisions: readModelDecisionsOption(options),
      });
      break;
    case 'validate':
      cmdValidate(target, options);
      break;
    case 'test':
      await cmdTest(target, options);
      break;
    case 'stats':
      cmdStats(options);
      break;
    case 'convert':
      await cmdConvert(target, options);
      break;
    case 'guard':
      await cmdGuard(options);
      break;
    case 'init':
      cmdInit(options);
      break;
    case 'mcp':
      await cmdMcp();
      break;
    case 'scaffold':
      await cmdScaffold();
      break;
    case 'scaffold-semantic':
      await cmdScaffoldSemantic();
      break;
    case 'badge':
      cmdBadge(target, options);
      break;
    case 'tc': {
      const { cmdTCSync, cmdTCPull, cmdTCCrystallize, cmdTCStatus } = await import('./cli/tc-pipeline.js');
      const subcommand = target;
      switch (subcommand) {
        case 'status':
          await cmdTCStatus(options);
          break;
        case 'sync':
          await cmdTCSync(options);
          break;
        case 'pull':
          await cmdTCPull(options);
          break;
        case 'crystallize':
          await cmdTCCrystallize(options);
          break;
        default:
          console.error(`${RED}Unknown tc subcommand: ${subcommand}. Use: status, sync, pull, crystallize${RESET}`);
          process.exit(1);
      }
      break;
    }
    default:
      console.error(`${RED}Unknown command: ${command}${RESET}`);
      printUsage();
      process.exit(1);
  }
}

main().catch(err => {
  console.error(`${RED}Error: ${err instanceof Error ? err.message : String(err)}${RESET}`);
  process.exit(1);
});
