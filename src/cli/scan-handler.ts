/**
 * Unified scan handler for ATR CLI.
 * Auto-detects input type: JSON → MCP scan, .md → SKILL.md scan.
 *
 * @module agent-threat-rules/cli/scan-handler
 */

import { readFileSync, existsSync, statSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import { ATREngine } from '../engine.js';
import type { AgentEvent, ATRMatch, ScanResult, ScanType } from '../types.js';
import type { Lane } from '../quality/rule-contract.js';
import { scanResultToSARIF } from '../converters/sarif.js';
import { createTCReporter, resolveTcUrl } from '../tc-reporter.js';
import { createSemanticJudgeFromConfig } from './semantic-judge-config.js';
import { isModelDecided, type ModelDecisions } from '../verdict.js';
import { toolsDocumentToEvents } from './mcp-tools-document.js';
import { collectDirectoryTargets, type SkippedTarget, type SymlinkCounts } from './scan-targets.js';
import { undefinedToolCallMatches } from './undefined-tool-calls.js';

const SEVERITY_ORDER = ['informational', 'low', 'medium', 'high', 'critical'] as const;

// ANSI colors
const RED = '\x1b[31m';
const YELLOW = '\x1b[33m';
const GREEN = '\x1b[32m';
const DIM = '\x1b[2m';
const BOLD = '\x1b[1m';
const RESET = '\x1b[0m';

const SEVERITY_COLORS: Record<string, string> = {
  critical: '\x1b[91m',
  high: '\x1b[31m',
  medium: '\x1b[33m',
  low: '\x1b[36m',
  informational: '\x1b[37m',
};

export interface ScanOptions {
  readonly rules?: string;
  readonly json?: boolean;
  readonly sarif?: boolean;
  readonly severity?: string;
  readonly forceType?: ScanType;
  readonly failOn?: string;
  readonly reportToCloud?: boolean;
  readonly tcUrl?: string;
  readonly semantic?: boolean;
  readonly semanticApiKey?: string;
  readonly semanticBaseUrl?: string;
  readonly semanticModel?: string;
  readonly semanticTimeout?: string;
  readonly semanticNoJsonMode?: boolean;
  /**
   * What a match a model decided (here, a semantic rule's judge) may do.
   * 'advisory' (default): listed, marked, and not counted toward --fail-on, and
   * written to SARIF at level note with properties.enforced false. 'enforce':
   * counted and written like any match.
   */
  readonly modelDecisions?: ModelDecisions;
  /**
   * Detection lane (which rule maturities may fire). Undefined means the
   * engine's built-in default; `src/cli.ts` resolves `--lane` and `ATR_LANE`
   * and always passes an explicit value, because the engine itself no longer
   * reads the environment. Scanning never blocks anything, so the blocking
   * opt-in has no meaning here; only the lane does.
   */
  readonly lane?: Lane;
  /**
   * Directory scans only. Walk linked directories and read linked SKILL.md and MCP
   * config files. Off by default, because a directory scan also runs on trees the
   * operator does not control; what is left unscanned is counted and listed instead.
   */
  readonly followSymlinks?: boolean;
}

/** Detect whether the target is an MCP event JSON or SKILL.md file/directory. */
export function detectInputType(targetPath: string): ScanType {
  if (targetPath.endsWith('.md')) return 'skill';
  if (targetPath.endsWith('.json')) return 'mcp';

  // Directory: inspect contents to decide
  if (existsSync(targetPath) && statSync(targetPath).isDirectory()) {
    const entries = readdirSync(targetPath);
    const hasJson = entries.some((e) => e.endsWith('.json'));
    const hasMd = entries.some(
      (e) => e.endsWith('.md') || e.toLowerCase() === 'skill.md',
    );
    if (hasMd) return 'skill';
    if (hasJson) return 'mcp';
    return 'skill'; // default for empty or non-matching directories
  }

  // Attempt to detect by reading first bytes
  if (existsSync(targetPath)) {
    const head = readFileSync(targetPath, 'utf-8').slice(0, 100).trimStart();
    if (head.startsWith('{') || head.startsWith('[')) return 'mcp';
    if (head.startsWith('#') || head.startsWith('---')) return 'skill';
  }

  throw new Error(
    `Cannot determine scan type for "${targetPath}". Use .json for MCP events or .md for SKILL.md files.`,
  );
}

/** Unified scan command: auto-detects MCP vs SKILL.md and runs the appropriate scan path. */
export async function cmdScanUnified(
  target: string,
  rulesDir: string,
  options: ScanOptions,
): Promise<void> {
  if (!target) {
    console.error(`${RED}Error: Missing target. Usage: atr scan <file|directory>${RESET}`);
    process.exit(1);
  }

  const targetPath = resolve(target);
  if (!existsSync(targetPath)) {
    console.error(`${RED}Error: Path not found: ${targetPath}${RESET}`);
    process.exit(1);
  }

  // Community Feed reporting is OFF by default. Scanning is a local operation, and a
  // scan of internal material must not leave the machine because of a default. Opt in
  // explicitly with --report-to-cloud.
  let reporter: ReturnType<typeof createTCReporter> | undefined;
  if (options.reportToCloud === true) {
    try {
      reporter = createTCReporter({
        tcUrl: options.tcUrl,
        onError: (err) => console.error(`${DIM}TC upload: ${err.message}${RESET}`),
      });
    } catch (err) {
      // No endpoint configured. Refusing here is the point: the alternative is
      // picking a recipient for the operator, which is what a built-in default
      // did. Fail with the fix in the message rather than a stack trace.
      console.error(`${RED}Error: ${err instanceof Error ? err.message : String(err)}${RESET}`);
      process.exit(1);
    }
  }
  if (reporter) {
    console.error(`${DIM}Community Feed: anonymous reporting enabled via --report-to-cloud${RESET}`);
  }

  if (options.failOn !== undefined && !SEVERITY_ORDER.includes(options.failOn as typeof SEVERITY_ORDER[number])) {
    console.error(`${RED}Error: --fail-on must be one of: ${SEVERITY_ORDER.join(', ')}${RESET}`);
    process.exit(1);
  }

  const scanType = options.forceType ?? detectInputType(targetPath);

  let failHits = 0;
  try {
    if (!options.forceType && statSync(targetPath).isDirectory()) {
      failHits = await scanDirectory(targetPath, rulesDir, options, reporter);
    } else if (scanType === 'skill') {
      failHits = await scanSkillFiles(targetPath, rulesDir, options, reporter);
    } else {
      failHits = await scanMcpEvents(targetPath, rulesDir, options, reporter);
    }
  } finally {
    // Flush remaining events before exit
    if (reporter) {
      await reporter.destroy();
      if (!options.json && !options.sarif) {
        console.log(`${DIM}  Community Feed: detections reported to ${resolveTcUrl(options.tcUrl)}${RESET}`);
      }
    }
  }

  // --fail-on: non-zero exit when matches at/above the threshold were found
  // (lets pre-commit hooks and CI gates actually block on detections)
  if (failHits > 0) {
    process.exitCode = 1;
  }
}

// ── Mixed directory scan ──────────────────────────────────────

async function scanDirectory(
  targetPath: string,
  rulesDir: string,
  options: ScanOptions,
  reporter?: ReturnType<typeof createTCReporter>,
): Promise<number> {
  const { configs, skills, skipped: collectionSkipped, symlinks } = collectDirectoryTargets(targetPath, {
    followSymlinks: options.followSymlinks === true,
  });
  if (configs.length + skills.length === 0 && collectionSkipped.length === 0) {
    console.error(`${RED}Error: No MCP config or SKILL.md files found in ${targetPath}${RESET}`);
    process.exit(1);
  }

  const semantic = createSemanticJudgeFromScanOptions(options);
  const engine = new ATREngine({
    rulesDir,
    reporter,
    semanticJudge: semantic.judge,
    ...(options.lane ? { lane: options.lane } : {}),
    ...(options.modelDecisions ? { modelDecisions: options.modelDecisions } : {}),
  });
  await engine.loadRules();
  const heldBack = (m: ATRMatch): boolean => engine.getModelDecisions() === 'advisory' && isModelDecided(m);
  const minIdx = SEVERITY_ORDER.indexOf((options.severity ?? 'informational') as typeof SEVERITY_ORDER[number]);
  const failIdx = options.failOn === undefined ? -1 : SEVERITY_ORDER.indexOf(options.failOn as typeof SEVERITY_ORDER[number]);
  const findings: Array<{ kind: 'mcp' | 'skill'; file: string; result: ScanResult; filtered: ATRMatch[] }> = [];
  let mcpEventsScanned = 0;
  let skillsScanned = 0;
  const skipped: SkippedTarget[] = [...collectionSkipped];
  let totalThreats = 0;
  let failHits = 0;

  const recordSkip = (file: string, reason: string): void => {
    console.error(`${DIM}Warning: Skipping ${file}: ${reason}${RESET}`);
    skipped.push({ file, reason });
  };

  for (const { file, reason } of collectionSkipped) {
    console.error(`${DIM}Warning: Skipping ${file}: ${reason}${RESET}`);
  }
  // The terminal report repeats this under its summary; JSON and SARIF readers only have stderr.
  const linksLeftByDefault = options.followSymlinks === true ? 0 : symlinks.notFollowed;
  if (linksLeftByDefault > 0 && (options.json || options.sarif)) {
    console.error(`${DIM}Warning: ${symlinksNotFollowedHint(linksLeftByDefault)}${RESET}`);
  }

  const record = (kind: 'mcp' | 'skill', file: string, result: ScanResult): void => {
    const filtered = result.matches.filter((m) => SEVERITY_ORDER.indexOf(m.rule.severity) >= minIdx);
    if (filtered.length === 0) return;
    findings.push({ kind, file, result, filtered });
    totalThreats += filtered.length;
    if (failIdx >= 0) {
      failHits += filtered.filter((m) => !heldBack(m) && SEVERITY_ORDER.indexOf(m.rule.severity) >= failIdx).length;
    }
  };

  for (const file of configs) {
    let events: AgentEvent[] | null = null;
    try {
      if (statSync(file).size > 50 * 1024 * 1024) {
        recordSkip(file, 'exceeds 50MB limit');
        continue;
      }
      events = configDocumentToEvents(JSON.parse(readFileSync(file, 'utf-8')));
    } catch (error) {
      recordSkip(file, error instanceof Error ? error.message : String(error));
      continue;
    }
    if (events === null) {
      recordSkip(file, 'not an MCP config document');
      continue;
    }
    for (const event of events) {
      const result = semantic.enabled ? await engine.evaluateFullAsync(event, file) : engine.evaluateFull(event, file);
      record('mcp', file, result);
      mcpEventsScanned += 1;
    }
  }

  for (const file of skills) {
    let content: string;
    try {
      if (statSync(file).size > 1024 * 1024) {
        recordSkip(file, 'exceeds 1MB limit');
        continue;
      }
      content = readFileSync(file, 'utf-8');
    } catch (error) {
      recordSkip(file, error instanceof Error ? error.message : String(error));
      continue;
    }
    const result = semantic.enabled ? await engine.scanSkillFullAsync(content, file) : engine.scanSkillFull(content, file);
    record('skill', file, result);
    skillsScanned += 1;
  }

  const scanned = mcpEventsScanned + skillsScanned;
  if (scanned === 0) console.error(`${RED}Error: nothing was scanned${RESET}`);
  const sarifResults = findings.map(({ result, filtered }) => ({ ...result, matches: filtered, threat_count: filtered.length }));
  if (options.sarif) {
    console.log(JSON.stringify(scanResultToSARIF(sarifResults, process.env['npm_package_version'] ?? '1.0.0', {
      heldBack,
      skippedFiles: skipped,
      executionSuccessful: scanned > 0,
    }), null, 2));
  } else if (options.json) {
    console.log(JSON.stringify({
      scan_type: 'directory', mcp_events_scanned: mcpEventsScanned, skills_scanned: skillsScanned,
      files_skipped: skipped.length, threats_detected: totalThreats, rules_loaded: engine.getRuleCount(),
      skipped_files: skipped,
      symlinks: {
        followed: symlinks.followed, not_followed: symlinks.notFollowed,
        already_scanned: symlinks.alreadyScanned, broken: symlinks.broken,
      },
      results: findings.map(({ kind, file, result, filtered }) => ({
        kind, file, content_hash: result.content_hash,
        matches: filtered.map((m) => formatMatchJson(m, heldBack(m))),
      })),
    }, null, 2));
  } else {
    printDirectoryScan(mcpEventsScanned, skillsScanned, engine.getRuleCount(), totalThreats, skipped.length);
    printNotScanned(skipped, symlinks, linksLeftByDefault);
    for (const { kind, file, filtered } of findings) {
      console.log(`  ${BOLD}${file.replace(process.cwd() + '/', '')}${RESET} ${DIM}(${kind})${RESET}`);
      for (const match of filtered) printMatch(match, heldBack(match));
      console.log('');
    }
  }
  return scanned === 0 ? 1 : failHits;
}

// ── MCP Event Scan ─────────────────────────────────────────────

/**
 * A `.mcp.json` is a configuration document, not an event.
 *
 * `atr scan .mcp.json` — the invocation the README shows — parsed the file, wrapped it as one
 * event, found no `content` on it and skipped it, while the summary still said one event had been
 * scanned. The rules never saw a single server, so a config that sets `NODE_OPTIONS` to a require
 * payload came back as `threats_detected: 0` instead of as an error.
 *
 * Each server becomes its own event, with the config as its content, which is the shape the MCP
 * rules evaluate (ATR-2026-02300, the rule written for exactly this `.mcp.json` env-block surface,
 * fires on it — see tests/cli-mcp-config-scan.test.ts). One event per server also keeps a finding
 * attributable to a server name.
 */
function configDocumentToEvents(parsed: unknown): AgentEvent[] | null {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const servers = (parsed as { mcpServers?: unknown }).mcpServers;
  if (!servers || typeof servers !== 'object' || Array.isArray(servers)) return null;
  const timestamp = new Date().toISOString();
  const events: AgentEvent[] = [];
  for (const [name, config] of Object.entries(servers as Record<string, unknown>)) {
    events.push({
      type: 'mcp_exchange',
      timestamp,
      content: JSON.stringify({ mcpServers: { [name]: config } }),
    });
  }
  return events.length > 0 ? events : null;
}

async function scanMcpEvents(
  eventsPath: string,
  rulesDir: string,
  options: ScanOptions,
  reporter?: ReturnType<typeof createTCReporter>,
): Promise<number> {
  const fileStat = statSync(eventsPath);
  if (fileStat.size > 50 * 1024 * 1024) {
    console.error(`${RED}Error: Events file exceeds 50MB limit${RESET}`);
    process.exit(1);
  }

  const raw = readFileSync(eventsPath, 'utf-8');
  let events: AgentEvent[];
  // Whether the input is a tools/list document: every event is then a tool definition, and the
  // engine is told so (toolDefinitions), so the rules written for a tool being called do not run
  // on it (src/tool-definition-scope.ts). Config documents and event files are scanned as before.
  let toolDefinitions = false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
    // A config document becomes one event per server, a tools/list document one event per
    // tool; every other input is unchanged.
    const configEvents = configDocumentToEvents(parsed);
    const toolEvents = configEvents === null ? toolsDocumentToEvents(parsed) : null;
    toolDefinitions = toolEvents !== null;
    events = configEvents ?? toolEvents ?? (Array.isArray(parsed) ? parsed : [parsed]);
  } catch {
    console.error(`${RED}Error: Invalid JSON in ${eventsPath}${RESET}`);
    process.exit(1);
  }

  const semantic = createSemanticJudgeFromScanOptions(options);
  const engine = new ATREngine({
    rulesDir,
    reporter,
    semanticJudge: semantic.judge,
    ...(options.lane ? { lane: options.lane } : {}),
    ...(options.modelDecisions ? { modelDecisions: options.modelDecisions } : {}),
    ...(toolDefinitions ? { toolDefinitions: true } : {}),
  });
  const heldBack = (m: ATRMatch): boolean => engine.getModelDecisions() === 'advisory' && isModelDecided(m);
  await engine.loadRules();
  // A document-level signal cannot be a rule file: it needs all the tool names,
  // so the CLI attaches its matches to the tool events the document produced.
  const undefinedCalls = toolDefinitions
    ? undefinedToolCallMatches(parsed, engine.getLane())
    : new Map<string, ATRMatch[]>();
  const toolNameOf = (event: AgentEvent): string | undefined =>
    toolDefinitions ? event.fields?.['tool_name'] : undefined;
  if (semantic.enabled && !options.json && !options.sarif) {
    console.error(`${DIM}Semantic judge: enabled for method=semantic rules${RESET}`);
  }

  const minIdx = SEVERITY_ORDER.indexOf(
    (options.severity ?? 'informational') as typeof SEVERITY_ORDER[number],
  );

  const failIdx = options.failOn !== undefined ? SEVERITY_ORDER.indexOf(options.failOn as typeof SEVERITY_ORDER[number]) : -1;
  const allResults: Array<{ event: AgentEvent; result: ScanResult; filtered: ATRMatch[] }> = [];
  let totalThreats = 0;
  let failHits = 0;
  let eventsEvaluated = 0;
  let eventsSkipped = 0;

  for (const event of events) {
    if (!event.content) {
      eventsSkipped += 1; // skip malformed events, but never silently
      continue;
    }
    eventsEvaluated += 1;
    const result = semantic.enabled
      ? await engine.evaluateFullAsync(event, eventsPath)
      : engine.evaluateFull(event, eventsPath);
    const fromRules = result.matches.filter(
      (m) => SEVERITY_ORDER.indexOf(m.rule.severity) >= minIdx,
    );
    const fromDocument = (undefinedCalls.get(toolNameOf(event) ?? '') ?? []).filter(
      (m) => SEVERITY_ORDER.indexOf(m.rule.severity) >= minIdx,
    );
    const filtered = [...fromRules, ...fromDocument];
    if (filtered.length > 0) {
      allResults.push({ event, result, filtered });
      totalThreats += filtered.length;
      if (failIdx >= 0) {
        failHits += filtered.filter(
          (m) => !heldBack(m) && SEVERITY_ORDER.indexOf(m.rule.severity) >= failIdx,
        ).length;
      }
    }
  }

  // An event that never reached the engine is not a clean result, and the counts have to say so:
  // `events_scanned` used to be `events.length`, computed before the skip.
  if (events.length === 0) {
    console.error(`${RED}Error: nothing was scanned — the input contains no events and no tools${RESET}`);
  } else if (eventsEvaluated === 0) {
    console.error(`${RED}Error: nothing was scanned — ${eventsSkipped} event(s) had no content${RESET}`);
  } else if (eventsSkipped > 0) {
    console.error(`${DIM}Warning: ${eventsSkipped} event(s) had no content and were not scanned${RESET}`);
  }
  // On a tools/list document some rules do not run (src/tool-definition-scope.ts): say so, and how
  // many, so "not run" cannot read as "ran and found nothing"; and name the tool of each result.
  const scope = engine.getToolDefinitionScope();
  const scopeReport = scope
    ? { tool_definition_scope: true, rules_evaluated: scope.rulesEvaluated, rules_skipped_by_scope: scope.rulesSkippedByScope }
    : {};

  if (options.sarif) {
    const toolNames = new Map<ScanResult, string>();
    const sarifResults: ScanResult[] = allResults.map(({ event, result, filtered }) => {
      const scoped = { ...result, matches: filtered, threat_count: filtered.length };
      const name = toolNameOf(event);
      if (name !== undefined) toolNames.set(scoped, name);
      return scoped;
    });
    const version = process.env['npm_package_version'] ?? '1.0.0';
    console.log(JSON.stringify(scanResultToSARIF(sarifResults, version, {
      heldBack,
      ...(scope ? { runProperties: scopeReport } : {}),
      resultProperties: (r) => (toolNames.has(r) ? { tool_name: toolNames.get(r) } : undefined),
    }), null, 2));
    return eventsEvaluated === 0 ? 1 : failHits;
  }

  if (options.json) {
    console.log(JSON.stringify({
      scan_type: 'mcp',
      events_scanned: eventsEvaluated,
      events_skipped: eventsSkipped,
      threats_detected: totalThreats,
      rules_loaded: engine.getRuleCount(),
      ...scopeReport,
      results: allResults.map(({ event, result, filtered }) => {
        const toolName = toolNameOf(event);
        return {
          content_hash: result.content_hash,
          event: {
            type: event.type,
            timestamp: event.timestamp,
            ...(toolName !== undefined ? { tool_name: toolName } : {}),
            content_preview: event.content.slice(0, 100),
          },
          matches: filtered.map((m) => formatMatchJson(m, heldBack(m))),
        };
      }),
    }, null, 2));
    return eventsEvaluated === 0 ? 1 : failHits;
  }

  printScanHeader('MCP', eventsEvaluated, engine.getRuleCount(), totalThreats);
  if (scope) {
    console.log(`${DIM}  Tool definitions: ${scope.rulesSkippedByScope} rule(s) written for a tool being called were not run; ${scope.rulesEvaluated} were.${RESET}\n`);
  }

  if (totalThreats === 0) {
    console.log(eventsEvaluated === 0
      ? `${RED}Nothing was scanned.${RESET}\n`
      : `${GREEN}No threats detected.${RESET}\n`);
    return eventsEvaluated === 0 ? 1 : failHits;
  }

  for (const { event, filtered } of allResults) {
    const preview = event.content.slice(0, 80).replace(/\n/g, ' ');
    const toolName = toolNameOf(event);
    console.log(`  ${DIM}Event: [${event.type}]${toolName !== undefined ? ` tool ${toolName}` : ''} "${preview}..."${RESET}`);
    for (const m of filtered) {
      printMatch(m, heldBack(m));
    }
    console.log('');
  }
  return failHits;
}

// ── SKILL.md Scan ──────────────────────────────────────────────

async function scanSkillFiles(
  targetPath: string,
  rulesDir: string,
  options: ScanOptions,
  reporter?: ReturnType<typeof createTCReporter>,
): Promise<number> {
  const skillFiles = collectSkillFiles(targetPath);

  if (skillFiles.length === 0) {
    console.error(`${RED}Error: No SKILL.md files found in ${targetPath}${RESET}`);
    process.exit(1);
  }

  const semantic = createSemanticJudgeFromScanOptions(options);
  const engine = new ATREngine({
    rulesDir,
    reporter,
    semanticJudge: semantic.judge,
    ...(options.lane ? { lane: options.lane } : {}),
    ...(options.modelDecisions ? { modelDecisions: options.modelDecisions } : {}),
  });
  const heldBack = (m: ATRMatch): boolean => engine.getModelDecisions() === 'advisory' && isModelDecided(m);
  await engine.loadRules();
  if (semantic.enabled && !options.json && !options.sarif) {
    console.error(`${DIM}Semantic judge: enabled for method=semantic rules${RESET}`);
  }

  const minIdx = SEVERITY_ORDER.indexOf(
    (options.severity ?? 'informational') as typeof SEVERITY_ORDER[number],
  );

  const failIdx = options.failOn !== undefined ? SEVERITY_ORDER.indexOf(options.failOn as typeof SEVERITY_ORDER[number]) : -1;
  const allResults: Array<{ file: string; result: ScanResult; filtered: ATRMatch[] }> = [];
  let totalThreats = 0;
  let failHits = 0;

  for (const file of skillFiles) {
    const fileSize = statSync(file).size;
    if (fileSize > 1 * 1024 * 1024) {
      console.error(`${RED}Warning: Skipping ${file} (${Math.round(fileSize / 1024)}KB exceeds 1MB limit)${RESET}`);
      continue;
    }
    const content = readFileSync(file, 'utf-8');
    const result = semantic.enabled
      ? await engine.scanSkillFullAsync(content, file)
      : engine.scanSkillFull(content, file);
    const filtered = result.matches.filter(
      (m) => SEVERITY_ORDER.indexOf(m.rule.severity) >= minIdx,
    );
    if (filtered.length > 0) {
      allResults.push({ file, result, filtered });
      totalThreats += filtered.length;
      if (failIdx >= 0) {
        failHits += filtered.filter(
          (m) => !heldBack(m) && SEVERITY_ORDER.indexOf(m.rule.severity) >= failIdx,
        ).length;
      }
    }
  }

  if (options.sarif) {
    const sarifResults: ScanResult[] = allResults.map(({ result, filtered }) => ({
      ...result,
      matches: filtered,
      threat_count: filtered.length,
    }));
    const version = process.env['npm_package_version'] ?? '1.0.0';
    console.log(JSON.stringify(scanResultToSARIF(sarifResults, version, { heldBack }), null, 2));
    return failHits;
  }

  if (options.json) {
    console.log(JSON.stringify({
      scan_type: 'skill',
      skills_scanned: skillFiles.length,
      threats_detected: totalThreats,
      rules_loaded: engine.getRuleCount(),
      results: allResults.map(({ file, result, filtered }) => ({
        file,
        content_hash: result.content_hash,
        matches: filtered.map((m) => formatMatchJson(m, heldBack(m))),
      })),
    }, null, 2));
    return failHits;
  }

  printScanHeader('SKILL', skillFiles.length, engine.getRuleCount(), totalThreats);

  if (totalThreats === 0) {
    console.log(`  ${GREEN}No threats detected.${RESET}\n`);
    return failHits;
  }

  for (const { file, filtered } of allResults) {
    const relPath = file.replace(process.cwd() + '/', '');
    console.log(`  ${BOLD}${relPath}${RESET}`);
    for (const m of filtered) {
      printMatch(m, heldBack(m));
    }
    console.log('');
  }
  return failHits;
}

function createSemanticJudgeFromScanOptions(options: ScanOptions) {
  return createSemanticJudgeFromConfig({
    ...(options.semantic ? { semantic: 'true' } : {}),
    ...(options.semanticApiKey ? { 'semantic-api-key': options.semanticApiKey } : {}),
    ...(options.semanticBaseUrl ? { 'semantic-base-url': options.semanticBaseUrl } : {}),
    ...(options.semanticModel ? { 'semantic-model': options.semanticModel } : {}),
    ...(options.semanticTimeout ? { 'semantic-timeout': options.semanticTimeout } : {}),
    ...(options.semanticNoJsonMode ? { 'semantic-no-json-mode': 'true' } : {}),
  });
}

// ── Shared Helpers ─────────────────────────────────────────────

function collectSkillFiles(targetPath: string): string[] {
  const files: string[] = [];
  const stat = statSync(targetPath);
  if (stat.isDirectory()) {
    walkForSkills(targetPath, files);
  } else {
    files.push(targetPath);
  }
  return files;
}

function walkForSkills(dir: string, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      walkForSkills(full, out);
    } else if (entry.name === 'SKILL.md' || entry.name === 'skill.md') {
      out.push(full);
    }
  }
}

function formatMatchJson(m: ATRMatch, heldBack: boolean) {
  return {
    rule_id: m.rule.id,
    title: m.rule.title,
    severity: m.rule.severity,
    confidence: m.confidence,
    matched_conditions: m.matchedConditions,
    decided_by: m.decidedBy ?? null,
    // false: a model decided it and it does not count toward --fail-on.
    enforced: !heldBack,
  };
}

function printScanHeader(
  type: string,
  scanned: number,
  rulesLoaded: number,
  threats: number,
): void {
  const label = type === 'MCP' ? 'Events' : 'Skills';
  console.log(`\n${BOLD}ATR ${type} Scan Results${RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(`  ${label} scanned:  ${scanned}`);
  console.log(`  Rules loaded:    ${rulesLoaded}`);
  console.log(`  Threats found:   ${threats > 0 ? RED + threats + RESET : GREEN + '0' + RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(`${DIM}  Open source (MIT). Star: https://github.com/Agent-Threat-Rule/agent-threat-rules${RESET}`);
  console.log('');
}

function printDirectoryScan(mcp: number, skills: number, rules: number, threats: number, notScanned: number): void {
  console.log(`\n${BOLD}ATR Directory Scan Results${RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}`);
  console.log(`  MCP events scanned: ${mcp}`);
  console.log(`  Skills scanned:     ${skills}`);
  if (notScanned > 0) console.log(`  Not scanned:        ${YELLOW}${notScanned}${RESET}`);
  console.log(`  Rules loaded:       ${rules}`);
  console.log(`  Threats found:      ${threats > 0 ? RED + threats + RESET : GREEN + '0' + RESET}`);
  console.log(`${DIM}${'─'.repeat(60)}${RESET}\n`);
}

function printMatch(m: ATRMatch, heldBack: boolean): void {
  const color = SEVERITY_COLORS[m.rule.severity] ?? '';
  const note = heldBack ? ` ${DIM}(decided by ${m.decidedBy}: reported, not counted toward --fail-on)${RESET}` : '';
  console.log(
    `    ${color}${m.rule.severity.toUpperCase().padEnd(13)}${RESET} ${m.rule.id} - ${m.rule.title}${note}`,
  );
  console.log(
    `    ${DIM}Confidence: ${(m.confidence * 100).toFixed(0)}% | Conditions: ${m.matchedConditions.join(', ')}${RESET}`,
  );
}

/** How many skipped entries the terminal report names before it points at --json for the rest. */
const NOT_SCANNED_LIST_LIMIT = 20;

function symlinksNotFollowedHint(count: number): string {
  const links = count === 1 ? '1 symbolic link was' : `${count} symbolic links were`;
  return `${links} not followed, so what ${count === 1 ? 'it points' : 'they point'} to was not checked. `
    + `Re-run with --follow-symlinks to scan ${count === 1 ? 'it' : 'them'}.`;
}

/**
 * Names what a directory scan left out, under the summary. The per-file warnings go to
 * stderr in dim text before the report and are easy to miss; a reader who sees only
 * "Skills scanned: 1" has no way to tell that the folder holds more.
 *
 * `linksLeftByDefault` is the number of links the default left unscanned: zero when the
 * caller already asked to follow links, so the report never suggests a flag that is set.
 */
function printNotScanned(
  skipped: readonly SkippedTarget[],
  symlinks: SymlinkCounts,
  linksLeftByDefault: number,
): void {
  if (symlinks.followed > 0 || symlinks.alreadyScanned > 0) {
    const parts = [
      ...(symlinks.followed > 0 ? [`${symlinks.followed} followed`] : []),
      ...(symlinks.alreadyScanned > 0 ? [`${symlinks.alreadyScanned} pointing to content already scanned`] : []),
    ];
    console.log(`${DIM}  Symbolic links: ${parts.join(', ')}${RESET}\n`);
  }
  if (skipped.length === 0) return;
  console.log(`  ${YELLOW}Not scanned (${skipped.length}):${RESET}`);
  for (const { file, reason } of skipped.slice(0, NOT_SCANNED_LIST_LIMIT)) {
    console.log(`    ${file.replace(process.cwd() + '/', '')}: ${reason}`);
  }
  if (skipped.length > NOT_SCANNED_LIST_LIMIT) {
    console.log(`    ${DIM}... and ${skipped.length - NOT_SCANNED_LIST_LIMIT} more (--json lists every one)${RESET}`);
  }
  if (linksLeftByDefault > 0) console.log(`\n  ${symlinksNotFollowedHint(linksLeftByDefault)}`);
  console.log('');
}
