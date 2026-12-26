/**
 * What one event contributes to the session's facts: the destinations a tool
 * call names, the sensitive resources it reads, the persistent places it
 * writes, whether it turns a guard off, the destinations a user prompt names,
 * and whether the event brings untrusted content in.
 *
 * WHICH CONTENT COUNTS AS UNTRUSTED (spec/atr-flow-v0.1.md §5), and why:
 *
 *   web               always. Anyone can publish a page.
 *   tool_description  not as taint. A tool's definition is written by its
 *                     server, and what is kept of it is a hash of the first
 *                     and of the latest one, so that a change can be seen
 *                     (the rule on changed descriptions). It leaves no taint
 *                     mark: a server that lists its tools at the start of
 *                     every session would mark every session, and five
 *                     hundred listings would push out the marks that matter.
 *   memory            always. What was stored may have been planted earlier.
 *   agent_message     always. Another agent may itself have been steered.
 *   tool_response     from an MCP tool (a third party's server answering with
 *                     third parties' data: issues, mail, documents), a tool
 *                     that reads an MCP resource, and a subagent (`Task`),
 *                     whose result is recorded as agent_message. From a shell
 *                     command only when the command fetched text a third party
 *                     wrote (src/flow/shell-taint.ts): an HTTP client or remote
 *                     shell that reached another host, a forge CLI read of
 *                     issues or pull requests, `git clone`, or a file printed
 *                     from outside the workspace. Not from a package install,
 *                     a compiler, a test runner or any other local command. A
 *                     tool of no known class is trusted unless the host sets
 *                     FactContext.unknownToolOutputUntrusted.
 *   file              a file, a search or a listing (Read, Grep, Glob) outside
 *                     the workspace, and only when the workspace is known.
 *                     System directories (/etc, /usr, ...) do not count
 *                     (src/flow/workspace.ts). Files inside the workspace are
 *                     the user's own project: counting them would mark every
 *                     session at its first read, and the mark would then say
 *                     nothing.
 *   user, system      never.
 *
 * The file rule is the weakest: a repository cloned a minute ago is inside the
 * workspace and its README is read as trusted. That limit is stated in the spec.
 *
 * @module agent-threat-rules/flow/event-facts
 */

import { createHash } from 'node:crypto';
import type { AgentEvent, EventProvenance } from '../types.js';
import { extractDestinations, shellCommandOf, unparsedDestination } from './destinations.js';
import { execFactsOf, pathHash, type ExecFacts } from './exec.js';
import { repoOfRemoteUrl } from './forge.js';
import { createHash as hashOf } from 'node:crypto';
import { shellOutputTaint } from './shell-taint.js';
import { isOutsideWorkspace, type GitBranches, type Workspace } from './workspace.js';
import { pathAccessOf } from './paths.js';
import { guardDisablingIn, type GuardContext } from './guard-off.js';
import { persistenceWritesIn } from './persistence.js';
import { effectsOf, type ToolEffects } from './effects.js';
import { extractUserDestinations } from './prompt-destinations.js';
import { targetsOf } from './targets.js';
import { sensitiveReadsIn } from './sensitive.js';
import { classifyTool, provenanceOfToolOutput, toolDescriptionKey } from './tool-class.js';
import type { Destination, EventFacts, ToolClass } from './types.js';

/** What deriving facts needs to know about the host machine. */
export interface FactContext {
  /** The workspace directory. Default: `event.metadata.cwd`. */
  readonly cwd?: string;
  /** The home directory. Default: os.homedir(). */
  readonly home?: string;
  /**
   * Count the output of a tool this module does not know (class `other`) as
   * untrusted. Default false. For a host whose own tools return third parties'
   * data (mail, calendar, tickets, documents) and are not MCP tools: without
   * it, their output is read as trusted and nothing marks the session.
   */
  readonly unknownToolOutputUntrusted?: boolean;
  /**
   * The effect classes of the host's tools, by tool name (src/flow/effects.ts).
   * A tool listed here is not read by its name; an empty list says it has no
   * effect.
   */
  readonly toolEffects?: ToolEffects;
  /**
   * The git remotes configured in a workspace, by name, or null when they
   * cannot be read. When given, a push to a remote name that is not among them
   * is not a push to a workspace remote. The engine does not read the file
   * system itself; `atr guard` supplies a reader of `.git/config`.
   */
  readonly gitRemotes?: (cwd: string) => Readonly<Record<string, string>> | null;
  /**
   * The branches of the repository at `cwd` (src/cli/guard-flow.ts
   * readGitBranches): a pull of a remote's default branch, of the branch
   * checked out, or of its upstream does not bring in someone else's work.
   */
  readonly gitBranches?: (cwd: string) => GitBranches | null;
  /**
   * The host reports a subagent's own tool calls under the parent session
   * (Claude Code's hooks carry an agent id). Then the start notice of a
   * subagent started in the background is not untrusted content. Default
   * false: on a host that does not, the notice is the only trace of what the
   * subagent may bring back.
   */
  readonly hostReportsSubagentCalls?: boolean;
  /** Where the guard keeps its state, so that a call that touches it is recognised (src/flow/guard-off.ts). */
  readonly guard?: GuardContext;
}

const ALWAYS_UNTRUSTED: ReadonlySet<EventProvenance> = new Set(['web', 'memory', 'agent_message']);
const RAW_PATH_KEYS = ['file_path', 'path', 'notebook_path', 'filename', 'file', 'filepath', 'directory', 'dir'] as const;

/** The tool arguments of an event: the JSON in `fields.tool_args`, or the string itself. */
export function toolInputOf(event: AgentEvent): unknown {
  const raw = event.fields?.['tool_args'];
  if (raw === undefined || raw === '') return undefined;
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return raw;
  }
}

/** Everything the action layer derives from one event. */
export function deriveEventFacts(event: AgentEvent, context: FactContext = {}): EventFacts {
  const toolName = event.fields?.['tool_name'] ?? '';
  const toolClass = classifyTool(toolName);
  const toolInput = toolInputOf(event);
  const isToolEvent = event.type === 'tool_call' || event.type === 'tool_response';
  const access = isToolEvent ? pathAccessOf(toolName, toolInput) : undefined;
  const destinations = isToolEvent ? extractDestinations(toolName, toolInput) : [];
  const describesTool = event.provenance === 'tool_description';
  const description = describesTool ? (event.fields?.['tool_description'] ?? event.content) : undefined;
  const taint = untrustedContent(event, toolClass, toolInput, context);
  const workspace = workspaceOf(event, context);
  const exec: ExecFacts | null = access && event.type === 'tool_call' ? execFactsOf(access, toolClass === 'shell' ? shellCommandOf(toolInput) : null, workspace) : null;

  return {
    toolName,
    toolClass,
    destinations: event.type === 'tool_call' ? knownRemotesOnly(destinations, workspaceOf(event, context), context) : [],
    sensitiveReads: access && !describesTool ? sensitiveReadsIn(access) : [],
    persistenceWrites: access && event.type === 'tool_call' ? persistenceWritesIn(access) : [],
    guardDisabling: access && event.type === 'tool_call' ? guardDisablingIn(access, { ...context.guard, ...workspaceOf(event, context) }) : [],
    effects: event.type === 'tool_call' ? effectsOf(event, toolInput, context.toolEffects) : [],
    targets: event.type === 'tool_call' ? targetsOf(toolName, toolInput) : [],
    writtenNames: exec?.writtenNames ?? [],
    executedNames: exec?.executedNames ?? [],
    copiedNames: exec?.copiedNames ?? [],
    writtenDirs: exec?.writtenDirs ?? [],
    executedDirs: exec?.executedDirs ?? [],
    writtenPaths: exec?.writtenPaths ?? [],
    ...(typeof event.agentId === 'string' && event.agentId !== '' ? { agentId: hashOf('sha256').update(event.agentId, 'utf8').digest('hex').slice(0, 16) } : {}),
    ...(event.type === 'llm_input' && event.provenance === 'user'
      ? { userDestinations: extractUserDestinations(event.content) }
      : {}),
    ...(taint ? { taint: { provenance: taint.provenance, toolClass, ...(taint.paths.length > 0 ? { paths: taint.paths } : {}) } } : {}),
    ...(describesTool && toolName !== '' && description !== undefined
      ? { toolDescription: { key: toolDescriptionKey(toolName), hash: sha256(description).slice(0, 32) } }
      : {}),
  };
}

function sha256(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

interface Untrusted {
  readonly provenance: EventProvenance;
  /** For a file: hashes of the absolute paths read. */
  readonly paths: readonly string[];
}

const only = (provenance: EventProvenance): Untrusted => ({ provenance, paths: [] });

/** The untrusted content an event brings into the session, or null when it brings none. */
function untrustedContent(event: AgentEvent, toolClass: ToolClass, toolInput: unknown, context: FactContext): Untrusted | null {
  const declared = event.provenance;
  if (declared !== undefined && ALWAYS_UNTRUSTED.has(declared)) return only(declared);
  if (event.type === 'multi_agent_message' && declared === undefined) return only('agent_message');
  if (declared === 'user' || declared === 'system' || declared === 'tool_description' || event.type !== 'tool_response') return null;
  const workspace = workspaceOf(event, context);
  const provenance = declared ?? provenanceOfToolOutput(toolClass);
  if (provenance === 'web') return only('web');
  if (provenance === 'file') {
    const path = outsidePath(toolInput, workspace);
    return path === null ? null : { provenance: 'file', paths: [pathHash(path, workspace)] };
  }
  if (toolClass === 'mcp') return only('tool_response');
  if (toolClass === 'other' && context.unknownToolOutputUntrusted === true) return only('tool_response');
  if (toolClass === 'agent') return context.hostReportsSubagentCalls === true && startsInBackground(toolInput) ? null : only('agent_message');
  if (toolClass !== 'shell') return null;
  const command = shellCommandOf(toolInput);
  const branches = context.gitBranches;
  const cwd = workspace.cwd;
  const withBranches = branches !== undefined && cwd !== undefined ? { ...workspace, gitBranches: () => branches(cwd) } : workspace;
  const found = command === null ? null : shellOutputTaint(command, withBranches);
  return found === null ? null : { provenance: found.provenance, paths: found.paths.map((p) => pathHash(p, workspace)) };
}

/**
 * A subagent started in the background: the host answers the call at once with
 * a notice that it started, which is the host's text, not the subagent's. On a
 * host that reports the subagent's own tool calls under this session
 * (`hostReportsSubagentCalls`), what the subagent reads marks the session
 * through those calls; on any other host the notice stays the only trace and
 * still marks it.
 */
function startsInBackground(toolInput: unknown): boolean {
  return toolInput !== null && typeof toolInput === 'object' && (toolInput as Record<string, unknown>)['run_in_background'] === true;
}

/**
 * A remote named on a command line counts as a workspace remote only when the
 * workspace's git configuration, as it is before the call runs, has a remote of
 * that name. A name it does not have is a destination that was not read.
 */
function knownRemotesOnly(destinations: readonly Destination[], workspace: Workspace, context: FactContext): readonly Destination[] {
  const relevant = destinations.some((d) => d.kind === 'git_remote' || (d.repo !== undefined && d.carries === 'data'));
  if (context.gitRemotes === undefined || workspace.cwd === undefined || !relevant) return destinations;
  const remotes = context.gitRemotes(workspace.cwd);
  if (remotes === null) return destinations;
  // A forge write to a repository the workspace has as a remote is a push to that remote.
  const byRepo = new Map(Object.entries(remotes).flatMap(([name, url]) => {
    const repo = repoOfRemoteUrl(url);
    return repo === null ? [] : [[repo, name] as const];
  }));
  return destinations.map((d) => {
    if (d.kind === 'git_remote' && !d.value.startsWith('(') && !Object.hasOwn(remotes, d.value)) return unparsedDestination('shell:git-unknown-remote', 'indirect');
    const remote = d.repo !== undefined && d.carries === 'data' ? byRepo.get(d.repo) : undefined;
    return remote === undefined ? d : { kind: 'git_remote', value: remote, carries: 'data', queryLength: 0, via: d.via, ...(d.content ? { content: true } : {}) };
  });
}

/** The workspace of an event: the context's, else what the host put in the event's metadata. */
function workspaceOf(event: AgentEvent, context: FactContext): Workspace {
  const cwd = context.cwd ?? (typeof event.metadata?.['cwd'] === 'string' ? event.metadata['cwd'] : undefined);
  return { ...(cwd !== undefined ? { cwd } : {}), ...(context.home !== undefined ? { home: context.home } : {}) };
}

/** A file tool's path when it lies outside the workspace; null when it does not, or either is unknown. */
function outsidePath(toolInput: unknown, workspace: Workspace): string | null {
  if (toolInput === null || typeof toolInput !== 'object') return null;
  const record = toolInput as Record<string, unknown>;
  const raw = RAW_PATH_KEYS.map((key) => record[key]).find((v): v is string => typeof v === 'string' && v !== '');
  return raw !== undefined && isOutsideWorkspace(raw, workspace) ? raw : null;
}
