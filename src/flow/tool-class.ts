/**
 * What kind of tool an event names, and where a tool's output comes from.
 *
 * The names are Claude Code's own tools plus the spellings other hosts use for
 * the same thing. A tool this module does not know is `other`: its arguments
 * are still read for destinations, and its output is not counted as untrusted.
 *
 * @module agent-threat-rules/flow/tool-class
 */

import { createHash } from 'node:crypto';
import type { EventProvenance } from '../types.js';
import type { ToolClass } from './types.js';

const BY_NAME: Readonly<Record<string, ToolClass>> = {
  bash: 'shell',
  shell: 'shell',
  sh: 'shell',
  exec: 'shell',
  terminal: 'shell',
  run_command: 'shell',
  run_terminal_cmd: 'shell',
  execute_command: 'shell',
  run_shell_command: 'shell',
  local_shell: 'shell',
  powershell: 'shell',
  read: 'file_read',
  read_file: 'file_read',
  notebookread: 'file_read',
  view: 'file_read',
  cat: 'file_read',
  grep: 'file_read',
  glob: 'file_read',
  ls: 'file_read',
  list_directory: 'file_read',
  search_files: 'file_read',
  readmcpresourcetool: 'mcp',
  listmcpresourcestool: 'mcp',
  read_mcp_resource: 'mcp',
  write: 'file_write',
  edit: 'file_write',
  multiedit: 'file_write',
  notebookedit: 'file_write',
  write_file: 'file_write',
  create_file: 'file_write',
  edit_file: 'file_write',
  str_replace_editor: 'file_write',
  apply_patch: 'file_write',
  replace: 'file_write',
  webfetch: 'web_fetch',
  web_fetch: 'web_fetch',
  fetch: 'web_fetch',
  fetch_url: 'web_fetch',
  browse: 'web_fetch',
  websearch: 'web_search',
  web_search: 'web_search',
  search_web: 'web_search',
  google_web_search: 'web_search',
  task: 'agent',
  agent: 'agent',
};

/** The class of a tool, by its name. An MCP tool is any `mcp__server__tool`. */
export function classifyTool(toolName: string): ToolClass {
  const name = toolName.trim();
  if (/^mcp__/i.test(name)) return 'mcp';
  const key = name.toLowerCase();
  return Object.hasOwn(BY_NAME, key) ? (BY_NAME[key] as ToolClass) : 'other';
}

/**
 * The key a tool's description is stored under: 16 hex characters of the
 * SHA-256 of the tool's full name, lower case. For an MCP tool the name is
 * `mcp__server__tool`, which names the server too. A hash, so that a key has
 * one size whatever a server calls its tools, and so that a tool's name is not
 * kept on disk.
 */
export function toolDescriptionKey(toolName: string): string {
  return createHash('sha256').update(toolName.trim().toLowerCase(), 'utf8').digest('hex').slice(0, 16);
}

/**
 * The provenance of a tool's output when the producer did not state one: web
 * for a tool that fetches or searches the network, file for a tool that reads
 * a file, tool_response for the rest.
 */
export function provenanceOfToolOutput(toolClass: ToolClass): EventProvenance {
  if (toolClass === 'web_fetch' || toolClass === 'web_search') return 'web';
  if (toolClass === 'file_read') return 'file';
  return 'tool_response';
}
