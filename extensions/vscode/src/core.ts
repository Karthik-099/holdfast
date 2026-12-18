// Pure logic, no vscode import, so it is unit-testable with node --test.

/** One finding from `holdfast scan --json` (pkg/workspace.Finding). */
export interface Finding {
  rule: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | string;
  file: string; // slash path relative to the scanned root
  line?: number; // 1-based; omitted when unknown
  message: string;
  fix: string;
}

/** vscode.DiagnosticSeverity values, mirrored so this module stays free of the vscode import. */
export const DiagnosticSeverity = { Error: 0, Warning: 1, Information: 2, Hint: 3 } as const;

export interface DiagnosticData {
  file: string;
  line: number; // 0-based for vscode.Range
  severity: number;
  message: string;
  code: string;
  severityName: string;
}

/** Same mapping as the CLI's SARIF levels: critical/high error, medium warning, low information. */
export function severityOf(sev: string): number {
  switch (sev) {
    case 'critical':
    case 'high':
      return DiagnosticSeverity.Error;
    case 'medium':
      return DiagnosticSeverity.Warning;
    default:
      return DiagnosticSeverity.Information;
  }
}

/** Parses `holdfast scan --json` output; throws with a readable message on anything else. */
export function parseFindings(stdout: string): Finding[] {
  const v: unknown = JSON.parse(stdout);
  if (!Array.isArray(v)) throw new Error('holdfast scan --json did not return a JSON array');
  return v.filter(
    (f): f is Finding => typeof f === 'object' && f !== null && typeof f.rule === 'string' && typeof f.file === 'string',
  );
}

export function toDiagnostics(findings: Finding[]): DiagnosticData[] {
  return findings.map((f) => ({
    file: f.file,
    line: Math.max((f.line ?? 1) - 1, 0),
    severity: severityOf(f.severity),
    message: `[${f.severity}] ${f.message}` + (f.fix ? `\nFix: ${f.fix}` : ''),
    code: f.rule,
    severityName: f.severity,
  }));
}

/** Groups diagnostics by file. */
export function byFile(diags: DiagnosticData[]): Map<string, DiagnosticData[]> {
  const out = new Map<string, DiagnosticData[]>();
  for (const d of diags) out.set(d.file, [...(out.get(d.file) ?? []), d]);
  return out;
}

const order = ['critical', 'high', 'medium', 'low'];

/** Status bar text, e.g. "1 critical · 2 high", or "clean". */
export function summary(findings: Finding[]): string {
  const n = new Map<string, number>();
  for (const f of findings) n.set(f.severity, (n.get(f.severity) ?? 0) + 1);
  const parts = order.filter((s) => n.has(s)).map((s) => `${n.get(s)} ${s}`);
  return parts.length ? parts.join(' · ') : 'clean';
}

/** The scanner severity a diagnostic message starts with ("[high] ..."), or undefined. */
export function severityFromMessage(message: string): string | undefined {
  return /^\[(critical|high|medium|low)\]/.exec(message)?.[1];
}

/** The docs link for a rule, or '' unless it is http(s): the template can come from workspace settings, and a
 * cloned repo must not make "Show rule docs" open file:, vscode: or other handler URIs. */
export function ruleDocsUrl(template: string, rule: string): string {
  const u = template.split('{rule}').join(encodeURIComponent(rule));
  return /^https?:\/\//i.test(u) ? u : '';
}

// Mirrors pkg/workspace checker(): which paths the scanner reads.
const mcpFiles = ['.mcp.json', '.cursor/mcp.json', '.vscode/mcp.json', '.amazonq/mcp.json', '.windsurf/mcp.json',
  '.gemini/settings.json', '.roo/mcp.json', '.kiro/settings/mcp.json', '.continue/config.json'];
const rulesNames = ['AGENTS.md', 'CLAUDE.md', 'CLAUDE.local.md', 'GEMINI.md', 'SKILL.md', '.cursorrules', '.windsurfrules',
  '.clinerules', 'copilot-instructions.md'];
const rulesDirs = ['.cursor/rules/', '.windsurf/rules/', '.github/instructions/', '.claude/', '.clinerules/'];

/** Whether a change to rel (slash path relative to the workspace folder) should trigger a re-scan. */
export function isRelevant(rel: string): boolean {
  const base = rel.split('/').pop() ?? '';
  const suffix = (p: string) => rel === p || rel.endsWith('/' + p);
  return (
    mcpFiles.some(suffix) ||
    /mcp[^/]*\.json$/i.test(base) ||
    rulesNames.includes(base) ||
    rulesDirs.some((d) => rel.startsWith(d) || rel.includes('/' + d)) ||
    /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(rel)
  );
}

/** A stdio MCP server entry, as in .mcp.json ("mcpServers") or .vscode/mcp.json ("servers"). */
interface ServerEntry {
  command?: string;
  args?: string[];
  [k: string]: unknown;
}

/** The servers object of an MCP config and its key, or undefined. */
export function serversOf(cfg: Record<string, unknown>): { key: string; servers: Record<string, ServerEntry> } | undefined {
  for (const key of ['mcpServers', 'servers']) {
    const v = cfg[key];
    if (v && typeof v === 'object' && !Array.isArray(v)) return { key, servers: v as Record<string, ServerEntry> };
  }
  return undefined;
}

export function isWrapped(s: ServerEntry): boolean {
  return /(^|[\\/])holdfast(\.exe)?$/.test(s.command ?? '') && (s.args ?? [])[0] === 'guard';
}

/** Names of stdio servers that are not yet behind holdfast guard. */
export function wrappable(cfg: Record<string, unknown>): string[] {
  const s = serversOf(cfg);
  if (!s) return [];
  return Object.entries(s.servers)
    .filter(([, v]) => v && typeof v === 'object' && typeof v.command === 'string' && !isWrapped(v))
    .map(([k]) => k);
}

/** Pin file path for a server: one file per server, so re-pinning one never touches another. */
export function pinPath(name: string): string {
  return `.holdfast/pins/${name.replace(/[^A-Za-z0-9._-]/g, '_')}.json`;
}

/**
 * Returns a copy of cfg with the named servers wrapped:
 *   { command: "holdfast", args: ["guard", "--pin", PIN, "--", <command>, ...<args>] }
 * Other keys of each entry (env, cwd, type, ...) are kept.
 */
export function wrapServers(cfg: Record<string, unknown>, names: string[]): Record<string, unknown> {
  const out = structuredClone(cfg);
  const s = serversOf(out);
  if (!s) return out;
  for (const name of names) {
    const e = s.servers[name];
    if (!e || typeof e.command !== 'string' || isWrapped(e)) continue;
    e.args = ['guard', '--pin', pinPath(name), '--', e.command, ...(e.args ?? [])];
    e.command = 'holdfast';
  }
  return out;
}
