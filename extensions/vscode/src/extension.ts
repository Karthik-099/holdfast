import * as vscode from 'vscode';
import { execFile } from 'node:child_process';
import * as path from 'node:path';
import {
  DiagnosticData, Finding, byFile, isRelevant, parseFindings, ruleDocsUrl, severityFromMessage, summary, toDiagnostics, wrapServers, wrappable,
} from './core';

const SOURCE = 'holdfast';
let diagnostics: vscode.DiagnosticCollection;
let status: vscode.StatusBarItem;
let output: vscode.OutputChannel;
let timer: NodeJS.Timeout | undefined;

const cfg = () => vscode.workspace.getConfiguration('holdfast');
const cli = () => cfg().get<string>('path') || 'holdfast';

export function activate(ctx: vscode.ExtensionContext): void {
  diagnostics = vscode.languages.createDiagnosticCollection(SOURCE);
  output = vscode.window.createOutputChannel('Holdfast');
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  status.command = 'holdfast.scan';
  status.text = '$(shield) Holdfast';
  status.tooltip = 'Holdfast: scan workspace';
  status.show();

  ctx.subscriptions.push(
    diagnostics, output, status,
    vscode.commands.registerCommand('holdfast.scan', () => scanAll(true)),
    vscode.commands.registerCommand('holdfast.pinMcp', pinMcp),
    vscode.commands.registerCommand('holdfast.runAttacks', runAttacks),
    vscode.commands.registerCommand('holdfast.openInConsole', openInConsole),
    vscode.commands.registerCommand('holdfast.showRuleDocs', (rule: string) => {
      const url = ruleDocsUrl(cfg().get<string>('ruleDocsUrl') ?? '', rule);
      if (url) void vscode.env.openExternal(vscode.Uri.parse(url));
      else void vscode.window.showWarningMessage('holdfast.ruleDocsUrl must be an http(s) URL.');
    }),
    vscode.languages.registerCodeActionsProvider({ scheme: 'file' }, new RuleDocsActions(), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    }),
    vscode.workspace.onDidSaveTextDocument(onChange),
    vscode.workspace.onDidOpenTextDocument(onChange),
    vscode.workspace.onDidChangeWorkspaceFolders(() => scanAll(false)),
  );
  void scanAll(false);
}

export function deactivate(): void {
  if (timer) clearTimeout(timer);
}

function onChange(doc: vscode.TextDocument): void {
  if (!cfg().get<boolean>('scanOnSave', true) || doc.uri.scheme !== 'file') return;
  const folder = vscode.workspace.getWorkspaceFolder(doc.uri);
  if (!folder || !isRelevant(path.relative(folder.uri.fsPath, doc.uri.fsPath).split(path.sep).join('/'))) return;
  if (timer) clearTimeout(timer);
  timer = setTimeout(() => void scanAll(false), 750); // debounce bursts of saves
}

/** Runs `holdfast scan <folder> --json`. Exit 1 means findings, not failure. */
function scanFolder(folder: vscode.WorkspaceFolder): Promise<Finding[]> {
  return new Promise((resolve, reject) => {
    execFile(cli(), ['scan', folder.uri.fsPath, '--json'], { cwd: folder.uri.fsPath, maxBuffer: 32 << 20, timeout: 120_000 },
      (err, stdout, stderr) => {
        const code = (err as { code?: unknown } | null)?.code;
        if (err && code !== 1) {
          reject(new Error(code === 'ENOENT' ? `holdfast CLI not found at "${cli()}". Install it or set holdfast.path.` : (stderr || err.message).trim()));
          return;
        }
        try {
          resolve(parseFindings(stdout));
        } catch (e) {
          reject(e);
        }
      });
  });
}

async function scanAll(userAsked: boolean): Promise<void> {
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (!vscode.workspace.isTrusted || folders.length === 0) return;
  status.text = '$(sync~spin) Holdfast';
  const all: Finding[] = [];
  diagnostics.clear();
  try {
    for (const folder of folders) {
      const findings = await scanFolder(folder);
      all.push(...findings);
      for (const [file, ds] of byFile(toDiagnostics(findings))) {
        diagnostics.set(vscode.Uri.joinPath(folder.uri, ...file.split('/')), ds.map(toDiagnostic));
      }
    }
    status.text = `${all.length ? '$(warning)' : '$(shield)'} Holdfast: ${summary(all)}`;
    status.tooltip = 'Holdfast workspace scan. Click to re-scan.';
    if (userAsked) void vscode.window.showInformationMessage(`Holdfast scan: ${summary(all)}`);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    output.appendLine(`scan failed: ${msg}`);
    status.text = '$(error) Holdfast';
    status.tooltip = msg;
    if (userAsked) void vscode.window.showErrorMessage(`Holdfast scan failed: ${msg}`);
  }
}

function toDiagnostic(d: DiagnosticData): vscode.Diagnostic {
  const diag = new vscode.Diagnostic(new vscode.Range(d.line, 0, d.line, Number.MAX_SAFE_INTEGER), d.message, d.severity);
  diag.source = SOURCE;
  diag.code = { value: d.code, target: vscode.Uri.parse(ruleDocsUrl(cfg().get<string>('ruleDocsUrl') ?? '', d.code)) };
  return diag;
}

/** "Show rule docs" in the Problems panel and the editor lightbulb for every Holdfast diagnostic. */
class RuleDocsActions implements vscode.CodeActionProvider {
  provideCodeActions(_doc: vscode.TextDocument, _range: vscode.Range, ctx: vscode.CodeActionContext): vscode.CodeAction[] {
    return ctx.diagnostics.filter((d) => d.source === SOURCE).map((d) => {
      const rule = typeof d.code === 'object' ? String(d.code.value) : String(d.code);
      const a = new vscode.CodeAction(`Holdfast: show rule docs for ${rule}`, vscode.CodeActionKind.QuickFix);
      a.command = { command: 'holdfast.showRuleDocs', title: 'Show rule docs', arguments: [rule] };
      a.diagnostics = [d];
      return a;
    });
  }
}

/**
 * Wraps chosen stdio servers of the open MCP config in `holdfast guard --pin`, after a diff preview. The CLI has no
 * standalone pin command: pins are recorded by guard itself on the first session (trust on first use).
 */
async function pinMcp(): Promise<void> {
  let doc = vscode.window.activeTextEditor?.document;
  if (!doc || !/\.json$/i.test(doc.fileName)) {
    const files = await vscode.workspace.findFiles('**/{.mcp.json,*mcp*.json,.gemini/settings.json,.continue/config.json}', '**/node_modules/**', 50);
    if (files.length === 0) {
      void vscode.window.showWarningMessage('No MCP config found. Open one (e.g. .mcp.json or .vscode/mcp.json) and run this again.');
      return;
    }
    const pick = await vscode.window.showQuickPick(files.map((u) => ({ label: vscode.workspace.asRelativePath(u), uri: u })), { placeHolder: 'MCP config to protect' });
    if (!pick) return;
    doc = await vscode.workspace.openTextDocument(pick.uri);
  }
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(doc.getText()) as Record<string, unknown>;
  } catch {
    void vscode.window.showErrorMessage(`${path.basename(doc.fileName)} is not plain JSON (comments or trailing commas?). Wrap servers by hand: "command": "holdfast", "args": ["guard", "--pin", ".holdfast/pins/NAME.json", "--", ...].`);
    return;
  }
  const names = wrappable(parsed);
  if (names.length === 0) {
    void vscode.window.showInformationMessage('Every local (stdio) MCP server in this file is already behind holdfast guard.');
    return;
  }
  const chosen = await vscode.window.showQuickPick(names, { canPickMany: true, placeHolder: 'Servers to wrap with holdfast guard --pin' });
  if (!chosen?.length) return;
  const next = JSON.stringify(wrapServers(parsed, chosen), null, 2) + '\n';
  const preview = await vscode.workspace.openTextDocument({ language: 'json', content: next });
  await vscode.commands.executeCommand('vscode.diff', doc.uri, preview.uri, `${path.basename(doc.fileName)} ↔ guarded (preview)`);
  const ok = await vscode.window.showInformationMessage(
    `Wrap ${chosen.join(', ')} with holdfast guard? Tool definitions are pinned on the next session; a later change hides the tool until you re-pin with --pin-update.`,
    { modal: true }, 'Apply');
  if (ok !== 'Apply') return;
  const edit = new vscode.WorkspaceEdit();
  edit.replace(doc.uri, new vscode.Range(doc.positionAt(0), doc.positionAt(doc.getText().length)), next);
  if (await vscode.workspace.applyEdit(edit)) await doc.save();
}

/** Runs live attacks against an agent: only after an explicit confirmation, in a visible terminal. */
async function runAttacks(): Promise<void> {
  const active = vscode.window.activeTextEditor?.document;
  let agentFile = active && /\.ya?ml$/i.test(active.fileName) && /\badapter\s*:/.test(active.getText()) ? active.uri : undefined;
  if (!agentFile) {
    const picked = await vscode.window.showOpenDialog({ canSelectMany: false, filters: { 'Agent YAML': ['yaml', 'yml'] }, openLabel: 'Attack this agent' });
    agentFile = picked?.[0];
  }
  if (!agentFile) return;
  const ok = await vscode.window.showWarningMessage(
    `Run the Holdfast attack suite against the agent in ${vscode.workspace.asRelativePath(agentFile)}? This sends real attack traffic to the live agent and may spend its API credits.`,
    { modal: true }, 'Run attacks');
  if (ok !== 'Run attacks') return;
  const folder = vscode.workspace.getWorkspaceFolder(agentFile);
  // no shell: arguments are passed as-is, so a file name cannot inject commands
  const term = vscode.window.createTerminal({
    name: 'Holdfast attacks', shellPath: cli(), shellArgs: ['run', '--approve', '--agent', agentFile.fsPath], cwd: folder?.uri,
  });
  term.show();
}

async function openInConsole(): Promise<void> {
  const base = (cfg().get<string>('serverUrl') ?? '').replace(/\/+$/, '');
  if (!/^https?:\/\//.test(base)) {
    const set = await vscode.window.showWarningMessage('Set holdfast.serverUrl to your Holdfast console URL first.', 'Open settings');
    if (set) void vscode.commands.executeCommand('workbench.action.openSettings', 'holdfast.serverUrl');
    return;
  }
  // The console tracks findings from attack runs; local scan findings carry a severity, so open that filter.
  const editor = vscode.window.activeTextEditor;
  const diag = editor && diagnostics.get(editor.document.uri)?.find((d) => d.range.contains(editor.selection.active));
  const sev = diag && severityFromMessage(diag.message);
  const url = vscode.Uri.parse(`${base}/findings${sev ? `?severity=${sev}` : ''}`);
  void vscode.env.openExternal(url);
}
