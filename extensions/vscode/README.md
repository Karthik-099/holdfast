# Holdfast for VS Code

Flags risky AI agent configuration while you edit it: MCP server configs, Claude Code / Cursor / Gemini settings,
rules files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, ...) and AI-agent CI workflows. It runs the offline
`holdfast scan` on your workspace and shows each finding in the Problems panel with the rule id and the fix.

## What it does

- **Diagnostics on open and save.** Opening or saving a file the scanner reads (`.claude/**`, `*mcp*.json`,
  `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/workflows/*.yml`, ...) re-scans the workspace (debounced).
  critical/high → Error, medium → Warning, low → Information. The message starts with the severity and ends with
  `Fix: ...`; the code is the rule id and links to its docs.
- **Show rule docs** quick fix (lightbulb or Problems panel) for every Holdfast diagnostic.
- **Status bar**: `Holdfast: 1 critical · 2 high`, or `clean`. Click to re-scan.
- **Holdfast: Scan workspace**: scan on demand.
- **Holdfast: Pin MCP servers**: wraps the stdio servers you pick in the open MCP config with
  `holdfast guard --pin .holdfast/pins/<name>.json -- <original command>`, after showing a diff. Guard pins each
  tool definition on the first session and then hides a tool whose definition changes (rug-pull defence). Remote
  (URL) servers and servers already behind guard are left alone. The CLI has no standalone pin command, so pins
  are written by guard itself the first time the client starts the server.
- **Holdfast: Run attack suite against an agent**: picks an agent YAML (the open one if it has `adapter:`),
  asks for confirmation, and runs `holdfast run --approve --agent <file>` in a terminal. This sends live attack
  traffic to that agent.
- **Holdfast: Open finding in console**: opens the Findings page of your console (`holdfast.serverUrl`), filtered
  by the severity of the finding under the cursor.

## Screenshots

(Placeholders; capture these from a real workspace before publishing.)

1. *Problems panel*: three Holdfast entries for `.mcp.json` and `.claude/settings.json`, each with
   `[severity] message`, `Fix: ...` and the rule id as a link.
2. *Lightbulb*: the "Holdfast: show rule docs for ws/mcp-unpinned-package" quick fix on line 1 of `.mcp.json`.
3. *Pin MCP servers*: the side-by-side diff of `.mcp.json` before and after wrapping, with the Apply dialog.
4. *Status bar*: `⚠ Holdfast: 1 critical · 2 high` in the bottom-left corner.

## Settings

| Setting | Default | |
|---|---|---|
| `holdfast.path` | `holdfast` | CLI path. Machine scope: a workspace's settings cannot change it. |
| `holdfast.scanOnSave` | `true` | Re-scan on open/save of agent config files. |
| `holdfast.serverUrl` | | Console URL, e.g. `https://holdfast.example.com`. |
| `holdfast.ruleDocsUrl` | GitHub code search for the rule id | `{rule}` is replaced with the rule id. |

## Workspace trust

The extension declares `untrustedWorkspaces: { supported: false }`, so VS Code does not activate it in Restricted
Mode: nothing is executed in a folder you have not trusted. Commands run the CLI with an argument list, never
through a shell.

## Build, test, install

Needs Node 20+ and the `holdfast` CLI on PATH (or `holdfast.path`).

```sh
cd extensions/vscode
npm install
npm run compile
npm test                     # node --test: JSON → Diagnostic mapping, MCP wrapping, file matching
npx @vscode/vsce package     # → holdfast-0.1.0.vsix
code --install-extension holdfast-0.1.0.vsix
```

To try it without packaging, open `extensions/vscode` in VS Code and press F5 (Extension Development Host).

## Limits

- "Pin MCP servers" needs plain JSON; a config with comments or trailing commas is refused with the manual form.
- The pin path is relative, so it resolves against the directory the MCP client starts the server in.
- Console findings come from attack runs, not from this local scan, so "Open finding in console" opens a filtered
  list rather than the same finding.
