import { useState } from 'react'
import { api, getMeta } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, Secret, useAction, useApi } from '../ui'

// Settings → AI assistants (MCP): the control plane's remote MCP endpoint, a read-only token for it and per-client setup.
const demo = !!import.meta.env.VITE_DEMO
const TOKEN = '<HOLDFAST_TOKEN>'

const CLIENTS: { id: string; label: string; where: string; snippet: (url: string, tok: string) => string }[] = [
  { id: 'claude-code', label: 'Claude Code', where: 'Run in a terminal:', snippet: (u, t) => `claude mcp add --transport http holdfast ${u} --header "Authorization: Bearer ${t}"` },
  { id: 'claude-desktop', label: 'Claude Desktop', where: 'claude_desktop_config.json (Settings → Developer → Edit config), through mcp-remote:', snippet: (u, t) => JSON.stringify({
    mcpServers: { holdfast: { command: 'npx', args: ['-y', 'mcp-remote', u, '--header', 'Authorization:${HOLDFAST_AUTH}'], env: { HOLDFAST_AUTH: `Bearer ${t}` } } },
  }, null, 2) },
  { id: 'cursor', label: 'Cursor', where: '~/.cursor/mcp.json (or .cursor/mcp.json in a project):', snippet: (u, t) => JSON.stringify({
    mcpServers: { holdfast: { url: u, headers: { Authorization: `Bearer ${t}` } } },
  }, null, 2) },
  { id: 'vscode', label: 'VS Code', where: '.vscode/mcp.json: VS Code asks for the token once and keeps it in its secret storage:', snippet: u => JSON.stringify({
    inputs: [{ type: 'promptString', id: 'holdfast-token', description: 'Holdfast API token', password: true }],
    servers: { holdfast: { type: 'http', url: u, headers: { Authorization: 'Bearer ${input:holdfast-token}' } } },
  }, null, 2) },
  { id: 'codex', label: 'Codex', where: '~/.codex/config.toml, with the token in the HOLDFAST_TOKEN environment variable:', snippet: u =>
    `[mcp_servers.holdfast]\nurl = "${u}"\nbearer_token_env_var = "HOLDFAST_TOKEN"` },
  { id: 'windsurf', label: 'Windsurf', where: '~/.codeium/windsurf/mcp_config.json:', snippet: (u, t) => JSON.stringify({
    mcpServers: { holdfast: { serverUrl: u, headers: { Authorization: `Bearer ${t}` } } },
  }, null, 2) },
  { id: 'chatgpt', label: 'ChatGPT', where: 'Settings → Connectors → Advanced → Developer mode → Create. ChatGPT connects from OpenAI\'s servers, so the URL must be reachable from the internet over HTTPS:', snippet: (u, t) =>
    `Name:            Holdfast\nMCP server URL:  ${u}\nAuthentication:  API key / custom header, if your workspace offers it\n                 Authorization: Bearer ${t}\n\nChatGPT workspaces that only offer OAuth cannot use Holdfast tokens yet:\nuse one of the other clients.` },
]

export default function McpSection() {
  const { can } = useAuth()
  const meta = useApi(getMeta)
  const [client, setClient] = useState(CLIENTS[0].id)
  const [fresh, setFresh] = useState<string | null>(null)
  const [copied, setCopied] = useState('')
  const act = useAction()
  const base = demo ? 'https://holdfast.acme.example' : (meta.data?.public_url || window.location.origin).replace(/\/+$/, '')
  const url = `${base}/mcp`
  const c = CLIENTS.find(x => x.id === client)!
  const snippet = c.snippet(url, fresh ?? TOKEN)
  const copy = (what: string, text: string) => navigator.clipboard.writeText(text).then(() => setCopied(what))
  // read scope only and 30 days, so no step-up and nothing an assistant can change
  const create = async () => {
    const res = await act.run(() => api.post<{ token: string }>('/tokens', { name: 'mcp-assistant', days: 30, scopes: ['read'] }))
    if (res) setFresh(res.token)
  }
  return (
    <div className="card" id="mcp">
      <h2>AI assistants (MCP)</h2>
      <p className="sub" style={{ marginTop: -6, marginBottom: 12 }}>
        Ask Claude, Cursor, VS Code, Codex or any MCP client about runs, findings, exposure, vulnerabilities and attack paths. The assistant acts as the
        token you give it and sees only what that token may see; every tool call is in the audit log. A run it requests waits for a person to approve it here.
      </p>
      <ErrorBox error={act.error} />
      <label className="field">Endpoint (Streamable HTTP)
        <div className="row" style={{ gap: 8 }}>
          <input readOnly className="mono" value={url} onFocus={e => e.target.select()} aria-label="MCP endpoint URL" />
          <button type="button" className="small" onClick={() => copy('url', url)}>{copied === 'url' ? 'Copied' : 'Copy'}</button>
        </div>
      </label>
      <div style={{ margin: '14px 0' }}>
        {fresh ? <Secret label="Read-only MCP token (30 days). It is already filled into the setup below." value={fresh} />
          : can('operator')
            ? <button type="button" className="primary" disabled={act.busy} onClick={create}>Create read-only token for MCP</button>
            : <p className="muted">Ask an operator for a read-only API token, or create one under API tokens above.</p>}
        <p className="hint" style={{ marginTop: 6 }}>Read-only tokens can call every read tool. To let an assistant request runs or place tripwires, use an operator token without scopes; runs still wait for approval.</p>
      </div>
      <div className="subnav" role="tablist" aria-label="MCP client">
        {CLIENTS.map(x => <button key={x.id} type="button" role="tab" aria-selected={x.id === client} onClick={() => { setClient(x.id); setCopied('') }}>{x.label}</button>)}
      </div>
      <p className="sub" style={{ margin: '10px 0 6px' }}>{c.where}</p>
      <div className="snippet-body">
        <button type="button" className="small" onClick={() => copy('snippet', snippet)}>{copied === 'snippet' ? 'Copied' : 'Copy'}</button>
        <pre className="mono">{snippet}</pre>
      </div>
      <p className="hint" style={{ marginTop: 8 }}>
        Tools, arguments and the security model: <a href="https://holdfast.karthikkpoojar.workers.dev/docs/mcp-server/" target="_blank" rel="noreferrer">MCP server docs</a>.
      </p>
    </div>
  )
}
