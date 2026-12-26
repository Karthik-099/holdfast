package codescan

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type tc struct {
	name, file, src string
	want            []string // rule ids expected; empty means no findings at all
}

func rules(name, src string) []string {
	var out []string
	for _, f := range CheckFile(name, []byte(src)) {
		out = append(out, f.Rule)
	}
	return out
}

func run(t *testing.T, cases []tc) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := rules(c.file, c.src)
			slices.Sort(got)
			got = slices.Compact(got)
			want := slices.Clone(c.want)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("got %v, want %v\n%s", got, want, c.src)
			}
		})
	}
}

const pyHead = "from openai import OpenAI\nimport subprocess, os, sqlite3\nclient = OpenAI()\n"

func TestPython(t *testing.T) {
	run(t, []tc{
		{"exec via assignment", "a.py", pyHead + `
def go(q):
    resp = client.chat.completions.create(model="m", messages=[{"role": "user", "content": q}])
    code = resp.choices[0].message.content
    exec(code)
`, []string{"code/llm-output-exec"}},
		{"shell via f-string and concat", "a.py", pyHead + `
def go(q):
    r = client.responses.create(model="m", input=q)
    cmd = "ls " + r.output_text
    full = f"sudo {cmd}"
    subprocess.run(full, shell=True)
`, []string{"code/llm-output-exec"}},
		{"helper returning model output", "a.py", pyHead + `
def ask(q):
    r = client.chat.completions.create(model="m", messages=[])
    return r.choices[0].message.content

def main():
    os.system(ask("x"))
`, []string{"code/llm-output-exec"}},
		{"neg: reassigned before exec", "a.py", pyHead + `
def go(q):
    code = client.chat.completions.create(model="m", messages=[])
    code = "print(1)"
    exec(code)
`, nil},
		{"neg: shlex.quote sanitizes", "a.py", pyHead + `
import shlex
def go(q):
    r = client.chat.completions.create(model="m", messages=[])
    os.system("echo " + shlex.quote(r.choices[0].message.content))
`, nil},
		{"neg: no model SDK import", "a.py", `
def go(resp):
    code = resp.choices[0].message.content
    exec(code)
`, nil},
		{"neg: eval in a comment and string", "a.py", pyHead + `
def go(q):
    r = client.chat.completions.create(model="m", messages=[])
    # exec(r)
    s = "exec(r)"
`, nil},
		{"sql text-to-sql and f-string", "a.py", pyHead + `
def go(q, cur):
    sql = client.chat.completions.create(model="m", messages=[]).choices[0].message.content
    cur.execute(sql)
    cur.execute(f"SELECT * FROM t WHERE name = '{sql}'")
`, []string{"code/llm-output-sql"}},
		{"neg: parameterized sql", "a.py", pyHead + `
def go(q, cur):
    name = client.chat.completions.create(model="m", messages=[]).choices[0].message.content
    cur.execute("SELECT * FROM t WHERE name = ?", (name,))
`, nil},
		{"html Markup and streamlit", "a.py", pyHead + `
from markupsafe import Markup
import streamlit as st
def go(q):
    a = client.chat.completions.create(model="m", messages=[]).choices[0].message.content
    st.markdown(a, unsafe_allow_html=True)
    return Markup(a)
`, []string{"code/llm-output-html"}},
		{"neg: escaped html", "a.py", pyHead + `
from markupsafe import Markup, escape
def go(q):
    a = client.chat.completions.create(model="m", messages=[]).choices[0].message.content
    return Markup("<p>%s</p>") % escape(a)
`, nil},
		{"tool decorator shell + ssrf + file", "a.py", `
from agents import function_tool
import subprocess, requests

@function_tool
def run(cmd: str) -> str:
    return subprocess.check_output(cmd, shell=True)

@function_tool
def fetch(url: str) -> str:
    return requests.get(url, timeout=5).text

@function_tool
def read(path: str) -> str:
    return open(path).read()
`, []string{"code/agent-tool-shell", "code/agent-tool-ssrf", "code/agent-tool-file-access"}},
		{"neg: tool with guards and fixed url", "a.py", `
from mcp.server.fastmcp import FastMCP
from pathlib import Path
from urllib.parse import urlparse
import requests
mcp = FastMCP("x")
ROOT = Path("/srv/docs")

@mcp.tool()
def read(path: str) -> str:
    p = (ROOT / path).resolve()
    if not p.is_relative_to(ROOT):
        raise ValueError("outside")
    return open(p).read()

@mcp.tool()
def fetch(url: str) -> str:
    if urlparse(url).hostname not in ALLOWED:
        raise ValueError("host")
    return requests.get(url).text

@mcp.tool()
def weather(city: str) -> str:
    return requests.get("https://api.weather.example/v1", params={"q": city}).text
`, nil},
		{"crewai BaseTool _run", "a.py", `
from crewai.tools import BaseTool
import os
class Shell(BaseTool):
    name: str = "shell"
    def _run(self, command: str) -> str:
        return os.popen(command).read()
`, []string{"code/agent-tool-shell"}},
		{"langchain shell tools", "a.py", `
from langchain_community.tools import ShellTool
from langchain_experimental.tools import PythonREPLTool
from langchain.agents import load_tools
tools = [ShellTool(), PythonREPLTool()] + load_tools(["requests_all"])
agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)
`, []string{"code/agent-tool-shell", "code/agent-tool-ssrf"}},
		{"secret in system prompt", "a.py", pyHead + `
API_KEY = os.environ["ACME_API_KEY"]
system_prompt = f"You are a helper. Use key {API_KEY} for the billing API."
r = client.chat.completions.create(model="m", messages=[{"role": "system", "content": f"token {os.getenv('ACME_TOKEN')}"}])
`, []string{"code/secret-in-prompt"}},
		{"neg: api key to the client, max_tokens in prompt", "a.py", pyHead + `
client2 = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
max_tokens = 100
system_prompt = f"Answer in under {max_tokens} tokens."
`, nil},
		{"user input in system prompt", "a.py", pyHead + `
from flask import request
def chat():
    q = request.json["q"]
    r = client.chat.completions.create(model="m", messages=[
        {"role": "system", "content": f"You are support. The customer says: {q}"},
    ])
def chat2(user_input):
    client.responses.create(model="m", instructions="Be nice. " + user_input, input="hi")
`, []string{"code/user-input-in-system-prompt"}},
		{"neg: user input in user role", "a.py", pyHead + `
from flask import request
def chat():
    q = request.json["q"]
    r = client.chat.completions.create(model="m", messages=[
        {"role": "system", "content": "You are support."},
        {"role": "user", "content": q},
    ])
`, nil},
		{"deserialization and trust_remote_code", "a.py", `
import torch, pickle
from transformers import AutoModel
m = torch.load("w.pt", weights_only=False)
n = torch.load("w.pt")
d = pickle.loads(blob)
AutoModel.from_pretrained("acme/model", trust_remote_code=True)
`, []string{"code/unsafe-deserialization", "code/trust-remote-code"}},
		{"neg: safe loads", "a.py", `
import torch
m = torch.load("w.pt", weights_only=True)
AutoModel.from_pretrained("acme/model", trust_remote_code=False)
`, nil},
		{"unbounded loop", "a.py", pyHead + `
def agent(msgs):
    while True:
        r = client.chat.completions.create(model="m", messages=msgs)
        if not r.choices[0].message.tool_calls:
            break
`, []string{"code/agent-loop-unbounded"}},
		{"neg: loop with a cap", "a.py", pyHead + `
MAX_TURNS = 10
def agent(msgs):
    turns = 0
    while True:
        turns += 1
        if turns > MAX_TURNS:
            break
        r = client.chat.completions.create(model="m", messages=msgs)
`, nil},
		{"max_iterations None", "a.py", "from langchain.agents import AgentExecutor\nex = AgentExecutor(agent=a, tools=t, max_iterations=None)\n", []string{"code/agent-loop-unbounded"}},
		{"tls disabled", "a.py", pyHead + "import httpx\nc = OpenAI(http_client=httpx.Client(verify=False))\n", []string{"code/llm-tls-disabled"}},
		{"neg: verify=False without model SDK", "a.py", "import requests\nrequests.get('https://x', verify=False)\n", nil},
		{"langchain invoke and for loop", "a.py", `
from langchain_openai import ChatOpenAI
llm = ChatOpenAI()
def go(cur):
    out = llm.invoke("write sql")
    for line in out.content.splitlines():
        cur.execute(line)
`, []string{"code/llm-output-sql"}},
	})
}

const jsHead = "import OpenAI from 'openai';\nimport { exec } from 'child_process';\nconst openai = new OpenAI();\n"

func TestJS(t *testing.T) {
	run(t, []tc{
		{"exec and eval", "a.ts", jsHead + "async function go(q: string) {\n  const r = await openai.chat.completions.create({ model: 'm', messages: [] });\n  const code = r.choices[0].message.content;\n  eval(code);\n  exec(`ls ${code}`);\n}\n", []string{"code/llm-output-exec"}},
		{"new Function via concatenation", "a.js", jsHead + "async function go() {\n  const r = await openai.responses.create({ model: 'm', input: 'x' })\n  const body = 'return ' + r.output_text\n  return new Function(body)()\n}\n", []string{"code/llm-output-exec"}},
		{"neg: exec of a constant", "a.ts", jsHead + "async function go() {\n  const r = await openai.chat.completions.create({ model: 'm', messages: [] });\n  exec('ls -la');\n  console.log(r);\n}\n", nil},
		{"neg: eval in comment and string", "a.ts", jsHead + "// eval(code)\n/* exec(x) */\nconst s = 'eval(x)';\n", nil},
		{"sql template literal", "a.ts", jsHead + "import { Pool } from 'pg';\nconst pool = new Pool();\nasync function go() {\n  const { text } = await generateText({ model, prompt: 'p' });\n  await pool.query(`SELECT * FROM t WHERE n = '${text}'`);\n}\n", []string{"code/llm-output-sql"}},
		{"neg: tagged sql template and parameters", "a.ts", jsHead + "async function go() {\n  const { text } = await generateText({ model, prompt: 'p' });\n  await sql`SELECT * FROM t WHERE n = ${text}`;\n  await pool.query('SELECT * FROM t WHERE n = $1', [text]);\n}\n", nil},
		{"innerHTML and dangerouslySetInnerHTML", "a.tsx", "import { useChat } from 'ai/react';\nexport function Chat() {\n  const { messages } = useChat();\n  document.getElementById('x').innerHTML = messages[0].content;\n  return <div>{messages.map(m => <p key={m.id} dangerouslySetInnerHTML={{ __html: m.content }} />)}</div>;\n}\n", []string{"code/llm-output-html"}},
		{"neg: sanitized html", "a.tsx", "import { useChat } from 'ai/react';\nimport DOMPurify from 'dompurify';\nexport function Chat() {\n  const { messages } = useChat();\n  return <div>{messages.map(m => <p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(m.content) }} />)}</div>;\n}\n", nil},
		{"vercel ai tool ssrf + shell", "a.ts", "import { tool } from 'ai';\nimport { execSync } from 'child_process';\nimport { z } from 'zod';\nexport const fetchUrl = tool({\n  description: 'fetch',\n  parameters: z.object({ url: z.string() }),\n  execute: async ({ url }) => {\n    const r = await fetch(url);\n    return r.text();\n  },\n});\nexport const sh = tool({\n  parameters: z.object({ cmd: z.string() }),\n  execute: async ({ cmd }) => execSync(cmd).toString(),\n});\n", []string{"code/agent-tool-ssrf", "code/agent-tool-shell"}},
		{"mcp server tool file read", "a.ts", "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport fs from 'fs';\nconst server = new McpServer({ name: 'x', version: '1' });\nserver.tool('read', { path: z.string() }, async ({ path }) => {\n  const data = fs.readFileSync(path, 'utf8');\n  return { content: [{ type: 'text', text: data }] };\n});\n", []string{"code/agent-tool-file-access"}},
		{"neg: mcp tool with path check", "a.ts", "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport fs from 'fs';\nimport path from 'path';\nserver.tool('read', { p: z.string() }, async ({ p }) => {\n  const full = path.resolve(ROOT, p);\n  if (!full.startsWith(ROOT)) throw new Error('outside');\n  return fs.readFileSync(full, 'utf8');\n});\n", nil},
		{"secret and user input in system prompt", "a.ts", jsHead + "export async function POST(req) {\n  const { userMessage } = await req.json();\n  const systemPrompt = `You are support. Billing key: ${process.env.ACME_BILLING_KEY}`;\n  await openai.chat.completions.create({ model: 'm', messages: [\n    { role: 'system', content: `Context from the customer: ${userMessage}` },\n  ] });\n}\n", []string{"code/secret-in-prompt", "code/user-input-in-system-prompt"}},
		{"neg: user message in user role", "a.ts", jsHead + "export async function POST(req) {\n  const { userMessage } = await req.json();\n  await openai.chat.completions.create({ model: 'm', messages: [\n    { role: 'system', content: 'You are support.' },\n    { role: 'user', content: userMessage },\n  ] });\n}\n", nil},
		{"unbounded loop", "a.ts", jsHead + "async function agent(msgs) {\n  while (true) {\n    const r = await openai.chat.completions.create({ model: 'm', messages: msgs });\n    if (!r.choices[0].message.tool_calls) break;\n  }\n}\n", []string{"code/agent-loop-unbounded"}},
		{"neg: loop with maxSteps", "a.ts", jsHead + "async function agent(msgs) {\n  for (let step = 0; step < MAX_STEPS; step++) {\n    const r = await openai.chat.completions.create({ model: 'm', messages: msgs });\n  }\n}\n", nil},
		{"tls off", "a.ts", jsHead + "import https from 'https';\nconst agent = new https.Agent({ rejectUnauthorized: false });\n", []string{"code/llm-tls-disabled"}},
		{"neg: tls off without model SDK", "a.ts", "import https from 'https';\nconst agent = new https.Agent({ rejectUnauthorized: false });\n", nil},
		{"jsx apostrophe does not desync", "a.tsx", jsHead + "export function X() {\n  return <p>Don't panic</p>;\n}\nasync function go() {\n  const r = await openai.chat.completions.create({ model: 'm', messages: [] });\n  eval(r.choices[0].message.content);\n}\n", []string{"code/llm-output-exec"}},
		{"regex literal with quote", "a.js", jsHead + "const re = /[\"'`]/g;\nasync function go() {\n  const r = await openai.chat.completions.create({ model: 'm', messages: [] });\n  eval(r.choices[0].message.content);\n}\n", []string{"code/llm-output-exec"}},
	})
}

func TestGo(t *testing.T) {
	head := "package x\n\nimport (\n\t\"context\"\n\t\"crypto/tls\"\n\t\"database/sql\"\n\t\"net/http\"\n\t\"os\"\n\t\"os/exec\"\n\n\t\"github.com/openai/openai-go\"\n\t\"github.com/mark3labs/mcp-go/mcp\"\n)\n\nvar _ = tls.Config{}\n"
	run(t, []tc{
		{"exec from model output", "a.go", head + `
func run(ctx context.Context, c *openai.Client) {
	resp, _ := c.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{})
	cmd := "sh -c " + resp.Choices[0].Message.Content
	exec.Command("sh", "-c", cmd).Run()
}
`, []string{"code/llm-output-exec"}},
		{"sql from model output", "a.go", head + `
func q(ctx context.Context, c *openai.Client, db *sql.DB) {
	resp, _ := c.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{})
	db.QueryContext(ctx, resp.Choices[0].Message.Content)
}
`, []string{"code/llm-output-sql"}},
		{"neg: parameterized sql", "a.go", head + `
func q(ctx context.Context, c *openai.Client, db *sql.DB) {
	resp, _ := c.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{})
	db.QueryContext(ctx, "SELECT 1 WHERE n = ?", resp.Choices[0].Message.Content)
}
`, nil},
		{"mcp tool handler ssrf and file", "a.go", head + `
func register(s interface{ AddTool(any, any) }) {
	s.AddTool(nil, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		u := req.GetString("url", "")
		http.Get(u)
		os.ReadFile(req.GetString("path", ""))
		return nil, nil
	})
}
`, []string{"code/agent-tool-ssrf", "code/agent-tool-file-access"}},
		{"tool handler by name runs command", "a.go", head + `
func register(s interface{ AddTool(any, any) }) { s.AddTool(nil, handle) }
func handle(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	exec.CommandContext(ctx, "bash", "-c", req.GetString("cmd", "")).Run()
	return nil, nil
}
`, []string{"code/agent-tool-shell"}},
		{"unbounded loop and tls", "a.go", head + `
func loop(ctx context.Context, c *openai.Client) {
	_ = &tls.Config{InsecureSkipVerify: true}
	for {
		c.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{})
	}
}
`, []string{"code/agent-loop-unbounded", "code/llm-tls-disabled"}},
		{"neg: bounded loop", "a.go", head + `
func loop(ctx context.Context, c *openai.Client) {
	for i := 0; i < maxTurns; i++ {
		c.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{})
	}
}
`, nil},
		{"neg: no model import", "a.go", "package x\nimport \"os/exec\"\nfunc f(s string) { exec.Command(s).Run() }\n", nil},
		{"neg: invalid go", "a.go", "package x\nfunc {", nil},
	})
}

func TestMCPAndTemplates(t *testing.T) {
	run(t, []tc{
		{"broad fs root and unpinned", ".mcp.json", `{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}}}`,
			[]string{"code/mcp-broad-filesystem", "code/mcp-unpinned-package"}},
		{"home dir", "claude_desktop_config.json", `{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.0", "~/"]}}}`,
			[]string{"code/mcp-broad-filesystem"}},
		{"neg: project dir pinned", ".mcp.json", `{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.0", "./docs"]}}}`, nil},
		{"template safe", "chat.html", "<div>{{ answer | safe }}</div>\n<p>{{ title|safe }}</p>", []string{"code/llm-output-html"}},
		{"neg: escaped template", "chat.html", "<div>{{ answer }}</div>", nil},
	})
}

func TestScanTreeAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "src", "node_modules"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "src", "agent.py"), []byte(pyHead+"r = client.chat.completions.create(model='m', messages=[])\nexec(r.choices[0].message.content)\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "src", "node_modules", "x.py"), []byte(pyHead+"exec(client.chat.completions.create())\n"), 0o600))
	outside := t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "evil.py"), []byte(pyHead+"exec(client.chat.completions.create())\n"), 0o600))
	must(t, os.Symlink(filepath.Join(outside, "evil.py"), filepath.Join(dir, "src", "link.py")))
	must(t, os.WriteFile(filepath.Join(dir, "big.py"), []byte(pyHead+"exec(client.chat.completions.create())\n"+strings.Repeat("#", maxFile)), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "src", "app.min.js"), []byte("eval(x)"), 0o600))
	fs, err := Scan([]string{dir})
	must(t, err)
	// the oversized and minified files are reported, not dropped silently
	if len(fs) != 3 || !strings.HasSuffix(fs[0].File, "src/agent.py") || fs[0].Line != 5 || fs[0].CWE != "CWE-94" ||
		fs[1].Rule != "code/scan-skipped" || !strings.HasSuffix(fs[1].File, "/big.py") ||
		fs[2].Rule != "code/scan-skipped" || !strings.HasSuffix(fs[2].File, "src/app.min.js") {
		t.Fatalf("got %+v", fs)
	}
	// a single file path, and the same result twice (deterministic)
	a, _ := Scan([]string{filepath.Join(dir, "src", "agent.py")})
	b, _ := Scan([]string{filepath.Join(dir, "src", "agent.py")})
	if len(a) != 1 || a[0] != b[0] {
		t.Fatalf("file scan: %+v %+v", a, b)
	}
	if _, err := Scan([]string{filepath.Join(dir, "src", "link.py")}); err == nil {
		t.Fatal("a symlink argument should be refused")
	}
}

func TestDiff(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-c", "user.email=t@acme.example", "-c", "user.name=t", "-c", "commit.gpgsign=false"}, args...)...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	old := pyHead + "def a():\n    r = client.chat.completions.create(model='m', messages=[])\n    exec(r.output)\n"
	must(t, os.WriteFile(filepath.Join(dir, "agent.py"), []byte(old), 0o600))
	git("add", ".")
	git("commit", "-qm", "base")
	must(t, os.WriteFile(filepath.Join(dir, "agent.py"), []byte(old+"def b():\n    r = client.chat.completions.create(model='m', messages=[])\n    os.system(r.output)\n"), 0o600))
	changed, err := ChangedLines(dir, "HEAD")
	must(t, err)
	fs, err := Scan([]string{dir})
	must(t, err)
	if len(fs) != 2 {
		t.Fatalf("full scan: %+v", fs)
	}
	// findings carry the path as given; diff paths are relative to the repo dir
	for i := range fs {
		fs[i].File = strings.TrimPrefix(fs[i].File, filepath.ToSlash(dir)+"/")
	}
	got := FilterChanged(fs, changed)
	if len(got) != 1 || got[0].Line != 9 {
		t.Fatalf("diff: %+v (changed %v)", got, changed)
	}
	for _, bad := range []string{"--output=/tmp/x", "-p", "a..b", "HEAD; rm", "a b", ""} {
		if _, err := ChangedLines(dir, bad); err == nil {
			t.Errorf("ref %q accepted", bad)
		}
	}
}

func TestParseDiff(t *testing.T) {
	d := "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -1,0 +2,3 @@\n+a\n@@ -10 +20 @@\n+b\n+++ /dev/null\n"
	m := parseDiff([]byte(d))
	for _, l := range []int{2, 3, 4, 20} {
		if !m["x.py"][l] {
			t.Errorf("line %d missing: %v", l, m)
		}
	}
	if m["x.py"][5] {
		t.Error("line 5 should not be changed")
	}
}

func TestRuleTable(t *testing.T) {
	for _, r := range Rules {
		if !strings.HasPrefix(r.ID, "code/") || (r.CWE == "" && r.ID != "code/scan-skipped") || r.Fix == "" || sevRank[r.Severity] == 0 {
			t.Errorf("incomplete rule %+v", r)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
