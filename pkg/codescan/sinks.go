package codescan

import (
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/workspace"
)

// ---- sinks: where tainted values must not go ----

var pyExec = map[string]bool{"eval": true, "exec": true, "builtins.eval": true, "builtins.exec": true, "os.system": true, "os.popen": true,
	"pty.spawn": true, "commands.getoutput": true, "asyncio.create_subprocess_shell": true, "asyncio.create_subprocess_exec": true}
var jsExec = map[string]bool{"eval": true, "Function": true, "vm.runInNewContext": true, "vm.runInThisContext": true, "vm.runInContext": true, "vm.Script": true}
var jsProc = map[string]bool{"exec": true, "execSync": true, "spawn": true, "spawnSync": true, "execFile": true, "execFileSync": true, "fork": false}

var httpVerbs = map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true, "request": true, "stream": true, "options": true}
var pyFile = map[string]bool{"open": true, "io.open": true, "os.remove": true, "os.unlink": true, "os.rmdir": true, "os.listdir": true,
	"os.scandir": true, "shutil.rmtree": true, "shutil.copy": true, "shutil.copyfile": true, "shutil.move": true, "os.rename": true, "aiofiles.open": true}
var jsFileFns = map[string]bool{"readFile": true, "readFileSync": true, "writeFile": true, "writeFileSync": true, "appendFile": true,
	"appendFileSync": true, "createReadStream": true, "createWriteStream": true, "rm": true, "rmSync": true, "unlink": true, "unlinkSync": true,
	"readdir": true, "readdirSync": true, "open": true, "openSync": true, "copyFile": true, "rename": true}

var dbWords = []string{"cur", "conn", "db", "database", "session", "engine", "sql", "pool", "knex", "sequelize", "prisma", "pg", "mysql", "sqlite", "duckdb", "tx", "trx"}

func dbReceiver(r string, py bool) bool {
	l := strings.ToLower(r)
	if !py && l == "client" {
		return true
	}
	for _, w := range dbWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func (a *analyzer) sinks(ts []tok) {
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.k == tStr {
			for _, h := range t.interp {
				a.sinks(h)
			}
			continue
		}
		if t.k != tIdent || i > 0 && ts[i-1].s == "." {
			continue
		}
		chain, end := chainAt(ts, i)
		// JSX: dangerouslySetInnerHTML={{ __html: answer }}
		if !a.py && chain == "dangerouslySetInnerHTML" && end+1 < len(ts) && ts[end].s == "=" && ts[end+1].s == "{" {
			if a.mask(ts[end+1:match(ts, end+1)+1])&(kLLM|kTool) != 0 {
				a.add("code/llm-output-html", t.line, "dangerouslySetInnerHTML renders model output as raw HTML")
			}
			continue
		}
		if end >= len(ts) || ts[end].s != "(" {
			i = end - 1
			continue
		}
		args := a.splitArgs(between(ts, end))
		a.call(chain, args, t.line)
		i = end - 1 // arguments may hold calls of their own
	}
}

func (a *analyzer) argMask(args [][]tok) uint8 {
	var m uint8
	for _, arg := range args {
		if !isKwarg(arg, a.py) || arg[0].s == "args" || arg[0].s == "cmd" || arg[0].s == "command" {
			m |= a.mask(arg)
		}
	}
	return m
}

func (a *analyzer) call(chain string, args [][]tok, line int) {
	ls := lastSeg(chain)
	pos := func(n int) uint8 { return a.mask(positional(args, a.py, n)) }
	from := func(m uint8) string {
		if m&kTool != 0 {
			return "a model-chosen tool argument"
		}
		return "model output"
	}
	// code and command execution
	exec := false
	if a.py {
		exec = pyExec[chain] || strings.HasPrefix(chain, "subprocess.") || strings.HasPrefix(chain, "os.exec") || strings.HasPrefix(chain, "os.spawn")
	} else {
		exec = jsExec[chain] || strings.HasPrefix(chain, "child_process.") && jsProc[ls] || chain == ls && jsProc[ls] && a.libs["child_process"] ||
			segBefore(chain) == "cp" && jsProc[ls]
	}
	if exec {
		m := a.argMask(args)
		shell := ""
		if isTrue(a.kwarg(args, "shell")) {
			shell = " with shell=True"
		}
		if m&kTool != 0 {
			a.add("code/agent-tool-shell", line, "%s%s runs a command built from a model-chosen tool argument", chain, shell)
		} else if m&kLLM != 0 {
			a.add("code/llm-output-exec", line, "%s%s runs model output", chain, shell)
		}
		return
	}
	// raw SQL
	sql := false
	if a.py {
		sql = (ls == "execute" || ls == "executemany" || ls == "executescript") && dbReceiver(segBefore(chain), true) ||
			ls == "read_sql" || ls == "read_sql_query" || chain == "text" || chain == "sqlalchemy.text" || ls == "raw" && strings.Contains(chain, "objects")
	} else {
		sql = (ls == "query" || ls == "execute") && dbReceiver(segBefore(chain), false) || ls == "$queryRawUnsafe" || ls == "$executeRawUnsafe" ||
			ls == "unsafe" && dbReceiver(segBefore(chain), false) || ls == "raw" && dbReceiver(segBefore(chain), false)
	}
	if sql {
		if m := pos(0); m&(kLLM|kTool) != 0 {
			a.add("code/llm-output-sql", line, "%s runs SQL built from %s", chain, from(m))
		}
		return
	}
	// unescaped HTML
	html := -1
	if a.py {
		switch ls {
		case "Markup", "mark_safe", "render_template_string", "HTMLResponse", "HTML":
			html = 0
		case "html":
			if segBefore(chain) == "st" {
				html = 0
			}
		case "markdown", "write":
			if isTrue(a.kwarg(args, "unsafe_allow_html")) {
				html = 0
			}
		}
	} else {
		switch {
		case ls == "insertAdjacentHTML":
			html = 1
		case chain == "document.write" || chain == "document.writeln":
			html = 0
		}
	}
	if html >= 0 {
		if m := pos(html); m&(kLLM|kTool) != 0 {
			a.add("code/llm-output-html", line, "%s renders model output as HTML without escaping", chain)
		}
		return
	}
	// outbound HTTP to a model-chosen URL
	urlArg := -1
	if a.py {
		root := strings.SplitN(chain, ".", 2)[0]
		switch {
		case (root == "requests" || root == "httpx") && httpVerbs[ls]:
			urlArg = 0
			if ls == "request" {
				urlArg = 1
			}
		case ls == "urlopen":
			urlArg = 0
		case strings.Contains(strings.ToLower(segBefore(chain)), "session") && httpVerbs[ls] && ls != "request":
			urlArg = 0
		}
	} else {
		switch {
		case chain == "fetch" || chain == "axios" || chain == "got" || chain == "ky" || chain == "undici.fetch" || chain == "undici.request":
			urlArg = 0
		case (segBefore(chain) == "axios" || segBefore(chain) == "got" || segBefore(chain) == "ky") && httpVerbs[ls]:
			urlArg = 0
		case (segBefore(chain) == "http" || segBefore(chain) == "https") && (ls == "get" || ls == "request"):
			urlArg = 0
		}
	}
	if urlArg >= 0 {
		m := pos(urlArg) | a.mask(a.kwarg(args, "url"))
		if sc := a.funcScope(); m&(kLLM|kTool) != 0 && (sc == nil || !sc.guardHTTP) {
			a.add("code/agent-tool-ssrf", line, "%s fetches a URL taken from %s, with no host check", chain, from(m))
		}
		return
	}
	// files at a model-chosen path
	file := false
	if a.py {
		file = pyFile[chain]
	} else {
		r := segBefore(chain)
		file = jsFileFns[ls] && (r == "fs" || r == "fsp" || r == "promises" || chain == ls && a.libs["fs"])
	}
	if file {
		if sc := a.funcScope(); pos(0)&kTool != 0 && (sc == nil || !sc.guardFile) {
			a.add("code/agent-tool-file-access", line, "%s uses a path from a model-chosen tool argument without checking it stays in an allowed directory", chain)
		}
	}
}

// ---- prompts: secrets and user text ----

var secretSuffixes = []string{"apikey", "secretkey", "clientsecret", "password", "passwd", "privatekey", "accesskey", "authtoken", "accesstoken",
	"bearertoken", "credentials", "credential", "connectionstring", "sessiontoken", "refreshtoken"}

func secretName(s string) bool {
	n := norm(lastSeg(s))
	for _, suf := range secretSuffixes {
		if strings.HasSuffix(n, suf) {
			return true
		}
	}
	return false
}

// secretEnv reports an environment variable name that holds a credential (OPENAI_API_KEY, GITHUB_TOKEN...).
func secretEnv(s string) bool {
	u := strings.ToUpper(s)
	return secretName(s) || strings.HasSuffix(u, "_KEY") || strings.HasSuffix(u, "_TOKEN") || strings.HasSuffix(u, "_SECRET")
}

var systemKeys = map[string]bool{"system": true, "systemprompt": true, "instructions": true, "systeminstruction": true, "systemmessage": true, "preamble": true}
var promptKeys = map[string]bool{"prompt": true, "input": true, "contents": true, "messages": true, "content": true}

type span struct {
	ts     []tok
	system bool
}

// promptChecks looks for secrets in any prompt and user input in system prompts. With lhs set it checks the
// assigned value when the variable is named like a prompt; otherwise keyword arguments, role messages and
// SystemMessage(...) calls in the statement.
func (a *analyzer) promptChecks(ts []tok, lhs string, rhs []tok) {
	if !a.llm {
		return
	}
	var spans []span
	if lhs != "" {
		n := norm(lastSeg(lhs))
		sys := strings.Contains(n, "system") || strings.Contains(n, "instruction") || strings.Contains(n, "preamble") || strings.Contains(n, "persona")
		// a prompt is built from text: a name alone (promptCacheHit = a.x !== b.x) is not enough
		if (sys || strings.Contains(n, "prompt")) && slices.ContainsFunc(rhs, func(t tok) bool { return t.k == tStr }) {
			spans = append(spans, span{rhs, sys})
		}
	} else {
		sep := "="
		if !a.py {
			sep = ":"
		}
		for i := 1; i+2 < len(ts); i++ {
			t := ts[i]
			if (t.k == tIdent || !a.py && t.k == tStr) && ts[i+1].s == sep && (ts[i-1].s == "(" || ts[i-1].s == "," || ts[i-1].s == "{") {
				n := norm(t.s)
				if systemKeys[n] || promptKeys[n] {
					spans = append(spans, span{valueAt(ts, i+2), systemKeys[n]})
				}
			}
			// {"role": "system", ...} / {role: 'system', ...} / ("system", "...")
			if t.s == "{" || t.s == "(" && ts[i+1].k == tStr && ts[i+2].s == "," && i > 0 {
				g := between(ts, i)
				if t.s == "(" {
					if r := ts[i+1].s; (r == "system" || r == "developer") && (ts[i-1].s == "[" || ts[i-1].s == ",") {
						spans = append(spans, span{g, true})
					}
				} else if roleIs(g, "system") || roleIs(g, "developer") {
					spans = append(spans, span{g, true})
				}
			}
			if t.k == tIdent && (t.s == "SystemMessage" || t.s == "SystemMessagePromptTemplate" || t.s == "SystemPromptPart") {
				for j := i + 1; j < len(ts) && j < i+5; j++ {
					if ts[j].s == "(" {
						spans = append(spans, span{between(ts, j), true})
						break
					}
				}
			}
		}
	}
	for _, sp := range spans {
		if line, what := a.secretIn(sp.ts); line > 0 {
			a.add("code/secret-in-prompt", line, "%s is placed in a prompt, where the model can repeat it", what)
		}
		if sp.system {
			if line, what := a.userIn(sp.ts); line > 0 {
				a.add("code/user-input-in-system-prompt", line, "%s is concatenated into the system prompt", what)
			}
		}
	}
}

// valueAt returns tokens from i to the next top-level comma or closing bracket. Bracketed groups are skipped
// in one step through their pair links, so nested input stays linear.
func valueAt(ts []tok, i int) []tok {
	for j := i; j < len(ts); j++ {
		switch ts[j].s {
		case "(", "[", "{":
			if p := ts[j].pair; p > 0 && j+p < len(ts) {
				j += p
				continue
			}
			return ts[i:]
		case ")", "]", "}", ",":
			if ts[j].k == tOp {
				return ts[i:j]
			}
		}
	}
	return ts[i:]
}

// roleIs reports a top-level role key in a message object whose value is the string want.
func roleIs(g []tok, want string) bool {
	if len(g) > 2000 { // message objects are small; skipping big groups keeps nested input linear
		return false
	}
	d := 0
	for j := 0; j+2 < len(g); j++ {
		switch g[j].s {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			d--
		}
		if d == 0 && (g[j].k == tStr || g[j].k == tIdent) && g[j].s == "role" && g[j+1].s == ":" && g[j+2].k == tStr && g[j+2].s == want {
			return true
		}
	}
	return false
}

// valueIdents calls f for every identifier chain used as a value in ts, including inside string holes.
func (a *analyzer) valueIdents(ts []tok, f func(chain string, t tok, call bool) bool) bool {
	if a.spend(len(ts)) {
		return false
	}
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.k == tStr {
			for _, h := range t.interp {
				if a.valueIdents(h, f) {
					return true
				}
			}
			continue
		}
		if t.k != tIdent || i > 0 && ts[i-1].s == "." {
			continue
		}
		chain, end := chainAt(ts, i)
		if end < len(ts) && (a.py && ts[end].s == "=" || !a.py && ts[end].s == ":" && i > 0 && (ts[i-1].s == "{" || ts[i-1].s == ",")) {
			i = end - 1
			continue
		}
		call := end < len(ts) && ts[end].s == "("
		if call && sanitizers[lastSeg(chain)] {
			i = match(ts, end)
			continue
		}
		if f(chain, t, call) {
			return true
		}
		i = end - 1
	}
	return false
}

func (a *analyzer) secretIn(ts []tok) (int, string) {
	line, what := 0, ""
	a.valueIdents(ts, func(chain string, t tok, call bool) bool {
		if !call && secretName(chain) {
			line, what = t.line, chain
			return true
		}
		return false
	})
	if line > 0 {
		return line, what
	}
	// os.environ["X_KEY"], os.getenv("X_KEY"), process.env.X_KEY, and literal tokens
	var walk func([]tok) bool
	walk = func(ts []tok) bool {
		if a.spend(len(ts)) {
			return false
		}
		for i, t := range ts {
			if t.k == tStr {
				if toks := workspace.SecretTokens(t.s); len(toks) > 0 {
					line, what = t.line, "a literal API key"
					return true
				}
				if i >= 2 && (ts[i-1].s == "[" && ts[i-2].s == "environ" || ts[i-1].s == "(" && (ts[i-2].s == "getenv" || ts[i-2].s == "get" && i >= 4 && ts[i-4].s == "environ")) && secretEnv(t.s) {
					line, what = t.line, "environment variable "+t.s
					return true
				}
				for _, h := range t.interp {
					if walk(h) {
						return true
					}
				}
			}
			if t.k == tIdent && i >= 2 && ts[i-1].s == "." && ts[i-2].s == "env" && secretEnv(t.s) {
				line, what = t.line, "environment variable "+t.s
				return true
			}
		}
		return false
	}
	walk(ts)
	return line, what
}

func (a *analyzer) userIn(ts []tok) (int, string) {
	line, what := 0, ""
	a.valueIdents(ts, func(chain string, t tok, call bool) bool {
		if userName(chain) || userChain(chain) || a.py && call && chain == "input" || a.lookup(chain)&kUser != 0 {
			line, what = t.line, chain
			return true
		}
		return false
	})
	if what != "" {
		what = "user input (" + what + ")"
	}
	return line, what
}

// ---- rules that need no data flow ----

var shellTools = map[string]bool{"ShellTool": true, "PythonREPLTool": true, "PythonAstREPLTool": true, "BashProcess": true, "TerminalTool": true,
	"ShellToolkit": true, "PythonREPL": true, "LocalCommandLineCodeExecutor": true}

func (a *analyzer) staticPy(ts []tok) {
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.k != tIdent || i > 0 && ts[i-1].s == "." {
			continue
		}
		chain, end := chainAt(ts, i)
		ls := lastSeg(chain)
		call := end < len(ts) && ts[end].s == "("
		if call {
			args := a.splitArgs(between(ts, end))
			switch {
			case shellTools[ls]:
				a.addSev("code/agent-tool-shell", "high", t.line, "%s gives the agent a shell or code interpreter on this host", ls)
			case ls == "load_tools":
				for _, tt := range ts[end:match(ts, end)] {
					if tt.k != tStr {
						continue
					}
					switch tt.s {
					case "terminal", "shell", "python_repl", "bash":
						a.addSev("code/agent-tool-shell", "high", tt.line, "load_tools(%s) gives the agent a shell or code interpreter", quote(tt.s))
					case "requests", "requests_all", "requests_get", "requests_post":
						a.addSev("code/agent-tool-ssrf", "medium", tt.line, "load_tools(%s) lets the agent fetch any URL", quote(tt.s))
					}
				}
			case chain == "torch.load":
				switch w := a.kwarg(args, "weights_only"); {
				case isFalse(w):
					a.addSev("code/unsafe-deserialization", "high", t.line, "torch.load(weights_only=False) unpickles the file: loading it can run code")
				case w == nil:
					a.add("code/unsafe-deserialization", t.line, "torch.load without weights_only=True unpickles the file on PyTorch before 2.6")
				}
			case chain == "pickle.load" || chain == "pickle.loads" || chain == "cPickle.load" || chain == "cPickle.loads" || chain == "dill.load" ||
				chain == "dill.loads" || chain == "cloudpickle.load" || chain == "cloudpickle.loads" || chain == "joblib.load" ||
				chain == "pd.read_pickle" || chain == "pandas.read_pickle":
				a.add("code/unsafe-deserialization", t.line, "%s runs code embedded in the file it loads", chain)
			case chain == "np.load" || chain == "numpy.load":
				if isTrue(a.kwarg(args, "allow_pickle")) {
					a.add("code/unsafe-deserialization", t.line, "%s(allow_pickle=True) can unpickle object arrays", chain)
				}
			}
		}
		// keyword arguments, wherever they appear
		if end+1 < len(ts) && ts[end].s == "=" && i > 0 && (ts[i-1].s == "(" || ts[i-1].s == ",") {
			v := ts[end+1]
			switch {
			case chain == "trust_remote_code" && v.s == "True":
				a.add("code/trust-remote-code", t.line, "trust_remote_code=True runs Python from the model repository when it loads")
			case chain == "allow_dangerous_code" && v.s == "True", chain == "unsafe_mode" && v.s == "True":
				a.addSev("code/agent-tool-shell", "high", t.line, "%s=True lets the agent run code it writes on this host", chain)
			case chain == "allow_dangerous_requests" && v.s == "True":
				a.addSev("code/agent-tool-ssrf", "medium", t.line, "allow_dangerous_requests=True lets the agent fetch any URL")
			case a.llm && chain == "verify" && v.s == "False":
				a.add("code/llm-tls-disabled", t.line, "verify=False turns off certificate checks in a module that calls a model API")
			case a.llm && (chain == "max_iterations" || chain == "max_turns" || chain == "max_iter" || chain == "max_steps") && v.s == "None":
				a.add("code/agent-loop-unbounded", t.line, "%s=None removes the agent's iteration cap", chain)
			}
		}
		if a.llm && (chain == "ssl._create_unverified_context" || chain == "ssl.CERT_NONE") {
			a.add("code/llm-tls-disabled", t.line, "%s turns off certificate checks in a module that calls a model API", chain)
		}
		i = end - 1
	}
	// autogen: {"use_docker": False} runs model-written code directly on the host
	if a.llm {
		for i := 0; i+2 < len(ts); i++ {
			if ts[i].k == tStr && ts[i].s == "use_docker" && ts[i+1].s == ":" && ts[i+2].s == "False" {
				a.addSev("code/agent-tool-shell", "medium", ts[i].line, "use_docker: False runs model-written code on the host, outside a container")
			}
		}
	}
}

func (a *analyzer) staticJS(ts []tok) {
	if !a.llm {
		return
	}
	for i := 0; i+2 < len(ts); i++ {
		t := ts[i]
		if t.k != tIdent && t.k != tStr {
			continue
		}
		next, v := ts[i+1].s, ts[i+2]
		switch {
		case t.s == "rejectUnauthorized" && next == ":" && v.s == "false":
			a.add("code/llm-tls-disabled", t.line, "rejectUnauthorized: false turns off certificate checks in a module that calls a model API")
		case t.s == "NODE_TLS_REJECT_UNAUTHORIZED" && next == "=" && v.k == tStr && v.s == "0":
			a.add("code/llm-tls-disabled", t.line, "NODE_TLS_REJECT_UNAUTHORIZED=0 turns off certificate checks for the whole process")
		case (t.s == "maxSteps" || t.s == "maxIterations" || t.s == "maxTurns" || t.s == "recursionLimit") && next == ":" && (v.s == "Infinity" || v.s == "Number" && i+4 < len(ts) && ts[i+4].s == "MAX_SAFE_INTEGER"):
			a.add("code/agent-loop-unbounded", t.line, "%s: %s removes the agent's iteration cap", t.s, v.s)
		}
	}
}

// ---- unbounded agent loops ----

func (a *analyzer) loops() {
	if !a.llm {
		return
	}
	a.work = 0
	limited := func(ts []tok) bool {
		if a.spend(len(ts)) {
			return true
		}
		for _, t := range ts {
			if t.k == tIdent && limitWord(t.s) {
				return true
			}
		}
		return false
	}
	ts := a.toks
	if a.py {
		// statements with their indentation
		type st struct {
			ts  []tok
			ind int
		}
		var sts []st
		start := 0
		for i := 0; i <= len(ts); i++ {
			if i < len(ts) && ts[i].k != tNL {
				continue
			}
			if i > start {
				sts = append(sts, st{ts[start:i], ts[start].indent})
			}
			start = i + 1
		}
		for k, s := range sts {
			if len(s.ts) < 3 || s.ts[0].s != "while" || s.ts[1].s != "True" && s.ts[1].s != "1" || s.ts[2].s != ":" {
				continue
			}
			src, lim := a.hasSourceCall(s.ts[3:]), limited(s.ts[3:])
			for j := k + 1; j < len(sts) && sts[j].ind > s.ind && !lim; j++ {
				src = src || a.hasSourceCall(sts[j].ts)
				lim = limited(sts[j].ts)
			}
			if src && !lim {
				a.add("code/agent-loop-unbounded", s.ts[0].line, "while True loop calls the model with no iteration cap in sight")
			}
		}
		return
	}
	for i := 0; i < len(ts); i++ {
		head, open := -1, -1
		switch {
		case ts[i].s == "while" && i+3 < len(ts) && ts[i+1].s == "(" && (ts[i+2].s == "true" || ts[i+2].s == "1") && ts[i+3].s == ")":
			head, open = i, i+4
		case ts[i].s == "for" && i+4 < len(ts) && ts[i+1].s == "(" && ts[i+2].s == ";" && ts[i+3].s == ";" && ts[i+4].s == ")":
			head, open = i, i+5
		}
		for open >= 0 && open < len(ts) && ts[open].k == tNL {
			open++
		}
		if head < 0 || open >= len(ts) || ts[open].s != "{" {
			continue
		}
		body := ts[open : match(ts, open)+1]
		if a.hasSourceCall(body) && !limited(body) {
			a.add("code/agent-loop-unbounded", ts[head].line, "%s loop calls the model with no iteration cap in sight", ts[head].s)
		}
	}
}
