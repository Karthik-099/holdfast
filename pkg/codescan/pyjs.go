package codescan

import (
	"fmt"
	"strings"
)

// Taint kinds: where a value came from.
const (
	kLLM  uint8 = 1 << iota // returned by a model call
	kTool                   // a parameter of an agent tool, so chosen by the model
	kUser                   // a web request field or input()
)

type scope struct {
	vars      map[string]uint8
	indent    int    // Python: the def's indentation (-1 for the module)
	fn        string // function name, for helpers that return model output
	isFunc    bool
	guardFile bool // a path check was seen in this function
	guardHTTP bool // a URL check was seen in this function
}

type analyzer struct {
	py       bool
	toks     []tok
	scopes   []*scope
	out      []hit
	report   bool
	work     int             // token visits this pass (see maxWork)
	overflow int             // JS blocks opened past maxScopes, not given a scope of their own
	llm      bool            // the file imports a model SDK or agent framework
	libs     map[string]bool // which ones: langchain, litellm, oaagents, child_process, fs
	llmFuncs map[string]bool // functions in this file that return model output
	// Python state
	pendingTool  bool // last statement was a tool decorator
	toolClassInd int  // indentation of a class deriving from BaseTool, or -1
}

func analyzePyJS(src string, py bool) []hit {
	var toks []tok
	if py {
		toks = lexPython(src)
	} else {
		toks = lexJS(src)
	}
	a := &analyzer{py: py, toks: toks, libs: map[string]bool{}, llmFuncs: map[string]bool{}}
	a.detectImports()
	// helpers returning model output become sources; repeat while the set grows (bounded)
	for pass := 0; pass < 4; pass++ {
		n := len(a.llmFuncs)
		a.run(false)
		if len(a.llmFuncs) == n {
			break
		}
	}
	a.run(true)
	a.loops()
	return a.out
}

func (a *analyzer) add(rule string, line int, format string, args ...any) {
	if a.report {
		a.out = append(a.out, hit{rule: rule, line: line, msg: fmt.Sprintf(format, args...)})
	}
}

func (a *analyzer) addSev(rule, sev string, line int, format string, args ...any) {
	if a.report {
		a.out = append(a.out, hit{rule: rule, sev: sev, line: line, msg: fmt.Sprintf(format, args...)})
	}
}

// ---- imports ----

var pyLLMModules = []string{"openai", "anthropic", "google.genai", "google.generativeai", "google.cloud.aiplatform", "vertexai", "langchain",
	"langgraph", "llama_index", "litellm", "ollama", "mistralai", "cohere", "groq", "crewai", "agents", "autogen", "smolagents", "dspy",
	"together", "huggingface_hub", "pydantic_ai", "mcp", "fastmcp", "semantic_kernel", "instructor", "haystack", "openai_agents", "strands"}

var jsLLMModules = []string{"openai", "@anthropic-ai/", "@google/genai", "@google/generative-ai", "@google-cloud/vertexai",
	"@aws-sdk/client-bedrock-runtime", "langchain", "@langchain/", "ai", "@ai-sdk/", "ollama", "@mistralai/", "cohere-ai", "groq-sdk",
	"@openai/agents", "@modelcontextprotocol/sdk", "llamaindex", "genkit", "@genkit-ai/", "@mastra/"}

func modMatch(mod string, list []string, py bool) bool {
	for _, m := range list {
		if strings.HasSuffix(m, "/") {
			if strings.HasPrefix(mod, m) {
				return true
			}
		} else if mod == m || strings.HasPrefix(mod, m+"/") || py && (strings.HasPrefix(mod, m+".") || strings.HasPrefix(mod, m+"_")) {
			return true
		}
	}
	return false
}

func (a *analyzer) detectImports() {
	ts := a.toks
	note := func(mod string) {
		if mod == "boto3" {
			a.libs["boto3"] = true
			return
		}
		list := jsLLMModules
		if a.py {
			list = pyLLMModules
		}
		if modMatch(mod, list, a.py) {
			a.llm = true
		}
		switch {
		case strings.HasPrefix(mod, "langchain"), strings.HasPrefix(mod, "@langchain/"), strings.HasPrefix(mod, "langgraph"):
			a.libs["langchain"] = true
		case mod == "litellm":
			a.libs["litellm"] = true
		case mod == "agents", strings.HasPrefix(mod, "@openai/agents"):
			a.libs["oaagents"] = true
		case mod == "child_process" || mod == "node:child_process":
			a.libs["child_process"] = true
		case mod == "fs" || mod == "node:fs" || mod == "fs/promises" || mod == "node:fs/promises":
			a.libs["fs"] = true
		}
	}
	for i, t := range ts {
		if a.py && t.k == tIdent && (t.s == "import" || t.s == "from") && (i == 0 || ts[i-1].k == tNL || ts[i-1].s == ";") {
			// import a.b, c / from a.b import x
			for j := i + 1; j < len(ts) && ts[j].k != tNL; j++ {
				if ts[j].k == tIdent && (j == i+1 || ts[j-1].s == ",") {
					ch, _ := chainAt(ts, j)
					note(ch)
				}
				if t.s == "from" {
					break
				}
			}
		}
		if !a.py && t.k == tStr && i > 0 && (ts[i-1].s == "from" || ts[i-1].s == "import" || ts[i-1].s == "(" && i > 1 && (ts[i-2].s == "require" || ts[i-2].s == "import")) {
			note(t.s)
		}
	}
	if a.libs["boto3"] {
		for _, t := range ts {
			if t.k == tStr && strings.Contains(t.s, "bedrock") {
				a.llm = true
			}
		}
	}
}

// ---- token helpers ----

// chainAt returns the dotted name starting at ts[i] (a.b.c) and the index just past it.
func chainAt(ts []tok, i int) (string, int) {
	parts := []string{ts[i].s}
	j := i
	for j+2 < len(ts) && ts[j+1].s == "." && ts[j+1].k == tOp && ts[j+2].k == tIdent {
		parts = append(parts, ts[j+2].s)
		j += 2
	}
	return strings.Join(parts, "."), j + 1
}

// match returns the index of the bracket closing the one at ts[i], or len(ts)-1 when it does not close in ts.
func match(ts []tok, i int) int {
	if p := ts[i].pair; p > 0 && i+p < len(ts) {
		return i + p
	}
	return len(ts) - 1
}

// maxWork bounds token visits per analysis pass, so nested hostile input cannot make the scan quadratic.
// Ordinary files use a small fraction of it; past it the rest of the file is skipped (deterministically).
const maxWork = 8_000_000

func (a *analyzer) spend(n int) bool {
	a.work += n
	return a.work > maxWork
}

// between returns the tokens inside the bracket opened at ts[i] (to the end of ts when it never closes).
func between(ts []tok, i int) []tok {
	c := match(ts, i)
	if c <= i || ts[c].s != ")" && ts[c].s != "]" && ts[c].s != "}" {
		return ts[i+1:]
	}
	return ts[i+1 : c]
}

// splitArgs splits a call's argument tokens (between the parentheses) at top-level commas.
func (a *analyzer) splitArgs(ts []tok) [][]tok {
	if a.spend(len(ts)) {
		return nil
	}
	var out [][]tok
	d, start := 0, 0
	for j, t := range ts {
		if t.k != tOp {
			continue
		}
		switch t.s {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			d--
		case ",":
			if d == 0 {
				out = append(out, ts[start:j])
				start = j + 1
			}
		}
	}
	if start < len(ts) {
		out = append(out, ts[start:])
	}
	return out
}

// kwarg returns the value of name=... (Python) or name: ... (JS) among args, or nil.
func (a *analyzer) kwarg(args [][]tok, name string) []tok {
	sep := "="
	if !a.py {
		sep = ":"
	}
	for _, arg := range args {
		if len(arg) >= 2 && arg[0].k == tIdent && arg[0].s == name && arg[1].s == sep {
			return arg[2:]
		}
	}
	return nil
}

func isKwarg(arg []tok, py bool) bool {
	return len(arg) >= 2 && arg[0].k == tIdent && (py && arg[1].s == "=" || !py && arg[1].s == ":")
}

func positional(args [][]tok, py bool, n int) []tok {
	i := 0
	for _, a := range args {
		if isKwarg(a, py) {
			continue
		}
		if i == n {
			return a
		}
		i++
	}
	return nil
}

func lastSeg(chain string) string {
	if i := strings.LastIndexByte(chain, '.'); i >= 0 {
		return chain[i+1:]
	}
	return chain
}

func segBefore(chain string) string {
	parts := strings.Split(chain, ".")
	if len(parts) < 2 {
		return ""
	}
	return parts[len(parts)-2]
}

func hasSuffixSeg(chain, pat string) bool {
	n := len(chain) - len(pat)
	return strings.HasSuffix(chain, pat) && (n == 0 || n > 0 && chain[n-1] == '.')
}

func norm(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "")) }

func isTrue(ts []tok) bool  { return len(ts) == 1 && (ts[0].s == "True" || ts[0].s == "true") }
func isFalse(ts []tok) bool { return len(ts) == 1 && (ts[0].s == "False" || ts[0].s == "false") }

// ---- sources and sanitizers ----

var llmCallSuffixes = []string{"chat.completions.create", "chat.completions.parse", "chat.completions.stream", "completions.create",
	"responses.create", "responses.parse", "responses.stream", "messages.create", "messages.parse", "messages.stream",
	"generate_content", "generate_content_async", "generateContent", "generateContentStream", "invoke_model", "converse", "converse_stream",
	"litellm.completion", "litellm.acompletion", "ollama.chat", "ollama.generate", "chat.complete", "chat.complete_async", "chat_completion",
	"text_generation", "generateText", "generateObject", "streamText", "streamObject", "kickoff", "kickoff_async", "Runner.run",
	"Runner.run_sync", "run_sync", "useChat", "useCompletion", "useAssistant", "useObject", "chat.send"}

func (a *analyzer) isSource(chain string, args []tok) bool {
	for _, s := range llmCallSuffixes {
		if hasSuffixSeg(chain, s) {
			// "converse", "kickoff" and run_sync are generic words: need a receiver
			if (s == "converse" || s == "kickoff" || s == "run_sync" || s == "chat.send") && !strings.Contains(chain, ".") {
				return false
			}
			return true
		}
	}
	ls := lastSeg(chain)
	if a.llmFuncs[ls] && (chain == ls || segBefore(chain) == "self" || segBefore(chain) == "this") {
		return true
	}
	if a.libs["langchain"] && strings.Contains(chain, ".") {
		switch ls {
		case "invoke", "ainvoke", "stream", "astream", "batch", "abatch", "predict", "apredict":
			return true
		}
	}
	if a.libs["litellm"] && (chain == "completion" || chain == "acompletion") {
		return true
	}
	if a.libs["oaagents"] && chain == "run" {
		return true
	}
	if strings.Contains(strings.ToLower(segBefore(chain)), "agent") && (ls == "run" || ls == "arun" || ls == "invoke" || ls == "ainvoke") {
		return true
	}
	if ls == "send" { // AWS SDK v3: client.send(new InvokeModelCommand(...))
		for _, t := range args {
			if t.k == tIdent && (strings.HasPrefix(t.s, "InvokeModel") || strings.HasPrefix(t.s, "Converse")) {
				return true
			}
		}
	}
	return false
}

var userChainPrefixes = []string{"request.args", "request.form", "request.json", "request.values", "request.data", "request.get_json",
	"request.GET", "request.POST", "request.query_params", "request.body", "req.body", "req.query", "req.params", "req.json",
	"request.formData", "ctx.request.body", "ctx.query", "searchParams.get", "event.body"}

func userChain(chain string) bool {
	for _, p := range userChainPrefixes {
		if chain == p || strings.HasPrefix(chain, p+".") {
			return true
		}
	}
	return false
}

// userName reports a variable that by its name holds what the end user typed.
func userName(s string) bool {
	switch norm(lastSeg(s)) {
	case "userinput", "usermessage", "userquery", "userprompt", "userquestion", "userrequest", "usertext", "usercontent", "usermsg":
		return true
	}
	return false
}

var sanitizers = map[string]bool{"int": true, "float": true, "len": true, "bool": true, "quote": true, "escape": true, "clean": true,
	"sanitize": true, "parseInt": true, "parseFloat": true, "Number": true, "Boolean": true, "encodeURIComponent": true, "encodeURI": true,
	"escapeHtml": true, "escapeHTML": true, "sanitizeHtml": true, "encode": true, "hash": true, "sha256": true, "md5": true, "uuid4": true,
	"secure_filename": true, "basename": true, "isinstance": true, "type": true, "count": true, "getsizeof": true}

// mask is the taint carried by an expression.
func (a *analyzer) mask(ts []tok) uint8 {
	var m uint8
	if a.spend(len(ts)) {
		return 0
	}
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.k == tStr {
			if !t.tagged {
				for _, h := range t.interp {
					m |= a.mask(h)
				}
			}
			continue
		}
		if t.k != tIdent || i > 0 && ts[i-1].s == "." && ts[i-1].k == tOp {
			continue
		}
		chain, end := chainAt(ts, i)
		if end < len(ts) && ts[end].s == "(" {
			close := match(ts, end)
			if sanitizers[lastSeg(chain)] {
				i = close
				continue
			}
			if a.llm && a.isSource(chain, ts[end:close+1]) {
				m |= kLLM
			}
			if chain == "input" && a.py {
				m |= kUser
			}
		}
		// keyword names (f(x=...), {key: ...}) are not values
		if end < len(ts) && (a.py && ts[end].s == "=" || !a.py && ts[end].s == ":" && i > 0 && (ts[i-1].s == "{" || ts[i-1].s == ",")) {
			i = end - 1
			continue
		}
		if userChain(chain) {
			m |= kUser
		}
		m |= a.lookup(chain)
		i = end - 1
	}
	return m
}

func (a *analyzer) lookup(chain string) uint8 {
	var m uint8
	for p := chain; ; {
		for _, s := range a.scopes {
			m |= s.vars[p]
		}
		i := strings.LastIndexByte(p, '.')
		if i < 0 {
			return m
		}
		p = p[:i]
	}
}

func (a *analyzer) set(name string, m uint8, or bool) {
	if name == "" || name == "_" {
		return
	}
	top := a.scopes[len(a.scopes)-1]
	if or {
		top.vars[name] |= m
		return
	}
	for _, s := range a.scopes {
		delete(s.vars, name)
	}
	if m != 0 {
		top.vars[name] = m
	}
}

// hasSourceCall reports a model call among ts (scope-independent).
func (a *analyzer) hasSourceCall(ts []tok) bool {
	if !a.llm || a.spend(len(ts)) {
		return false
	}
	for i := 0; i < len(ts); i++ {
		if ts[i].k == tIdent && (i == 0 || ts[i-1].s != ".") {
			chain, end := chainAt(ts, i)
			if end < len(ts) && ts[end].s == "(" && a.isSource(chain, ts[end:match(ts, end)+1]) {
				return true
			}
			i = end - 1
		}
	}
	return false
}

// ---- driving: statements and scopes ----

func (a *analyzer) run(report bool) {
	a.report = report
	a.out = nil
	a.work, a.overflow = 0, 0
	a.scopes = []*scope{{vars: map[string]uint8{}, indent: -1}}
	a.pendingTool, a.toolClassInd = false, -1
	if a.py {
		a.runPy()
	} else {
		a.runJS()
	}
}

func (a *analyzer) runPy() {
	start := 0
	for i := 0; i <= len(a.toks); i++ {
		if i < len(a.toks) && a.toks[i].k != tNL && a.toks[i].s != ";" {
			continue
		}
		if i > start && a.work <= maxWork {
			a.pyStmt(a.toks[start:i])
		}
		start = i + 1
	}
}

func (a *analyzer) pyStmt(ts []tok) {
	ind := ts[0].indent
	// leave functions whose body ended
	for len(a.scopes) > 1 && a.scopes[len(a.scopes)-1].indent >= ind {
		a.scopes = a.scopes[:len(a.scopes)-1]
	}
	if a.toolClassInd >= 0 && ind <= a.toolClassInd && ts[0].s != "@" {
		a.toolClassInd = -1
	}
	first := ts[0].s
	if first == "async" && len(ts) > 1 {
		first = ts[1].s
	}
	switch {
	case first == "@" && len(ts) > 1:
		ch, _ := chainAt(ts, 1)
		switch lastSeg(ch) {
		case "tool", "function_tool", "tool_plain", "call_tool", "kernel_function", "ai_function", "register_tool":
			a.pendingTool = true
		}
		a.staticPy(ts)
		return
	case first == "class":
		for _, t := range ts {
			if t.k == tIdent && (t.s == "BaseTool" || t.s == "StructuredTool") {
				a.toolClassInd = ind
			}
		}
		a.pendingTool = false
		return
	case first == "def":
		di := 0
		if ts[0].s == "async" {
			di = 1
		}
		name := ""
		if di+1 < len(ts) && ts[di+1].k == tIdent {
			name = ts[di+1].s
		}
		sc := &scope{vars: map[string]uint8{}, indent: ind, fn: name, isFunc: true}
		if len(a.scopes) < maxScopes {
			a.scopes = append(a.scopes, sc)
		}
		tool := a.pendingTool || a.toolClassInd >= 0 && ind > a.toolClassInd && (name == "_run" || name == "_arun")
		a.pendingTool = false
		if tool && di+2 < len(ts) && ts[di+2].s == "(" {
			for _, p := range a.splitArgs(between(ts, di+2)) {
				for len(p) > 0 && (p[0].s == "*" || p[0].s == "**") {
					p = p[1:]
				}
				if len(p) == 0 || p[0].k != tIdent {
					continue
				}
				switch p[0].s {
				case "self", "cls", "ctx", "context", "run_context", "wrapper":
					continue
				}
				sc.vars[p[0].s] = kTool
			}
		}
		// a one-line body after the colon
		if c := topLevel(ts, ":"); c >= 0 && c+1 < len(ts) {
			a.pyBody(ts[c+1:])
		}
		return
	}
	a.pendingTool = false
	a.pyBody(ts)
}

// topLevel returns the index of the first op s outside brackets, or -1.
func topLevel(ts []tok, s string) int {
	d := 0
	for i, t := range ts {
		if t.k != tOp {
			continue
		}
		switch t.s {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			d--
		default:
			if d == 0 && t.s == s {
				return i
			}
		}
	}
	return -1
}

func (a *analyzer) pyBody(ts []tok) {
	a.guards(ts)
	first := ts[0].s
	switch {
	case first == "return" && len(ts) > 1:
		if a.mask(ts[1:])&kLLM != 0 {
			a.markFuncReturnsLLM()
		}
	case first == "for" || first == "async" && len(ts) > 1 && ts[1].s == "for":
		// for TARGETS in EXPR:
		in := -1
		for i, t := range ts {
			if t.k == tIdent && t.s == "in" {
				in = i
				break
			}
		}
		if in > 0 {
			end := len(ts)
			if c := topLevel(ts[in:], ":"); c >= 0 {
				end = in + c
			}
			if m := a.mask(ts[in+1 : end]); m != 0 {
				for _, t := range ts[:in] {
					if t.k == tIdent && t.s != "for" && t.s != "async" {
						a.set(t.s, m, false)
					}
				}
			}
		}
	case first == "with" || first == "async" && len(ts) > 1 && ts[1].s == "with":
		for i, t := range ts {
			if t.k == tIdent && t.s == "as" && i+1 < len(ts) && ts[i+1].k == tIdent {
				if m := a.mask(ts[:i]); m != 0 {
					a.set(ts[i+1].s, m, false)
				}
			}
		}
	default:
		eq, or := -1, false
		for _, op := range []string{"=", "+=", ":="} {
			if i := topLevel(ts, op); i >= 0 && (eq < 0 || i < eq) {
				eq, or = i, op == "+="
			}
		}
		if eq > 0 {
			rhs := ts[eq+1:]
			m := a.mask(rhs)
			for _, target := range a.splitArgs(ts[:eq]) {
				if len(target) > 0 && target[0].k == tIdent {
					name, end := chainAt(target, 0)
					if end < len(target) && target[end].s == "[" { // d["k"] = x taints d
						or = true
					}
					a.set(name, m, or)
					a.promptChecks(ts, name, rhs)
				}
			}
		}
	}
	a.promptChecks(ts, "", nil)
	a.sinks(ts)
	a.staticPy(ts)
}

func (a *analyzer) markFuncReturnsLLM() {
	for i := len(a.scopes) - 1; i >= 0; i-- {
		if a.scopes[i].isFunc {
			if a.scopes[i].fn != "" {
				a.llmFuncs[a.scopes[i].fn] = true
			}
			return
		}
	}
}

var fileGuards = map[string]bool{"resolve": true, "realpath": true, "abspath": true, "is_relative_to": true, "commonpath": true, "startswith": true,
	"startsWith": true, "relative": true, "secure_filename": true, "safe_join": true, "OpenRoot": true}
var httpGuards = map[string]bool{"urlparse": true, "urlsplit": true, "hostname": true, "netloc": true, "host": true, "origin": true}

func (a *analyzer) guards(ts []tok) {
	sc := a.funcScope()
	if sc == nil {
		return
	}
	for _, t := range ts {
		if t.k != tIdent {
			continue
		}
		if fileGuards[t.s] {
			sc.guardFile = true
		}
		l := strings.ToLower(t.s)
		if httpGuards[t.s] || strings.Contains(l, "allow") || strings.Contains(l, "whitelist") {
			sc.guardHTTP = true
		}
	}
}

func (a *analyzer) funcScope() *scope {
	for i := len(a.scopes) - 1; i >= 0; i-- {
		if a.scopes[i].isFunc {
			return a.scopes[i]
		}
	}
	return nil
}

// ---- JavaScript / TypeScript ----

var jsDeclKw = map[string]bool{"const": true, "let": true, "var": true, "export": true, "declare": true, "readonly": true}
var jsTypeKw = map[string]bool{"string": true, "number": true, "boolean": true, "any": true, "unknown": true, "void": true, "async": true,
	"await": true, "function": true, "Promise": true, "Record": true, "Array": true, "null": true, "undefined": true}

func (a *analyzer) runJS() {
	ts := a.toks
	var stack []bool // per open brace: true for a block
	start := 0
	depth := 0 // ( [ and expression { inside the current statement
	flush := func(end int, block bool) {
		if a.work > maxWork {
			// over budget: stop analysing, keep the brace bookkeeping consistent
			start, depth = end+1, 0
			return
		}
		if end > start {
			a.jsStmt(ts[start:end], block)
		} else if block {
			a.jsStmt(nil, true)
		}
		start = end + 1
		depth = 0
	}
	for i := 0; i < len(ts); i++ {
		t := ts[i]
		if t.k == tNL {
			if depth == 0 && i > start && !continues(ts, start, i) {
				flush(i, false)
			} else if i == start {
				start = i + 1
			}
			continue
		}
		if t.k != tOp {
			continue
		}
		switch t.s {
		case ";":
			if depth == 0 {
				flush(i, false)
			}
		case "(", "[":
			depth++
		case ")", "]":
			if depth > 0 {
				depth--
			}
		case "{":
			if a.isBlock(ts, start, i) {
				stack = append(stack, true)
				flush(i, true)
			} else {
				stack = append(stack, false)
				depth++
			}
		case "}":
			isBlk := len(stack) > 0 && stack[len(stack)-1]
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if isBlk {
				flush(i, false)
				a.popJS()
			} else if depth > 0 {
				depth--
			}
		}
	}
	flush(len(ts), false)
}

// continues reports whether the statement ts[start:nl] carries on past the line break at nl.
func continues(ts []tok, start, nl int) bool {
	last := ts[nl-1]
	if last.k == tOp && last.s != ")" && last.s != "]" && last.s != "}" {
		return true
	}
	for j := nl + 1; j < len(ts); j++ {
		if ts[j].k == tNL {
			continue
		}
		n := ts[j]
		return n.k == tOp && (n.s == "." || n.s == "?" || n.s == ":" || n.s == "+" || n.s == "||" || n.s == "&&" || n.s == "??" || n.s == "=>" || n.s == "=")
	}
	return false
}

// isBlock decides whether the '{' at i opens a code block (true) or an object literal / JSX expression.
func (a *analyzer) isBlock(ts []tok, start, i int) bool {
	p := i - 1
	for p >= start && ts[p].k == tNL {
		p--
	}
	if p < start {
		return true // a bare block at statement start
	}
	prev := ts[p]
	switch {
	case prev.k == tOp && (prev.s == ")" || prev.s == "=>"):
		// `=> {` and `) {` open blocks, but not inside a type annotation `(): {a: string}` (rare; accept)
		return true
	case prev.k == tIdent && (prev.s == "else" || prev.s == "try" || prev.s == "finally" || prev.s == "do"):
		return true
	}
	if start < len(ts) {
		switch ts[start].s {
		case "class", "interface", "enum", "namespace", "module":
			return true
		case "export", "abstract", "declare":
			if start+1 < len(ts) && (ts[start+1].s == "class" || ts[start+1].s == "interface" || ts[start+1].s == "enum" || ts[start+1].s == "abstract" || ts[start+1].s == "default" && start+2 < len(ts) && ts[start+2].s == "class") {
				return true
			}
		}
	}
	return false
}

var toolMarkers = map[string]bool{"tool": true, "registerTool": true, "DynamicTool": true, "DynamicStructuredTool": true, "createTool": true,
	"defineTool": true, "addTool": true, "FunctionTool": true, "betaZodTool": true}
var iterMethods = map[string]bool{"map": true, "forEach": true, "filter": true, "flatMap": true, "find": true, "some": true, "every": true, "reduce": true, "then": true}

// jsStmt handles one statement. block is true when it ends at a '{' that opens a block.
func (a *analyzer) jsStmt(ts []tok, block bool) {
	var pending map[string]uint8
	fn, isFunc := "", false
	if len(ts) > 0 {
		a.guards(ts)
		pending = a.arrowParams(ts, block)
		if block {
			fn, isFunc = jsFuncName(ts)
		}
		a.jsBody(ts)
	}
	if block {
		sc := &scope{vars: map[string]uint8{}, fn: fn, isFunc: isFunc}
		for k, v := range pending {
			sc.vars[k] = v
		}
		if len(a.scopes) >= maxScopes {
			a.overflow++
			return
		}
		a.scopes = append(a.scopes, sc)
	}
}

func (a *analyzer) popJS() {
	if a.overflow > 0 {
		a.overflow--
		return
	}
	if len(a.scopes) > 1 {
		a.scopes = a.scopes[:len(a.scopes)-1]
	}
}

// maxScopes bounds nesting depth tracked, so every variable lookup stays cheap on hostile nesting.
const maxScopes = 256

// jsFuncName names the function a block belongs to, and whether the block is a function body at all.
func jsFuncName(ts []tok) (string, bool) {
	last := ts[len(ts)-1]
	for i, t := range ts {
		if t.k == tIdent && t.s == "function" {
			if i+1 < len(ts) && ts[i+1].k == tIdent {
				return ts[i+1].s, true
			}
			if i >= 2 && ts[i-1].s == "=" { // const f = function () {
				return ts[i-2].s, true
			}
			return "", true
		}
	}
	if last.s == "=>" {
		// const name = async (..) => {   or   name: async (..) => {
		for i := 0; i+1 < len(ts); i++ {
			if ts[i].k == tIdent && (ts[i+1].s == "=" || ts[i+1].s == ":") && !jsDeclKw[ts[i].s] {
				return ts[i].s, true
			}
		}
		return "", true
	}
	if last.s == ")" {
		switch ts[0].s {
		case "if", "for", "while", "switch", "catch", "with":
			return "", false
		}
		// method shorthand: [async|static|get|set] name(..) {
		for i := 0; i+1 < len(ts); i++ {
			if ts[i].k == tIdent && ts[i+1].s == "(" {
				switch ts[i].s {
				case "async", "static", "get", "set", "public", "private", "protected":
					continue
				}
				return ts[i].s, true
			}
		}
	}
	return "", false
}

// arrowParams returns the parameters of a function opened at the end of this statement (or inline arrows in
// it) that carry taint: tool handler arguments, or callback items of a tainted array (msgs.map(m => ...)).
func (a *analyzer) arrowParams(ts []tok, block bool) map[string]uint8 {
	tool := false
	for i, t := range ts {
		if t.k == tIdent && toolMarkers[t.s] && i+1 < len(ts) && (ts[i+1].s == "(" || ts[i+1].s == "<") {
			tool = true
		}
	}
	out := map[string]uint8{}
	for i, t := range ts {
		isArrow := t.k == tOp && t.s == "=>"
		isMethod := block && i == len(ts)-1 && t.s == ")"
		if !isArrow && !isMethod {
			continue
		}
		var params []tok
		pe := i
		if isArrow {
			pe = i - 1
		}
		if pe < 0 {
			continue
		}
		ps := pe
		switch {
		case ts[pe].s == ")":
			ps = pe + ts[pe].pair
			if ts[pe].pair >= 0 || ps < 0 {
				continue
			}
			params = ts[ps+1 : pe]
		case ts[pe].k == tIdent:
			params = ts[pe : pe+1]
		default:
			continue
		}
		var m uint8
		if tool {
			m = kTool
		}
		// callback of a tainted receiver: recv.map((x) => ...)
		for j := ps - 1; j >= 1; j-- {
			if ts[j].s == "(" && ts[j-1].k == tIdent && iterMethods[ts[j-1].s] && j >= 2 && ts[j-2].s == "." {
				k := j - 3
				for k > 0 && (ts[k-1].s == "." || ts[k].s == ".") {
					k--
				}
				if k >= 0 && ts[k].k == tIdent {
					ch, _ := chainAt(ts, k)
					m |= a.lookup(strings.TrimSuffix(ch, "."+ts[j-1].s))
				}
				break
			}
			if ts[j].s != "(" && ts[j].s != "async" {
				break
			}
		}
		if m == 0 {
			continue
		}
		for j, p := range params {
			if p.k != tIdent || jsTypeKw[p.s] || j > 0 && params[j-1].s == ":" && (j <= 1 || params[j-2].s != "{") {
				continue
			}
			if j+1 < len(params) && params[j+1].s == ":" && j > 0 && params[j-1].s != "(" && params[j-1].s != "," && params[j-1].s != "{" {
				continue
			}
			if isArrow && (!block || i != len(ts)-1) {
				a.set(p.s, m, true) // expression-bodied arrow: the param lives in this statement
			} else {
				out[p.s] |= m
			}
		}
	}
	return out
}

func (a *analyzer) jsBody(ts []tok) {
	first := ts[0].s
	switch {
	case first == "return" && len(ts) > 1:
		if a.mask(ts[1:])&kLLM != 0 {
			a.markFuncReturnsLLM()
		}
	case first == "for" && len(ts) > 2:
		// for (const x of EXPR)
		for i, t := range ts {
			if t.k == tIdent && (t.s == "of" || t.s == "in") {
				end := len(ts)
				if ts[end-1].s == ")" {
					end--
				}
				if m := a.mask(ts[i+1 : end]); m != 0 {
					for _, v := range ts[2:i] {
						if v.k == tIdent && !jsDeclKw[v.s] && v.s != "await" {
							a.set(v.s, m, false)
						}
					}
				}
				break
			}
		}
	default:
		eq := topLevel(ts, "=")
		or := false
		if pe := topLevel(ts, "+="); pe >= 0 && (eq < 0 || pe < eq) {
			eq, or = pe, true
		}
		if eq > 0 {
			lhs, rhs := ts[:eq], ts[eq+1:]
			for len(lhs) > 0 && jsDeclKw[lhs[0].s] {
				lhs = lhs[1:]
			}
			m := a.mask(rhs)
			if len(lhs) > 0 && (lhs[0].s == "{" || lhs[0].s == "[") {
				// destructuring: every bound name (not the keys of renames)
				for j, t := range lhs {
					if t.k == tIdent && (j+1 >= len(lhs) || lhs[j+1].s != ":") && !jsTypeKw[t.s] {
						a.set(t.s, m, or)
					}
				}
			} else if len(lhs) > 0 && lhs[0].k == tIdent {
				name, end := chainAt(lhs, 0)
				if end < len(lhs) && lhs[end].s == "[" {
					or = true
				}
				a.set(name, m, or)
				a.promptChecks(ts, name, rhs)
				// assigning model output to innerHTML or outerHTML
				if ls := lastSeg(name); (ls == "innerHTML" || ls == "outerHTML") && m&(kLLM|kTool) != 0 {
					a.add("code/llm-output-html", lhs[0].line, "%s is set from model output, so markup in the answer runs in the page", ls)
				}
			}
		}
	}
	a.promptChecks(ts, "", nil)
	a.sinks(ts)
	a.staticJS(ts)
}
