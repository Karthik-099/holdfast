package codescan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// goLLMImports are module path prefixes of model SDKs and agent frameworks; a file importing none of them gets
// only rules that need no model context.
var goLLMImports = []string{"github.com/openai/openai-go", "github.com/sashabaranov/go-openai", "github.com/anthropics/anthropic-sdk-go",
	"google.golang.org/genai", "github.com/google/generative-ai-go", "github.com/aws/aws-sdk-go-v2/service/bedrockruntime",
	"github.com/tmc/langchaingo", "github.com/mark3labs/mcp-go", "github.com/modelcontextprotocol/go-sdk", "github.com/firebase/genkit",
	"github.com/cloudwego/eino", "github.com/ollama/ollama/api", "github.com/liushuangls/go-anthropic"}

// goSourceMethods return model output. "New" counts only on a Completions, Messages or Responses service.
var goSourceMethods = map[string]bool{"CreateChatCompletion": true, "CreateCompletion": true, "GenerateContent": true, "InvokeModel": true,
	"Converse": true, "GenerateFromSinglePrompt": true, "CreateMessages": true, "SendMessage": true}

var goToolRegistrars = map[string]bool{"AddTool": true, "AddTools": true, "RegisterTool": true, "NewTool": false}

type goFile struct {
	fset  *token.FileSet
	llm   bool
	out   []hit
	tools map[string]bool // functions registered as tool handlers by name
	work  int             // AST nodes visited by nested walks (see maxWork)
}

func analyzeGo(name string, data []byte) []hit {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, data, parser.SkipObjectResolution)
	if err != nil {
		return nil // not valid Go: nothing to say deterministically
	}
	g := &goFile{fset: fset, tools: map[string]bool{}}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		for _, pre := range goLLMImports {
			if strings.HasPrefix(p, pre) {
				g.llm = true
			}
		}
	}
	if !g.llm {
		return nil // every Go rule needs model context
	}
	// handlers passed to AddTool by name: their parameters are chosen by the model
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && goToolRegistrars[callName(c)] {
			for _, a := range c.Args {
				if id, ok := a.(*ast.Ident); ok {
					g.tools[id.Name] = true
				}
			}
		}
		return true
	})
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		t := map[string]uint8{}
		if g.tools[fd.Name.Name] {
			taintParams(fd.Type, t)
		}
		g.walk(fd.Body, t)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if kv, ok := n.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "InsecureSkipVerify" {
				if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "true" {
					g.add("code/llm-tls-disabled", kv, "InsecureSkipVerify: true in a file that calls a model API")
				}
			}
		}
		return true
	})
	return g.out
}

func (g *goFile) add(rule string, n ast.Node, msg string) {
	g.out = append(g.out, hit{rule: rule, line: g.fset.Position(n.Pos()).Line, msg: msg})
}

// taintParams marks every parameter except a context.Context as model-chosen.
func taintParams(ft *ast.FuncType, t map[string]uint8) {
	if ft.Params == nil {
		return
	}
	for _, p := range ft.Params.List {
		if sel, ok := p.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Context" {
			continue
		}
		for _, n := range p.Names {
			t[n.Name] |= kTool
		}
	}
}

// callName is the called function or method name.
func callName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.IndexExpr: // generic instantiation: mcp.AddTool[In, Out](...)
		if s, ok := f.X.(*ast.SelectorExpr); ok {
			return s.Sel.Name
		}
	case *ast.IndexListExpr:
		if s, ok := f.X.(*ast.SelectorExpr); ok {
			return s.Sel.Name
		}
	}
	return ""
}

// qualName is pkg.Func for a package-qualified call, else "".
func qualName(c *ast.CallExpr) string {
	if s, ok := c.Fun.(*ast.SelectorExpr); ok {
		if id, ok := s.X.(*ast.Ident); ok {
			return id.Name + "." + s.Sel.Name
		}
	}
	return ""
}

func exprChain(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if c := exprChain(x.X); c != "" {
			return c + "." + x.Sel.Name
		}
	}
	return ""
}

func isGoSource(c *ast.CallExpr) bool {
	n := callName(c)
	if goSourceMethods[n] {
		return true
	}
	if n == "New" || n == "NewStreaming" {
		if s, ok := c.Fun.(*ast.SelectorExpr); ok {
			ch := exprChain(s.X)
			return strings.HasSuffix(ch, "Completions") || strings.HasSuffix(ch, "Messages") || strings.HasSuffix(ch, "Responses")
		}
	}
	return false
}

var goSanitizers = map[string]bool{"html.EscapeString": true, "template.HTMLEscapeString": true, "url.QueryEscape": true, "url.PathEscape": true,
	"strconv.Atoi": true, "strconv.ParseInt": true, "strconv.ParseFloat": true, "strconv.ParseBool": true, "len": true}

// mask is the taint carried by expression e.
func (g *goFile) mask(e ast.Node, t map[string]uint8) uint8 {
	var m uint8
	ast.Inspect(e, func(n ast.Node) bool {
		if g.work++; g.work > maxWork {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if goSanitizers[qualName(x)] || goSanitizers[callName(x)] && qualName(x) == "" {
				return false
			}
			if isGoSource(x) {
				m |= kLLM
			}
		case *ast.SelectorExpr:
			if ch := exprChain(x); ch != "" {
				for p := ch; ; {
					m |= t[p]
					i := strings.LastIndexByte(p, '.')
					if i < 0 {
						break
					}
					p = p[:i]
				}
				return false
			}
		case *ast.Ident:
			m |= t[x.Name]
		}
		return true
	})
	return m
}

func setTaint(t map[string]uint8, lhs ast.Expr, m uint8, op token.Token) {
	ch := exprChain(lhs)
	if ch == "" || ch == "_" {
		return
	}
	switch {
	case op == token.ADD_ASSIGN:
		t[ch] |= m
	case m != 0:
		t[ch] = m
	default:
		delete(t, ch)
	}
}

var goDBMethods = map[string]bool{"Query": true, "QueryContext": true, "QueryRow": true, "QueryRowContext": true, "Exec": true, "ExecContext": true, "Raw": true}
var goFileFuncs = map[string]bool{"os.ReadFile": true, "os.Open": true, "os.OpenFile": true, "os.WriteFile": true, "os.Create": true, "os.Remove": true, "os.RemoveAll": true, "os.ReadDir": true}
var goHTTPFuncs = map[string]bool{"http.Get": true, "http.Post": true, "http.Head": true, "http.PostForm": true}

// walk visits a function body in source order, propagating taint through assignments and checking sinks.
func (g *goFile) walk(body ast.Node, t map[string]uint8) {
	guardFile, guardHTTP := false, false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				var m uint8
				if len(x.Rhs) == len(x.Lhs) {
					m = g.mask(x.Rhs[i], t)
				} else if len(x.Rhs) == 1 {
					m = g.mask(x.Rhs[0], t)
				}
				setTaint(t, l, m, x.Tok)
			}
		case *ast.ValueSpec:
			for i, l := range x.Names {
				if i < len(x.Values) {
					setTaint(t, l, g.mask(x.Values[i], t), token.DEFINE)
				} else if len(x.Values) == 1 {
					setTaint(t, l, g.mask(x.Values[0], t), token.DEFINE)
				}
			}
		case *ast.RangeStmt:
			if m := g.mask(x.X, t); m != 0 {
				if x.Key != nil {
					setTaint(t, x.Key, m, token.DEFINE)
				}
				if x.Value != nil {
					setTaint(t, x.Value, m, token.DEFINE)
				}
			}
		case *ast.ForStmt:
			if x.Cond == nil && g.hasGoSource(x.Body) && !g.mentionsLimit(x.Body) {
				g.add("code/agent-loop-unbounded", x, "for {} loop calls the model with no iteration cap in sight")
			}
		case *ast.CallExpr:
			// a tool handler passed inline: its parameters are model-chosen
			if goToolRegistrars[callName(x)] {
				for _, a := range x.Args {
					if fl, ok := a.(*ast.FuncLit); ok {
						taintParams(fl.Type, t)
					}
				}
			}
			q, name := qualName(x), callName(x)
			switch q {
			case "filepath.Rel", "filepath.IsLocal", "strings.HasPrefix", "filepath.EvalSymlinks", "os.OpenRoot":
				guardFile = true
			case "url.Parse", "url.ParseRequestURI":
				guardHTTP = true
			}
			g.goSink(x, q, name, t, guardFile, guardHTTP)
		}
		return true
	})
}

func (g *goFile) goSink(c *ast.CallExpr, q, name string, t map[string]uint8, guardFile, guardHTTP bool) {
	argMask := func(i int) uint8 {
		if i < len(c.Args) {
			return g.mask(c.Args[i], t)
		}
		return 0
	}
	all := uint8(0)
	for i := range c.Args {
		all |= argMask(i)
	}
	switch {
	case q == "exec.Command" || q == "exec.CommandContext":
		if all&kTool != 0 {
			g.add("code/agent-tool-shell", c, q+" runs a command built from a model-chosen tool argument")
		} else if all&kLLM != 0 {
			g.add("code/llm-output-exec", c, q+" runs a command built from model output")
		}
	case q == "template.HTML":
		if all&(kLLM|kTool) != 0 {
			g.add("code/llm-output-html", c, "template.HTML marks model output as safe HTML, so it is rendered unescaped")
		}
	case goDBMethods[name]:
		i := 0
		if strings.HasSuffix(name, "Context") {
			i = 1
		}
		if argMask(i)&(kLLM|kTool) != 0 {
			g.add("code/llm-output-sql", c, name+" runs SQL built from model output")
		}
	case goHTTPFuncs[q] || q == "http.NewRequest" || q == "http.NewRequestWithContext":
		i := 0
		switch q {
		case "http.NewRequest":
			i = 1
		case "http.NewRequestWithContext":
			i = 2
		}
		if argMask(i)&(kLLM|kTool) != 0 && !guardHTTP {
			g.add("code/agent-tool-ssrf", c, q+" fetches a URL the model chose")
		}
	case goFileFuncs[q]:
		if argMask(0)&kTool != 0 && !guardFile {
			g.add("code/agent-tool-file-access", c, q+" uses a path from a model-chosen tool argument without checking it stays in an allowed directory")
		}
	}
}

func (g *goFile) hasGoSource(n ast.Node) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if g.work++; g.work > maxWork {
			return false
		}
		if c, ok := x.(*ast.CallExpr); ok && isGoSource(c) {
			found = true
		}
		return !found
	})
	return found
}

func (g *goFile) mentionsLimit(n ast.Node) bool {
	found := false
	ast.Inspect(n, func(x ast.Node) bool {
		if g.work++; g.work > maxWork {
			found = true // over budget: assume a limit rather than report a guess
		}
		if id, ok := x.(*ast.Ident); ok && limitWord(id.Name) {
			found = true
		}
		return !found
	})
	return found
}

// limitWord reports an identifier that suggests a loop bound (maxTurns, MAX_STEPS, iterationLimit, budget).
func limitWord(s string) bool {
	s = strings.ToLower(s)
	return strings.Contains(s, "max") || strings.Contains(s, "limit") || strings.Contains(s, "budget")
}
