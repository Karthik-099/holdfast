package codescan

import "strings"

// A tiny tokenizer for Python and JavaScript/TypeScript. It only has to be right about what is code and what is a
// comment or string, so a rule never fires on text inside either; everything else is a flat token stream.

type kind uint8

const (
	tIdent kind = iota
	tStr        // string literal; s is the body, interp holds the tokens of f-string / template-literal holes
	tNum
	tOp
	tNL // a line break outside brackets (Python: a logical line end)
)

type tok struct {
	k      kind
	s      string
	line   int
	indent int     // Python: indentation of the logical line this token starts (only on its first token)
	interp [][]tok // holes of an f-string or template literal, each tokenized
	tagged bool    // JS: template literal right after an identifier (sql`...`), whose holes are parameters
	pair   int     // offset to the matching bracket: positive on an opener, negative on a closer, 0 unmatched
}

// pairUp links matching brackets, so finding a closing bracket is O(1) however hostile the nesting.
func pairUp(ts []tok) {
	var stack []int
	for i, t := range ts {
		if t.k != tOp {
			continue
		}
		switch t.s {
		case "(", "[", "{":
			stack = append(stack, i)
		case ")", "]", "}":
			if n := len(stack); n > 0 {
				o := stack[n-1]
				stack = stack[:n-1]
				ts[o].pair, ts[i].pair = i-o, o-i
			}
		}
	}
}

// maxNest bounds recursion into template-literal and f-string holes, so hostile nesting cannot exhaust the stack.
const maxNest = 16

type lexer struct {
	src   string
	i     int
	line  int
	py    bool
	nest  int
	toks  []tok
	depth int // () [] {} depth, for Python logical lines
}

func lexPython(src string) []tok { return lexAll(src, true) }
func lexJS(src string) []tok     { return lexAll(src, false) }

func lexAll(src string, py bool) []tok {
	l := &lexer{src: src, line: 1, py: py}
	l.run(false)
	pairUp(l.toks)
	return l.toks
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// regexOK reports whether a '/' here starts a regular expression literal rather than a division (JS).
func (l *lexer) regexOK() bool {
	for j := len(l.toks) - 1; j >= 0; j-- {
		t := l.toks[j]
		switch t.k {
		case tNL:
			continue
		case tNum, tStr:
			return false
		case tIdent:
			switch t.s {
			case "return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "instanceof", "yield", "await":
				return true
			}
			return false
		case tOp:
			return t.s != ")" && t.s != "]" && t.s != "}"
		}
	}
	return true
}

func (l *lexer) emit(t tok) { l.toks = append(l.toks, t) }

// run lexes until EOF, or with stopAtBrace until the '}' closing a string hole, and returns.
func (l *lexer) run(stopAtBrace bool) {
	braces := 0
	lineStart := true
	indent := 0
	for l.i < len(l.src) {
		c := l.src[l.i]
		if lineStart && l.py && !stopAtBrace {
			// measure indentation of a new logical line
			indent = 0
			for l.i < len(l.src) && (l.src[l.i] == ' ' || l.src[l.i] == '\t') {
				if l.src[l.i] == '\t' {
					indent += 8 - indent%8
				} else {
					indent++
				}
				l.i++
			}
			if l.i >= len(l.src) {
				break
			}
			c = l.src[l.i]
		}
		switch {
		case c == '\n':
			l.line++
			l.i++
			if (l.depth == 0 || !l.py) && !stopAtBrace { // JS splits statements itself, so it sees every line break
				if len(l.toks) > 0 && l.toks[len(l.toks)-1].k != tNL {
					l.emit(tok{k: tNL, line: l.line - 1})
				}
				lineStart = true
			}
			continue
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			l.i++
			continue
		case c == '\\' && l.i+1 < len(l.src) && (l.src[l.i+1] == '\n' || l.src[l.i+1] == '\r'):
			// explicit line continuation
			l.i += 2
			if l.src[l.i-1] == '\r' && l.i < len(l.src) && l.src[l.i] == '\n' {
				l.i++
			}
			l.line++
			continue
		case l.py && c == '#':
			l.skipLine()
			continue
		case !l.py && c == '/' && l.i+1 < len(l.src) && l.src[l.i+1] == '/':
			l.skipLine()
			continue
		case !l.py && c == '/' && l.i+1 < len(l.src) && l.src[l.i+1] == '*':
			end := strings.Index(l.src[l.i+2:], "*/")
			if end < 0 {
				end = len(l.src) - l.i - 2
			}
			l.line += strings.Count(l.src[l.i:l.i+2+end], "\n")
			l.i += end + 4
			if l.i > len(l.src) {
				l.i = len(l.src)
			}
			continue
		}
		start := len(l.toks)
		switch {
		case l.py && (c == '"' || c == '\'' || isStrPrefix(l.src, l.i)):
			l.pyString()
		case !l.py && (c == '"' || c == '\''):
			l.simpleString(c)
		case !l.py && c == '`':
			tagged := len(l.toks) > 0 && l.toks[len(l.toks)-1].k == tIdent
			l.template()
			if len(l.toks) > start {
				l.toks[len(l.toks)-1].tagged = tagged
			}
		case !l.py && c == '/' && l.regexOK():
			l.regex()
		case c >= '0' && c <= '9':
			j := l.i
			for j < len(l.src) && (isIdentPart(l.src[j]) || l.src[j] == '.') {
				j++
			}
			l.emit(tok{k: tNum, s: l.src[l.i:j], line: l.line})
			l.i = j
		case isIdentStart(c):
			j := l.i
			for j < len(l.src) && isIdentPart(l.src[j]) {
				j++
			}
			l.emit(tok{k: tIdent, s: l.src[l.i:j], line: l.line})
			l.i = j
		default:
			if stopAtBrace && c == '}' && braces == 0 {
				l.i++
				return
			}
			switch c {
			case '(', '[', '{':
				l.depth++
				if c == '{' {
					braces++
				}
			case ')', ']', '}':
				if l.depth > 0 {
					l.depth--
				}
				if c == '}' {
					braces--
				}
			}
			l.emit(tok{k: tOp, s: l.op(), line: l.line})
		}
		if lineStart && len(l.toks) > start {
			l.toks[start].indent = indent
			lineStart = false
		}
	}
}

var ops3 = []string{"===", "!==", "**=", "...", "<<=", ">>=", "??="}
var ops2 = []string{"==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", ":=", "->", "=>", "**", "?.", "&&", "||", "??", "<<", ">>", "//"}

func (l *lexer) op() string {
	rest := l.src[l.i:]
	for _, o := range ops3 {
		if strings.HasPrefix(rest, o) {
			l.i += 3
			return o
		}
	}
	for _, o := range ops2 {
		if strings.HasPrefix(rest, o) {
			l.i += 2
			if o == "?." {
				return "." // optional chaining is member access for our purposes
			}
			return o
		}
	}
	l.i++
	return rest[:1]
}

func (l *lexer) skipLine() {
	for l.i < len(l.src) && l.src[l.i] != '\n' {
		l.i++
	}
}

// isStrPrefix reports a Python string prefix (r, b, u, f, rb, fr...) directly followed by a quote.
func isStrPrefix(s string, i int) bool {
	j := i
	for j < len(s) && j-i < 2 && strings.IndexByte("rRbBuUfF", s[j]) >= 0 {
		j++
	}
	return j > i && j < len(s) && (s[j] == '"' || s[j] == '\'') && (i == 0 || !isIdentPart(s[i-1]))
}

func (l *lexer) pyString() {
	line := l.line
	f := false
	for l.src[l.i] != '"' && l.src[l.i] != '\'' {
		if l.src[l.i] == 'f' || l.src[l.i] == 'F' {
			f = true
		}
		l.i++
	}
	q := l.src[l.i]
	triple := strings.HasPrefix(l.src[l.i:], strings.Repeat(string(q), 3))
	if triple {
		l.i += 3
	} else {
		l.i++
	}
	var b strings.Builder
	var holes [][]tok
	for l.i < len(l.src) {
		c := l.src[l.i]
		if c == '\\' && l.i+1 < len(l.src) {
			if l.src[l.i+1] == '\n' {
				l.line++
			}
			b.WriteByte(l.src[l.i+1])
			l.i += 2
			continue
		}
		if c == q && (!triple || strings.HasPrefix(l.src[l.i:], strings.Repeat(string(q), 3))) {
			if triple {
				l.i += 3
			} else {
				l.i++
			}
			break
		}
		if c == '\n' {
			if !triple {
				break // unterminated: end the string at the line, so one stray quote cannot swallow the file
			}
			l.line++
		}
		if f && c == '{' {
			if l.i+1 < len(l.src) && l.src[l.i+1] == '{' {
				b.WriteByte('{')
				l.i += 2
				continue
			}
			l.i++
			holes = append(holes, l.hole())
			b.WriteString("{}")
			continue
		}
		b.WriteByte(c)
		l.i++
	}
	l.emit(tok{k: tStr, s: b.String(), line: line, interp: holes})
}

// hole lexes an f-string or template-literal hole up to its closing brace.
func (l *lexer) hole() []tok {
	if l.nest >= maxNest {
		// too deep: skip to the next closing brace without looking inside
		for l.i < len(l.src) && l.src[l.i] != '}' {
			if l.src[l.i] == '\n' {
				l.line++
			}
			l.i++
		}
		l.i++
		return nil
	}
	sub := &lexer{src: l.src, i: l.i, line: l.line, py: l.py, nest: l.nest + 1, depth: 1}
	sub.run(true)
	l.i, l.line = sub.i, sub.line
	pairUp(sub.toks)
	if l.i > len(l.src) {
		l.i = len(l.src)
	}
	return sub.toks
}

func (l *lexer) simpleString(q byte) {
	line := l.line
	l.i++
	var b strings.Builder
	for l.i < len(l.src) {
		c := l.src[l.i]
		if c == '\\' && l.i+1 < len(l.src) {
			if l.src[l.i+1] == '\n' {
				l.line++
			}
			b.WriteByte(l.src[l.i+1])
			l.i += 2
			continue
		}
		if c == q {
			l.i++
			break
		}
		if c == '\n' {
			break // unterminated (or JSX text like don't): stop at the line
		}
		b.WriteByte(c)
		l.i++
	}
	l.emit(tok{k: tStr, s: b.String(), line: line})
}

func (l *lexer) template() {
	line := l.line
	l.i++
	var b strings.Builder
	var holes [][]tok
	for l.i < len(l.src) {
		c := l.src[l.i]
		if c == '\\' && l.i+1 < len(l.src) {
			b.WriteByte(l.src[l.i+1])
			l.i += 2
			continue
		}
		if c == '`' {
			l.i++
			break
		}
		if c == '\n' {
			l.line++
		}
		if c == '$' && l.i+1 < len(l.src) && l.src[l.i+1] == '{' {
			l.i += 2
			holes = append(holes, l.hole())
			b.WriteString("${}")
			continue
		}
		b.WriteByte(c)
		l.i++
	}
	l.emit(tok{k: tStr, s: b.String(), line: line, interp: holes})
}

func (l *lexer) regex() {
	line := l.line
	l.i++
	class := false
	for l.i < len(l.src) {
		c := l.src[l.i]
		if c == '\\' {
			l.i += 2
			continue
		}
		if c == '\n' {
			break
		}
		l.i++
		if c == '[' { //nolint:gocritic // a switch would turn the break below into a switch break
			class = true
		} else if c == ']' {
			class = false
		} else if c == '/' && !class {
			break
		}
	}
	for l.i < len(l.src) && isIdentPart(l.src[l.i]) {
		l.i++
	}
	if l.i > len(l.src) {
		l.i = len(l.src)
	}
	l.emit(tok{k: tStr, s: "", line: line})
}
