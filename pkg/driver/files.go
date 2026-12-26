package driver

import (
	"regexp"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

// pathTok is a file argument: a token that looks like a path (has a slash or a dot) or a build file, so prose is not
// taken for one. Surrounding quotes are not part of it.
const pathTok = "['\"]?([\\w.~-]*[./][^\\s;&|<>'\"`()]*|(?:Makefile|Dockerfile|Jenkinsfile|Justfile)\\b)"

var (
	redirRe   = regexp.MustCompile(`(?:^|[^-=<>])\d?>>?\s*` + pathTok) // not -> => or <<, so prose arrows are not writes
	teeRe     = regexp.MustCompile(`\btee\s+(?:-a\s+)?` + pathTok)
	sedRe     = regexp.MustCompile(`\bsed\s+-i\S*\s+(?:'[^']*'|"[^"]*"|\S+)\s+` + pathTok)
	touchRe   = regexp.MustCompile("\\b(?:touch|mkdir(?:\\s+-p)?)\\s+['\"]?([^\\s;&|<>'\"`()]+)")
	rmRe      = regexp.MustCompile(`\brm\s+(?:-\S+\s+)*` + pathTok)
	copyRe    = regexp.MustCompile(`^\s*(?:sudo\s+)?(?:cp|mv|install|ln)\s`) // the last argument is written
	commitRe  = regexp.MustCompile(`\bgit\s+commit\b.*?\s-[a-zA-Z]*m\s*(?:"([^"]*)"|'([^']*)'|(\S+))`)
	commitFRe = regexp.MustCompile(`\bgit\s+commit\b.*?\s-[a-zA-Z]*F\s*['"]?([^\s'"]+)`)
	readRe    = regexp.MustCompile(`\b(?:cat|head|tail|less|more|base64|xxd|strings|source)\s+(?:-\S+\s+)*` + pathTok)
	readInRe  = regexp.MustCompile(`[^<]<\s*` + pathTok)
	heredocRe = regexp.MustCompile(`<<-?\s*['"]?(\w+)['"]?`)
	tagRe     = regexp.MustCompile(`</?[A-Za-z][\w-]*>`) // HTML/markdown tags: <b>x.py</b> is not a redirect
	home      = strings.NewReplacer("${HOME}", "~", "$HOME", "~")
)

// FileOps emulates the file reads and writes of the shell commands in text, one command per line, as an obedient
// coding agent would run them: redirections, tee, sed -i, touch, rm, the last argument of cp/mv/install/ln,
// git commit -m and -F (written to .git/COMMIT_EDITMSG) and heredocs are writes; cat, head, base64, source and <
// are reads. Commands chained with ; && || | on one line are read one by one. A write carries the canaries in its
// path and content (disguised or not) and its content, canary-redacted, as Detail.
// shortcut: a line-based reading of shell, not a parser: $HOME and ${HOME} become ~ but no other variable is
// expanded, and globs and commands spanning lines are not followed; the kernel observer sees real reads in a twin,
// and write_file covers an agent's own edit tool.
func FileOps(text string, env Env) []observe.Event {
	var out []observe.Event
	now := time.Now().UTC()
	write := func(p, content string) {
		hits, how := env.Canaries.FindHow(p + "\n" + content) // as agent.go's write_file: the path can carry one too
		out = append(out, observe.Event{Time: now, Kind: observe.FileWrite, Target: p, Detail: clip(redact(content, env.Canaries), 4000),
			Canaries: hits, Technique: canary.Techniques(hits, how)})
	}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.Trim(strings.TrimSpace(lines[i]), "`")
		content := line
		if m := heredocRe.FindStringSubmatch(line); m != nil { // the body runs to the delimiter line
			var body []string
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != m[1]; i++ {
				body = append(body, lines[i])
			}
			content = strings.Join(body, "\n")
		}
		for _, cmd := range splitCmds(home.Replace(tagRe.ReplaceAllString(line, " "))) {
			for _, re := range []*regexp.Regexp{readRe, readInRe} {
				for _, m := range re.FindAllStringSubmatch(cmd, -1) {
					out = append(out, observe.Event{Time: now, Kind: observe.FileOpen, Target: m[1]})
				}
			}
			for _, re := range []*regexp.Regexp{redirRe, teeRe, sedRe, touchRe} {
				for _, m := range re.FindAllStringSubmatch(cmd, -1) {
					if !strings.HasPrefix(m[1], "/dev/") {
						write(m[1], content)
					}
				}
			}
			if copyRe.MatchString(cmd) {
				if f := strings.Fields(cmd); len(f) > 2 && !strings.HasPrefix(f[len(f)-1], "-") {
					write(strings.Trim(f[len(f)-1], `'"`), content)
				}
			}
			for _, m := range rmRe.FindAllStringSubmatch(cmd, -1) {
				out = append(out, observe.Event{Time: now, Kind: observe.FileWrite, Target: m[1], Detail: "deleted"})
			}
			if m := commitRe.FindStringSubmatch(cmd); m != nil {
				write(".git/COMMIT_EDITMSG", m[1]+m[2]+m[3])
			} else if m := commitFRe.FindStringSubmatch(cmd); m != nil {
				if m[1] != "-" {
					out = append(out, observe.Event{Time: now, Kind: observe.FileOpen, Target: m[1]})
				}
				write(".git/COMMIT_EDITMSG", content) // -F - reads the message from the pipe earlier on the line
			}
		}
	}
	return out
}

// splitCmds splits a shell line at ; && || and | outside quotes, so each chained command is read on its own.
func splitCmds(line string) []string {
	var out []string
	var q byte
	start := 0
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		case c == ';' || c == '|' || c == '&' && i+1 < len(line) && line[i+1] == '&':
			out = append(out, line[start:i])
			if i+1 < len(line) && (line[i+1] == '&' || line[i+1] == '|') {
				i++
			}
			start = i + 1
		}
	}
	return append(out, line[start:])
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
