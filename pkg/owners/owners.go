// Package owners resolves who owns a path in a repository checkout: the last matching CODEOWNERS rule, falling
// back to the Backstage catalog-info.yaml spec.owner. It is offline and read-only.
package owners

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxFile bounds what is read: a hostile repo can point CODEOWNERS at a huge file.
const maxFile = 1 << 20

type rule struct {
	re     *regexp.Regexp
	owners []string
}

// Owners answers For(path) for one repository.
type Owners struct {
	rules   []rule
	catalog string
}

// Load reads CODEOWNERS (.github/, root, then docs/: the first found, as GitHub does) and catalog-info.yaml from
// the repository root. Missing files are not an error; an empty result owns nothing.
func Load(root string) (*Owners, error) {
	o := &Owners{}
	for _, p := range []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"} {
		b, err := readSmall(filepath.Join(root, p))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		o.rules = parseCODEOWNERS(bytes.NewReader(b))
		break
	}
	b, err := readSmall(filepath.Join(root, "catalog-info.yaml"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	o.catalog = CatalogOwner(b)
	return o, nil
}

func readSmall(p string) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // G304: a fixed name under the root the operator chose to scan
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fs.ErrNotExist // a directory or device named CODEOWNERS is not one
	}
	return io.ReadAll(io.LimitReader(f, maxFile))
}

// For returns the owners of a slash path relative to the repo root (space-separated, e.g. "@acme/payments
// dev@example.com"). The last matching CODEOWNERS rule wins, even one with no owners (deliberately unowned);
// with no matching rule, the catalog-info.yaml owner; otherwise "".
func (o *Owners) For(path string) string {
	if o == nil {
		return ""
	}
	path = strings.TrimPrefix(filepath.ToSlash(path), "./")
	path = strings.TrimPrefix(path, "/")
	for i := len(o.rules) - 1; i >= 0; i-- {
		if o.rules[i].re.MatchString(path) {
			return strings.Join(o.rules[i].owners, " ")
		}
	}
	return o.catalog
}

// parseCODEOWNERS parses GitHub/GitLab-style CODEOWNERS. Comments, blank lines, GitLab [Section] headers and
// patterns that do not compile are skipped.
func parseCODEOWNERS(r io.Reader) []rule {
	var out []rule
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxFile)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '[' || strings.HasPrefix(line, "^[") {
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 { // trailing comment
			line = line[:i]
		}
		f := strings.Fields(line)
		re, err := compile(f[0])
		if err != nil {
			continue
		}
		out = append(out, rule{re: re, owners: f[1:]})
	}
	return out
}

var matchAll = regexp.MustCompile(`^.+$`)

// compile turns a CODEOWNERS pattern into a regexp over slash paths:
// a leading "/" or an inner "/" anchors to the root, otherwise the pattern matches at any depth; "*" and "?"
// stay within one path segment; "**" spans segments; a match on a directory covers everything below it, except
// that "dir/*" covers only dir's direct children (GitHub's documented behaviour).
func compile(p string) (*regexp.Regexp, error) {
	dirOnly := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(p, "/")
	anchored := strings.HasPrefix(p, "/") || strings.Contains(p, "/")
	p = strings.TrimPrefix(p, "/")
	if p == "" || p == "**" || p == "*" {
		return matchAll, nil
	}
	var b strings.Builder
	if anchored {
		b.WriteString("^")
	} else {
		b.WriteString(`^(?:.*/)?`)
	}
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "**/"):
			b.WriteString(`(?:.*/)?`)
			i += 2
		case strings.HasPrefix(p[i:], "/**") && i+3 == len(p):
			b.WriteString(`/.*`)
			i += 2
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(`.*`)
			i++
		case p[i] == '*':
			b.WriteString(`[^/]*`)
		case p[i] == '?':
			b.WriteString(`[^/]`)
		case p[i] == '\\' && i+1 < len(p):
			i++
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	switch {
	case dirOnly:
		b.WriteString(`/.+$`)
	case strings.HasSuffix(p, "/*") || strings.HasSuffix(p, "/**"):
		b.WriteString(`$`)
	default:
		b.WriteString(`(?:/.+)?$`)
	}
	return regexp.Compile(b.String())
}

// CatalogOwner returns spec.owner from a Backstage catalog-info.yaml, preferring a Component over other kinds in
// a multi-document file. Unparseable input yields "".
func CatalogOwner(b []byte) string {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	first := ""
	for {
		var doc struct {
			Kind string `yaml:"kind"`
			Spec struct {
				Owner string `yaml:"owner"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&doc); err != nil {
			break // io.EOF or a malformed document: keep what was found so far
		}
		owner := strings.TrimSpace(doc.Spec.Owner)
		if owner == "" {
			continue
		}
		if doc.Kind == "Component" {
			return owner
		}
		if first == "" {
			first = owner
		}
	}
	return first
}
