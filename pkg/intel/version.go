package intel

import (
	"slices"
	"strconv"
	"strings"
)

// Range is one affected range of a package, in OSV's shape (SEMVER and ECOSYSTEM ranges are evaluated, GIT is not),
// or a GitHub constraint expression such as ">= 1.0.0, < 1.3.3" (Type "CONSTRAINT").
type Range struct {
	Type   string       `json:"type"`
	Events []RangeEvent `json:"events,omitempty"`
	Expr   string       `json:"expr,omitempty"`
}

type RangeEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Affected reports whether version v of a package with these ranges is vulnerable. known is false when no range
// could be evaluated (only GIT ranges, unparsable versions), so callers can say "version not checked".
func Affected(ecosystem, v string, ranges []Range) (affected, known bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return false, false
	}
	for _, r := range ranges {
		switch strings.ToUpper(r.Type) {
		case "SEMVER", "ECOSYSTEM", "":
			if len(r.Events) == 0 {
				continue
			}
			known = true
			if inEvents(ecosystem, v, r.Events) {
				return true, true
			}
		case "CONSTRAINT":
			known = true
			if satisfies(ecosystem, v, r.Expr) {
				return true, true
			}
		}
	}
	return false, known
}

// inEvents walks the events in version order: introduced opens a vulnerable span, fixed and last_affected close it.
func inEvents(eco, v string, evs []RangeEvent) bool {
	key := func(e RangeEvent) string { return e.Introduced + e.Fixed + e.LastAffected }
	sorted := slices.Clone(evs)
	slices.SortStableFunc(sorted, func(a, b RangeEvent) int {
		if a.Introduced == "0" {
			return -1
		}
		if b.Introduced == "0" {
			return 1
		}
		return CompareVersions(eco, key(a), key(b))
	})
	affected := false
	for _, e := range sorted {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" || CompareVersions(eco, v, e.Introduced) >= 0 {
				affected = true
			}
		case e.Fixed != "":
			if CompareVersions(eco, v, e.Fixed) >= 0 {
				affected = false
			}
		case e.LastAffected != "":
			if CompareVersions(eco, v, e.LastAffected) > 0 {
				affected = false
			}
		}
	}
	return affected
}

// satisfies checks a comma-separated constraint list (">= 1.0, < 2.0", "= 1.2.3", "<= 0.3.84"); all must hold.
func satisfies(eco, v, expr string) bool {
	parts := strings.Split(expr, ",")
	n := 0
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		target := strings.TrimLeft(p, "<>=!")
		op := p[:len(p)-len(target)]
		target = strings.TrimSpace(target)
		if target == "" {
			return false
		}
		c := CompareVersions(eco, v, target)
		ok := false
		switch op {
		case ">=":
			ok = c >= 0
		case ">":
			ok = c > 0
		case "<=":
			ok = c <= 0
		case "<":
			ok = c < 0
		case "=", "==", "":
			ok = c == 0
		default:
			return false
		}
		if !ok {
			return false
		}
		n++
	}
	return n > 0
}

// CompareVersions orders two versions: PEP 440 (lite) for PyPI, semantic versioning for everything else.
func CompareVersions(ecosystem, a, b string) int {
	if strings.EqualFold(ecosystem, "PyPI") || strings.EqualFold(ecosystem, "pip") {
		return comparePEP440(a, b)
	}
	return compareSemver(a, b)
}

// compareSemver: numeric major.minor.patch (any count), a pre-release sorts before its release, build metadata
// is ignored. A leading "v" (Go, image tags) is dropped.
func compareSemver(a, b string) int {
	ra, pa := splitSemver(a)
	rb, pb := splitSemver(b)
	if c := compareNums(ra, rb); c != 0 {
		return c
	}
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	return comparePre(strings.Split(pa, "."), strings.Split(pb, "."))
}

func splitSemver(v string) ([]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, _, _ = strings.Cut(v, "+")
	rel, pre, _ := strings.Cut(v, "-")
	return nums(rel), pre
}

func nums(rel string) []int {
	parts := strings.Split(rel, ".")
	out := make([]int, 0, len(parts))
	for _, s := range parts {
		n, _ := strconv.Atoi(leadingDigits(s))
		out = append(out, n)
	}
	return out
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func compareNums(a, b []int) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func comparePre(a, b []string) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		if i >= len(a) {
			return -1
		}
		if i >= len(b) {
			return 1
		}
		x, ex := strconv.Atoi(a[i])
		y, ey := strconv.Atoi(b[i])
		switch {
		case ex == nil && ey == nil && x != y:
			if x < y {
				return -1
			}
			return 1
		case ex == nil && ey != nil:
			return -1
		case ex != nil && ey == nil:
			return 1
		case a[i] != b[i]:
			return strings.Compare(a[i], b[i])
		}
	}
	return 0
}

// pep440 is the subset of PEP 440 that advisories use: epoch!release[{a|b|rc}N][.postN][.devN], local labels dropped.
type pep440 struct {
	epoch   int
	release []int
	pre     int // 0 none; 1 a; 2 b; 3 rc. dev-only releases sort before pre-releases
	preN    int
	post    int // -1 none
	dev     int // -1 none
}

func parsePEP440(v string) pep440 {
	v = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(v, "v")))
	v, _, _ = strings.Cut(v, "+")
	p := pep440{post: -1, dev: -1}
	if e, rest, ok := strings.Cut(v, "!"); ok {
		p.epoch, _ = strconv.Atoi(e)
		v = rest
	}
	i := 0
	for i < len(v) && (v[i] >= '0' && v[i] <= '9' || v[i] == '.') {
		i++
	}
	p.release = nums(strings.TrimSuffix(v[:i], "."))
	rest := strings.NewReplacer("-", "", "_", "", ".", "").Replace(v[i:])
	take := func(prefixes ...string) (int, bool) {
		for _, pre := range prefixes {
			if strings.HasPrefix(rest, pre) {
				rest = rest[len(pre):]
				d := leadingDigits(rest)
				rest = rest[len(d):]
				n, _ := strconv.Atoi(d)
				return n, true
			}
		}
		return 0, false
	}
	if n, ok := take("rc", "c", "pre", "preview"); ok {
		p.pre, p.preN = 3, n
	} else if n, ok := take("beta", "b"); ok {
		p.pre, p.preN = 2, n
	} else if n, ok := take("alpha", "a"); ok {
		p.pre, p.preN = 1, n
	}
	if n, ok := take("post", "rev", "r"); ok {
		p.post = n
	}
	if n, ok := take("dev"); ok {
		p.dev = n
	}
	return p
}

func comparePEP440(a, b string) int {
	x, y := parsePEP440(a), parsePEP440(b)
	if x.epoch != y.epoch {
		return cmpInt(x.epoch, y.epoch)
	}
	if c := compareNums(x.release, y.release); c != 0 {
		return c
	}
	// a final release with only .devN sorts before any pre-release of it
	preKey := func(p pep440) int {
		switch {
		case p.pre == 0 && p.post == -1 && p.dev >= 0:
			return -1
		case p.pre == 0:
			return 4
		}
		return p.pre
	}
	if c := cmpInt(preKey(x), preKey(y)); c != 0 {
		return c
	}
	if c := cmpInt(x.preN, y.preN); c != 0 {
		return c
	}
	if c := cmpInt(x.post, y.post); c != 0 {
		return c
	}
	// no dev sorts after any dev
	dx, dy := x.dev, y.dev
	if dx == -1 {
		dx = int(^uint(0) >> 1)
	}
	if dy == -1 {
		dy = int(^uint(0) >> 1)
	}
	return cmpInt(dx, dy)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
