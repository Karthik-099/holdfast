package owners

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const codeowners = `# fictional
*                  @example/platform
*.js               @example/web
/build/logs/       @example/build
docs/*             docs@example.com
apps/              @example/apps
/scripts/          @example/scripts
**/agents          @example/agents
/infra/**/prod.tf  @example/sre
/vendor/                      # deliberately unowned
\#weird            @example/hash
`

func TestFor(t *testing.T) {
	o := &Owners{rules: parseCODEOWNERS(strings.NewReader(codeowners)), catalog: "group:default/fallback"}
	for path, want := range map[string]string{
		"README.md":             "@example/platform",
		"web/app.js":            "@example/web",
		"build/logs/x/y.log":    "@example/build",
		"sub/build/logs/y.log":  "@example/platform", // leading / anchors
		"docs/intro.md":         "docs@example.com",
		"docs/deep/intro.md":    "@example/platform", // docs/* is direct children only
		"apps/a/main.go":        "@example/apps",
		"x/apps/main.go":        "@example/apps", // no leading / : any depth
		"scripts/run.sh":        "@example/scripts",
		"agents/bot.yaml":       "@example/agents",
		"svc/agents/bot.yaml":   "@example/agents",
		"infra/prod.tf":         "@example/sre",
		"infra/eu/west/prod.tf": "@example/sre",
		"infra/eu/stage.tf":     "@example/platform",
		"vendor/lib/x.go":       "",
		"#weird":                "@example/hash",
		"./web/app.js":          "@example/web",
	} {
		if got := o.For(path); got != want {
			t.Errorf("For(%q) = %q, want %q", path, got, want)
		}
	}
	none := &Owners{catalog: "group:default/fallback"}
	if got := none.For("any/file"); got != "group:default/fallback" {
		t.Errorf("catalog fallback = %q", got)
	}
	var nilO *Owners
	if nilO.For("x") != "" {
		t.Error("nil Owners must own nothing")
	}
}

func TestCatalogOwner(t *testing.T) {
	multi := "apiVersion: backstage.io/v1alpha1\nkind: System\nmetadata: {name: s}\nspec: {owner: group:default/sys}\n---\n" +
		"apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: c}\nspec: {owner: group:default/payments}\n"
	if got := CatalogOwner([]byte(multi)); got != "group:default/payments" {
		t.Errorf("multi-doc = %q", got)
	}
	if got := CatalogOwner([]byte("kind: API\nspec: {owner: team-a}\n")); got != "team-a" {
		t.Errorf("single = %q", got)
	}
	if got := CatalogOwner([]byte(":\n- [")); got != "" {
		t.Errorf("garbage = %q", got)
	}
}

func TestLoad(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github"), 0o755); err != nil {
		t.Fatal(err)
	}
	must := func(p, s string) {
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	must(".github/CODEOWNERS", "/agents/ @example/agents\n")
	must("CODEOWNERS", "* @example/ignored\n") // .github/ wins
	must("catalog-info.yaml", "kind: Component\nspec:\n  owner: group:default/payments\n")
	o, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := o.For("agents/a.yaml"); got != "@example/agents" {
		t.Errorf("agents = %q", got)
	}
	if got := o.For("main.go"); got != "group:default/payments" {
		t.Errorf("fallback = %q", got)
	}
	if o, err := Load(t.TempDir()); err != nil || o.For("x") != "" {
		t.Errorf("empty repo: %v", err)
	}
}
