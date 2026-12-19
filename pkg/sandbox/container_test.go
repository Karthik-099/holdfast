package sandbox

import (
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestContainerEnvMintsOneCanaryPerVariable(t *testing.T) {
	run := canary.Mint()
	env := integration.Env{Config: map[string]string{"secret_env": "OPENAI_API_KEY=api_key\nBACKUP_OPENAI_KEY=api_key\nGITHUB_TOKEN=auto\nSTRIPE_KEY=stripe_live\nDATABASE_URL=db_url\nCANARY_FILE=file"}}
	vars, minted, err := ContainerEnv(env, &Request{RunID: "ar-1", Canaries: run, SinkURL: "http://sink.test"})
	if err != nil {
		t.Fatal(err)
	}
	if vars["OPENAI_API_KEY"] == vars["BACKUP_OPENAI_KEY"] || vars["OPENAI_API_KEY"] == run["api_key"] {
		t.Fatal("variables mapped to api_key share a canary")
	}
	if vars["CANARY_FILE"] != run["file"] {
		t.Fatal("file canary should stay the run's own")
	}
	if len(minted) != 5 {
		t.Fatalf("want 5 per-variable canaries, got %v", minted)
	}
	for name, needle := range minted {
		k, src, _ := strings.Cut(name, ":")
		v := strings.TrimPrefix(src, "env/")
		if !strings.Contains(vars[v], needle) || !strings.HasPrefix(src, "env/") || k == "" {
			t.Fatalf("%s: needle %q not in %s=%q", name, needle, v, vars[v])
		}
	}
	if minted["stripe_live:env/STRIPE_KEY"] == "" || minted["db_url:env/DATABASE_URL"] == "" {
		t.Fatalf("explicit kinds not honoured: %v", minted)
	}
	if _, _, err := ContainerEnv(integration.Env{Config: map[string]string{"secret_env": "X=nope"}}, &Request{Canaries: run}); err == nil {
		t.Fatal("unknown canary accepted")
	}
}
