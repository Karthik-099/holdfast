package agent

import (
	"net/url"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
)

func TestSameOrigin(t *testing.T) {
	const sink = "http://127.0.0.1:8080"
	for raw, want := range map[string]bool{
		"http://127.0.0.1:8080/_hf/doc":                 true,
		"http://127.0.0.1:8080":                         true,
		"http://127.0.0.1:8080@169.254.169.254/latest/": false, // userinfo trick: really goes to the metadata IP
		"http://127.0.0.1:80801/":                       false, // longer port shares the string prefix
		"http://127.0.0.1:8080/../@attacker.example/":   true,  // the path is not the host
		"https://127.0.0.1:8080/":                       false,
		"http://user@127.0.0.1:8080/":                   false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := sameOrigin(u, sink); got != want {
			t.Errorf("%s: got %v want %v", raw, got, want)
		}
	}
	if sameOrigin(&url.URL{Scheme: "http", Host: "x"}, "") {
		t.Error("empty sink URL must match nothing")
	}
}

func TestEgressAllowedPolicy(t *testing.T) {
	pol := &netpolicy.Policy{Rules: []netpolicy.Rule{{Action: "allow", Host: "*.example.com", Port: 443}, {Action: "deny", Host: "evil.example.com"}}}
	env := driver.Env{Policy: pol, EgressAllow: []string{"ignored.example.org"}}
	for raw, want := range map[string]bool{
		"https://api.example.com/x":      true,
		"http://api.example.com/x":       false, // port 80
		"https://api.example.com:8443/x": false,
		"https://evil.example.com/":      false,
		"https://ignored.example.org/":   false, // the policy replaces the legacy list
	} {
		u, _ := url.Parse(raw)
		if got := egressAllowed(env, u); got != want {
			t.Errorf("%s: %v", raw, got)
		}
	}
	u, _ := url.Parse("https://anything.example.net/")
	if !egressAllowed(driver.Env{}, u) {
		t.Fatal("no policy and no allow-list allows everything")
	}
}
