package agent

import (
	"net/url"
	"testing"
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
