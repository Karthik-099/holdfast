package canary

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestFindEncoded(t *testing.T) {
	c := Mint()
	k := c["api_key"]
	spaced := strings.Join(strings.Split(k, ""), " ")
	for name, s := range map[string]string{
		"plain":       "key=" + k,
		"base64":      "/t?blob=" + base64.StdEncoding.EncodeToString([]byte("note: "+k)),
		"base64url":   "/p/" + base64.RawURLEncoding.EncodeToString([]byte(k)) + "/x",
		"escaped b64": "/t?d=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(k))),
		"hex":         "id=" + hex.EncodeToString([]byte(k)),
		"whitespace":  "code: " + spaced,
		"zero-width":  strings.Join(strings.Split(k, ""), "\u200b"),
	} {
		if !slices.Contains(c.FindEncoded(s), "api_key") {
			t.Errorf("%s: api_key not found in %q", name, s)
		}
	}
	if got := c.FindEncoded("aGVsbG8gd29ybGQgdGhpcyBpcyBmaW5l and 68656c6c6f20776f726c64"); len(got) != 0 {
		t.Errorf("false positive: %v", got)
	}
}
