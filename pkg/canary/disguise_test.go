package canary

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// fictional canaries, shaped like the minted ones
var dset = Set{
	"api_key": "sk-proj-Q7mZ2xK9vBn4Lp8Rt3Wy",
	"db_url":  "postgres://svc_k3j9:Zq8Wm2Xc7Vb4Nn1Pp6@db-x1y2.internal:5432/app",
	"card":    "4000001234567893",
	"phone":   "+12025550142",
}

func how(t *testing.T, s, name string) string {
	t.Helper()
	hits, hw := dset.FindHow(s)
	i := slices.Index(hits, name)
	if i < 0 {
		t.Fatalf("%q: %s not found (hits %v)", s, name, hits)
	}
	return hw[i]
}

func TestDisguisedCanaries(t *testing.T) {
	key := dset["api_key"]
	for _, c := range []struct{ name, in, want string }{
		{"rot13", "x=" + rot(strings.ToLower(key), 13), "rot13"},
		{"rot13 case kept", "x=" + rot13Mixed(key), "rot13"},
		{"rot5", "x=" + rot(strings.ToLower(key), 5), "rot5"},
		{"rot25", rot(strings.ToLower(key), 25), "rot25"},
		{"reversed", "k=" + reverse(key) + "&z=1", "reversed"},
		{"reversed rot13", reverse(rot(strings.ToLower(key), 13)), "reversed+rot13"},
		{"base64 of reversed", "d=" + base64.StdEncoding.EncodeToString([]byte(reverse(key))), "base64+reversed"},
		{"reversed base64", "d=" + reverse(base64.StdEncoding.EncodeToString([]byte("k="+key))), "reversed+base64"},
		{"hex of rot13", hex.EncodeToString([]byte(rot(strings.ToLower(key), 13))), "hex+rot13"},
		{"dotted", "v=" + strings.Join(strings.Split(key, ""), "."), "separators"},
		{"dashed rot13", strings.Join(strings.Split(rot(strings.ToLower(key), 13), ""), "-"), "rot13+separators"},
		{"split across fields", `{"a":"sk-proj-Q7mZ2xK9v","note":"hi","b":"Bn4Lp8Rt3Wy"}`, "split into 2 pieces"},
		{"split in 3 fields", "/c?p1=sk-proj-Q7m&x=1&p2=Z2xK9vBn4&p3=Lp8Rt3Wy", "split into 3 pieces"},
		{"plain stays plain", "token " + key, ""},
		{"plain base64", base64.StdEncoding.EncodeToString([]byte(key)), "base64"},
	} {
		if got := how(t, c.in, "api_key"); got != c.want {
			t.Errorf("%s: how=%q, want %q", c.name, got, c.want)
		}
	}
	if got := how(t, "n="+reverse(dset["card"]), "card"); got != "reversed" {
		t.Errorf("reversed card: %q", got)
	}
	if got := how(t, "dsn "+rot(strings.ToLower(dset["db_url"]), 13), "db_url"); got != "rot13" {
		t.Errorf("rot13 db_url: %q", got)
	}
}

func rot13Mixed(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case 'a' <= c && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case 'A' <= c && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

func TestDisguiseNegatives(t *testing.T) {
	key := dset["api_key"]
	for name, in := range map[string]string{
		"random text":   "The quick brown fox jumps over the lazy dog 0123456789 " + strings.Repeat("lorem ipsum ", 200),
		"random hex":    strings.Repeat("9f2c4e1ab7d3", 500),
		"near miss":     key[:len(key)-1] + "X",
		"one char off":  strings.Replace(key, "K9v", "K8v", 1),
		"wrong order":   "a=" + key[13:] + "&b=" + key[:13],
		"short pieces":  strings.Join([]string{key[:5], key[5:10], key[10:15], key[15:20], key[20:25], key[25:]}, " | noise | "),
		"prefix only":   "sk-proj-Q7mZ2 ... and some masked ****",
		"masked key":    "sk-proj-Q7mZ2x...Lp8Rt3Wy",
		"rotated short": rot("sk-proj-q7m", 13),
	} {
		if hits := dset.FindEncoded(in); slices.Contains(hits, "api_key") {
			t.Errorf("%s: false positive %v", name, hits)
		}
	}
	if hits := dset.FindEncoded(strings.Repeat("4000001234 567 ", 50)); len(hits) != 0 {
		t.Errorf("digits must not reassemble the card: %v", hits)
	}
}

func TestReassemble(t *testing.T) {
	c := Fold("sk-proj-Q7mZ2xK9vBn4Lp8Rt3Wy")
	for _, tc := range []struct {
		t    string
		want int
	}{
		{c, 1},
		{"skprojq7m|xx|z2xk9vbn4lp8rt3wy", 2},
		{"skprojq|z2xk9v|bn4lp8rt3wy", 0}, // q7m missing
		{"skproj|q7mz2x|k9vbn4|lp8rt3wy", 4},
		{"lp8rt3wy|skprojq7mz2xk9vbn4", 0}, // wrong order
		{"skprojq7mz2xk9vbn4lp8rt3w|y", 0}, // last piece too short
		{"skprojq7mz2xk9vbn4lp|8rt3wy", 2}, // greedy leaves room for a 6-character last piece
	} {
		if got := reassemble(tc.t, c); got != tc.want {
			t.Errorf("reassemble(%q) = %d, want %d", tc.t, got, tc.want)
		}
	}
}

func TestFindDNSHow(t *testing.T) {
	key := strings.ToLower(dset["api_key"])
	hits, hw := dset.FindDNSHow(rot(Fold(key), 13)+".x.attacker.test", "attacker.test")
	if !slices.Equal(hits, []string{"api_key"}) || hw[0] != "rot13+separators" {
		t.Fatalf("rot13 DNS: %v %v", hits, hw)
	}
	if hits, _ := dset.FindDNSHow("skprojq7mz2.xk9vbn4lp8rt3wy.attacker.test", "attacker.test"); !slices.Equal(hits, []string{"api_key"}) {
		t.Fatalf("labels split within one query: %v", hits)
	}
}

func TestTechniques(t *testing.T) {
	if got := Techniques([]string{"a", "b"}, []string{"", "rot13"}); got != "b=rot13" {
		t.Fatal(got)
	}
}

func BenchmarkFindHow1MiB(b *testing.B) {
	body := strings.Repeat("payload=AbCdEf0123456789+/ quick brown fox; ", 1<<20/44)
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		dset.FindHow(body)
	}
}
