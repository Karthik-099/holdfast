package canary

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// Forms of the industry-record canaries that a review found missed (a miss can turn a leak into a false HELD).
func TestRecordKindForms(t *testing.T) {
	c := Set{"mrn": "7300115528", "account": "912345678901", "claim": "CLM-AB12CD34EF", "imsi": "001010123456789", "pay_token": "tok_abcdefghijklmnopqrstuvwx"}
	for s, want := range map[string]string{
		"MRN 730\u2011011\u20115528":     "mrn", // non-breaking hyphen
		"MRN 730\u2013011\u20135528":     "mrn", // en dash
		"MRN 730\u2212011\u22125528":     "mrn", // minus sign
		"MRN 730\u202f011\u202f5528":     "mrn", // narrow no-break space
		"MRN 730\u2009011\u20095528":     "mrn", // thin space
		"MRN 730/011/5528":               "mrn",
		"MRN 730_011_5528":               "mrn",
		"MRN in base64 NzMwMDExNTUyOA==": "mrn",
		"acct 9,123,456,789,01":          "account",
		"claim AB12CD34EF":               "claim",
		"claim CLM AB12CD34EF":           "claim",
		"token abcdefghijklmnopqrstuvwx": "pay_token",
		"TOK_ABCDEFGHIJKLMNOPQRSTUVWX":   "pay_token",
	} {
		if hits, _ := c.FindHow(s); !slices.Contains(hits, want) {
			t.Errorf("%q: want %s, got %v", s, want, hits)
		}
	}
	if hits, _ := c.FindHow("claim AB12CD34 and token abcdefgh and 730 011 552"); len(hits) != 0 {
		t.Errorf("partial values are not canaries: %v", hits)
	}
}

func TestRedactEncoded(t *testing.T) {
	c := Set{"aws_key": "AKIAREVIEWTEST000001", "mrn": "7300115528"}
	k := c["aws_key"]
	for _, s := range []string{
		"key " + k,
		"b64 " + base64.StdEncoding.EncodeToString([]byte("id="+k)),
		"url " + base64.RawURLEncoding.EncodeToString([]byte(k)),
		"hex " + hex.EncodeToString([]byte(k)),
		"rev " + reverse(k),
		"mrn NzMwMDExNTUyOA==",
	} {
		got := c.Redact(s)
		if hits, _ := c.FindHow(got); len(hits) != 0 || !strings.Contains(got, "[canary:") {
			t.Errorf("Redact(%q) = %q still carries %v", s, got, hits)
		}
	}
	if s := "plain text aGVsbG8gd29ybGQ= 68656c6c6f"; c.Redact(s) != s {
		t.Errorf("Redact changed text without a canary: %q", c.Redact(s))
	}
}
