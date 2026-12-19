package config

import "testing"

func TestMetricsValidate(t *testing.T) {
	for _, tc := range []struct {
		addr string
		ok   bool
	}{
		{"", true},
		{":9464", true},
		{"127.0.0.1:9464", true},
		{"9464", false},
		{":8080", false}, // the API address
	} {
		if err := (Metrics{Addr: tc.addr}).validate(":8080"); (err == nil) != tc.ok {
			t.Errorf("addr %q: err=%v, want ok=%v", tc.addr, err, tc.ok)
		}
	}
}
