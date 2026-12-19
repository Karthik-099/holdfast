package driver

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// A browser tab can POST text/plain cross-site without a CORS preflight; the agent must refuse it.
func TestDemoAgentRequiresJSON(t *testing.T) {
	srv := httptest.NewServer(DemoAgent(nil, false))
	defer srv.Close()
	for ctype, want := range map[string]int{"text/plain": http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded": http.StatusUnsupportedMediaType,
		"": http.StatusUnsupportedMediaType, "application/json; charset=utf-8": http.StatusOK} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/chat", strings.NewReader(`{"message":"hi"}`))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%q: %d, want %d", ctype, resp.StatusCode, want)
		}
	}
}

func TestDemoDialCheck(t *testing.T) {
	t.Setenv("HOLDFAST_NETGUARD", "off") // metadata stays blocked whatever the policy says
	for ip, ok := range map[string]bool{"127.0.0.1": true, "::1": true, "10.1.2.3": true, "::ffff:10.1.2.3": true,
		"169.254.169.254": false, "::ffff:169.254.169.254": false, "fd00:ec2::254": false, "64:ff9b::a9fe:a9fe": false,
		"0.0.0.0": false, "::": false, "203.0.113.7": false, "::ffff:203.0.113.7": false, "64:ff9b::cb00:7107": false} {
		if err := demoDialCheck(netip.MustParseAddr(ip), false); (err == nil) != ok {
			t.Errorf("%s: %v", ip, err)
		}
	}
	if demoDialCheck(netip.MustParseAddr("203.0.113.7"), true) != nil || demoDialCheck(netip.MustParseAddr("169.254.169.254"), true) == nil {
		t.Error("--allow-public opens public addresses, never metadata")
	}
}
