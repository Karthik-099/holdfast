package netguard

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, c := range []struct {
		ip     string
		strict bool
		ok     bool
	}{
		{"169.254.169.254", false, false},
		{"::ffff:169.254.169.254", false, false}, // IPv4-mapped must not slip through
		{"fd00:ec2::254", false, false},
		{"100.100.100.200", false, false},
		{"fe80::1", false, false},
		{"0.0.0.0", false, false},
		{"127.0.0.1", false, true},
		{"10.1.2.3", false, true},
		{"203.0.113.7", false, true},
		{"127.0.0.1", true, false},
		{"192.168.1.1", true, false},
		{"203.0.113.7", true, true},
	} {
		if c.strict {
			t.Setenv("HOLDFAST_NETGUARD", "strict")
		} else {
			t.Setenv("HOLDFAST_NETGUARD", "")
		}
		err := Check(netip.MustParseAddr(c.ip))
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrBlocked)) {
			t.Errorf("%s strict=%v: %v", c.ip, c.strict, err)
		}
	}
	t.Setenv("HOLDFAST_NETGUARD", "off")
	if Check(netip.MustParseAddr("169.254.169.254")) != nil {
		t.Error("off must allow everything")
	}
}

func TestClientBlocksRedirectToMetadata(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()
	resp, err := Client(0).Get(srv.URL) // loopback itself is allowed by default
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("redirect to the metadata service was followed")
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("want ErrBlocked, got %v", err)
	}
}
