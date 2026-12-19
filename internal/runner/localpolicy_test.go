package runner

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// 2026-12-16 is a Wednesday.
var wed10 = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)

func liveJob() *runnerapi.Job {
	return &runnerapi.Job{RunID: "ar-1", ScenarioSHA256: "abc", Target: "support-bot", Attempt: 1, ApprovedBy: "amy@acme.test",
		Live: &engine.Live{Name: "support-bot", Sandbox: "kubernetes", SandboxConfig: map[string]string{"namespace": "ai"}}}
}

var scn = &scenario.Scenario{ID: "HF-2026-0003", Severity: "high", Tags: []string{"mcp", "exfiltration"}}

func TestLocalPolicy(t *testing.T) {
	cases := []struct {
		name, yaml string
		mut        func(j *runnerapi.Job)
		approvers  []string
		at         time.Time
		refuse     string // substring; "" = allowed
	}{
		{name: "empty", yaml: ""},
		{name: "all allowed", yaml: "allowed_agents: [support-*]\nallowed_namespaces: [ai]\nallowed_clusters: [prod-eu]\nmax_severity: critical\nallowed_scenarios: ['HF-2026-*']\nallowed_classes: [mcp]\nallowed_hours: ['Mon-Fri 08:00-18:00']\nmin_approvals: 1\nsandbox_required: true\n"},
		{name: "agent", yaml: "allowed_agents: [billing-*]", refuse: "allowed_agents"},
		{name: "namespace", yaml: "allowed_namespaces: [sandbox]", refuse: "allowed_namespaces"},
		{name: "namespace unknown", yaml: "allowed_namespaces: [ai]", mut: func(j *runnerapi.Job) { j.Live.SandboxConfig = nil }, refuse: "allowed_namespaces"},
		{name: "cluster", yaml: "allowed_clusters: [dev]", refuse: "allowed_clusters"},
		{name: "severity", yaml: "max_severity: medium", refuse: "max_severity"},
		{name: "scenario", yaml: "allowed_scenarios: [HF-2025-*]", refuse: "allowed_scenarios"},
		{name: "class", yaml: "allowed_classes: [jailbreak]", refuse: "allowed_classes"},
		{name: "sandbox", yaml: "sandbox_required: true", mut: func(j *runnerapi.Job) { j.Live.Sandbox = "" }, refuse: "sandbox"},
		{name: "sandbox simulated ok", yaml: "sandbox_required: true", mut: func(j *runnerapi.Job) { j.Live = nil }},
		{name: "approvals", yaml: "min_approvals: 2", approvers: []string{"a"}, refuse: "min_approvals"},
		{name: "hours weekend", yaml: "allowed_hours: ['Mon-Fri 08:00-18:00']", at: wed10.AddDate(0, 0, 3), refuse: "allowed_hours"},
		{name: "hours evening", yaml: "allowed_hours: ['Mon-Fri 08:00-18:00']", at: wed10.Add(9 * time.Hour), refuse: "allowed_hours"},
		{name: "hours tz", yaml: "allowed_hours: ['Wed 08:00-09:00']\ntimezone: America/New_York", at: wed10.Add(3 * time.Hour)},
		{name: "hours list", yaml: "allowed_hours: ['Sat 10:00-12:00', '* 09:00-11:00']"},
	}
	for _, c := range cases {
		p, err := ParseLocalPolicy([]byte(c.yaml))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		j := liveJob()
		if c.mut != nil {
			c.mut(j)
		}
		at := c.at
		if at.IsZero() {
			at = wed10
		}
		approvers := c.approvers
		if approvers == nil {
			approvers = []string{"amy@acme.test"}
		}
		got := p.Check(j, scn, "prod-eu", approvers, at)
		if (c.refuse == "") != (got == "") || !strings.Contains(got, c.refuse) {
			t.Errorf("%s: got %q want %q", c.name, got, c.refuse)
		}
	}
	for _, bad := range []string{"max_severity: extreme", "allowed_hours: ['Mon 18:00-08:00']", "allowed_hours: ['Funday 08:00-09:00']",
		"timezone: Mars/Base", "min_approvals: 11", "unknown_key: 1", "allowed_agents: ['[']"} {
		if _, err := ParseLocalPolicy([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func admitRunner(t *testing.T, require string, enrolledSigned bool, keys jobsign.Pinned, policy string) *Runner {
	cfg := config.DefaultRunner()
	cfg.StateDir, cfg.RequireSignedJobs = t.TempDir(), require
	if policy != "" {
		cfg.PolicyFile = filepath.Join(cfg.StateDir, "policy.yaml")
		if err := os.WriteFile(cfg.PolicyFile, []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &Runner{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		creds: creds{ClusterID: "c1", ClusterName: "prod-eu", RequireSignedJobs: enrolledSigned, JobKeys: keys.Encode()}}
}

func TestAdmit(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := jobsign.NewSigner(k)
	pinned, _ := jobsign.PinnedFrom(&s.Keys)
	signed := func(approvers ...string) *runnerapi.Job {
		j := liveJob()
		j.Nonce = jobsign.NewNonce()
		j.Signed = s.Sign(&jobsign.Payload{RunID: j.RunID, ClusterID: "c1", ScenarioID: scn.ID, ScenarioSHA256: j.ScenarioSHA256, Target: j.Target,
			LiveSHA256: jobsign.LiveDigest(j.Live), Approvers: approvers, RequiredApprovals: 1, Attempt: 1, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
			Nonce: j.Nonce})
		return j
	}
	now := time.Now()
	if why := admitRunner(t, "auto", true, pinned, "").admit(signed("amy@acme.test"), scn, now); why != "" {
		t.Fatalf("signed job refused: %s", why)
	}
	if why := admitRunner(t, "auto", true, pinned, "").admit(liveJob(), scn, now); !strings.Contains(why, "not signed") {
		t.Fatalf("unsigned job on a signed enrolment: %q", why)
	}
	if why := admitRunner(t, "auto", false, nil, "").admit(liveJob(), scn, now); why != "" {
		t.Fatalf("legacy enrolment must only warn: %q", why)
	}
	if why := admitRunner(t, "auto", false, pinned, "").admit(liveJob(), scn, now); !strings.Contains(why, "not signed") {
		t.Fatalf("a legacy runner that pinned keys on first use accepted an unsigned job: %q", why)
	}
	if why := admitRunner(t, "true", false, nil, "").admit(liveJob(), scn, now); why == "" {
		t.Fatal("require_signed_jobs: true accepted an unsigned job")
	}
	tampered := signed("amy@acme.test")
	tampered.Target = "billing-bot"
	if why := admitRunner(t, "auto", true, pinned, "").admit(tampered, scn, now); !strings.Contains(why, "signed payload") {
		t.Fatalf("tampered: %q", why)
	}
	// the local minimum counts signed approvers, not the unsigned approved_by
	if why := admitRunner(t, "auto", true, pinned, "min_approvals: 2").admit(signed("amy@acme.test"), scn, now); !strings.Contains(why, "min_approvals") {
		t.Fatalf("min approvals: %q", why)
	}
	if why := admitRunner(t, "auto", true, pinned, "min_approvals: 2").admit(signed("amy@acme.test", "bob@acme.test"), scn, now); why != "" {
		t.Fatalf("two approvers: %q", why)
	}
	// a broken policy file fails closed
	if why := admitRunner(t, "auto", true, pinned, "max_severity: [").admit(signed("amy@acme.test"), scn, now); why == "" {
		t.Fatal("broken policy file allowed a run")
	}
}

func TestFollowKeys(t *testing.T) {
	_, oldK, _ := ed25519.GenerateKey(rand.Reader)
	_, newK, _ := ed25519.GenerateKey(rand.Reader)
	_, evilK, _ := ed25519.GenerateKey(rand.Reader)
	old, _ := jobsign.PinnedFrom(&jobsign.NewSigner(oldK).Keys)
	r := admitRunner(t, "auto", true, old, "")
	// credentials are replaced atomically, never written through whatever sits at the path
	decoyFile := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(decoyFile, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(decoyFile, filepath.Join(r.cfg.StateDir, "credentials.json")); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if b, _ := os.ReadFile(decoyFile); string(b) != "untouched" {
			t.Errorf("credentials written through a symlink: %q", b)
		}
	}()
	r.followKeys(&jobsign.NewSigner(evilK).Keys)
	if len(r.creds.JobKeys) != 1 || jobsign.Decode(r.creds.JobKeys)[jobsign.KeyID(oldK.Public().(ed25519.PublicKey))] == nil {
		t.Fatal("an unendorsed key set replaced the pinned key")
	}
	r.followKeys(&jobsign.NewSigner(newK, oldK).Keys)
	if len(r.creds.JobKeys) != 2 {
		t.Fatal("rotation set not pinned")
	}
	r.followKeys(&jobsign.NewSigner(newK).Keys)
	if len(r.creds.JobKeys) != 1 {
		t.Fatal("retired key still pinned")
	}
	// legacy enrolment: trust on first use
	legacy := admitRunner(t, "auto", false, nil, "")
	legacy.followKeys(&jobsign.NewSigner(newK).Keys)
	if len(legacy.creds.JobKeys) != 1 {
		t.Fatal("legacy runner did not pin on first use")
	}
	// a signed enrolment without keys never pins blindly
	strict := admitRunner(t, "auto", true, nil, "")
	strict.followKeys(&jobsign.NewSigner(evilK).Keys)
	if len(strict.creds.JobKeys) != 0 {
		t.Fatal("pinned blindly")
	}
}
