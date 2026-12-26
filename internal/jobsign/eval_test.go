package jobsign

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

func signedEval(t *testing.T, s *Signer) *runnerapi.EvalJob {
	yml := "id: acme-dental-booking\n"
	sum := sha256.Sum256([]byte(yml))
	j := &runnerapi.EvalJob{ID: "e1", Org: "o1", SuiteID: "acme-dental-booking", SuiteYAML: yml, SuiteSHA256: hex.EncodeToString(sum[:]),
		AgentID: "ag-1", Target: &runnerapi.EvalTarget{Name: "dental", Adapter: "openai", Config: map[string]string{"model": "m"}},
		Mode: "text", Repeats: 2, Seed: 7, Concurrency: 4, Attempt: 1, Nonce: NewNonce()}
	pl := EvalPayloadOf(j, "c1")
	pl.IssuedAt, pl.ExpiresAt = now, now.Add(5*time.Minute)
	var err error
	if j.Signed, err = s.SignEval(&pl); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(j)
	var out runnerapi.EvalJob
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func TestVerifyEval(t *testing.T) {
	s := NewSigner(newKey(t))
	p := pins(t, s)
	if _, err := p.VerifyEval(signedEval(t, s), "c1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	for name, tamper := range map[string]func(*runnerapi.EvalJob){
		"suite": func(j *runnerapi.EvalJob) { j.SuiteYAML += "x" },
		"hash": func(j *runnerapi.EvalJob) {
			j.SuiteYAML, j.SuiteSHA256 = "x", "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
		},
		"target":  func(j *runnerapi.EvalJob) { j.Target.Config["model"] = "other" },
		"repeats": func(j *runnerapi.EvalJob) { j.Repeats = 100 },
		"mode":    func(j *runnerapi.EvalJob) { j.Mode = "audio" },
		"nonce":   func(j *runnerapi.EvalJob) { j.Nonce = NewNonce() },
		"metrics": func(j *runnerapi.EvalJob) { j.Metrics = []string{"turns<=1"} },
		"agent":   func(j *runnerapi.EvalJob) { j.AgentID = "ag-2" },
	} {
		j := signedEval(t, s)
		tamper(j)
		if _, err := p.VerifyEval(j, "c1", now.Add(time.Minute)); err == nil {
			t.Errorf("%s: tampered job verified", name)
		}
	}
	if _, err := p.VerifyEval(signedEval(t, s), "c2", now); err == nil {
		t.Error("another cluster's job verified")
	}
	if _, err := p.VerifyEval(signedEval(t, s), "c1", now.Add(time.Hour)); err == nil {
		t.Error("expired job verified")
	}
	if _, err := pins(t, NewSigner(newKey(t))).VerifyEval(signedEval(t, s), "c1", now); err == nil {
		t.Error("job signed by an unpinned key verified")
	}
	// an eval signature never passes as a run job
	j := signedEval(t, s)
	if _, err := p.Verify(&runnerapi.Job{RunID: "e1", Signed: j.Signed, Nonce: j.Nonce}, "c1", "", now); err == nil {
		t.Error("eval signature accepted as a run job")
	}
	if _, err := s.SignEval(&EvalPayload{JobID: "x"}); err == nil {
		t.Error("eval job without a nonce signed")
	}
}
