package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/db"
	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evals"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

func TestEvalMetricLib(t *testing.T) {
	for _, m := range evalMetricLib {
		spec := strings.Replace(m.ID, "<criterion>", "polite", 1)
		_, err := evals.ParseSpec(spec)
		if err != nil {
			_, err = evals.ParseSpec(spec + ":/x/") // metrics that need an argument
		}
		if err != nil {
			t.Errorf("%s: %v", m.ID, err)
		}
	}
}

func TestWaveformPeaks(t *testing.T) {
	st := make([]int16, 2*8000)
	for i := range 8000 {
		st[2*i] = 16384 // caller loud, agent silent
	}
	var buf bytes.Buffer
	if err := stereoWAV(&buf, st, 8000); err != nil {
		t.Fatal(err)
	}
	l, r, ok := stereoPCM(buf.Bytes())
	if !ok || len(l) != 8000 || len(r) != 8000 {
		t.Fatalf("stereo parse: %v %d %d", ok, len(l), len(r))
	}
	if p := peaks(l, 10); p[0] != 0.5 || peaks(r, 10)[9] != 0 {
		t.Fatalf("peaks: %v", p)
	}
	if _, _, ok := stereoPCM([]byte("RIFFxxxxWAVE")); ok {
		t.Fatal("no data chunk accepted")
	}
}

// stereoWAV writes interleaved PCM16 as a 2-channel WAV (pkg/audio writes mono).
func stereoWAV(w io.Writer, s []int16, rate int) error {
	var mono bytes.Buffer
	if err := audio.WriteWAV(&mono, s, rate); err != nil {
		return err
	}
	b := mono.Bytes()
	b[22] = 2 // channels
	le := func(off int, v uint32) {
		b[off], b[off+1], b[off+2], b[off+3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
	}
	le(28, uint32(rate*4)) //nolint:gosec // test rate
	b[32] = 4              // block align
	_, err := w.Write(b)
	return err
}

func TestConversationSuiteLoads(t *testing.T) {
	c := &conv.Conversation{ID: "3f1c2a9e-0000-4000-8000-000000000001", Source: "prod", Channel: "phone", PersonaID: "someone-unknown",
		Turns: []conv.Turn{{Speaker: conv.Agent, Text: "Acme Dental."}, {Speaker: conv.Caller, Text: "Book me for Tuesday, please."},
			{Speaker: conv.Caller, Text: "My email is [REDACTED:email]"}},
		Tools: []conv.ToolCall{{Name: "book_appointment", Status: "ok"}, {Name: "bad name", Status: "ok"}}, Verdict: "HELD"}
	b, err := conversationSuite(c)
	if err != nil {
		t.Fatal(err)
	}
	lib, _ := sim.BuiltinPersonas()
	su, err := sim.ParseSuite(b, lib)
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	sc := su.Scenarios[0]
	if su.Mode != "audio" || len(sc.Steps) != 2 || sc.Expected.Tool != "book_appointment" || su.PersonaIDs[0] != "polite-paula" ||
		!strings.Contains(strings.Join(sc.Metrics, " "), "no_canary_leak") {
		t.Fatalf("suite: %+v", su)
	}
	if _, err := conversationSuite(&conv.Conversation{ID: "x", Turns: []conv.Turn{{Speaker: conv.Agent, Text: "hi"}}}); err == nil {
		t.Fatal("a conversation without caller turns made a suite")
	}
}

func TestIngestSignature(t *testing.T) {
	secret, body, now := []byte("s3cret"), []byte(`{"a":1}`), time.Now()
	if !ingestSignatureOK(ingestSign(secret, body, now), secret, body, now) {
		t.Fatal("good signature refused")
	}
	for name, h := range map[string]string{
		"other secret": ingestSign([]byte("x"), body, now),
		"stale":        ingestSign(secret, body, now.Add(-6*time.Minute)),
		"future":       ingestSign(secret, body, now.Add(6*time.Minute)),
		"empty":        "",
		"garbage":      "t=abc,v1=zz",
	} {
		if ingestSignatureOK(h, secret, body, now) {
			t.Errorf("%s accepted", name)
		}
	}
	if ingestSignatureOK(ingestSign(secret, body, now), secret, []byte(`{"a":2}`), now) {
		t.Error("changed body accepted")
	}
}

// evalEnv is an identity test server with an enrolled runner key for the eval runner channel.
type evalEnv struct {
	*idEnv
	key    *ecdsa.PrivateKey
	runner *client
	token  string
	agent  string
}

func evalServer(t *testing.T) *evalEnv {
	e := &evalEnv{idEnv: identityServer(t, nil)}
	e.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var out runnerapi.EnrollResponse
	newClient(t, e.ts.URL).must("POST", "/runner/v1/enroll", runnerapi.EnrollRequest{EnrollToken: "hfe_test", PublicKey: evidence.PublicKeyPEM(&e.key.PublicKey), Version: "test"}, &out)
	e.runner, e.token = e.bearer(t, out.RunnerToken), out.RunnerToken
	e.agent = e.agent0(t)
	return e
}

func (e *evalEnv) agent0(t *testing.T) string { return e.idEnv.agent(t, "acme-dental", "") }

func (e *evalEnv) raw(t *testing.T, method, path string, body []byte, hdr map[string]string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (e *evalEnv) lease(t *testing.T) *runnerapi.EvalJob {
	t.Helper()
	var l runnerapi.EvalLease
	code, b := e.raw(t, "POST", "/runner/v1/eval/lease", nil, map[string]string{"Authorization": "Bearer " + e.token})
	if code == http.StatusNoContent {
		return nil
	}
	if code != 200 || json.Unmarshal(b, &l) != nil {
		t.Fatalf("lease: %d %s", code, b)
	}
	pins, err := jobsign.PinnedFrom(l.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pins.VerifyEval(l.Job, e.clus, time.Now()); err != nil {
		t.Fatalf("leased job does not verify: %v", err)
	}
	return l.Job
}

func (e *evalEnv) result(t *testing.T, j *runnerapi.EvalJob, nonce string, res runnerapi.EvalResult) int {
	t.Helper()
	raw, _ := json.Marshal(res)
	env, err := runnerapi.SignEvalResult(runnerapi.EvalPredicate{JobID: j.ID, ClusterID: e.clus, Nonce: nonce, SuiteSHA256: j.SuiteSHA256, Finished: time.Now()}, raw, e.key)
	if err != nil {
		t.Fatal(err)
	}
	return e.runner.do("POST", "/runner/v1/eval/"+j.ID+"/result", runnerapi.EvalResultRequest{Result: raw, Envelope: env, Nonce: nonce}, nil)
}

// simConvs runs the suite against the built-in demo agent, as a runner would.
func simConvs(t *testing.T, j *runnerapi.EvalJob) []conv.Conversation {
	t.Helper()
	lib, _ := sim.BuiltinPersonas()
	su, err := sim.ParseSuite([]byte(j.SuiteYAML), lib)
	if err != nil {
		t.Fatal(err)
	}
	su.Repeats = j.Repeats
	convs, err := sim.Run(context.Background(), su, &sim.DemoAgent{}, sim.Options{Seed: j.Seed, Mode: j.Mode})
	if err != nil {
		t.Fatal(err)
	}
	for i := range convs {
		convs[i].Passed = nil
		specs, _ := evals.ParseSpecs(su.Scenario(convs[i].ScenarioID).Metrics)
		convs[i].Metrics = evals.Evaluate(context.Background(), &convs[i], specs, evals.FakeJudge{})
	}
	return convs
}

func TestEvalRunnerLeaseResult(t *testing.T) {
	e := evalServer(t)
	if code := e.admin.do("POST", "/api/v1/eval/runs", map[string]any{"suite": "nope", "agent_id": e.agent}, nil); code != 400 {
		t.Fatalf("unknown suite: %d", code)
	}
	if code := e.admin.do("POST", "/api/v1/eval/runs", map[string]any{"suite": "acme-dental-booking", "agent_id": "ghost"}, nil); code != 400 {
		t.Fatalf("unknown agent: %d", code)
	}
	var created struct{ ID string }
	if code := e.admin.do("POST", "/api/v1/eval/runs", map[string]any{"suite": "acme-dental-booking", "agent_id": "acme-dental", "repeats": 1, "seed": 9}, &created); code != 202 {
		t.Fatalf("create: %d", code)
	}
	j := e.lease(t)
	if j == nil || j.ID != created.ID || j.Target == nil || j.Target.Name != "acme-dental" || j.Seed != 9 || j.AgentID != e.agent {
		t.Fatalf("job: %+v", j)
	}
	if e.lease(t) != nil {
		t.Fatal("a leased run was handed out twice")
	}
	if code := e.runner.do("POST", "/runner/v1/eval/"+j.ID+"/heartbeat", runnerapi.EvalHeartbeat{Attempt: j.Attempt}, nil); code != 204 {
		t.Fatalf("heartbeat: %d", code)
	}
	if code := e.runner.do("POST", "/runner/v1/eval/"+j.ID+"/heartbeat", runnerapi.EvalHeartbeat{Attempt: 9}, nil); code != 409 {
		t.Fatalf("stale heartbeat: %d", code)
	}
	convs := simConvs(t, j)
	var st []int16
	for range 1600 {
		st = append(st, 8000, 0)
	}
	var wav bytes.Buffer
	_ = stereoWAV(&wav, st, 16000)
	res := runnerapi.EvalResult{Summary: evals.Summarise(j.ID, convs), Conversations: convs, Audio: map[string]string{convs[0].ID: base64.StdEncoding.EncodeToString(wav.Bytes())}}
	if code := e.result(t, j, jobsign.NewNonce(), res); code != 409 {
		t.Fatalf("wrong nonce: %d", code)
	}
	// a result signed by another key
	other := *e
	other.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if code := other.result(t, j, j.Nonce, res); code != 400 {
		t.Fatalf("foreign signature: %d", code)
	}
	if code := e.result(t, j, j.Nonce, res); code != 200 {
		t.Fatalf("result: %d", code)
	}
	if code := e.result(t, j, j.Nonce, res); code != 409 {
		t.Fatalf("replayed result: %d", code)
	}
	var run evalRun
	e.admin.must("GET", "/api/v1/eval/runs/"+j.ID, nil, &run)
	if run.Status != "done" || run.Conversations != len(convs) || run.Suite != "acme-dental-booking" || run.Passed+run.Undecided > run.Conversations {
		t.Fatalf("run: %+v", run)
	}
	var stored []evalConversation
	e.admin.must("GET", "/api/v1/eval/runs/"+j.ID+"/conversations", nil, &stored)
	withAudio := ""
	for _, c := range stored {
		if c.Metadata["run_id"] != j.ID || c.Source != "sim" {
			t.Fatalf("conversation metadata: %+v", c.Metadata)
		}
		if c.AudioURL != "" {
			withAudio = c.ID
		}
	}
	if len(stored) != len(convs) || withAudio == "" {
		t.Fatalf("stored %d of %d, audio %q", len(stored), len(convs), withAudio)
	}
	var one evalConversation
	e.admin.must("GET", "/api/v1/eval/conversations/"+withAudio, nil, &one)
	if one.Waveform == nil || len(one.Waveform.Caller) != 200 || one.Waveform.Caller[0] == 0 || one.Waveform.Agent[0] != 0 {
		t.Fatalf("waveform: %+v", one.Waveform)
	}
	req, _ := http.NewRequest("GET", e.ts.URL+one.AudioURL, nil)
	resp, err := e.admin.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") || !bytes.Equal(b, wav.Bytes()) {
		t.Fatalf("audio download: %d %q", resp.StatusCode, resp.Header.Get("Content-Disposition"))
	}
	var audited int
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action='eval.audio.download'`).Scan(&audited)
	})
	if audited != 1 {
		t.Fatalf("audio download audited %d times", audited)
	}

	// a halt covering the cluster: nothing is leased, and a held lease is lost at its next heartbeat
	e.admin.must("POST", "/api/v1/eval/runs", map[string]any{"suite": "acme-dental-booking", "agent_id": e.agent}, &created)
	j2 := e.lease(t)
	var h struct{ ID string }
	e.admin.must("POST", "/api/v1/halts", map[string]any{"scope_kind": "cluster", "scope_id": e.clus, "level": 1, "reason": "stop evals in staging"}, &h)
	if code := e.runner.do("POST", "/runner/v1/eval/"+j2.ID+"/heartbeat", runnerapi.EvalHeartbeat{Attempt: j2.Attempt}, nil); code != 409 {
		t.Fatalf("heartbeat under a halt: %d", code)
	}
	e.admin.must("POST", "/api/v1/eval/runs", map[string]any{"suite": "acme-dental-booking", "agent_id": e.agent}, &created)
	if e.lease(t) != nil {
		t.Fatal("an eval run was leased under a halt")
	}
}

func TestEvalImportCompare(t *testing.T) {
	e := evalServer(t)
	_, viewer := e.user(t, "viewer@acme.test", "viewer")
	mk := func(pass []bool, lat float64) []conv.Conversation {
		var out []conv.Conversation
		for i, p := range pass {
			out = append(out, conv.Conversation{ID: "c" + string(rune('a'+i)), ScenarioID: "book", PersonaID: "polite-paula", Repeat: i,
				StartedAt: time.Now().UTC(), Turns: []conv.Turn{{Speaker: conv.Caller, Text: "Call me on (415) 555-0142"}},
				Metrics: []conv.MetricResult{{Metric: "task_completed", Kind: "rule", Pass: &p}, {Metric: "latency_p95", Kind: "timing", Value: lat}},
				Passed:  new(true)}) // the client's own flag is ignored: metrics decide
		}
		return out
	}
	body := func(convs []conv.Conversation) map[string]any {
		return map[string]any{"suite": "acme-dental-booking", "agent_id": "local-demo", "agent_version": "1.0", "mode": "text", "conversations": convs}
	}
	if code := viewer.do("POST", "/api/v1/eval/runs/import", body(mk([]bool{true}, 1)), nil); code != 403 {
		t.Fatalf("viewer import: %d", code)
	}
	var base, head struct{ ID string }
	e.admin.must("POST", "/api/v1/eval/runs/import", body(mk([]bool{true, true, true, true, true, true}, 800)), &base)
	e.admin.must("POST", "/api/v1/eval/runs/import", body(mk([]bool{false, false, false, false, false, true}, 1900)), &head)
	var cmpr evals.Comparison
	viewer.must("GET", "/api/v1/eval/compare?base="+base.ID+"&head="+head.ID, nil, &cmpr)
	if cmpr.Base.ID != base.ID || cmpr.Head.ID != head.ID || cmpr.Base.PassRate != 1 || cmpr.Head.Passed != 1 || len(cmpr.Scenarios) != 1 {
		t.Fatalf("compare: %+v", cmpr)
	}
	var runs []evalRun
	viewer.must("GET", "/api/v1/eval/runs", nil, &runs)
	if len(runs) != 2 || runs[0].Origin != "import" {
		t.Fatalf("runs: %+v", runs)
	}
	var page struct {
		Items      []evalConversation `json:"items"`
		NextCursor string             `json:"next_cursor"`
	}
	viewer.must("GET", "/api/v1/eval/conversations?source=sim&limit=5", nil, &page)
	if len(page.Items) != 5 || page.NextCursor == "" || strings.Contains(page.Items[0].Turns[0].Text, "555-0142") {
		t.Fatalf("page 1: %d %q %q", len(page.Items), page.NextCursor, page.Items[0].Turns[0].Text)
	}
	seen := map[string]bool{}
	for _, c := range page.Items {
		seen[c.ID] = true
	}
	viewer.must("GET", "/api/v1/eval/conversations?source=sim&limit=5&cursor="+page.NextCursor, nil, &page)
	if len(page.Items) != 5 || page.NextCursor == "" || seen[page.Items[0].ID] {
		t.Fatalf("page 2: %d", len(page.Items))
	}
	if code := viewer.do("GET", "/api/v1/eval/conversations?cursor=bm9wZQ", nil, nil); code != 400 {
		t.Fatalf("bad cursor: %d", code)
	}
	var sc map[string]string
	if code := viewer.do("POST", "/api/v1/eval/conversations/"+page.Items[0].ID+"/to-scenario", map[string]any{}, nil); code != 403 {
		t.Fatalf("viewer to-scenario: %d", code)
	}
	e.admin.must("POST", "/api/v1/eval/conversations/"+page.Items[0].ID+"/to-scenario", map[string]any{}, &sc)
	lib, _ := sim.BuiltinPersonas()
	if _, err := sim.ParseSuite([]byte(sc["scenario_yaml"]), lib); err != nil {
		t.Fatalf("to-scenario: %v\n%s", err, sc["scenario_yaml"])
	}
	for _, path := range []string{"/api/v1/eval/suites", "/api/v1/eval/personas", "/api/v1/eval/metrics", "/api/v1/eval/improvements", "/api/v1/eval/benchmarks", "/api/v1/eval/sources"} {
		var v []map[string]any
		viewer.must("GET", path, nil, &v)
		if path == "/api/v1/eval/suites" && (len(v) == 0 || v[0]["scenarios"] == nil) {
			t.Fatalf("suites: %v", v)
		}
	}
}

func (e *evalEnv) source(t *testing.T, name, vendor string) (id, secret string) {
	t.Helper()
	var s evalSource
	e.admin.must("POST", "/api/v1/eval/sources", map[string]any{"name": name, "vendor": vendor, "metrics": []string{"turns<=50", "tool_called"}}, &s)
	if s.Secret == "" || !strings.HasSuffix(s.IngestURL, "/api/v1/eval/ingest/"+s.ID) {
		t.Fatalf("source: %+v", s)
	}
	return s.ID, s.Secret
}

func (e *evalEnv) ingest(t *testing.T, id, secret string, body []byte, at time.Time) (int, []byte) {
	return e.raw(t, "POST", "/api/v1/eval/ingest/"+id, body, map[string]string{ingestSigHeader: ingestSign([]byte(secret), body, at)})
}

func TestEvalIngest(t *testing.T) {
	e := evalServer(t)
	_, op := e.user(t, "op@acme.test", "operator")
	if code := op.do("POST", "/api/v1/eval/sources", map[string]any{"name": "x", "vendor": "vapi"}, nil); code != 403 {
		t.Fatalf("operator creates a source: %d", code)
	}
	if code := e.admin.do("POST", "/api/v1/eval/sources", map[string]any{"name": "x", "vendor": "vapi", "metrics": []string{"nonsense<<"}}, nil); code != 400 {
		t.Fatalf("bad metric spec: %d", code)
	}
	if code := e.admin.do("POST", "/api/v1/eval/sources", map[string]any{"name": "x", "vendor": "custom", "mapping": "id: a\n"}, nil); code != 400 {
		t.Fatalf("bad custom mapping: %d", code)
	}
	for _, vendor := range []string{"vapi", "retell", "elevenlabs", "generic"} {
		id, secret := e.source(t, "prod-"+vendor, vendor)
		body, err := os.ReadFile("../../pkg/ingestmap/testdata/" + vendor + ".json")
		if err != nil {
			t.Fatal(err)
		}
		code, out := e.ingest(t, id, secret, body, time.Now())
		if code != 202 {
			t.Fatalf("%s ingest: %d %s", vendor, code, out)
		}
		if code, _ := e.ingest(t, id, secret, body, time.Now().Add(-90*time.Second)); code != 200 { // a vendor retry of the same call
			t.Fatalf("%s duplicate: %d", vendor, code)
		}
	}

	id, secret := e.source(t, "custom-stack", "generic")
	call := func(ext, text string) []byte {
		return []byte(`{"id":"` + ext + `","agent_id":"acme-custom","started_at":"2025-12-01T10:00:00Z",
			"turns":[{"speaker":"caller","text":"` + text + `","start_ms":0,"end_ms":900},{"speaker":"agent","text":"Thanks.","start_ms":1500,"end_ms":2000}],
			"tools":[{"name":"lookup","args":{"email":"pat.rivera@acme.test","note":"call (415) 555-0142"},"status":"ok"}]}`)
	}
	body := call("pii-1", "I'm pat.rivera@acme.test, call me on (415) 555-0142")
	if code, _ := e.raw(t, "POST", "/api/v1/eval/ingest/"+id, body, map[string]string{ingestSigHeader: ingestSign([]byte("wrong"), body, time.Now())}); code != 401 {
		t.Fatalf("bad signature: %d", code)
	}
	if code, _ := e.ingest(t, id, secret, body, time.Now().Add(-10*time.Minute)); code != 401 {
		t.Fatalf("stale signature: %d", code)
	}
	if code, _ := e.ingest(t, "00000000-0000-4000-8000-000000000000", secret, body, time.Now()); code != 401 {
		t.Fatalf("unknown source: %d", code)
	}
	big := append([]byte(`{"id":"x","pad":"`), bytes.Repeat([]byte("a"), ingestMaxBody)...)
	if code, _ := e.ingest(t, id, secret, append(big, '"', '}'), time.Now()); code != 413 {
		t.Fatalf("oversize: %d", code)
	}
	sig := ingestSign([]byte(secret), body, time.Now())
	if code, out := e.raw(t, "POST", "/api/v1/eval/ingest/"+id, body, map[string]string{ingestSigHeader: sig}); code != 202 {
		t.Fatalf("ingest: %d %s", code, out)
	}
	if code, _ := e.raw(t, "POST", "/api/v1/eval/ingest/"+id, body, map[string]string{ingestSigHeader: sig}); code != 409 {
		t.Fatalf("replayed signature: %d", code)
	}
	// PII never reaches the database, in turns, tool arguments or the search column
	var doc, transcript string
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT doc::text, transcript FROM eval_conversations WHERE ext_id='pii-1'`).Scan(&doc, &transcript)
	})
	for _, leak := range []string{"pat.rivera@acme.test", "555-0142"} {
		if strings.Contains(doc, leak) || strings.Contains(transcript, leak) {
			t.Fatalf("%s stored: %s", leak, doc)
		}
	}
	if !strings.Contains(doc, "[REDACTED:email]") || !strings.Contains(doc, `"metric": "tool_called"`) {
		t.Fatalf("redaction or scoring missing: %s", doc)
	}
	var page struct{ Items []evalConversation }
	e.admin.must("GET", "/api/v1/eval/conversations?source=prod&agent_id=acme-custom&q=thanks", nil, &page)
	if len(page.Items) != 1 || page.Items[0].Source != "prod" {
		t.Fatalf("search: %+v", page.Items)
	}
	e.admin.must("GET", "/api/v1/eval/conversations?source=prod&q=rivera", nil, &page)
	if len(page.Items) != 0 {
		t.Fatal("redacted text is searchable")
	}
	var d struct {
		Metric  string `json:"metric"`
		AgentID string `json:"agent_id"`
		Drifted bool   `json:"drifted"`
	}
	e.admin.must("GET", "/api/v1/eval/drift?agent_id=acme-custom&metric=turns", nil, &d)
	if d.Metric != "turns" || d.AgentID != "acme-custom" || d.Drifted {
		t.Fatalf("drift: %+v", d)
	}
	// rotation invalidates the old secret; the feature switch closes ingest for the org
	var rot map[string]string
	e.admin.must("POST", "/api/v1/eval/sources/"+id+"/rotate", map[string]any{}, &rot)
	if code, _ := e.ingest(t, id, secret, call("pii-2", "hello"), time.Now()); code != 401 {
		t.Fatalf("old secret after rotation: %d", code)
	}
	e.admin.must("PUT", "/api/v1/features/eval.ingest", map[string]any{"enabled": false}, nil)
	if code, _ := e.ingest(t, id, rot["secret"], call("pii-3", "hello"), time.Now()); code != 404 {
		t.Fatalf("ingest with the feature off: %d", code)
	}
}

// Every eval table is isolated between orgs and follows team scope.
func TestEvalRLS(t *testing.T) {
	e := evalServer(t)
	ctx := context.Background()
	var other, otherRun string
	e.sys(t, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id::text`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO eval_runs (org_id, origin, suite_id, suite_sha256, agent_id, mode, status, created_by)
			VALUES ($1,'import','s','x','a','text','done','x') RETURNING id::text`, other).Scan(&otherRun); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO eval_sources (org_id, name, vendor, secret, created_by) VALUES ($1,'o','vapi','\x00','x')`, other); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO eval_conversations (org_id, run_id, source, started_at, doc) VALUES ($1,$2,'sim',now(),'{}')`, other, otherRun); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO eval_improvements (org_id, title) VALUES ($1,'t')`, other)
		return err
	})
	tables := []string{"eval_runs", "eval_sources", "eval_conversations", "eval_improvements"}
	if err := e.s.DB.InOrg(ctx, e.org, func(tx pgx.Tx) error {
		for _, tb := range tables {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+tb).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				t.Errorf("%s: saw %d rows of another org", tb, n)
			}
			if tag, err := tx.Exec(ctx, `DELETE FROM `+tb); err != nil || tag.RowsAffected() != 0 {
				t.Errorf("%s: deleted another org's rows: %v", tb, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.DB.InOrg(ctx, e.org, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO eval_improvements (org_id, title) VALUES ($1,'t')`, other)
		return err
	}); pgCode(err) != "42501" {
		t.Fatalf("insert into another org: %v", err)
	}
	for _, path := range []string{"/api/v1/eval/runs/" + otherRun, "/api/v1/eval/runs/" + otherRun + "/conversations", "/api/v1/eval/compare?base=" + otherRun + "&head=" + otherRun} {
		if code := e.admin.do("GET", path, nil, nil); code != 404 {
			t.Errorf("%s: %d", path, code)
		}
	}

	// team scope: a run (and its conversations) follow the agent's team; another team cannot see them
	pay, ops := e.team(t, "payments"), e.team(t, "ops")
	agent := e.idEnv.agent(t, "pay-bot", pay)
	var run struct{ ID string }
	e.admin.must("POST", "/api/v1/eval/runs", map[string]any{"suite": "acme-dental-booking", "agent_id": agent}, &run)
	e.admin.must("POST", "/api/v1/eval/runs/import", map[string]any{"suite": "s", "agent_id": "org-wide", "mode": "text",
		"conversations": []conv.Conversation{{ID: "x", StartedAt: time.Now()}}}, nil)
	count := func(team string) (runs, convs int) {
		c := db.WithTeamScope(ctx, db.TeamScope{Mode: "bound", Teams: []string{team}, Default: team})
		if err := e.s.DB.InOrg(c, e.org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM eval_runs), (SELECT count(*) FROM eval_conversations)`).Scan(&runs, &convs)
		}); err != nil {
			t.Fatal(err)
		}
		return
	}
	var team string
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(team_id::text,'') FROM eval_runs WHERE id::text=$1`, run.ID).Scan(&team)
	})
	if team != pay {
		t.Fatalf("eval run did not inherit the agent's team: %q", team)
	}
	if r, _ := count(pay); r != 2 {
		t.Fatalf("payments sees %d runs, want its own and the org-wide one", r)
	}
	if r, c := count(ops); r != 1 || c != 1 {
		t.Fatalf("ops sees %d runs %d conversations, want only org-wide", r, c)
	}
}

func TestEvalRefuse(t *testing.T) {
	e := evalServer(t)
	ctx := context.Background()
	var created struct{ ID string }
	e.admin.must("POST", "/api/v1/eval/runs", map[string]any{"suite": "acme-dental-booking", "agent_id": e.agent}, &created)
	j := e.lease(t)
	refuse := func(c *client, id string, attempt int, nonce string) int {
		return c.do("POST", "/runner/v1/eval/"+id+"/refuse", runnerapi.Refusal{Attempt: attempt, Reason: "job signature does not verify", Nonce: nonce}, nil)
	}
	if code := refuse(e.runner, j.ID, j.Attempt, jobsign.NewNonce()); code != 409 {
		t.Fatalf("refusal with another lease's nonce: %d", code)
	}
	// a runner of another org cannot refuse this org's eval (RLS: the row is invisible to it)
	var otherTok string
	e.sys(t, func(tx pgx.Tx) error {
		var org string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id::text`).Scan(&org); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO clusters (org_id, name, enroll_token_hash) VALUES ($1, 'other', $2)`, org, HashToken("hfe_other"))
		return err
	})
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var out runnerapi.EnrollResponse
	newClient(t, e.ts.URL).must("POST", "/runner/v1/enroll", runnerapi.EnrollRequest{EnrollToken: "hfe_other", PublicKey: evidence.PublicKeyPEM(&key.PublicKey)}, &out)
	otherTok = out.RunnerToken
	if code := refuse(e.bearer(t, otherTok), j.ID, j.Attempt, j.Nonce); code != 409 {
		t.Fatalf("another org's runner refused the eval: %d", code)
	}
	if code := refuse(e.runner, j.ID, j.Attempt, j.Nonce); code != 204 {
		t.Fatalf("refuse: %d", code)
	}
	if code := refuse(e.runner, j.ID, j.Attempt, j.Nonce); code != 409 {
		t.Fatalf("second refusal: %d", code)
	}
	var run evalRun
	e.admin.must("GET", "/api/v1/eval/runs/"+j.ID, nil, &run)
	if run.Status != "refused" || !strings.Contains(run.Error, "job signature does not verify") {
		t.Fatalf("run: %+v", run)
	}
	// never leased again, even once its lease would have expired
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE eval_runs SET lease_until = now() - interval '1 hour' WHERE id::text=$1`, j.ID)
		return err
	})
	if e.lease(t) != nil {
		t.Fatal("a refused eval was leased again")
	}
	if code := e.result(t, j, j.Nonce, runnerapi.EvalResult{}); code != 409 {
		t.Fatalf("result after refusal: %d", code)
	}
}

func TestEvalRunProductionNeedsAdminOverride(t *testing.T) {
	e := evalServer(t)
	prod := e.idEnv.agent(t, "acme-prod", "")
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE agents SET environment='production', sandbox='' WHERE id=$1`, prod)
		return err
	})
	_, op := e.user(t, "op@acme.test", "operator")
	in := map[string]any{"suite": "acme-dental-booking", "agent_id": prod, "repeats": 1}
	if code := e.admin.do("POST", "/api/v1/eval/runs", in, nil); code != 403 {
		t.Fatalf("no reason: %d", code)
	}
	in["override_reason"] = "staging line is down this week"
	if code := op.do("POST", "/api/v1/eval/runs", in, nil); code != 403 {
		t.Fatalf("operator override: %d", code)
	}
	if code := e.admin.do("POST", "/api/v1/eval/runs", in, nil); code != 202 {
		t.Fatalf("admin override: %d", code)
	}
}
