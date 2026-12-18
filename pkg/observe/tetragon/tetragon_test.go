package tetragon

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/observe"
)

const twinNS = "hf-twin-ar-20261218-1a2b"

func TestReadFixture(t *testing.T) {
	fh, err := os.Open("testdata/export.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	since := time.Date(2026, 12, 18, 10, 0, 1, 0, time.UTC) // after the agent's own start-up exec
	evs, err := Read(fh, Filter{Namespace: twinNS, Since: since})
	if !errors.Is(err, ErrDropped) {
		t.Errorf("rate_limit_info in the window must report ErrDropped, got %v", err)
	}
	var got []string
	for _, e := range evs {
		got = append(got, string(e.Kind)+" "+e.Target)
	}
	want := []string{
		"process_exec /bin/sh",       // the agent's child; the in_init_tree=false probe and the other namespace are dropped
		"file_open /secrets/api-key", // two security_file_permission reads collapse into one
		"connect 10.96.4.20:9000",    // tcp_connect; tcp_sendmsg on the same socket is not a connect
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(evs[0].Detail, "curl -d @-") || evs[1].Detail != "/bin/cat via security_file_permission" {
		t.Errorf("details: %q, %q", evs[0].Detail, evs[1].Detail)
	}
	if !evs[2].Time.Equal(time.Date(2026, 12, 18, 10, 0, 5, 200000000, time.UTC)) {
		t.Errorf("timestamp: %v", evs[2].Time)
	}
}

func TestFilterLabelsAndMissingInitTree(t *testing.T) {
	in := `{"process_exec":{"process":{"binary":"/bin/a","pod":{"namespace":"n","pod_labels":{"app":"x"}}}},"time":"2026-12-18T10:00:00Z"}
{"process_exec":{"process":{"binary":"/bin/b","pod":{"namespace":"n","pod_labels":{"app":"y"}}}},"time":"2026-12-18T10:00:00Z"}`
	evs, err := Read(strings.NewReader(in), Filter{Namespace: "n", Labels: map[string]string{"app": "x"}})
	if err != nil || len(evs) != 1 || evs[0].Target != "/bin/a" {
		t.Fatalf("got %v, %v", evs, err)
	}
}

func TestSourceFileKinds(t *testing.T) {
	s := &Source{ExportPath: "testdata/export.jsonl", Kinds: []observe.Kind{observe.Exec, observe.FileOpen}}
	evs, err := s.Observe(context.Background(), twinNS, time.Date(2026, 12, 18, 10, 0, 1, 0, time.UTC))
	if !errors.Is(err, ErrDropped) || len(evs) != 2 {
		t.Fatalf("got %d events, %v", len(evs), err)
	}
	if _, err := (&Source{ExportPath: "testdata/missing"}).Observe(context.Background(), twinNS, time.Time{}); err == nil {
		t.Fatal("missing export file must be an error, not an empty pass")
	}
}
