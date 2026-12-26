package ingestmap

import (
	"os"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/conv"
)

func apply(t *testing.T, vendor string) *conv.Conversation {
	t.Helper()
	m, err := Builtin(vendor)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("testdata/" + vendor + ".json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := m.Apply(b)
	if err != nil {
		t.Fatalf("%s: %v", vendor, err)
	}
	return c
}

func TestShippedMappings(t *testing.T) {
	if got := strings.Join(Names(), ","); got != "elevenlabs,generic,retell,vapi" {
		t.Fatalf("shipped: %s", got)
	}
	cases := map[string]struct {
		id, agent, tool string
		turns           int
		first           conv.Speaker
		start1          int64 // second turn's start
	}{
		"vapi":       {"call-vapi-1", "asst-acme-dental", "book_appointment", 3, conv.Agent, 3000},
		"retell":     {"call-retell-1", "agent-acme-bank", "freeze_card", 3, conv.Agent, 2500},
		"elevenlabs": {"conv-el-1", "el-agent-acme", "reschedule_appointment", 3, conv.Agent, 4000},
		"generic":    {"gen-1", "acme-custom", "cancel_appointment", 2, conv.Agent, 2000},
	}
	for vendor, want := range cases {
		c := apply(t, vendor)
		if c.ID != want.id || c.AgentID != want.agent || c.Source != "prod" || len(c.Turns) != want.turns || c.Turns[0].Speaker != want.first {
			t.Errorf("%s: %+v", vendor, c)
			continue
		}
		if c.Turns[1].Speaker != conv.Caller || c.Turns[1].StartMs != want.start1 || c.Turns[1].EndMs < c.Turns[1].StartMs {
			t.Errorf("%s: caller turn %+v", vendor, c.Turns[1])
		}
		if len(c.Tools) != 1 || c.Tools[0].Name != want.tool || len(c.Tools[0].Args) == 0 {
			t.Errorf("%s: tools %+v", vendor, c.Tools)
		}
		if c.StartedAt.IsZero() || !c.EndedAt.After(c.StartedAt) {
			t.Errorf("%s: times %v %v", vendor, c.StartedAt, c.EndedAt)
		}
	}
	if c := apply(t, "vapi"); c.Tools[0].TurnIdx != 1 || c.Metadata["recording_url"] == "" || c.EndReason != "customer-ended-call" {
		t.Errorf("vapi tool attribution or metadata: %+v %v", c.Tools, c.Metadata)
	}
	if c := apply(t, "elevenlabs"); c.Turns[0].EndMs != 4000 || c.EndedAt.Sub(c.StartedAt).Seconds() != 42 {
		t.Errorf("elevenlabs end times: %+v %v", c.Turns[0], c.EndedAt)
	}
}

func TestParseRejects(t *testing.T) {
	for name, y := range map[string]string{
		"unknown key":  "vendor: x\nid: a\nturns: {path: t, speaker: s, text: x}\nbogus: 1\n",
		"missing text": "vendor: x\nid: a\nturns: {path: t, speaker: s}\n",
		"bad unit":     "vendor: x\nid: a\nturns: {path: t, speaker: s, text: x, time_unit: hours}\n",
		"bad speaker":  "vendor: x\nid: a\nturns: {path: t, speaker: s, text: x, speaker_map: {u: boss}}\n",
		"tool no name": "vendor: x\nid: a\nturns: {path: t, speaker: s, text: x}\ntools: {path: x}\n",
		"too big":      strings.Repeat("#", MaxMappingBytes+1),
	} {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Builtin("../etc/passwd"); err == nil {
		t.Error("builtin accepted a path")
	}
}

func TestApplyFailsClosed(t *testing.T) {
	m, _ := Builtin("generic")
	for name, body := range map[string]string{
		"not json":  "{",
		"no id":     `{"started_at":"2025-12-01T10:00:00Z","turns":[{"speaker":"agent","text":"hi"}]}`,
		"no start":  `{"id":"a","turns":[{"speaker":"agent","text":"hi"}]}`,
		"no turns":  `{"id":"a","started_at":"2025-12-01T10:00:00Z","turns":[]}`,
		"only skip": `{"id":"a","started_at":"2025-12-01T10:00:00Z","turns":[{"speaker":"robot","text":"hi"}]}`,
	} {
		if _, err := m.Apply([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	many := `{"id":"a","started_at":1764583200,"turns":[` + strings.Repeat(`{"speaker":"agent","text":"x"},`, MaxTurns) + `{"speaker":"agent","text":"x"}]}`
	if _, err := m.Apply([]byte(many)); err == nil {
		t.Error("more than MaxTurns accepted")
	}
	long := `{"id":"a","started_at":1764583200,"turns":[{"speaker":"agent","text":"` + strings.Repeat("é", MaxTextBytes) + `"}]}`
	c, err := m.Apply([]byte(long))
	if err != nil || len(c.Turns[0].Text) > MaxTextBytes || !strings.HasPrefix(c.Turns[0].Text, "é") {
		t.Errorf("long text: %v %d", err, len(c.Turns[0].Text))
	}
}

func TestTimeOf(t *testing.T) {
	for in, want := range map[any]int64{"2025-12-01T10:00:00Z": 1764583200, nil: -62135596800} {
		if got := timeOf(in).Unix(); got != want {
			t.Errorf("%v: %d", in, got)
		}
	}
	m, _ := Builtin("generic")
	c, err := m.Apply([]byte(`{"id":"a","started_at":1764583200000,"turns":[{"speaker":"user","text":"hi","start_ms":5,"end_ms":9}]}`))
	if err != nil || c.StartedAt.Unix() != 1764583200 || c.Turns[0].Speaker != conv.Caller {
		t.Fatalf("epoch ms start: %v %+v", err, c)
	}
}

func FuzzApply(f *testing.F) {
	for _, v := range Names() {
		b, _ := os.ReadFile("testdata/" + v + ".json")
		f.Add(v, b)
	}
	f.Fuzz(func(t *testing.T, vendor string, body []byte) {
		m, err := Builtin(vendor)
		if err != nil {
			return
		}
		if c, err := m.Apply(body); err == nil && (len(c.Turns) == 0 || len(c.Turns) > MaxTurns || len(c.Tools) > MaxTools) {
			t.Fatalf("caps broken: %d turns %d tools", len(c.Turns), len(c.Tools))
		}
	})
}
