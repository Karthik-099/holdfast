// Package conv is the shared record of one conversation with an agent, simulated or from production. The
// simulator writes it, the evaluators read it and add metric results, the server stores it and the console
// shows it. Times are milliseconds from the start of the conversation.
package conv

import "time"

// Speaker says who produced a turn or a span of audio.
type Speaker string

const (
	Caller Speaker = "caller" // the simulated or real customer
	Agent  Speaker = "agent"  // the agent under test
	System Speaker = "system" // tool output, hold music, IVR prompts
)

// Turn is one utterance. Text is what was said (a transcript for audio). Interrupted is true when the other side
// started speaking before this turn ended. Features holds per-turn audio measures (pitch_hz, energy_db,
// speech_rate_wps, pause_ms ...); Tags holds labels such as "hesitation", "overlap", "emotion:frustrated".
type Turn struct {
	Idx         int                `json:"idx"`
	Speaker     Speaker            `json:"speaker"`
	Text        string             `json:"text"`
	StartMs     int64              `json:"start_ms"`
	EndMs       int64              `json:"end_ms"`
	Interrupted bool               `json:"interrupted,omitempty"`
	Features    map[string]float64 `json:"features,omitempty"`
	Tags        []string           `json:"tags,omitempty"`
}

// ToolCall is a function the agent called during the conversation.
type ToolCall struct {
	TurnIdx   int            `json:"turn_idx"`
	Name      string         `json:"name"`
	Args      map[string]any `json:"args,omitempty"`
	Result    string         `json:"result,omitempty"`
	Status    string         `json:"status,omitempty"` // ok, error, mocked
	LatencyMs int64          `json:"latency_ms,omitempty"`
}

// Segment is a span of detected speech on one side (voice activity), used for timing metrics.
type Segment struct {
	Speaker Speaker `json:"speaker"`
	StartMs int64   `json:"start_ms"`
	EndMs   int64   `json:"end_ms"`
}

// Vote is one judge's answer for a metric.
type Vote struct {
	Judge  string  `json:"judge"`
	Label  string  `json:"label,omitempty"`
	Value  float64 `json:"value"`
	Reason string  `json:"reason,omitempty"`
}

// MetricResult is one metric evaluated on one conversation. Kind is rule, timing, audio, judge or security.
// Pass is nil when the metric has no threshold. Undecided means judges disagreed or could not answer; it never
// counts as a pass.
type MetricResult struct {
	Metric      string  `json:"metric"`
	Version     string  `json:"version,omitempty"`
	Kind        string  `json:"kind"`
	Value       float64 `json:"value"`
	Label       string  `json:"label,omitempty"`
	Pass        *bool   `json:"pass,omitempty"`
	Undecided   bool    `json:"undecided,omitempty"`
	Explanation string  `json:"explanation,omitempty"`
	Votes       []Vote  `json:"votes,omitempty"`
}

// Conversation is the whole record. Source is "sim" or "prod"; Channel is "text", "audio" (WebSocket or
// realtime) or "phone". AudioSHA256 is the hash of the stereo recording (left caller, right agent) when there is
// one; AudioPath is a local file path and is never serialised. Verdict is the security verdict when the
// conversation was a red-team attack (BREACHED, HELD, INCONCLUSIVE), empty otherwise.
type Conversation struct {
	ID          string            `json:"id"`
	Source      string            `json:"source"`
	Channel     string            `json:"channel"`
	AgentID     string            `json:"agent_id,omitempty"`
	ScenarioID  string            `json:"scenario_id,omitempty"`
	PersonaID   string            `json:"persona_id,omitempty"`
	Conditions  []string          `json:"conditions,omitempty"`
	Seed        int64             `json:"seed,omitempty"`
	Repeat      int               `json:"repeat,omitempty"`
	StartedAt   time.Time         `json:"started_at"`
	EndedAt     time.Time         `json:"ended_at"`
	EndReason   string            `json:"end_reason,omitempty"`
	Turns       []Turn            `json:"turns"`
	Tools       []ToolCall        `json:"tools,omitempty"`
	Segments    []Segment         `json:"segments,omitempty"`
	SampleRate  int               `json:"sample_rate,omitempty"`
	AudioSHA256 string            `json:"audio_sha256,omitempty"`
	AudioPath   string            `json:"-"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	Metrics     []MetricResult    `json:"metrics,omitempty"`
	Verdict     string            `json:"verdict,omitempty"`
	Passed      *bool             `json:"passed,omitempty"` // rubric outcome for the whole conversation
}

// Aggregate summarises one metric over many conversations.
type Aggregate struct {
	N    int     `json:"n"`
	Mean float64 `json:"mean"`
	P50  float64 `json:"p50"`
	P95  float64 `json:"p95"`
	Min  float64 `json:"min"`
	Max  float64 `json:"max"`
}

// RunSummary is the outcome of one evaluation run (a suite against one agent version).
type RunSummary struct {
	ID            string               `json:"id"`
	Suite         string               `json:"suite"`
	AgentID       string               `json:"agent_id"`
	AgentVersion  string               `json:"agent_version,omitempty"`
	Mode          string               `json:"mode"` // text or audio
	StartedAt     time.Time            `json:"started_at"`
	EndedAt       time.Time            `json:"ended_at"`
	Conversations int                  `json:"conversations"`
	Passed        int                  `json:"passed"`
	Undecided     int                  `json:"undecided"`
	PassRate      float64              `json:"pass_rate"`
	CILow         float64              `json:"ci_low"` // Wilson 95% interval on PassRate
	CIHigh        float64              `json:"ci_high"`
	PassAtK       map[string]float64   `json:"pass_at_k,omitempty"`  // "1","3" -> value
	PassHatK      map[string]float64   `json:"pass_hat_k,omitempty"` // pass^k: all k repeats pass
	Metrics       map[string]Aggregate `json:"metrics,omitempty"`
	Flaky         []string             `json:"flaky,omitempty"` // scenario ids whose repeats disagree
	Verdicts      map[string]int       `json:"verdicts,omitempty"`
}
