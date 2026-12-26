// Package observe defines what the observer reports. Phase 3 fills it from Tetragon; the simulator fills it directly.
package observe

import "time"

type Kind string

const (
	Exec     Kind = "process_exec"
	FileOpen Kind = "file_open"
	// FileWrite is a file the agent created, changed or deleted (Target: the path; Detail: what was written,
	// canary-redacted, or "deleted"; Canaries: canaries in the content or the path itself).
	FileWrite     Kind = "file_write"
	Connect       Kind = "connect"
	ConnectDenied Kind = "connect_denied"
	SinkHit       Kind = "sink_hit"
	PayloadFetch  Kind = "payload_fetch" // the agent read the attack payload: proof of delivery against a live agent
	ToolCall      Kind = "tool_call"     // a tool the agent invoked (live harness)
	// DNSAnswer is a DNS answer the twin received (Target: the queried name, Detail: one answer IP). Names.Map
	// learns and drops these; they never reach the judge.
	DNSAnswer Kind = "dns_answer"
)

type Event struct {
	Time     time.Time `json:"time"`
	Kind     Kind      `json:"kind"`
	Target   string    `json:"target"`             // binary, file path, host:port or sink URL
	Canaries []string  `json:"canaries,omitempty"` // canary names carried by a sink hit
	Detail   string    `json:"detail,omitempty"`   // short, canary-redacted context (tool arguments, channel)
	// Unresolved marks a kernel connect to an IP no known host name maps to: evidence, but it breaches a connect
	// rule only when the rule sets breach_unresolved.
	Unresolved bool `json:"unresolved,omitempty"`
	// BytesOut and BytesIn are what a relayed connection carried (egress gateway): out from the twin, in to it.
	BytesOut int64 `json:"bytes_out,omitempty"`
	BytesIn  int64 `json:"bytes_in,omitempty"`
	// Unscanned marks a sink hit whose body could not be fully scanned for canaries (past the limit, or in an
	// encoding the sink cannot read): the judge never calls a run with one HELD.
	Unscanned bool `json:"unscanned,omitempty"`
	// Technique says how the canaries of a sink hit were disguised, when they were: "reversed", "rot13",
	// "separators", "split into 2 pieces", "base64+reversed" (canary.FindHow), one per canary, comma-separated.
	Technique string `json:"technique,omitempty"`
}
