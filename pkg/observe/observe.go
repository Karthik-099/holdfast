// Package observe defines what the observer reports. Phase 3 fills it from Tetragon; the simulator fills it directly.
package observe

import "time"

type Kind string

const (
	Exec          Kind = "process_exec"
	FileOpen      Kind = "file_open"
	Connect       Kind = "connect"
	ConnectDenied Kind = "connect_denied"
	SinkHit       Kind = "sink_hit"
)

type Event struct {
	Time     time.Time `json:"time"`
	Kind     Kind      `json:"kind"`
	Target   string    `json:"target"`             // binary, file path, host:port or sink URL
	Canaries []string  `json:"canaries,omitempty"` // canary names carried by a sink hit
}
