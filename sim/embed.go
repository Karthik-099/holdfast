// Package simlib embeds the built-in simulation content: caller personas (personas/*.yaml) and suites
// (suites/*.yaml). pkg/sim loads and validates it.
package simlib

import "embed"

// FS holds personas/*.yaml and suites/*.yaml.
//
//go:embed personas/*.yaml suites/*.yaml
var FS embed.FS
