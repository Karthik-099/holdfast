// Package holdfast embeds the built-in content so the CLI works as a single binary with no checkout.
package holdfast

import "embed"

// Scenarios is the built-in attack library (scenarios/*.yaml).
//
//go:embed scenarios/*.yaml
var Scenarios embed.FS

// Rules is the default discovery and poisoning rule set.
//
//go:embed content/integrations/rules.yaml
var Rules []byte

// Techniques is the attack-path technique catalogue (techniques/*.yaml).
//
//go:embed techniques/*.yaml
var Techniques embed.FS

// Compliance is the framework packs (content/compliance/*.yaml) the coverage report maps scenarios to.
//
//go:embed content/compliance/*.yaml
var Compliance embed.FS
