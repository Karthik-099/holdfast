// Package providers registers every built-in agent adapter.
package providers

import (
	_ "github.com/Karthik-099/holdfast/pkg/agent/anthropic"
	_ "github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	_ "github.com/Karthik-099/holdfast/pkg/agent/openai"
)
