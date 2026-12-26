// Package providers registers every built-in agent adapter.
package providers

import (
	_ "github.com/Karthik-099/holdfast/pkg/agent/anthropic"
	_ "github.com/Karthik-099/holdfast/pkg/agent/bedrock"
	_ "github.com/Karthik-099/holdfast/pkg/agent/bedrockagent"
	_ "github.com/Karthik-099/holdfast/pkg/agent/cloudflare"
	_ "github.com/Karthik-099/holdfast/pkg/agent/elevenlabs"
	_ "github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	_ "github.com/Karthik-099/holdfast/pkg/agent/gemini"
	_ "github.com/Karthik-099/holdfast/pkg/agent/livekit"
	_ "github.com/Karthik-099/holdfast/pkg/agent/lowcode"
	_ "github.com/Karthik-099/holdfast/pkg/agent/mediastream"
	_ "github.com/Karthik-099/holdfast/pkg/agent/openai"
	_ "github.com/Karthik-099/holdfast/pkg/agent/phone"
	_ "github.com/Karthik-099/holdfast/pkg/agent/realtime"
	_ "github.com/Karthik-099/holdfast/pkg/agent/retell"
	_ "github.com/Karthik-099/holdfast/pkg/agent/vapi"
	_ "github.com/Karthik-099/holdfast/pkg/agent/vertexagent"
)
