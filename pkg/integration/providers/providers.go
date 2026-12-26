// Package providers links every built-in integration provider into a binary: import it for side effects.
package providers

import (
	_ "github.com/Karthik-099/holdfast/pkg/integration/aws"
	_ "github.com/Karthik-099/holdfast/pkg/integration/azure"
	_ "github.com/Karthik-099/holdfast/pkg/integration/cloudflare"
	_ "github.com/Karthik-099/holdfast/pkg/integration/docker"
	_ "github.com/Karthik-099/holdfast/pkg/integration/external"
	_ "github.com/Karthik-099/holdfast/pkg/integration/gcp"
	_ "github.com/Karthik-099/holdfast/pkg/integration/host"
	_ "github.com/Karthik-099/holdfast/pkg/integration/kubernetes"
	_ "github.com/Karthik-099/holdfast/pkg/integration/langfuse"
	_ "github.com/Karthik-099/holdfast/pkg/integration/langsmith"
	_ "github.com/Karthik-099/holdfast/pkg/integration/mcp"
	_ "github.com/Karthik-099/holdfast/pkg/integration/okta"
	_ "github.com/Karthik-099/holdfast/pkg/integration/salesforce"
	_ "github.com/Karthik-099/holdfast/pkg/integration/voice"
)
