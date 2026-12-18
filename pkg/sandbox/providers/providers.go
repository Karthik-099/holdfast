// Package providers links every built-in sandbox provider into a binary: import it for side effects.
package providers

import (
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/cloudflare"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/daytona"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/docker"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/e2b"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/fly"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/kubernetes"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/webhook"
)
