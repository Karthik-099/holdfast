// Package providers links every built-in sandbox provider into a binary: import it for side effects.
package providers

import (
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/kubernetes"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/webhook"
)
