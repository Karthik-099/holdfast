//go:build !unix

package tunnel

import (
	"os/exec"
	"syscall"
)

func sysProcAttr() *syscall.SysProcAttr { return nil }

// shortcut: Windows has no process groups here, so only cloudflared itself is killed; it starts no children.
func terminate(cmd *exec.Cmd, _ bool) { _ = cmd.Process.Kill() }
