//go:build unix

package tunnel

import (
	"os/exec"
	"syscall"
)

// cloudflared runs in its own process group so Close can stop it and anything it forked in one signal.
func sysProcAttr() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

func terminate(cmd *exec.Cmd, hard bool) {
	sig := syscall.SIGTERM
	if hard {
		sig = syscall.SIGKILL
	}
	_ = syscall.Kill(-cmd.Process.Pid, sig)
}
