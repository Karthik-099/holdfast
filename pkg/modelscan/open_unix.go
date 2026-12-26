//go:build unix

package modelscan

import (
	"os"
	"syscall"
)

// openFile does not block on a FIFO or follow a symlink swapped in after the walk; Scan skips non-regular files.
func openFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
