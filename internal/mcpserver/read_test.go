package mcpserver

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularBounds(t *testing.T) {
	if _, err := readRegular("/dev/zero", 1<<10); err == nil {
		t.Error("read a device")
	}
	p := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(p, make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegular(p, 1024); err == nil {
		t.Error("read past the limit")
	}
	if b, err := readRegular(p, 4096); err != nil || len(b) != 2048 {
		t.Errorf("small file: %v %d", err, len(b))
	}
}
