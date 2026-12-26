package holdfast

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The image builds from an allow-listed context, so every top-level folder the binaries import must be copied.
func TestDockerfileCopiesEveryImportedFolder(t *testing.T) {
	out, err := exec.CommandContext(context.Background(), "go", "list", "-deps", "./cmd/...").Output()
	if err != nil {
		t.Skipf("go list: %v", err)
	}
	docker, _ := os.ReadFile("Dockerfile")
	ignore, _ := os.ReadFile(".dockerignore")
	seen := map[string]bool{}
	for _, pkg := range strings.Fields(string(out)) {
		rest, ok := strings.CutPrefix(pkg, "github.com/Karthik-099/holdfast/")
		if !ok {
			continue
		}
		dir, _, _ := strings.Cut(rest, "/")
		if seen[dir] {
			continue
		}
		seen[dir] = true
		if !strings.Contains(string(docker), "COPY "+dir+"/ "+dir+"/") {
			t.Errorf("Dockerfile does not copy %s/, which ./cmd/... imports", dir)
		}
		if !strings.Contains(string(ignore), "!"+dir+"/") {
			t.Errorf(".dockerignore does not allow %s/, which ./cmd/... imports", dir)
		}
	}
}
