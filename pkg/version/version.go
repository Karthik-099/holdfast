// Package version is stamped at build time:
//
//	go build -ldflags "-X github.com/Karthik-099/holdfast/pkg/version.Version=v0.4.1 -X github.com/Karthik-099/holdfast/pkg/version.Commit=$(git rev-parse --short HEAD)"
package version

var (
	Version = "dev"
	Commit  = "unknown"
)
