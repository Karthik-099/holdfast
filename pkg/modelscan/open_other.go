//go:build !unix

package modelscan

import "os"

func openFile(path string) (*os.File, error) { return os.Open(path) }
