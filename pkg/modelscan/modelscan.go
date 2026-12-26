// Package modelscan statically scans model files for code that runs when they are loaded: pickle imports
// (standalone and inside PyTorch archives), broken safetensors headers, GGUF chat templates that escape the
// Jinja sandbox, Keras Lambda layers, ONNX external data paths and hostile zip archives.
//
// Nothing is ever unpickled, rendered or executed. Every file is hostile input: each length, count and depth
// read from it is capped before it is used, and only bounded slices are allocated.
package modelscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

// Limits on one Scan.
const (
	MaxFiles     = 20000    // model files scanned
	MaxTotalRead = 16 << 30 // bytes read across all files
	maxFindings  = 200      // findings kept per file
)

type Finding struct {
	ID       string `json:"id"`       // stable across scans of the same file content
	Severity string `json:"severity"` // critical, high, medium, low, info
	File     string `json:"file"`
	Rule     string `json:"rule"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
	CWE      string `json:"cwe,omitempty"`
}

type File struct {
	Path   string `json:"path"`
	Format string `json:"format"` // pickle, pytorch, safetensors, gguf, keras, h5, onnx, zip
	Size   int64  `json:"size"`
}

// Report is the output of `holdfast scan model --json`, and the input of `holdfast import --format modelscan`.
type Report struct {
	RepoID   string    `json:"repo_id,omitempty"` // import scope: re-importing closes only this repository's missing findings
	Files    []File    `json:"files"`
	Findings []Finding `json:"findings"`
}

var rules = map[string]struct{ cwe, fix string }{
	"pickle-dangerous-import":      {"CWE-502", "Do not load this file. Convert the weights to safetensors from a trusted copy, and load PyTorch files with torch.load(f, weights_only=True)."},
	"pickle-unknown-import":        {"CWE-502", "Check this import is expected. Load with torch.load(f, weights_only=True), or convert to safetensors."},
	"pickle-malformed":             {"CWE-502", "Treat the file as untrusted: a pickle the scanner cannot read may hide code. Re-export it from source, or convert to safetensors."},
	"scan-incomplete":              {"", "Part of the file was not checked. Convert it to safetensors, or scan it on its own."},
	"scan-error":                   {"", "Check the file is readable."},
	"safetensors-invalid":          {"CWE-20", "Re-export the file from trusted weights; do not load a file whose header disagrees with its data."},
	"safetensors-metadata":         {"", "No action needed."},
	"gguf-template-injection":      {"CWE-1336", "Replace tokenizer.chat_template with the publisher's original, and render templates only in a sandboxed Jinja environment (ImmutableSandboxedEnvironment)."},
	"gguf-invalid":                 {"CWE-20", "Re-download or re-convert the model; do not load a GGUF file with a broken header."},
	"gguf-metadata":                {"", "No action needed."},
	"keras-lambda-layer":           {"CWE-94", "Load with keras.saving.load_model(path, safe_mode=True) (the default), and replace the Lambda layer with a registered custom layer."},
	"keras-custom-object":          {"CWE-94", "Review the module before loading, and pass only custom_objects you wrote."},
	"onnx-external-data-traversal": {"CWE-22", "Keep external data files next to the model with plain relative names; reject paths with .. or absolute paths."},
	"onnx-invalid":                 {"CWE-20", "Re-export the model; the file is not a readable ONNX protobuf."},
	"zip-slip":                     {"CWE-22", "Do not extract this archive; rebuild it with plain relative entry names."},
	"zip-bomb":                     {"CWE-409", "Do not extract this archive; its size, entry count or compression ratio is far beyond any real model."},
	"archive-invalid":              {"CWE-20", "Re-export the file; its archive structure is broken."},
}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

type collector struct {
	file string
	out  []Finding
}

func (c *collector) add(sev, rule, detail string) {
	if len(c.out) >= maxFindings {
		return
	}
	detail = clip(detail, 600)
	h := sha256.Sum256([]byte(c.file + "\x00" + rule + "\x00" + detail))
	r := rules[rule]
	c.out = append(c.out, Finding{ID: hex.EncodeToString(h[:8]), Severity: sev, File: c.file, Rule: rule, Detail: detail, Fix: r.fix, CWE: r.cwe})
}

// clip makes text taken from a file safe to print: valid UTF-8, no control characters, at most n bytes.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

var (
	errLimit     = errors.New("limit reached")
	errMalformed = errors.New("malformed")
)

// detect names the format from the first bytes, or the extension for formats without a magic number.
func detect(name string, head []byte) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return "zip"
	case bytes.HasPrefix(head, []byte("GGUF")):
		return "gguf"
	case bytes.HasPrefix(head, h5Magic):
		return "h5"
	case ext == ".safetensors":
		return "safetensors"
	case ext == ".onnx":
		return "onnx"
	case ext == ".pkl" || ext == ".pickle" || ext == ".joblib" || ext == ".dill" || ext == ".pt" || ext == ".pth" || ext == ".ckpt":
		return "pickle"
	case ext == ".bin" && len(head) > 0 && strings.IndexByte(opcodes, head[0]) >= 0: // .bin is also raw weights: see scanReader
		return "pickle"
	}
	return ""
}

var h5Magic = []byte("\x89HDF\r\n\x1a\n")

// h5Userblock reports an HDF5 superblock after a userblock: at 512, 1024, 2048 and so on.
func h5Userblock(r io.ReaderAt, size int64) bool {
	for off := int64(512); off > 0 && off+8 <= size; off <<= 1 {
		if b, err := readAt(r, 8, off); err == nil && bytes.Equal(b, h5Magic) {
			return true
		}
	}
	return false
}

// scanReader scans one file. It returns "" for a file that is not a model format it knows.
func scanReader(name string, r io.ReaderAt, size int64) (string, []Finding) {
	head := make([]byte, 16)
	n, _ := r.ReadAt(head, 0)
	format := detect(name, head[:n])
	if format == "" && h5Userblock(r, size) {
		format = "h5"
	}
	c := &collector{file: name}
	switch format {
	case "pickle":
		scanPickleFile(c, io.NewSectionReader(r, 0, size), "", maxPickle)
		// a .bin without a valid PROTO opcode that does not parse and imports nothing dangerous is raw weights
		if strings.EqualFold(filepath.Ext(name), ".bin") && (head[0] != 0x80 || n < 2 || head[1] > 5) && len(c.out) == 1 && c.out[0].Rule == "pickle-malformed" {
			return "", nil
		}
	case "zip":
		format = scanZip(c, r, size, strings.ToLower(filepath.Ext(name)))
	case "safetensors":
		scanSafetensors(c, r, size)
	case "gguf":
		scanGGUF(c, r, size)
	case "h5":
		scanH5(c, r, size)
	case "onnx":
		scanONNX(c, r, size)
	}
	return format, c.out
}

// counter counts bytes read, for the MaxTotalRead budget of one Scan.
type counter struct {
	r io.ReaderAt
	n *int64
}

func (c counter) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	*c.n += int64(n)
	return n, err
}

// Scan scans files and directories. Symlinks are never followed, so a link cannot pull files from outside
// the scanned tree into the report.
func Scan(paths []string) (*Report, error) {
	rep := &Report{Files: []File{}, Findings: []Finding{}}
	var read int64
	stopped := false
	scanFile := func(path string) {
		if len(rep.Files) >= MaxFiles || read >= MaxTotalRead {
			if !stopped {
				stopped = true
				c := &collector{file: filepath.ToSlash(path)}
				c.add("medium", "scan-incomplete", fmt.Sprintf("scan stopped at %d files or %d GB read; this and later files were not scanned", MaxFiles, MaxTotalRead>>30))
				rep.Findings = append(rep.Findings, c.out...)
			}
			return
		}
		name := filepath.ToSlash(path)
		f, err := openFile(path)
		if err != nil {
			c := &collector{file: name}
			c.add("low", "scan-error", err.Error())
			rep.Findings = append(rep.Findings, c.out...)
			return
		}
		defer func() { _ = f.Close() }()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return
		}
		format, found := scanReader(name, counter{f, &read}, st.Size())
		if format != "" {
			rep.Files = append(rep.Files, File{Path: name, Format: format, Size: st.Size()})
			rep.Findings = append(rep.Findings, found...)
		}
	}
	for _, p := range paths {
		st, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			if st.Mode().IsRegular() {
				scanFile(p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				c := &collector{file: filepath.ToSlash(path)}
				c.add("low", "scan-error", err.Error())
				rep.Findings = append(rep.Findings, c.out...)
				return nil
			}
			if d.Type().IsRegular() { // WalkDir does not descend into linked directories; linked files stop here
				scanFile(path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] > sevRank[b.Severity]
		}
		return a.File < b.File
	})
	return rep, nil
}
