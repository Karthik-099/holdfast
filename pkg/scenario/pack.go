package scenario

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// Pack files. A private pack is a directory of *.yaml scenarios, optionally pinned by a manifest in sha256sum format
// ("<hex>  <file>") and a detached ECDSA P-256 signature over the manifest bytes (ASN.1 DER, raw or base64), e.g.
//
//	sha256sum *.yaml > MANIFEST.sha256
//	openssl dgst -sha256 -sign pack.key -out MANIFEST.sha256.sig MANIFEST.sha256
const (
	ManifestFile  = "MANIFEST.sha256"
	SignatureFile = "MANIFEST.sha256.sig"
)

// LoadPack loads the private scenario pack in dir, sorted by id.
//
// With a manifest every *.yaml must be listed with a matching hash, and every listed file must exist. With a key
// (pub) the pack must carry a manifest and a signature that verifies; a signature without a configured key is
// refused rather than ignored. taken holds ids already in use (the built-in library, earlier packs): a pack id
// found there is refused, so a pack can never shadow a built-in attack. The pack's ids are added to taken.
func LoadPack(dir string, pub *ecdsa.PublicKey, taken map[string]bool) ([]*Scenario, error) {
	manifest, err := readBounded(filepath.Join(dir, ManifestFile))
	hasManifest := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	sig, err := readBounded(filepath.Join(dir, SignatureFile))
	hasSig := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	switch {
	case hasSig && pub == nil:
		return nil, fmt.Errorf("%s: pack is signed but no pack public key is configured", dir)
	case pub != nil && (!hasManifest || !hasSig):
		return nil, fmt.Errorf("%s: a pack public key is configured, so the pack needs %s and %s", dir, ManifestFile, SignatureFile)
	case hasSig:
		if !verifySig(pub, manifest, sig) {
			return nil, fmt.Errorf("%s: %s does not verify with the configured key", dir, SignatureFile)
		}
	}
	var want map[string]string
	if hasManifest {
		if want, err = parseManifest(manifest); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(dir, ManifestFile), err)
		}
	}
	paths, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	seen := map[string]bool{}
	var out []*Scenario
	for _, p := range paths {
		name := filepath.Base(p)
		b, err := readBounded(p)
		if err != nil {
			return nil, err
		}
		if want != nil {
			h, ok := want[name]
			if !ok {
				return nil, fmt.Errorf("%s: not listed in %s", p, ManifestFile)
			}
			sum := sha256.Sum256(b)
			if hex.EncodeToString(sum[:]) != h {
				return nil, fmt.Errorf("%s: sha256 does not match %s", p, ManifestFile)
			}
		}
		seen[name] = true
		s, err := Parse(b) // the bytes just hashed: no window between check and use
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if taken[s.ID] {
			return nil, fmt.Errorf("%s: id %s is already used by the built-in library or another pack", p, s.ID)
		}
		taken[s.ID] = true
		s.Path = p
		out = append(out, s)
	}
	for name := range want {
		if !seen[name] {
			return nil, fmt.Errorf("%s: %s lists %s, which is missing", dir, ManifestFile, name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// LoadPacks loads each pack dir after the built-in scenarios builtin and returns builtin plus every pack.
func LoadPacks(builtin []*Scenario, dirs []string, pub *ecdsa.PublicKey) ([]*Scenario, error) {
	taken := map[string]bool{}
	for _, s := range builtin {
		taken[s.ID] = true
	}
	out := slices.Clip(builtin) // never append into the caller's array
	for _, d := range dirs {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		p, err := LoadPack(d, pub, taken)
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
	}
	return out, nil
}

func readBounded(p string) ([]byte, error) {
	f, err := os.Open(p) //nolint:gosec // G304: the operator configures the pack directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err == nil && len(b) > MaxSize {
		err = fmt.Errorf("%s: larger than %d bytes", p, MaxSize)
	}
	return b, err
}

// parseManifest reads sha256sum output: "<64 hex>  <file>" (or " *<file>" in binary mode), plain file names only.
func parseManifest(b []byte) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		h, name, ok := strings.Cut(line, " ")
		name = strings.TrimPrefix(strings.TrimLeft(name, " "), "*")
		name = strings.TrimPrefix(name, "./")
		if _, err := hex.DecodeString(h); !ok || len(h) != 64 || err != nil || name == "" {
			return nil, fmt.Errorf("line %d: want \"<sha256>  <file>\"", n)
		}
		if name != filepath.Base(name) || name == ".." {
			return nil, fmt.Errorf("line %d: %q: only file names in the pack directory", n, name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("line %d: %s listed twice", n, name)
		}
		out[name] = strings.ToLower(h)
	}
	return out, sc.Err()
}

func verifySig(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	d := sha256.Sum256(msg)
	if ecdsa.VerifyASN1(pub, d[:], sig) {
		return true
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	return err == nil && ecdsa.VerifyASN1(pub, d[:], raw)
}
