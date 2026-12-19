// Package evidencepack writes and verifies Holdfast evidence packs: a zip of compliance evidence (control matrix,
// signed run attestations, audit extract with chain proof, exceptions, SLA stats, halts, network policy versions)
// with a manifest of every file's SHA-256, signed (DSSE) with the control plane's evidence key, so an auditor can
// verify the pack offline.
package evidencepack

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
)

const (
	// PayloadType is the DSSE payload type of a pack manifest.
	PayloadType = "application/vnd.holdfast.evidence-pack+json"
	// ManifestType names the manifest schema.
	ManifestType = "holdfast.dev/evidence-pack/v1"

	ManifestFile  = "manifest.json"
	SignatureFile = "manifest.dsse.json"
	KeyFile       = "evidence-key.pem" // convenience copy; verify against a key obtained out of band

	// Verification limits: a pack bigger than these is refused rather than read (zip bombs).
	MaxFiles     = 20000
	MaxFileBytes = 256 << 20
	MaxTotal     = 1 << 30
)

// File is one entry of the manifest.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest describes a pack.
type Manifest struct {
	Type      string    `json:"_type"`
	Org       string    `json:"org"`
	Framework string    `json:"framework"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Team      string    `json:"team,omitempty"`
	Generated time.Time `json:"generated"`
	Files     []File    `json:"files"`
}

// Write zips files (path -> content) with a manifest signed by key. Paths must be clean and relative.
func Write(w io.Writer, m Manifest, files map[string][]byte, key crypto.Signer) error {
	names := make([]string, 0, len(files))
	for p := range files {
		if err := checkName(p); err != nil {
			return err
		}
		if p == ManifestFile || p == SignatureFile || p == KeyFile {
			return fmt.Errorf("%s is reserved", p)
		}
		names = append(names, p)
	}
	slices.Sort(names)
	m.Type, m.Files = ManifestType, nil
	for _, p := range names {
		sum := sha256.Sum256(files[p])
		m.Files = append(m.Files, File{p, hex.EncodeToString(sum[:]), int64(len(files[p]))})
	}
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	env, err := evidence.SignPayload(PayloadType, body, key)
	if err != nil {
		return err
	}
	sig, _ := json.MarshalIndent(env, "", "  ")
	pub, _ := key.Public().(*ecdsa.PublicKey)
	zw := zip.NewWriter(w)
	add := func(name string, b []byte) error {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: m.Generated})
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		return err
	}
	for _, p := range names {
		if err := add(p, files[p]); err != nil {
			return err
		}
	}
	for _, f := range []struct {
		n string
		b []byte
	}{{ManifestFile, body}, {SignatureFile, sig}, {KeyFile, []byte(evidence.PublicKeyPEM(pub))}} {
		if err := add(f.n, f.b); err != nil {
			return err
		}
	}
	return zw.Close()
}

// checkName refuses anything that could escape a directory if extracted (zip slip) or be ambiguous.
func checkName(p string) error {
	if p == "" || strings.ContainsAny(p, "\\\x00:") || strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "." ||
		slices.Contains(strings.Split(p, "/"), "..") {
		return fmt.Errorf("unsafe path %q in pack", p)
	}
	return nil
}

// Verify checks a pack: the manifest signature against pub, then that every file the manifest lists is present
// with its hash and size, and that the zip holds nothing else. Nothing is extracted to disk; sizes are enforced on
// the bytes actually read, not on the zip headers.
func Verify(r io.ReaderAt, size int64, pub *ecdsa.PublicKey) (*Manifest, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("not a zip: %w", err)
	}
	if len(zr.File) > MaxFiles+3 {
		return nil, fmt.Errorf("pack has %d files, more than %d", len(zr.File), MaxFiles)
	}
	got := map[string][]byte{}
	var total int64
	for _, f := range zr.File {
		// a pack re-zipped with standard tools gains directory entries; they carry no data, so only their name is checked
		if dir, ok := strings.CutSuffix(f.Name, "/"); ok && f.Mode().IsDir() && f.UncompressedSize64 == 0 {
			if err := checkName(dir); err != nil {
				return nil, err
			}
			continue
		}
		if err := checkName(f.Name); err != nil {
			return nil, err
		}
		if f.Mode()&^0o777 != 0 {
			return nil, fmt.Errorf("%s is not a regular file", f.Name)
		}
		if _, dup := got[f.Name]; dup {
			return nil, fmt.Errorf("%s appears twice", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		b, err := io.ReadAll(io.LimitReader(rc, MaxFileBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		if total += int64(len(b)); len(b) > MaxFileBytes || total > MaxTotal {
			return nil, errors.New("pack is larger than the verification limits (zip bomb?)")
		}
		got[f.Name] = b
	}
	var env evidence.Envelope
	if err := json.Unmarshal(got[SignatureFile], &env); err != nil {
		return nil, fmt.Errorf("%s: %w", SignatureFile, err)
	}
	body, err := evidence.VerifyPayload(&env, PayloadType, pub)
	if err != nil {
		return nil, fmt.Errorf("manifest signature: %w", err)
	}
	if !bytes.Equal(body, got[ManifestFile]) {
		return nil, errors.New("manifest.json differs from the signed manifest")
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	if m.Type != ManifestType {
		return nil, fmt.Errorf("manifest type %q is not %s", m.Type, ManifestType)
	}
	listed := map[string]bool{ManifestFile: true, SignatureFile: true, KeyFile: true}
	for _, f := range m.Files {
		b, ok := got[f.Path]
		if !ok {
			return nil, fmt.Errorf("%s is listed in the manifest but missing", f.Path)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(b)) != f.Size {
			return nil, fmt.Errorf("%s does not match its manifest hash (modified)", f.Path)
		}
		listed[f.Path] = true
	}
	for name := range got {
		if !listed[name] {
			return nil, fmt.Errorf("%s is in the pack but not in the signed manifest (added)", name)
		}
	}
	return &m, nil
}

// EmbeddedKey returns the pack's convenience copy of the public key (for display; trust it only if its key id
// matches one you obtained out of band).
func EmbeddedKey(r io.ReaderAt, size int64) (*ecdsa.PublicKey, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if f.Name == KeyFile {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(io.LimitReader(rc, 64<<10))
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			return evidence.ParsePublicKey(b)
		}
	}
	return nil, errors.New("pack has no " + KeyFile)
}
