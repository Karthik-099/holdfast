package evidencepack

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"strings"
	"testing"
	"time"
)

func pack(t testing.TB, key *ecdsa.PrivateKey, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	m := Manifest{Org: "Example Corp", Framework: "soc2", From: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Generated: time.Now().UTC()}
	if err := Write(&buf, m, files, key); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// rezip copies a pack, letting edit change, drop (nil) or add entries.
func rezip(t testing.TB, b []byte, edit func(name string, data []byte) []byte, extra map[string][]byte) []byte {
	t.Helper()
	zr, _ := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		if data = edit(f.Name, data); data == nil {
			continue
		}
		w, _ := zw.Create(f.Name)
		_, _ = w.Write(data)
	}
	for n, d := range extra {
		w, _ := zw.Create(n)
		_, _ = w.Write(d)
	}
	_ = zw.Close()
	return out.Bytes()
}

func TestPackVerifyAndTamper(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	files := map[string][]byte{"controls.csv": []byte("control,status\nSOC2:CC6.6,passing\n"), "attestations/ar-1.dsse.json": []byte(`{"payload":"x"}`)}
	b := pack(t, key, files)
	verify := func(b []byte) error {
		_, err := Verify(bytes.NewReader(b), int64(len(b)), &key.PublicKey)
		return err
	}
	if err := verify(b); err != nil {
		t.Fatalf("fresh pack: %v", err)
	}
	if k, err := EmbeddedKey(bytes.NewReader(b), int64(len(b))); err != nil || !k.Equal(&key.PublicKey) {
		t.Fatalf("embedded key: %v", err)
	}
	same := func(_ string, d []byte) []byte { return d }
	for name, bad := range map[string][]byte{
		"modified file": rezip(t, b, func(n string, d []byte) []byte {
			if n == "controls.csv" {
				return []byte("control,status\nSOC2:CC6.6,passing \n")
			}
			return d
		}, nil),
		"removed file": rezip(t, b, func(n string, d []byte) []byte {
			if strings.HasPrefix(n, "attestations/") {
				return nil
			}
			return d
		}, nil),
		"added file":    rezip(t, b, same, map[string][]byte{"extra.txt": []byte("hi")}),
		"zip slip name": rezip(t, b, same, map[string][]byte{"../../etc/cron.d/x": []byte("hi")}),
		"edited manifest": rezip(t, b, func(n string, d []byte) []byte {
			if n == ManifestFile {
				return bytes.Replace(d, []byte("soc2"), []byte("iso27001"), 1)
			}
			return d
		}, nil),
	} {
		if err := verify(bad); err == nil {
			t.Errorf("%s: verified, want refusal", name)
		}
	}
	if err := verify(rezip(t, b, same, map[string][]byte{"attestations/": nil})); err != nil {
		t.Errorf("re-zipped pack with a directory entry: %v", err)
	}
	if err := verify(rezip(t, b, same, map[string][]byte{"../x/": nil})); err == nil {
		t.Error("an unsafe directory entry verified")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := Verify(bytes.NewReader(b), int64(len(b)), &other.PublicKey); err == nil {
		t.Error("a pack must not verify against another key")
	}
	if err := Write(io.Discard, Manifest{}, map[string][]byte{"../x": nil}, key); err == nil {
		t.Error("writer must refuse unsafe paths")
	}
}

// A highly compressible entry larger than the limit is refused while reading, whatever its header claims.
func TestZipBomb(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	w, _ := zw.Create("bomb.bin")
	zeros := make([]byte, 1<<20)
	for i := 0; i <= MaxFileBytes>>20; i++ {
		_, _ = w.Write(zeros)
	}
	_ = zw.Close()
	bomb := out.Bytes()
	if _, err := Verify(bytes.NewReader(bomb), int64(len(bomb)), &key.PublicKey); err == nil || !strings.Contains(err.Error(), "limits") {
		t.Fatalf("want size refusal, got %v", err)
	}
}
