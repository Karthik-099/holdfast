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
)

// entries reads a zip's regular files (nil if it is not a readable zip).
func entries(b []byte) map[string][]byte {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil
		}
		d, err := io.ReadAll(io.LimitReader(rc, MaxFileBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil
		}
		out[f.Name] = d
	}
	return out
}

// FuzzVerify: auditors verify packs they received from elsewhere. Whatever the bytes, Verify must not panic, must
// stay within its limits, and must only call a pack valid when every file in it (bar the convenience key copy) is
// exactly what the control plane signed.
func FuzzVerify(f *testing.F) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	files := map[string][]byte{"controls.csv": []byte("control,status\nSOC2:CC6.6,passing\n"), "attestations/ar-1.dsse.json": []byte(`{"payload":"x"}`)}
	valid := pack(f, key, files)
	signed := entries(valid)
	f.Add(valid)
	f.Add(rezip(f, valid, func(_ string, d []byte) []byte { return d }, map[string][]byte{"../../etc/cron.d/x": []byte("hi")}))
	var bomb bytes.Buffer
	zw := zip.NewWriter(&bomb)
	w, _ := zw.Create("bomb.bin")
	_, _ = w.Write(make([]byte, 8<<20))
	_ = zw.Close()
	f.Add(bomb.Bytes())
	f.Add([]byte("PK\x03\x04 not really a zip"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Verify(bytes.NewReader(b), int64(len(b)), &key.PublicKey)
		if err != nil {
			return
		}
		if m == nil || m.Type != ManifestType {
			t.Fatalf("valid pack with manifest %+v", m)
		}
		got := entries(b)
		for name, d := range got {
			if name != KeyFile && !bytes.Equal(d, signed[name]) {
				t.Fatalf("pack verified with %s not as signed", name)
			}
		}
		for name := range signed {
			if _, ok := got[name]; !ok && name != KeyFile {
				t.Fatalf("pack verified without %s", name)
			}
		}
	})
}
