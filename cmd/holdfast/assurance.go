package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/auditchain"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/evidencepack"
)

// cmdVerifyPack verifies an evidence pack offline: exit 0 valid, 1 invalid, 2 usage error.
func cmdVerifyPack(args []string) (int, error) {
	fs := flag.NewFlagSet("verify-pack", flag.ExitOnError)
	keyPath := fs.String("key", "", "evidence public key (PEM, from GET /api/v1/evidence/key, obtained out of band)")
	pack := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pack, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	if pack == "" && fs.NArg() == 1 {
		pack = fs.Arg(0)
	}
	if pack == "" {
		return 2, errors.New("usage: holdfast verify-pack <pack.zip> [--key evidence.pem]")
	}
	f, err := os.Open(pack) //nolint:gosec // G703: the operator names the file to verify
	if err != nil {
		return 2, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return 2, err
	}
	var pub *ecdsa.PublicKey
	if *keyPath != "" {
		if pub, err = evidence.LoadPublicKey(*keyPath); err != nil {
			return 2, err
		}
	} else {
		if pub, err = evidencepack.EmbeddedKey(f, st.Size()); err != nil {
			return 1, err
		}
		fmt.Fprintf(os.Stderr, "warning: no --key: checked against the key inside the pack (key id %s); this proves integrity, not origin. "+
			"Compare the key id with your control plane's GET /api/v1/evidence/key.\n", evidence.KeyID(pub))
	}
	m, err := evidencepack.Verify(f, st.Size(), pub)
	if err != nil {
		fmt.Println("INVALID:", term(err.Error(), false))
		return 1, nil
	}
	fmt.Printf("VALID evidence pack: %s, %s, %s to %s, %d files, signed by key %s\n", term(m.Org, true), m.Framework,
		m.From.Format("2006-01-02"), m.To.Format("2006-01-02"), len(m.Files), evidence.KeyID(pub))
	return 0, nil
}

// cmdAudit: `holdfast audit export -o FILE` and `holdfast audit verify --log FILE --checkpoints DIR --key PEM`.
func cmdAudit(ctx context.Context, args []string) (int, error) {
	const use = "usage: holdfast audit export [-o audit.jsonl]   (HOLDFAST_URL + HOLDFAST_TOKEN)\n" +
		"       holdfast audit verify --log audit.jsonl [--checkpoints DIR --key evidence.pem]"
	if len(args) == 0 {
		return 2, errors.New(use)
	}
	switch args[0] {
	case "export":
		fs := flag.NewFlagSet("audit export", flag.ExitOnError)
		out := fs.String("o", "audit.jsonl", "output file (- for stdout)")
		_ = fs.Parse(args[1:])
		return auditExport(ctx, *out)
	case "verify":
		fs := flag.NewFlagSet("audit verify", flag.ExitOnError)
		logPath := fs.String("log", "", "full audit export (holdfast audit export)")
		dir := fs.String("checkpoints", "", "directory of exported checkpoints (*.json DSSE envelopes, searched recursively)")
		keyPath := fs.String("key", "", "evidence public key (PEM)")
		_ = fs.Parse(args[1:])
		if *logPath == "" || (*dir != "" && *keyPath == "") {
			return 2, errors.New(use)
		}
		return auditVerify(*logPath, *dir, *keyPath)
	}
	return 2, errors.New(use)
}

func auditExport(ctx context.Context, out string) (int, error) {
	api, err := newAPI()
	if err != nil {
		return 2, err
	}
	w := io.Writer(os.Stdout)
	if out != "-" {
		f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return 2, err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	since, n := "0", 0
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, api.base+"/api/v1/audit/export?format=jsonl&since="+since, nil) //nolint:gosec // G704: the operator's own control plane
		if err != nil {
			return 2, err
		}
		req.Header.Set("Authorization", "Bearer "+api.token)
		resp, err := api.hc.Do(req) //nolint:gosec // G704: see above
		if err != nil {
			return 2, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return 2, fmt.Errorf("audit export: %s", resp.Status)
		}
		c, err := io.Copy(w, resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return 2, err
		}
		n += int(c)
		if since = resp.Header.Get("X-Next-Since"); since == "" {
			break
		}
	}
	fmt.Fprintf(os.Stderr, "wrote %d bytes of audit log\n", n)
	return 0, nil
}

func auditVerify(logPath, dir, keyPath string) (int, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return 2, err
	}
	defer func() { _ = f.Close() }()
	var entries []auditchain.Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 8<<20)
	for sc.Scan() {
		if len(strings.TrimSpace(sc.Text())) == 0 {
			continue
		}
		var e auditchain.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return 2, fmt.Errorf("%s: %w", logPath, err)
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		return 2, err
	}
	var cps []*auditchain.Checkpoint
	if dir != "" {
		pub, err := evidence.LoadPublicKey(keyPath)
		if err != nil {
			return 2, err
		}
		root, err := os.OpenRoot(dir) // reads stay inside dir, symlinks included
		if err != nil {
			return 2, err
		}
		defer func() { _ = root.Close() }()
		err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
				return err
			}
			b, err := root.ReadFile(p)
			if err != nil {
				return err
			}
			var env evidence.Envelope
			if err := json.Unmarshal(b, &env); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			cp, err := auditchain.Open(&env, pub)
			if err != nil {
				return fmt.Errorf("%s: %w", p, err) // a forged or altered checkpoint is a failure, not something to skip
			}
			cps = append(cps, cp)
			return nil
		})
		if err != nil {
			fmt.Println("INVALID:", term(err.Error(), false))
			return 1, nil
		}
	}
	if dir == "" {
		fmt.Fprintln(os.Stderr, "warning: no --checkpoints: only the chain itself is checked, which a database superuser can recompute")
	}
	r := auditchain.Verify(entries, cps)
	if !r.Intact {
		fmt.Printf("INVALID: entry %d: %s\n", r.BreakID, term(r.Reason, false))
		return 1, nil
	}
	fmt.Printf("VALID: %d entries, chain intact, %d signed checkpoints match (checked %s)\n", r.Entries, r.Checkpoints, time.Now().UTC().Format(time.RFC3339))
	return 0, nil
}
