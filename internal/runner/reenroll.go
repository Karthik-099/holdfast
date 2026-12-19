package runner

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// Re-enrolment after a level 2 kill-switch halt revoked the runner token. The control plane only accepts a NEW
// one-time enrollment token an admin minted after the resume (the halt cleared any unused one, and minting is
// refused while a level 2+ halt covers the cluster), so a revoked runner cannot bring itself back. When that token
// appears in enroll_token_file (a mounted Secret, re-read on every attempt) or HOLDFAST_ENROLL_TOKEN, the runner
// re-enrols with a NEW signing key, keeping the old one as signing.key.prev to verify earlier evidence.

// revokedPoll is how often a revoked runner re-reads its token file: a Kubernetes Secret update reaches the
// mounted file within about a minute, so this adds little.
var revokedPoll = 5 * time.Second

// swapKey is the evidence signer the engine and halt acks hold; re-enrolment replaces the key behind it.
type swapKey struct{ cur atomic.Pointer[signerBox] }

type signerBox struct{ crypto.Signer }

func newSwapKey(k crypto.Signer) *swapKey {
	s := &swapKey{}
	s.cur.Store(&signerBox{k})
	return s
}

func (s *swapKey) Public() crypto.PublicKey { return s.cur.Load().Public() }
func (s *swapKey) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.cur.Load().Sign(rand, digest, opts)
}

func pubOf(k crypto.Signer) *ecdsa.PublicKey { return k.Public().(*ecdsa.PublicKey) }

// token is the current runner token; re-enrolment replaces it.
func (r *Runner) token() string {
	r.keysMu.Lock()
	defer r.keysMu.Unlock()
	return r.creds.RunnerToken
}

func tokenID(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:16])
}

// freshEnrollToken is the first configured enrollment token this runner has not used (or had refused) before:
// enroll_token_file first, since a Secret update reaches it without a restart, then HOLDFAST_ENROLL_TOKEN.
func (r *Runner) freshEnrollToken() string {
	var cands []string
	if f := r.cfg.EnrollTokenFile; f != "" {
		if b, err := os.ReadFile(f); err == nil {
			cands = append(cands, strings.TrimSpace(string(b)))
		} else if !errors.Is(err, os.ErrNotExist) {
			r.log.Warn("enroll_token_file unreadable", "path", f, "err", err)
		}
	}
	cands = append(cands, strings.TrimSpace(r.cfg.EnrollToken))
	r.keysMu.Lock()
	defer r.keysMu.Unlock()
	for _, t := range cands {
		if t != "" && !slices.Contains(r.creds.UsedEnrollTokens, tokenID(t)) {
			return t
		}
	}
	return ""
}

// markUsed records an enrollment token as spent (enrolled with, or refused by the server), so it is never sent
// again. Callers hold keysMu; the last 16 are kept.
func (r *Runner) markUsed(tok string) {
	r.creds.UsedEnrollTokens = append(r.creds.UsedEnrollTokens, tokenID(tok))
	if n := len(r.creds.UsedEnrollTokens); n > 16 {
		r.creds.UsedEnrollTokens = r.creds.UsedEnrollTokens[n-16:]
	}
}

// saveCreds writes credentials.json atomically (temp file, then rename). Callers hold keysMu or own r.
func (r *Runner) saveCreds() error {
	p := filepath.Join(r.cfg.StateDir, "credentials.json")
	b, _ := json.MarshalIndent(r.creds, "", "  ")
	tmp := p + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // O_EXCL: never through a planted symlink
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// reenroll is called after the control plane rejected the runner token rejected (401). It reports whether the
// runner now holds a different token: re-enrolled here, or by another goroutine meanwhile.
func (r *Runner) reenroll(ctx context.Context, rejected string) bool {
	r.reenrollMu.Lock()
	defer r.reenrollMu.Unlock()
	if r.token() != rejected {
		return true
	}
	tok := r.freshEnrollToken()
	if tok == "" {
		if !r.revoked {
			r.revoked = true
			r.log.Error("runner token revoked (kill switch level 2+, or the cluster was revoked). Waiting for a NEW enrollment token: "+
				"after the halt is resumed, an admin clicks Re-enrol runners (or runs `holdfast clusters reenroll <cluster>`) and puts the token in "+
				"the runner's enroll token Secret/file; the runner then re-enrols by itself with a new signing key",
				"enroll_token_file", r.cfg.EnrollTokenFile, "state_dir", r.cfg.StateDir)
		}
		return false
	}
	r.log.Info("runner token revoked; re-enrolling with a new enrollment token and a new signing key", "cluster", r.creds.ClusterName)
	if err := r.enrollAgain(ctx, tok); err != nil {
		r.log.Error("re-enrolment failed", "err", err)
		return false
	}
	r.revoked = false
	return true
}

// enrollAgain enrols with tok under a new signing key (a KMS key, which never leaves the KMS, is kept), then
// swaps key and token in. On any failure the old key stays in place.
func (r *Runner) enrollAgain(ctx context.Context, tok string) error {
	kp := filepath.Join(r.cfg.StateDir, "signing.key")
	key := r.key
	rotate := !r.cfg.Signing.KMS.Enabled()
	if rotate {
		for _, f := range []string{kp + ".new", kp + ".new.pub"} {
			_ = os.Remove(f)
		}
		k, err := evidence.LoadOrCreateKey(kp + ".new")
		if err != nil {
			return fmt.Errorf("new signing key: %w", err)
		}
		key = k
	}
	discard := func() {
		if rotate {
			_ = os.Remove(kp + ".new")
			_ = os.Remove(kp + ".new.pub")
		}
	}
	oldID := evidence.KeyID(r.pub())
	var out runnerapi.EnrollResponse
	err := r.call(ctx, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: tok, PublicKey: evidence.PublicKeyPEM(pubOf(key)), Version: version.Version, ClusterID: r.creds.ClusterID}, &out)
	if err != nil {
		discard()
		// only the server's refusal (401) spends it: a proxy's 403/404/429 would otherwise burn a valid token
		if revokedErr(err) {
			r.keysMu.Lock()
			r.markUsed(tok) // refused for good (used, expired or for another cluster): never send it again
			serr := r.saveCreds()
			r.keysMu.Unlock()
			return errors.Join(fmt.Errorf("enrollment token refused: %w", err), serr)
		}
		return err
	}
	var pinned []string
	if out.JobKeys != nil {
		p, err := jobsign.PinnedFrom(out.JobKeys)
		if err != nil {
			discard()
			return fmt.Errorf("job signing keys: %w", err)
		}
		pinned = p.Encode()
	}
	if rotate {
		// crash between these renames and saveCreds: the old token is revoked anyway, so the runner fails closed
		for _, ext := range []string{"", ".pub"} {
			if err := os.Rename(kp+ext, kp+".prev"+ext); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err := os.Rename(kp+".new"+ext, kp+ext); err != nil {
				return err
			}
		}
		if sk, ok := r.key.(*swapKey); ok {
			sk.cur.Store(&signerBox{key})
		}
	}
	r.keysMu.Lock()
	defer r.keysMu.Unlock()
	r.creds.RunnerToken = out.RunnerToken
	if pinned != nil {
		r.creds.JobKeys = pinned
	}
	r.markUsed(tok)
	if err := r.saveCreds(); err != nil {
		return err
	}
	r.log.Info("re-enrolled", "cluster", out.ClusterName, "key_id", evidence.KeyID(pubOf(key)), "previous_key_id", oldID,
		"previous_key", kp+".prev")
	return nil
}

// revokedErr: the control plane rejected the runner token.
func revokedErr(err error) bool {
	se := (*statusErr)(nil)
	return errors.As(err, &se) && se.code == http.StatusUnauthorized
}
