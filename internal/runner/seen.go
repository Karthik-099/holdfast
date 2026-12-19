package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// seenFile is the runner's replay store: the nonces of signed jobs it admitted, kept until they expire.
const seenFile = "seen-jobs.json"

// maxSeen caps the store. A runner leases one job at a time, so a full store of unexpired nonces means something
// is wrong; it then refuses jobs rather than forget a nonce that could still be replayed.
var maxSeen = 10000

var seenMu sync.Mutex // one admission at a time touches the store

var errReplayed = errors.New("replayed job")

// markSeen records nonce until exp (unix seconds) in dir's replay store. It returns errReplayed when the nonce was
// already admitted, and any other error when the store cannot be read or written: the caller refuses the job either
// way (fail closed). Expired entries are pruned on every call; the file is replaced atomically.
func markSeen(dir, nonce string, exp, now time.Time) error {
	seenMu.Lock()
	defer seenMu.Unlock()
	p := filepath.Join(dir, seenFile)
	seen := map[string]int64{}
	b, err := os.ReadFile(p) // #nosec G304 -- fixed name in the runner's own state dir
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fmt.Errorf("replay store: %w", err)
	default:
		if err := json.Unmarshal(b, &seen); err != nil {
			return fmt.Errorf("replay store %s is corrupt (delete it to reset): %w", p, err)
		}
	}
	if e, ok := seen[nonce]; ok && now.Unix() <= e {
		return errReplayed
	}
	for n, e := range seen {
		if now.Unix() > e {
			delete(seen, n)
		}
	}
	if len(seen) >= maxSeen {
		return fmt.Errorf("replay store is full (%d unexpired job nonces)", len(seen))
	}
	seen[nonce] = exp.Unix()
	b, _ = json.Marshal(seen)
	return writeAtomic(p, b)
}

// writeAtomic writes b to p through a synced temp file and a rename, so a crash leaves the old or the new store.
func writeAtomic(p string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(p), ".seen-*")
	if err != nil {
		return fmt.Errorf("replay store: %w", err)
	}
	defer os.Remove(f.Name()) //nolint:errcheck // gone after a successful rename
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("replay store: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("replay store: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("replay store: %w", err)
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return fmt.Errorf("replay store: %w", err)
	}
	return nil
}
