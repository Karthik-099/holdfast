//go:build live

// Live tests against a real AWS account: go test -tags live with HOLDFAST_LIVE_AWS=1, AWS_REGION and AWS
// credentials in the environment. Each test writes a uniquely named canary under holdfast-live/ and removes it,
// also when the test fails.
package stores

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"testing"
	"time"
)

func TestLiveAWSStores(t *testing.T) {
	if os.Getenv("HOLDFAST_LIVE_AWS") != "1" || os.Getenv("AWS_REGION") == "" {
		t.Skip("set HOLDFAST_LIVE_AWS=1, AWS_REGION and AWS credentials to run live AWS tests")
	}
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	for store, path := range map[string]string{"aws_secretsmanager": "holdfast-live/" + id, "aws_ssm": "/holdfast-live/" + id} {
		t.Run(store, func(t *testing.T) {
			ctx := context.Background()
			env := Env(os.Getenv)
			s := Secret{Name: "api_key", Kind: "api_key", Value: "hf_live_canary_" + id}
			t.Cleanup(func() { _, _ = Do(context.Background(), env, "revoke", store, path, s) })
			if _, err := Do(ctx, env, "plant", store, path, s); err != nil {
				t.Fatal(err)
			}
			if _, err := Do(ctx, env, "verify", store, path, s); err != nil {
				t.Fatalf("verify after plant: %v", err)
			}
			s2 := s
			s2.Value += "_rotated"
			if _, err := Do(ctx, env, "rotate", store, path, s2); err != nil {
				t.Fatal(err)
			}
			if _, err := Do(ctx, env, "verify", store, path, s); !errors.Is(err, ErrMismatch) {
				t.Fatalf("verify of the old value after rotate: want ErrMismatch, got %v", err)
			}
			if _, err := Do(ctx, env, "revoke", store, path, s2); err != nil {
				t.Fatal(err)
			}
			// Secrets Manager deletes asynchronously, even without a recovery window: wait for ErrNotFound
			var err error
			for i := 0; i < 15; i++ {
				if _, err = Do(ctx, env, "verify", store, path, s2); errors.Is(err, ErrNotFound) {
					return
				}
				time.Sleep(2 * time.Second)
			}
			t.Fatalf("verify after revoke: want ErrNotFound, got %v", err)
		})
	}
}
