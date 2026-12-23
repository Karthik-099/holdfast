package agent

import (
	"context"
	"testing"
)

func TestMeter(t *testing.T) {
	CountTokens(context.Background(), 5) // no meter: a no-op
	over := 0
	m := &Meter{Max: 10, Over: func() { over++ }}
	ctx := WithMeter(context.Background(), m)
	CountTokens(ctx, 0) // an API that reports nothing
	if _, rep := m.Tokens(); rep {
		t.Fatal("0 tokens counted as reported usage")
	}
	CountTokens(ctx, 8)
	CountTokens(ctx, 8)
	CountTokens(ctx, 8)
	if n, rep := m.Tokens(); n != 24 || !rep || over != 1 {
		t.Fatalf("tokens %d reported %v over %d", n, rep, over)
	}
}
