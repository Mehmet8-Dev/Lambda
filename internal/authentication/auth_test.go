package authentication

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBackoffWaitAndCancel(t *testing.T) {
	b := NewBackoff(10*time.Millisecond, 50*time.Millisecond)

	if err := b.Wait(context.Background()); err != nil {
		t.Fatalf("unexpected wait err: %v", err)
	}
	b.Reset()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := b.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestExtractSlaveIDNoPeer(t *testing.T) {
	_, err := ExtractSlaveID(context.Background())
	if !errors.Is(err, ErrNoPeerTLS) {
		t.Fatalf("expected ErrNoPeerTLS, got %v", err)
	}
}
