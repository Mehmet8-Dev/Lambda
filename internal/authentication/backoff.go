package authentication

import (
	"context"
	"math/rand/v2"
	"time"
)

type Backoff struct {
	Base    time.Duration
	Max     time.Duration
	attempt int
}

func NewBackoff(base, max time.Duration) *Backoff {
	if base <= 0 {
		base = 500 * time.Millisecond
	}
	if max <= 0 {
		max = 30 * time.Second
	}
	return &Backoff{Base: base, Max: max}
}

func (b *Backoff) Reset() {
	b.attempt = 0
}

// Wait sleeps for a jittered exponential duration or returns ctx.Err().
func (b *Backoff) Wait(ctx context.Context) error {
	exp := b.Base << min(b.attempt, 10)
	if exp > b.Max || exp <= 0 {
		exp = b.Max
	}
	b.attempt++

	jitter := time.Duration(rand.Int64N(int64(exp)))
	timer := time.NewTimer(jitter)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
