package proxy

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// ErrOriginCircuitOpen is returned fast when an Origin's passive circuit breaker is open.
var ErrOriginCircuitOpen = errors.New("origin circuit breaker open")

type circuitState int

const (
	circuitClosed circuitState = iota
	circuitOpen
	circuitHalfOpen
)

// CircuitBreakerConfig configures per-origin passive health tracking and fail-fast cooldown.
type CircuitBreakerConfig struct {
	FailureThreshold int
	Cooldown         time.Duration
	Now              func() time.Time
}

type originCircuit struct {
	mu            sync.Mutex
	state         circuitState
	failures      int
	openUntil     time.Time
	probeInFlight bool
}

// CircuitBreakerRegistry tracks per-origin passive circuit breakers.
type CircuitBreakerRegistry struct {
	cfg   CircuitBreakerConfig
	mu    sync.Mutex
	items map[string]*originCircuit

	trips atomic.Uint64
}

func NewCircuitBreakerRegistry(cfg CircuitBreakerConfig) *CircuitBreakerRegistry {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 15 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &CircuitBreakerRegistry{
		cfg:   cfg,
		items: make(map[string]*originCircuit),
	}
}

func (r *CircuitBreakerRegistry) get(originURL string) *originCircuit {
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.items[originURL]
	if !ok {
		c = &originCircuit{}
		r.items[originURL] = c
	}
	return c
}

// Allow checks whether a request to originURL may proceed or must fail-fast.
func (r *CircuitBreakerRegistry) Allow(originURL string) error {
	if r == nil || originURL == "" {
		return nil
	}
	c := r.get(originURL)
	now := r.cfg.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	switch c.state {
	case circuitClosed:
		return nil
	case circuitOpen:
		if now.Before(c.openUntil) {
			return ErrOriginCircuitOpen
		}
		c.state = circuitHalfOpen
		c.probeInFlight = true
		return nil
	case circuitHalfOpen:
		if c.probeInFlight {
			return ErrOriginCircuitOpen
		}
		c.probeInFlight = true
		return nil
	default:
		return nil
	}
}

// RecordSuccess resets failures and closes an open/half-open circuit.
func (r *CircuitBreakerRegistry) RecordSuccess(originURL string) {
	if r == nil || originURL == "" {
		return
	}
	c := r.get(originURL)
	c.mu.Lock()
	c.state = circuitClosed
	c.failures = 0
	c.probeInFlight = false
	c.mu.Unlock()
}

// RecordFailure increments failure count and opens the circuit when threshold is reached.
func (r *CircuitBreakerRegistry) RecordFailure(originURL string) {
	if r == nil || originURL == "" {
		return
	}
	c := r.get(originURL)
	now := r.cfg.Now()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.probeInFlight = false
	if c.state == circuitHalfOpen {
		c.state = circuitOpen
		c.openUntil = now.Add(r.cfg.Cooldown)
		r.trips.Add(1)
		return
	}
	c.failures++
	if c.failures >= r.cfg.FailureThreshold {
		if c.state != circuitOpen {
			r.trips.Add(1)
		}
		c.state = circuitOpen
		c.openUntil = now.Add(r.cfg.Cooldown)
	}
}

// OpenOriginsCount returns how many origin circuits are currently in open state.
func (r *CircuitBreakerRegistry) OpenOriginsCount() int {
	if r == nil {
		return 0
	}
	now := r.cfg.Now()
	r.mu.Lock()
	list := make([]*originCircuit, 0, len(r.items))
	for _, c := range r.items {
		list = append(list, c)
	}
	r.mu.Unlock()

	open := 0
	for _, c := range list {
		c.mu.Lock()
		if c.state == circuitOpen && now.Before(c.openUntil) {
			open++
		}
		c.mu.Unlock()
	}
	return open
}

// Trips returns total circuit-open transitions observed.
func (r *CircuitBreakerRegistry) Trips() uint64 {
	if r == nil {
		return 0
	}
	return r.trips.Load()
}
