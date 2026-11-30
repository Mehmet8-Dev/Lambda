package connection

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)

var ErrSlaveNotFound = errors.New("slave session not found")

type Session struct {
	ID     string
	SendCh chan protocol.Envelope
	topics map[string]struct{}

	mu     sync.Mutex
	closed bool
}

func NewSession(id string, bufSize int) *Session {
	if bufSize <= 0 {
		bufSize = 64
	}
	return &Session{
		ID:     id,
		SendCh: make(chan protocol.Envelope, bufSize),
		topics: make(map[string]struct{}),
	}
}

// Send delivers env without blocking and safely ignores closed sessions.
func (s *Session) Send(env protocol.Envelope) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}
	select {
	case s.SendCh <- env:
		return true
	default:
		return false
	}
}

// Close marks the session closed and closes SendCh exactly once.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return
	}
	s.closed = true
	close(s.SendCh)
}

type Broker struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	topics   map[string]map[string]*Session
	dropped  atomic.Uint64
}

func NewBroker() *Broker {
	return &Broker{
		sessions: make(map[string]*Session),
		topics:   make(map[string]map[string]*Session),
	}
}

func (b *Broker) Register(s *Session) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if prev, ok := b.sessions[s.ID]; ok {
		b.removeLocked(prev)
	}
	b.sessions[s.ID] = s
	b.subscribeLocked(s, "slave."+s.ID)
	b.subscribeLocked(s, "all")
}

// Unregister removes the session only if it matches the currently registered one.
func (b *Broker) Unregister(s *Session) {
	if s == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if cur, ok := b.sessions[s.ID]; ok && cur == s {
		b.removeLocked(s)
	}
}

func (b *Broker) Subscribe(slaveID, topic string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	s, ok := b.sessions[slaveID]
	if !ok {
		return ErrSlaveNotFound
	}
	b.subscribeLocked(s, topic)
	return nil
}

func (b *Broker) Unsubscribe(slaveID, topic string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if subs, ok := b.topics[topic]; ok {
		delete(subs, slaveID)
		if len(subs) == 0 {
			delete(b.topics, topic)
		}
	}
	if s, ok := b.sessions[slaveID]; ok {
		delete(s.topics, topic)
	}
}

func (b *Broker) Publish(env protocol.Envelope) int {
	b.mu.RLock()
	subs, ok := b.topics[env.Topic]
	if !ok || len(subs) == 0 {
		b.mu.RUnlock()
		return 0
	}
	targets := make([]*Session, 0, len(subs))
	for _, s := range subs {
		targets = append(targets, s)
	}
	b.mu.RUnlock()

	delivered := 0
	for _, s := range targets {
		if s.Send(env) {
			delivered++
		} else {
			b.dropped.Add(1)
		}
	}
	return delivered
}

// DroppedCount reports messages rejected because a subscriber was unavailable
// or its bounded send queue was full.
func (b *Broker) DroppedCount() uint64 { return b.dropped.Load() }

func (b *Broker) subscribeLocked(s *Session, topic string) {
	subs, ok := b.topics[topic]
	if !ok {
		subs = make(map[string]*Session)
		b.topics[topic] = subs
	}
	subs[s.ID] = s
	s.topics[topic] = struct{}{}
}

func (b *Broker) removeLocked(s *Session) {
	delete(b.sessions, s.ID)
	for topic := range s.topics {
		if subs, ok := b.topics[topic]; ok {
			delete(subs, s.ID)
			if len(subs) == 0 {
				delete(b.topics, topic)
			}
		}
	}
	s.Close()
}
