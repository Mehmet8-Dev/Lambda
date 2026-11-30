package authorization

import (
	"errors"
	"fmt"
	"sync"
)

var ErrUnauthorized = errors.New("action not authorized for slave")

type Policy struct {
	mu           sync.RWMutex
	defaultAllow map[string]struct{}
	slaveRules   map[string]map[string]struct{}
}

func NewPolicy(defaultActions ...string) *Policy {
	p := &Policy{
		defaultAllow: make(map[string]struct{}, len(defaultActions)),
		slaveRules:   make(map[string]map[string]struct{}),
	}
	for _, act := range defaultActions {
		p.defaultAllow[act] = struct{}{}
	}
	return p
}

// AllowSlave grants specific actions to a slaveID.
func (p *Policy) AllowSlave(slaveID string, actions ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	rules, ok := p.slaveRules[slaveID]
	if !ok {
		rules = make(map[string]struct{}, len(actions))
		p.slaveRules[slaveID] = rules
	}
	for _, act := range actions {
		rules[act] = struct{}{}
	}
}

// Authorize checks if slaveID is permitted to run action.
func (p *Policy) Authorize(slaveID, action string) error {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if _, ok := p.defaultAllow[action]; ok {
		return nil
	}
	if rules, ok := p.slaveRules[slaveID]; ok {
		if _, allowed := rules[action]; allowed {
			return nil
		}
	}
	return fmt.Errorf("%w: slave=%s action=%s", ErrUnauthorized, slaveID, action)
}
