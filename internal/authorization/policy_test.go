package authorization

import (
	"errors"
	"testing"
)

func TestPolicyDefaultAndSlaveRules(t *testing.T) {
	p := NewPolicy("ping", "health_check")
	p.AllowSlave("slave-01", "sys_info")

	if err := p.Authorize("slave-01", "ping"); err != nil {
		t.Fatalf("expected default action allowed, got %v", err)
	}
	if err := p.Authorize("slave-01", "sys_info"); err != nil {
		t.Fatalf("expected slave-specific action allowed, got %v", err)
	}
	if err := p.Authorize("slave-02", "sys_info"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for slave-02, got %v", err)
	}
	if err := p.Authorize("slave-01", "rm_rf"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for disallowed action, got %v", err)
	}
}
