package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSlaveResolvePayloadKeyHex(t *testing.T) {
	dir := t.TempDir()
	emptyPath := filepath.Join(dir, "empty.hex")
	if err := os.WriteFile(emptyPath, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolvePayloadKeyHex(emptyPath, ""); err == nil {
		t.Fatal("expected error for empty payload key file")
	}

	keyPath := filepath.Join(dir, "key.hex")
	hexVal := strings.Repeat("cd", 32)
	if err := os.WriteFile(keyPath, []byte(hexVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolvePayloadKeyHex(keyPath, "")
	if err != nil || got != hexVal {
		t.Fatalf("expected %q, got %q err=%v", hexVal, got, err)
	}
	if _, err := resolvePayloadKeyHex(keyPath, hexVal); err == nil {
		t.Fatal("expected error when both file and inline hex are provided")
	}
}
