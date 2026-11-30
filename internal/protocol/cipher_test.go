package protocol

import (
	"bytes"
	"errors"
	"testing"
)

func TestPayloadCodecRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	codec, err := NewPayloadCodec(true, key)
	if err != nil {
		t.Fatalf("new codec: %v", err)
	}

	aad := []byte("slave-01")
	plain := []byte("secret-task-payload")

	enc, err := codec.Encrypt(plain, aad)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if bytes.Equal(enc, plain) {
		t.Fatal("ciphertext must not equal plaintext")
	}

	dec, err := codec.Decrypt(enc, aad)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(dec, plain) {
		t.Fatalf("got %q, want %q", dec, plain)
	}

	if _, err := codec.Decrypt(enc, []byte("wrong-aad")); err == nil {
		t.Fatal("expected AAD mismatch error")
	}
}

func TestPayloadCodecInvalidKey(t *testing.T) {
	_, err := NewPayloadCodec(true, []byte("short"))
	if !errors.Is(err, ErrInvalidKeyLength) {
		t.Fatalf("expected ErrInvalidKeyLength, got %v", err)
	}
}

func TestPayloadCodecFromHex(t *testing.T) {
	codec, err := NewPayloadCodecFromHex("4242424242424242424242424242424242424242424242424242424242424242")
	if err != nil || !codec.Enabled {
		t.Fatalf("expected enabled codec, got codec=%+v err=%v", codec, err)
	}
	if _, err := NewPayloadCodecFromHex("not-hex"); err == nil {
		t.Fatal("expected malformed hex error")
	}
}
