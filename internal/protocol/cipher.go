package protocol

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	ErrInvalidKeyLength   = errors.New("chacha20poly1305 key must be 32 bytes")
	ErrCiphertextTooShort = errors.New("ciphertext shorter than nonce size")
)

type PayloadCodec struct {
	Enabled bool
	aead    cipher.AEAD
}

// NewPayloadCodecFromHex constructs a codec from the 64-character hex key
// accepted by the master and slave command-line flags.
func NewPayloadCodecFromHex(keyHex string) (*PayloadCodec, error) {
	if keyHex == "" {
		return NewPayloadCodec(false, nil)
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, fmt.Errorf("decode payload key hex: %w", err)
	}
	return NewPayloadCodec(true, key)
}

func NewPayloadCodec(enabled bool, key []byte) (*PayloadCodec, error) {
	if !enabled {
		return &PayloadCodec{Enabled: false}, nil
	}
	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("%w: got %d", ErrInvalidKeyLength, len(key))
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("chacha20poly1305: %w", err)
	}
	return &PayloadCodec{Enabled: true, aead: aead}, nil
}

func (c *PayloadCodec) Encrypt(plaintext, aad []byte) ([]byte, error) {
	if c == nil || !c.Enabled {
		return plaintext, nil
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+chacha20poly1305.Overhead)
	out = append(out, nonce...)
	out = c.aead.Seal(out, nonce, plaintext, aad)
	return out, nil
}

func (c *PayloadCodec) Decrypt(blob, aad []byte) ([]byte, error) {
	if c == nil || !c.Enabled {
		return blob, nil
	}
	ns := c.aead.NonceSize()
	if len(blob) < ns {
		return nil, ErrCiphertextTooShort
	}
	nonce, ct := blob[:ns], blob[ns:]
	return c.aead.Open(nil, nonce, ct, aad)
}
