package protocol

import {
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
}



var (
	ErrInvalidKeyLength = errors.New("chacha20poly1305 key must be 32 bytes")
	ErrCiphertextTooShort = errors.New("ciphertext shorter than nonce size")

)

type PayloadCodec struct{
	Enabled bool
	aead interface {
		 NonceSize() int
		 Seal(dst,nonce, plaintext, additionaldata []byte) []byte
		 Open(dst, nonce, ciphertext, additionaldata []byte) ([]byte, error)
	}
}

func NewPayloadCodec(enabled bool, key[]byte ) (*PayloadCodec, error) {
	if !enabled {
		return &PayloadCodec{Enabled:false}, nil
	}
	if len(key) != chacha20poly1305.KeySize{
		return nil , fmt.Errorf("%w: got %d", ErrInvalidKeyLength, len(key)
	}
	if err != nil {
		return nil , fmt.Errorf("chacha20poly1305: %w", err)
	}
	return &PayloadCodec{Enabled:True, aead:aead},nil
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
	nonceSize := c.aead.NonceSize()
	if len(blob) < nonceSize {
		return nil, ErrCiphertextTooShort
	}
	nonce, ct := blob[:nonceSize], blob[nonceSize:]
	plain, err := c.aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt payload: %w", err)
	}
	return plain, nil
}