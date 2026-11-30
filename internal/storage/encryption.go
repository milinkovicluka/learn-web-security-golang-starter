package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

const (
	gcmNonceSize = 12
	gcmTagSize   = 16
)

// EncryptedPayload holds the parts of an AES-256-GCM sealed value.
type EncryptedPayload struct {
	Nonce      []byte
	AuthTag    []byte
	Ciphertext []byte
}

var errInvalidPayload = errors.New("encrypted payload is invalid")

// Encrypt seals plaintext with AES-256-GCM using a fresh random nonce.
func Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error) {
	aead, err := newGCM(key)
	if err != nil {
		return EncryptedPayload{}, err
	}
	nonce := make([]byte, gcmNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedPayload{}, fmt.Errorf("generate nonce: %w", err)
	}
	sealed := aead.Seal(nil, nonce, plaintext, nil)
	tagStart := len(sealed) - gcmTagSize
	return EncryptedPayload{
		Nonce:      nonce,
		AuthTag:    sealed[tagStart:],
		Ciphertext: sealed[:tagStart],
	}, nil
}

// Decrypt authenticates and opens a payload produced by Encrypt. It fails if
// the payload was modified or the key is wrong.
func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	if len(payload.Nonce) != gcmNonceSize || len(payload.AuthTag) != gcmTagSize {
		return nil, errInvalidPayload
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, 0, len(payload.Ciphertext)+gcmTagSize)
	sealed = append(sealed, payload.Ciphertext...)
	sealed = append(sealed, payload.AuthTag...)
	plaintext, err := aead.Open(nil, payload.Nonce, sealed, nil)
	if err != nil {
		return nil, errInvalidPayload
	}
	return plaintext, nil
}

func newGCM(key [32]byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return aead, nil
}
