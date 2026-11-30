// Package secretbox seals small secrets, such as TOTP seeds, before they are
// written to the database, so a copy of the database alone does not reveal
// them. It uses AES-256-GCM with a random nonce per message.
//
// The key lives in a file next to the database but outside it. Losing that
// file makes every sealed secret unreadable; there is no recovery.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// KeySize is the length of a key in bytes.
const KeySize = 32

// ErrOpen means a sealed value could not be opened: the key or the context is
// wrong, or the data was changed.
var ErrOpen = errors.New("secretbox: cannot open: wrong key or context, or corrupted data")

// Box seals and opens values with one key.
type Box struct {
	aead cipher.AEAD
}

// New returns a Box using key, which must be KeySize bytes.
func New(key []byte) (*Box, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("secretbox: key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext. aad is not stored but must be given again to Open,
// which ties the value to where it belongs: seal a user's secret with their id
// and it cannot be copied into another user's row and still open.
func (b *Box) Seal(plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plaintext, aad), nil
}

// Open decrypts a value made by Seal with the same aad.
func (b *Box) Open(sealed, aad []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(sealed) < n+b.aead.Overhead() {
		return nil, ErrOpen
	}
	plain, err := b.aead.Open(nil, sealed[:n], sealed[n:], aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// LoadOrCreateKey reads the key file at path, creating it with a fresh random
// key on first use. The file is created readable by its owner only; on Windows
// that comes from the permissions of the folder it is created in, so keep it
// in the server's own data directory.
func LoadOrCreateKey(path string) ([]byte, error) {
	key, err := os.ReadFile(path) // #nosec G304 -- the server's own key file, in its data folder
	if err == nil {
		if len(key) != KeySize {
			return nil, fmt.Errorf("secretbox: key file %s has %d bytes, want %d", path, len(key), KeySize)
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}

	key = make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the server's own key file, in its data folder
	if errors.Is(err, fs.ErrExist) {
		// Another process created it between our read and our create.
		return LoadOrCreateKey(path)
	}
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	return key, nil
}
