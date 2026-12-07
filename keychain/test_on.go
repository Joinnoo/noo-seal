//go:build testkeychain

package keychain

import (
	"errors"
	"os"
	"path/filepath"
)

// A file per agent in $NOO_SEAL_TEST_KEYCHAIN: only in test builds (go build -tags testkeychain), for the local
// stack's round trip in a job, where no one is there to unlock a keychain.
type fileStore struct{ dir string }

func testStore() Store {
	if d := os.Getenv("NOO_SEAL_TEST_KEYCHAIN"); d != "" {
		return fileStore{d}
	}
	return nil
}

func (f fileStore) Name() string { return "test keychain (file)" }

func (f fileStore) Get(account string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(f.dir, account))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

func (f fileStore) Set(account string, secret []byte) error {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(f.dir, account), secret, 0o600)
}

func (f fileStore) Delete(account string) error {
	err := os.Remove(filepath.Join(f.dir, account))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}
