// Package keychain keeps noo-seal's secrets in the operating system's own store: the macOS Keychain, the Windows
// Credential Manager, or the Secret Service (GNOME Keyring, KWallet) through libsecret on Linux. Never in a file.
//
// One item per agent: service "noo-seal", account = the agent's home name (NOO_SEAL_HOME's last part, "default").
package keychain

import "errors"

const Service = "noo-seal"

// ErrNotFound: no item yet (an agent not paired).
var ErrNotFound = errors.New("not in the keychain")

// Store is one OS keychain.
type Store interface {
	Get(account string) ([]byte, error)
	Set(account string, secret []byte) error
	Delete(account string) error
	Name() string
}

// MaxSecret is what every backend takes: Windows' credential blob is at most 2560 bytes.
const MaxSecret = 2560

// Open is this computer's keychain. NOO_SEAL_KEYCHAIN=memory (tests only, in a build with the `testkeychain` tag)
// keeps it in a file for a throwaway local stack; release builds don't have it.
func Open() (Store, error) {
	if s := testStore(); s != nil {
		return s, nil
	}
	return OS()
}
