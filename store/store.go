// Package store is what noo-seal keeps for one agent. Every key is in the OS keychain: the device's two private keys,
// the session, the owner's pinned card, and a vault key. What is not a key but must not be changed behind its back
// (each circle's verified log, its keyring, its name) sits in one file sealed under that vault key: the circles' keys
// in it are never on disk in clear, and a changed file doesn't open.
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"noo/seal/keychain"
)

// Secrets is the keychain item: one per agent, at most keychain.MaxSecret bytes as JSON.
type Secrets struct {
	V             int    `json:"v"`
	API           string `json:"api"`
	X25519        []byte `json:"x25519"`
	P256          []byte `json:"p256"`
	PairingSecret []byte `json:"pairing_secret,omitempty"` // only until the claim
	// D33: the pairing waiting for the owner's yes, so any noo-seal on this computer can finish it (pair --resume, the
	// background wait, listen --wait): until when it can come (unix seconds), and for a link from Noo, the invitation
	// and the link's secret (the owner's card comes under its MAC). Gone with the claim.
	PairingUntil     int64  `json:"pairing_until,omitempty"`
	PairingInvite    string `json:"pairing_invite,omitempty"`
	PairingLink      []byte `json:"pairing_link,omitempty"`
	AccountID        string `json:"account_id,omitempty"`
	DeviceID         string `json:"device_id,omitempty"`
	SessionToken     string `json:"session_token,omitempty"`
	SessionExpiresAt string `json:"session_expires_at,omitempty"`
	OwnerCard        []byte `json:"owner_card,omitempty"`
	// D10: paired by the typed code, the owner's card came from the server unchecked: pinned, but confirmed only when
	// the owner's first « Add my agent » verifies against it (Ibis's ruling).
	OwnerUnconfirmed bool `json:"owner_unconfirmed,omitempty"`
	// D10: the hosted MCP's current token (noo-seal mcp-headers), kept here in the keychain beside the session so an
	// AI app that asks again soon gets the same one (reused for 10 minutes after it was made, Ibis's P2).
	MCPToken        string `json:"mcp_token,omitempty"`
	MCPTokenExpires int64  `json:"mcp_token_expires,omitempty"`
	MCPTokenMade    int64  `json:"mcp_token_made,omitempty"`
	VaultKey        []byte `json:"vault_key"`
	// Option C: the key that opens this agent's mailbox (the server keeps only its check), made at `private setup`.
	MailboxAccess []byte `json:"mailbox_access,omitempty"`
}

// Circle is one circle the agent was added to, as last verified.
type Circle struct {
	Log     []byte `json:"log"`     // the verified log, exported
	Keyring []byte `json:"keyring"` // its keys, exported
	Name    string `json:"name,omitempty"`
}

// State is the sealed file.
type State struct {
	Circles map[string]*Circle `json:"circles"`
}

// Agent is one agent's store: its keychain item and its sealed file.
type Agent struct {
	Name    string
	Home    string
	kc      keychain.Store
	Secrets *Secrets
	State   *State
}

var agentName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Open finds an agent's store (it may be empty: not paired yet). name: NOO_SEAL_AGENT, "default" by default.
func Open(kc keychain.Store, name, home string) (*Agent, error) {
	if !agentName.MatchString(name) {
		return nil, fmt.Errorf("an agent's name is 1-32 of a-z, 0-9 and -")
	}
	if home == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		home = filepath.Join(dir, "noo-seal", name)
	}
	a := &Agent{Name: name, Home: home, kc: kc, State: &State{Circles: map[string]*Circle{}}}
	b, err := kc.Get(name)
	if errors.Is(err, keychain.ErrNotFound) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	a.Secrets = &Secrets{}
	if err := json.Unmarshal(b, a.Secrets); err != nil || len(a.Secrets.VaultKey) != 32 {
		return nil, fmt.Errorf("the keychain item for agent %q is damaged", name)
	}
	return a, a.load()
}

// Paired: the claim went through.
func (a *Agent) Paired() bool { return a.Secrets != nil && a.Secrets.SessionToken != "" }

// NewSecrets starts an agent: fresh keys in the keychain, before the owner's phone pairs it.
func (a *Agent) NewSecrets(s *Secrets) error {
	s.V = 1
	s.VaultKey = random(32)
	a.Secrets = s
	return a.SaveSecrets()
}

func (a *Agent) SaveSecrets() error {
	b, err := json.Marshal(a.Secrets)
	if err != nil {
		return err
	}
	if len(b) > keychain.MaxSecret {
		return fmt.Errorf("keychain item too large (%d bytes)", len(b))
	}
	return a.kc.Set(a.Name, b)
}

// Reread reads the keychain item again: another noo-seal on this computer may have changed it (D33: finished the
// pairing this one waits on).
func (a *Agent) Reread() error {
	b, err := a.kc.Get(a.Name)
	if err != nil {
		return err
	}
	s := &Secrets{}
	if err := json.Unmarshal(b, s); err != nil || len(s.VaultKey) != 32 {
		return fmt.Errorf("the keychain item for agent %q is damaged", a.Name)
	}
	a.Secrets = s
	return nil
}

// ClearPairing drops what only a waiting pairing needs, once its claim is kept.
func (s *Secrets) ClearPairing() {
	s.PairingSecret, s.PairingUntil, s.PairingInvite, s.PairingLink = nil, 0, "", nil
}

// Forget deletes the keychain item and the sealed file.
func (a *Agent) Forget() error {
	_ = os.Remove(a.file())
	err := a.kc.Delete(a.Name)
	if errors.Is(err, keychain.ErrNotFound) {
		return nil
	}
	return err
}

func (a *Agent) file() string { return filepath.Join(a.Home, "circles.sealed") }

func (a *Agent) aad() []byte { return []byte("noo-seal-state:v1|" + a.Name) }

func (a *Agent) load() error {
	b, err := os.ReadFile(a.file())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	g := gcm(a.Secrets.VaultKey)
	if len(b) < g.NonceSize() {
		return fmt.Errorf("%s is damaged", a.file())
	}
	plain, err := g.Open(nil, b[:g.NonceSize()], b[g.NonceSize():], a.aad())
	if err != nil {
		return fmt.Errorf("%s doesn't open with this agent's key: changed, or from another agent", a.file())
	}
	st := &State{}
	if err := json.Unmarshal(plain, st); err != nil {
		return err
	}
	if st.Circles == nil {
		st.Circles = map[string]*Circle{}
	}
	a.State = st
	return nil
}

// Save seals the state to its file: written beside, then moved into place, readable by this user only.
func (a *Agent) Save() error {
	if err := os.MkdirAll(a.Home, 0o700); err != nil {
		return err
	}
	plain, err := json.Marshal(a.State)
	if err != nil {
		return err
	}
	g := gcm(a.Secrets.VaultKey)
	nonce := random(g.NonceSize())
	sealed := g.Seal(nonce, nonce, plain, a.aad())
	tmp := a.file() + ".part"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.file())
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
