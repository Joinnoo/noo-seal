//go:build linux

package keychain

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Linux: the Secret Service (GNOME Keyring, KWallet…) through libsecret's `secret-tool`. The secret goes through a
// pipe, never on a command line. With no Secret Service, noo-seal says so and stores nothing.

type secretTool struct{ path string }

func OS() (Store, error) {
	p, err := exec.LookPath("secret-tool")
	if err != nil {
		return nil, errors.New("noo-seal keeps its key in the Secret Service: install libsecret-tools (secret-tool) and a keyring (GNOME Keyring, KWallet)")
	}
	return secretTool{p}, nil
}

func (secretTool) Name() string { return "Secret Service (libsecret)" }

func (s secretTool) Get(account string) ([]byte, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command(s.path, "lookup", "service", Service, "account", account)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if out.Len() == 0 && errb.Len() == 0 {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("secret-tool: %s", strings.TrimSpace(errb.String()))
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(out.String()))
}

func (s secretTool) Set(account string, secret []byte) error {
	if len(secret) > MaxSecret || len(secret) == 0 {
		return fmt.Errorf("keychain: %d bytes", len(secret))
	}
	var errb bytes.Buffer
	cmd := exec.Command(s.path, "store", "--label=noo-seal: a Noo agent's key", "service", Service, "account", account)
	cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString(secret))
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("secret-tool: %s", strings.TrimSpace(errb.String()))
	}
	return nil
}

func (s secretTool) Delete(account string) error {
	return exec.Command(s.path, "clear", "service", Service, "account", account).Run()
}
