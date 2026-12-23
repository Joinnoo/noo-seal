//go:build !nooagent

package main

import (
	"errors"
	"io"

	"noo/seal/store"
)

// secretCmd needs the core (core/noo-agent), where secrets are kept (T16).
func secretCmd(*store.Agent, []string, io.Reader, io.Writer, io.Writer) error {
	return errors.New("this noo-seal has no secrets (built without the core): noo-seal update")
}
