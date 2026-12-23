//go:build !nooagent

package main

import (
	"context"
	"errors"
	"io"

	"noo/seal/api"
	"noo/seal/store"
)

// privateBuilt: whether this build links the core (`noo-seal version` says so).
const privateBuilt = false

// private needs the core (core/noo-agent), linked only in a build with the `nooagent` tag.
func private(*store.Agent, []string, io.Reader, io.Writer) error {
	return errors.New("this noo-seal has no private circles yet (built without the core)")
}

// startPrivate: nothing to wake in a build without the core.
func startPrivate(context.Context, *store.Agent, func(string, ...any), func(api.ChatMessage)) func() {
	return nil
}

// sealThroughCore: photos and posts go only through the core (K3), which this build lacks.
func sealThroughCore(*store.Agent, string, string, bool, []string, io.Writer) error {
	return errors.New("photos and posts need the core: this noo-seal was built without it (noo-seal update)")
}

// sealDocument: documents go only through the core (K7), which this build lacks.
func sealDocument(*store.Agent, string, string, string, string, io.Writer) error {
	return errors.New("documents need the core: this noo-seal was built without it (noo-seal update)")
}

// readInvite and inviteWords (D26) are the core's: a build without it pairs only by « Commencer chez l'agent ».
func readInvite(string) (string, string, []byte, error) {
	return "", "", nil, errors.New("this noo-seal was built without the core: it can't take an invitation link. On your phone choose « Commencer chez l'agent » and run noo-seal pair")
}

func inviteWords([]byte, []byte, string) (string, error) { return "", errors.New("no core") }

func outboxCmd(*store.Agent, []string, io.Writer, io.Writer) error {
	return errors.New("the outbox is the core's: this noo-seal was built without it (noo-seal update)")
}

// openPrivatePosts: a private circle's posts are the core's (D31), which this build lacks.
func openPrivatePosts(*store.Agent, []byte, bool, io.Writer) error {
	return errors.New("a private circle's posts need the core: this noo-seal was built without it (noo-seal update)")
}
