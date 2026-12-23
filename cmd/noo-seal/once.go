package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"noo/seal/nc"
	"noo/seal/store"
)

// D29: a private send that didn't end with « sent » (an error, a crash, « not sent yet ») keeps its message id here, by
// what it sends, so the same command again reuses it: the core then sends what still waits and never queues it twice.
// Before, `private send` said « server answered 409 » on a message that had gone (its outbox and `listen`'s, on one store,
// both wrote it), and the retry 5 s later posted it again under a new id (20 Dec: « reçu en double »).
// Only a hash of the circle and the content is kept, never the words, and only until it is sent (a day at most).

// onceKeep: how long an unfinished send's id is kept for a retry.
const onceKeep = 24 * time.Hour

type onceEntry struct {
	ID string `json:"id"`
	At int64  `json:"at"`
}

// onceKey: the circle and what goes (the text, or a document's name and bytes' hash).
func onceKey(circle, kind string, parts ...[]byte) string {
	h := sha256.New()
	for _, p := range append([][]byte{[]byte(circle), []byte(kind)}, parts...) {
		var n [4]byte
		n[0], n[1], n[2], n[3] = byte(len(p)>>24), byte(len(p)>>16), byte(len(p)>>8), byte(len(p))
		h.Write(n[:])
		h.Write(p)
	}
	return nc.Hex(h.Sum(nil))
}

func oncePath(a *store.Agent) string { return filepath.Join(a.Home, "core", "unsent.json") }

func onceLoad(a *store.Agent, now time.Time) map[string]onceEntry {
	m := map[string]onceEntry{}
	if b, err := os.ReadFile(oncePath(a)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	for k, e := range m {
		if now.Sub(time.Unix(e.At, 0)) > onceKeep || !nc.IsMessageID(e.ID) {
			delete(m, k)
		}
	}
	return m
}

func onceSave(a *store.Agent, m map[string]onceEntry) error {
	p := oncePath(a)
	if len(m) == 0 {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	b, _ := json.Marshal(m)
	tmp, err := os.CreateTemp(filepath.Dir(p), "unsent-*.tmp") // 0600, its own name: sends run side by side
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// onceLocked: one send at a time reads and writes the file (J6106: three sends at once, beside listen, lost one's
// entry and its rename). Waits up to 5 s for another send's turn.
func onceLocked(a *store.Agent, f func() error) error {
	return lockedOn(a, "unsent.lock", 5*time.Second, f)
}

// sendLocked: one private send at a time on this computer, the whole send (J6120: three at once, each its own core on
// one store, beside listen: « sqlite: database is locked » for one). listen still runs beside it. A document's upload
// may be long: up to 10 minutes' wait.
func sendLocked(a *store.Agent, f func() error) error {
	return lockedOn(a, "send.lock", 10*time.Minute, f)
}

func lockedOn(a *store.Agent, name string, wait time.Duration, f func() error) error {
	dir := filepath.Dir(oncePath(a))
	if err := mkPrivateDir(dir, dir); err != nil {
		return err
	}
	l, err := os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer l.Close() // the lock goes with it
	for end := time.Now().Add(wait); ; {
		if err = lockFile(l); err == nil {
			break
		}
		if time.Now().After(end) {
			return fmt.Errorf("another noo-seal send holds %s", l.Name())
		}
		time.Sleep(20 * time.Millisecond)
	}
	return f()
}

// onceID: the id this send goes under: the one an unfinished send of the same content left (again), or a new one kept
// until onceDone.
func onceID(a *store.Agent, key string, now time.Time) (id string, again bool, err error) {
	err = onceLocked(a, func() error {
		m := onceLoad(a, now)
		if e, ok := m[key]; ok {
			id, again = e.ID, true
			return nil
		}
		id = "m_" + nc.Hex(nc.RandomBytes(16))
		m[key] = onceEntry{ID: id, At: now.Unix()}
		return onceSave(a, m)
	})
	return id, again, err
}

// onceDone: it went; the same content again is a new message.
func onceDone(a *store.Agent, key string, now time.Time) error {
	return onceLocked(a, func() error {
		m := onceLoad(a, now)
		delete(m, key)
		return onceSave(a, m)
	})
}
