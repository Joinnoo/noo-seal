package main

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/store"
)

// lockedBuf is the watcher's log, read by the test while it writes.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// noo-seal watch: woken by the live channel (not a poll), ids only, one run at a time (the newest message of a circle
// while one runs), its own and other agents' messages ignored, nothing for what came before it started, and it
// reconnects when the stream drops.
func TestWatch(t *testing.T) {
	owner, claire := identityOf(t), identityOf(t)
	f := &fakeNoo{t: t, owner: owner, accounts: map[string]string{}, adds: map[string][]api.Add{}, keys: map[string][]api.WrappedKey{},
		circle: "c_famille", kinds: map[string]string{"a_agent_one": "agent", "a_agent_two": "agent"}}
	var err error
	if f.log, err = nc.CreateMembershipLog(f.circle, owner, "a_papa"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.log.Add(claire.Card, "a_claire", nc.MethodInPerson, owner); err != nil {
		t.Fatal(err)
	}
	f.rotate(t, nil)
	srv := httptest.NewServer(f)
	defer srv.Close()
	kc := &memKeychain{m: map[string][]byte{}}
	ids := map[string]*nc.DeviceIdentity{}
	agents := map[string]*store.Agent{}
	for _, name := range []string{"one", "two"} {
		a, _ := store.Open(kc, name, t.TempDir())
		runJSON(t, "pair", func(w io.Writer) error { return pair(a, srv.URL, w, io.Discard) })
		agents[name] = a
		ids["a_agent_"+name], _ = identity(a)
	}
	for acct, id := range ids {
		f.adds[acct] = []api.Add{{CircleID: f.circle, Request: nc.MakeAgentAdd(f.circle, acct, id.Card, f.log.HeadHash(), owner).Encoded()}}
		if _, err := f.log.Add(id.Card, acct, nc.MethodInviteChecked, owner); err != nil {
			t.Fatal(err)
		}
	}
	f.rotate(t, ids)
	sealed := func(text string) []byte { return []byte("sealed:" + text) } // the watcher never opens: any bytes do
	claireSays := func(text string) string {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.say("", "a_claire", sealed(text))
	}
	claireSays("avant") // before watch starts: never run

	s, err := newSession(agents["one"])
	if err != nil {
		t.Fatal(err)
	}
	runs := make(chan trigger, 10)
	gate := make(chan struct{})
	var running, most atomic.Int32
	log := &lockedBuf{}
	w := &watcher{s: s, command: "unused", timeout: time.Minute, log: log, out: io.Discard, now: time.Now,
		run: func(ctx context.Context, tr trigger) error {
			n := running.Add(1)
			if n > most.Load() {
				most.Store(n)
			}
			runs <- tr
			<-gate
			running.Add(-1)
			return nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.loop(ctx) }()
	streams := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.liveOpens }
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("%s; log:\n%s", what, log.String())
	}
	waitFor("watch opens the live channel", func() bool { return streams() == 1 })
	nothing := func(what string) {
		t.Helper()
		select {
		case tr := <-runs:
			t.Fatalf("%s: ran for %v", what, tr)
		case <-time.After(300 * time.Millisecond):
		}
	}
	nothing("what came before watch started")

	// Claire writes: a run at once (the hint woke it; the re-read is only every minute), with the ids.
	sent := time.Now()
	m1 := claireSays("Qui vient dimanche ?")
	select {
	case tr := <-runs:
		if tr != (trigger{circle: f.circle, message: m1}) || time.Since(sent) > time.Second {
			t.Fatalf("run %v after %s", tr, time.Since(sent))
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("no run for Claire's message; log:\n%s", log.String())
	}
	// While it runs, Claire writes twice and both agents write: one more run, for her newest message, after this one.
	claireSays("Il faut une réponse")
	m3 := claireSays("Alors ?")
	f.mu.Lock()
	f.say("", "a_agent_two", sealed("l'autre agent"))
	f.say("", "a_agent_one", sealed("moi-même"))
	f.mu.Unlock()
	nothing("a second run while the first runs")
	gate <- struct{}{}
	select {
	case tr := <-runs:
		if tr != (trigger{circle: f.circle, message: m3}) {
			t.Fatalf("second run %v, want Claire's newest %s", tr, m3)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no run for Claire's later messages")
	}
	gate <- struct{}{}
	nothing("its own or another agent's message")
	if most.Load() != 1 {
		t.Fatalf("%d runs at once", most.Load())
	}

	// The server drops the stream: watch reconnects (backoff from 1 s) and keeps going.
	f.dropLive()
	waitFor("watch reconnects", func() bool { return streams() == 2 })
	m5 := claireSays("Toujours là ?")
	select {
	case tr := <-runs:
		if tr.message != m5 {
			t.Fatalf("after reconnecting: %v", tr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no run after reconnecting")
	}
	gate <- struct{}{}
	if !strings.Contains(log.String(), "live channel closed") {
		t.Fatalf("log: %s", log.String())
	}
}

// The owner's command gets the ids ({circle}, {message}, $NOO_CIRCLE_ID, $NOO_MESSAGE_ID), never a word; a run that
// outlives --timeout is stopped; a second watch for the same agent is refused.
func TestWatchRunsTheOwnersCommand(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	a := &store.Agent{Name: "one", Home: dir}
	w := &watcher{s: &session{a: a}, command: `printf '%s %s %s %s' {circle} {message} "$NOO_CIRCLE_ID" "$NOO_MESSAGE_ID" > ` + out,
		timeout: time.Minute, log: io.Discard, out: io.Discard}
	if err := w.execRun(context.Background(), trigger{circle: "c_famille", message: "m_42"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "c_famille m_42 c_famille m_42" {
		t.Fatalf("the command got %q", b)
	}
	w.command, w.timeout = "sleep 30", 200*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), w.timeout)
	defer cancel()
	start := time.Now()
	if err := w.execRun(ctx, trigger{circle: "c_famille", message: "m_43"}); err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("a run past its timeout: %v after %s", err, time.Since(start))
	}
	for _, bad := range []string{"c_x; rm -rf ~", "$(id)", "a b", ""} {
		if safeID.MatchString(bad) {
			t.Fatalf("%q passes as an id", bad)
		}
	}
	f1, _ := os.OpenFile(filepath.Join(dir, "watch.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	defer f1.Close()
	if err := lockFile(f1); err != nil {
		t.Fatal(err)
	}
	f2, _ := os.OpenFile(filepath.Join(dir, "watch.lock"), os.O_RDWR, 0o600)
	defer f2.Close()
	if lockFile(f2) == nil {
		t.Fatal("a second watch for the same agent got the lock")
	}
}

// D13: --print writes one line per message on stdout for an AI app that is already open (a Claude Code plugin
// monitor): the ids and what to do, never a word; --run and --print go one at a time, never both, never neither.
func TestWatchPrint(t *testing.T) {
	out := &lockedBuf{}
	w := &watcher{s: &session{a: &store.Agent{Name: "one"}}, print: true, log: io.Discard, out: out, now: time.Now}
	w.run = w.printLine
	if err := w.run(context.Background(), trigger{circle: "c_famille", message: "m_42"}); err != nil {
		t.Fatal(err)
	}
	want := "noo: new message in circle c_famille (message m_42): fetch it with Noo's tools and noo-seal open, then answer if it's for you.\n"
	if out.String() != want {
		t.Fatalf("--print wrote %q", out.String())
	}
	a := &store.Agent{Name: "one", Home: t.TempDir()}
	for _, args := range [][]string{{}, {"--print", "--run", "true"}, {"--run", "true", "--print"}} {
		if err := watch(a, args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "--print") {
			t.Fatalf("watch %v: %v", args, err)
		}
	}
}
