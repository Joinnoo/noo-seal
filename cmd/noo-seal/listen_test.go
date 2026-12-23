package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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

func msg(id string) api.ChatMessage { return api.ChatMessage{ID: id, CircleID: "c_famille"} }

func ids(batch []api.ChatMessage) string {
	out := make([]string, len(batch))
	for i, m := range batch {
		out[i] = m.ID
	}
	return strings.Join(out, ",")
}

// testBatcher: real timers for the debounce, a recorded (instant) sleep for the backoff and the hourly cap.
func testBatcher(run func(context.Context, []api.ChatMessage) error) (*batcher, *[]time.Duration, *sync.Mutex) {
	b := newBatcher(run, func(string, ...any) {})
	b.quiet, b.most = 60*time.Millisecond, time.Second
	var mu sync.Mutex
	slept := &[]time.Duration{}
	b.sleep = func(ctx context.Context, d time.Duration) bool {
		mu.Lock()
		*slept = append(*slept, d)
		mu.Unlock()
		return ctx.Err() == nil
	}
	return b, slept, &mu
}

// D17: a burst becomes one batch, run once the circle is quiet; what comes while a run goes waits for the next one;
// never two runs at once.
func TestListenDebouncesABurst(t *testing.T) {
	runs := make(chan string, 10)
	gate := make(chan struct{})
	var running, most atomic.Int32
	b, _, _ := testBatcher(func(_ context.Context, batch []api.ChatMessage) error {
		if n := running.Add(1); n > most.Load() {
			most.Store(n)
		}
		runs <- ids(batch)
		<-gate
		running.Add(-1)
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.loop(ctx)

	start := time.Now()
	for _, id := range []string{"m1", "m2", "m3"} {
		b.add(msg(id))
		time.Sleep(20 * time.Millisecond)
	}
	b.add(msg("m3")) // the same message twice (a resync): once
	select {
	case got := <-runs:
		if got != "m1,m2,m3" {
			t.Fatalf("first batch %q, want the whole burst", got)
		}
		if el := time.Since(start); el < 100*time.Millisecond {
			t.Fatalf("ran after %s, before the burst was quiet", el)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no run for the burst")
	}
	b.add(msg("m4"))
	b.add(msg("m5"))
	select {
	case got := <-runs:
		t.Fatalf("a second run %q while the first one runs", got)
	case <-time.After(300 * time.Millisecond):
	}
	gate <- struct{}{}
	select {
	case got := <-runs:
		if got != "m4,m5" {
			t.Fatalf("second batch %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no run for what came during the first")
	}
	gate <- struct{}{}
	if most.Load() != 1 {
		t.Fatalf("%d runs at once", most.Load())
	}
}

// A circle that never goes quiet still wakes the agent: a batch waits at most `most` after its first message.
func TestListenDebounceHasACeiling(t *testing.T) {
	runs := make(chan string, 10)
	b, _, _ := testBatcher(func(_ context.Context, batch []api.ChatMessage) error { runs <- ids(batch); return nil })
	b.most = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.loop(ctx)
	start := time.Now()
	stop := make(chan struct{})
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				b.add(msg(fmt.Sprintf("m%d", i)))
			}
		}
	}()
	defer close(stop)
	select {
	case got := <-runs:
		if el := time.Since(start); el > 800*time.Millisecond || !strings.HasPrefix(got, "m0,") {
			t.Fatalf("batch %q after %s", got, el)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a chatty circle never woke the agent")
	}
}

// A failed run is tried again with the same messages, and what came meanwhile, after 10 s, then 20 s; after 3 tries the
// batch is dropped; the next batch still waits (the command is still failing), and a success resets the wait.
func TestListenBacksOffOnErrors(t *testing.T) {
	var mu sync.Mutex
	var got []string
	fail := atomic.Bool{}
	fail.Store(true)
	var b *batcher
	b, slept, smu := testBatcher(func(_ context.Context, batch []api.ChatMessage) error {
		mu.Lock()
		got = append(got, ids(batch))
		n := len(got)
		mu.Unlock()
		if n == 1 {
			b.add(msg("m2")) // came during the first, failed, run: joins the retry
		}
		if fail.Load() {
			return errors.New("exit status 1")
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.loop(ctx)
	runs := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	waitRuns := func(n int) {
		t.Helper()
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if runs() >= n {
				return
			}
		}
		t.Fatalf("%d runs, want %d: %v", runs(), n, got)
	}
	b.add(msg("m1"))
	waitRuns(3)
	time.Sleep(150 * time.Millisecond)
	if runs() != 3 {
		t.Fatalf("a dropped batch ran again: %v", got)
	}
	mu.Lock()
	if got[0] != "m1" || got[1] != "m1,m2" || got[2] != "m1,m2" {
		t.Fatalf("the retries: %v", got)
	}
	mu.Unlock()
	fail.Store(false)
	b.add(msg("m3"))
	waitRuns(4)
	b.add(msg("m4"))
	waitRuns(5)
	smu.Lock()
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second}
	if fmt.Sprint(*slept) != fmt.Sprint(want) {
		t.Fatalf("waits %v, want %v (10 s, 20 s, then 40 s before the next batch, none after a success)", *slept, want)
	}
	smu.Unlock()
	if d := b.backoffFor(20); d != 5*time.Minute {
		t.Fatalf("the wait grows to %s, want at most 5m", d)
	}
}

// At most maxRuns an hour: the next batch waits for the oldest run to be an hour old.
func TestListenHourlyCap(t *testing.T) {
	b, slept, smu := testBatcher(func(context.Context, []api.ChatMessage) error { return nil })
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	b.maxRuns = 2
	b.started = []time.Time{now.Add(-50 * time.Minute), now.Add(-10 * time.Minute)}
	advanced := false
	b.sleep = func(ctx context.Context, d time.Duration) bool {
		smu.Lock()
		*slept = append(*slept, d)
		smu.Unlock()
		now = now.Add(d)
		advanced = true
		return true
	}
	if !b.hourly(context.Background()) || !advanced || fmt.Sprint(*slept) != "[10m0s]" {
		t.Fatalf("waited %v", *slept)
	}
}

// The cap is a safety net, 3600 an hour by default in --run and --print; --max-runs 0 lifts it; past 60 runs an
// hour the log says so once, and again only after it fell back under 60.
func TestListenMaxRunsDefaultNoneAndWarning(t *testing.T) {
	b, slept, _ := testBatcher(func(context.Context, []api.ChatMessage) error { return nil })
	if b.maxRuns != 3600 {
		t.Fatalf("default cap %d, want 3600 an hour", b.maxRuns)
	}
	var said []string
	b.say = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	b.now = func() time.Time { return now }
	b.maxRuns = 0
	for i := 0; i < 200; i++ {
		if !b.hourly(context.Background()) {
			t.Fatal("hourly stopped")
		}
		now = now.Add(time.Second)
	}
	if len(*slept) != 0 {
		t.Fatalf("--max-runs 0 waited %v", *slept)
	}
	if len(said) != 1 || !strings.Contains(said[0], "more than 60 runs") {
		t.Fatalf("log %q, want one warning past 60 runs", said)
	}
	now = now.Add(2 * time.Hour)
	for i := 0; i < 61; i++ {
		b.hourly(context.Background())
	}
	if len(said) != 2 {
		t.Fatalf("log %q, want the warning again after a quiet hour", said)
	}
	for _, bad := range []string{"-1", "many", ""} {
		args := []string{"--print", "--max-runs"}
		if bad != "" {
			args = append(args, bad)
		}
		if err := listen(nil, args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "--max-runs") {
			t.Fatalf("--max-runs %q: %v", bad, err)
		}
	}
}

// End to end on a fake Noo: listen opens what Claire writes and runs the owner's command once, with the messages as
// JSON on its stdin (the words, the circle's name, the ids in the environment); its own messages, another agent's and
// circles left out by --circle never wake it; nothing about the messages is written to the agent's folder.
func TestListenRunsTheCommandWithTheOpenedBatch(t *testing.T) {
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
	home := t.TempDir()
	a, _ := store.Open(kc, "one", home)
	runJSON(t, "pair", func(w io.Writer) error { return pair(a, srv.URL, w, io.Discard) })
	id, _ := identity(a)
	f.adds["a_agent_one"] = []api.Add{{CircleID: f.circle, Request: nc.MakeAgentAdd(f.circle, "a_agent_one", id.Card, f.log.HeadHash(), owner).Encoded()}}
	if _, err := f.log.Add(id.Card, "a_agent_one", nc.MethodInviteChecked, owner); err != nil {
		t.Fatal(err)
	}
	ring := f.rotate(t, map[string]*nc.DeviceIdentity{"a_agent_one": id})
	claireSays := func(text string) string {
		in, err := nc.SealChatText(text, "", "a_claire", ring, claire, time.Now().UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		b, _ := base64.StdEncoding.DecodeString(in.Ciphertext)
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.say(in.ID, "a_claire", b)
	}
	claireSays("avant") // before listen starts: never delivered

	s, err := newSession(a)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "batch")
	log := &lockedBuf{}
	w := &watcher{s: s, log: log, out: io.Discard, now: time.Now, name: "listen"}
	l := &listener{w: w, timeout: time.Minute,
		command: `cat > ` + out + `.part && printf '%s %s' "$NOO_MESSAGE_COUNT" "$NOO_CIRCLE_IDS" > ` + out + `.env && mv ` + out + `.part ` + out}
	l.b = newBatcher(l.deliver, w.say)
	l.b.quiet = 100 * time.Millisecond
	w.onMessage = l.offer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go l.b.loop(ctx)
	go func() { _ = w.loop(ctx) }()
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("%s; log:\n%s", what, log.String())
	}
	waitFor("listen opens the live channel", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.liveOpens == 1 })

	m1 := claireSays("Qui vient dimanche ?")
	m2 := claireSays("On fait un gâteau 🎂")
	f.mu.Lock()
	f.say("", "a_agent_two", []byte("sealed:l'autre agent"))
	f.say("", "a_agent_one", []byte("sealed:moi-même"))
	f.mu.Unlock()
	waitFor("one run for Claire's two messages", func() bool { _, err := os.Stat(out); return err == nil })
	var doc struct {
		Agent    string           `json:"agent"`
		Messages []map[string]any `json:"messages"`
		Circles  []string         `json:"circles"`
	}
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("stdin isn't JSON: %q", b)
	}
	if len(doc.Messages) != 2 || doc.Messages[0]["id"] != m1 || doc.Messages[1]["id"] != m2 ||
		doc.Messages[0]["text"] != "Qui vient dimanche ?" || doc.Messages[1]["text"] != "On fait un gâteau 🎂" ||
		doc.Messages[0]["author"] != "a_claire" || doc.Messages[0]["circle"] != "Famille" || doc.Agent != "one" {
		t.Fatalf("the batch: %s", b)
	}
	if env, _ := os.ReadFile(out + ".env"); string(env) != "2 c_famille" {
		t.Fatalf("the environment: %q", env)
	}
	if !strings.Contains(string(b), `"untrusted"`) {
		t.Fatal("the batch doesn't say its text is untrusted")
	}
	// K10: a sealed write (a circle with a send pass) is served as by a_5ea1ed…, no member. Claire's wakes the agent,
	// named as hers; the agent's own sealed write doesn't.
	sealedSays := func(author string, dev *nc.DeviceIdentity, text string) string {
		body, err := nc.ChatMessageBody(text, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		mid := nc.NewMessageID()
		sb, err := nc.ChatSealV2(nc.ChatKindMessage, mid, author, "", "", "", body, ring, dev, time.Now().UnixMilli(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.say(mid, nc.SealedAuthorID, sb)
	}
	os.Remove(out)
	sealedSays("a_agent_one", id, "moi-même, scellé")
	ms := sealedSays("a_claire", claire, "Concernant le html")
	waitFor("a run for Claire's sealed message", func() bool { _, err := os.Stat(out); return err == nil })
	b, _ = os.ReadFile(out)
	doc.Messages = nil
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Messages) != 1 || doc.Messages[0]["id"] != ms ||
		doc.Messages[0]["author"] != "a_claire" || doc.Messages[0]["text"] != "Concernant le html" || doc.Messages[0]["mine"] != nil {
		t.Fatalf("the sealed batch: %s", b)
	}
	// --circle: a circle not named never wakes it.
	os.Remove(out)
	setOnly := func(o ...string) { w.stateMu.Lock(); l.only = o; w.stateMu.Unlock() }
	setOnly("c_autre")
	claireSays("pas pour toi")
	time.Sleep(400 * time.Millisecond)
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a circle left out by --circle woke the agent")
	}
	setOnly("Famille") // by its name
	claireSays("pour toi")
	waitFor("--circle by name", func() bool { _, err := os.Stat(out); return err == nil })
	// Nothing Claire wrote is in the agent's folder (circles.sealed holds keys and logs, sealed).
	filepath.Walk(home, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if c, _ := os.ReadFile(p); strings.Contains(string(c), "dimanche") || strings.Contains(string(c), "pour toi") {
				t.Errorf("%s holds a message's words", p)
			}
		}
		return nil
	})
	if strings.Contains(log.String(), "dimanche") {
		t.Fatal("the log holds a message's words")
	}
}

// --run and --print go one at a time, never both, never neither; --circle must name a circle it holds.
func TestListenFlags(t *testing.T) {
	a := &store.Agent{Name: "one", Home: t.TempDir()}
	for _, args := range [][]string{{}, {"--print", "--run", "true"}, {"--run"}, {"--circle"}, {"--nope"}} {
		if err := listen(a, args, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "--print") {
			t.Fatalf("listen %v: %v", args, err)
		}
	}
	if err := listen(a, []string{"--print", "--debounce", "soon"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "--debounce") {
		t.Fatalf("--debounce soon: %v", err)
	}
}
