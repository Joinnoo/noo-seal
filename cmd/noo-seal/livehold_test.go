package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"noo/seal/api"
	"noo/seal/store"
)

// A fake live stream on a fake clock: each run lives for the next of lives (and sends hints), then ends with err.
type fakeLive struct {
	clock time.Time
	lives []time.Duration
	hints [][]api.Hint
	err   error
	slept []time.Duration
	runs  int
}

func (f *fakeLive) hold(cancel func()) liveHold {
	return liveHold{
		live: func(ctx context.Context, on func(api.Hint)) error {
			if f.runs == len(f.lives) {
				cancel()
				return ctx.Err()
			}
			i := f.runs
			f.runs++
			if i < len(f.hints) {
				for _, h := range f.hints[i] {
					on(h)
				}
			}
			f.clock = f.clock.Add(f.lives[i])
			return f.err
		},
		now: func() time.Time { return f.clock },
		sleep: func(_ context.Context, d time.Duration) error {
			f.slept = append(f.slept, d)
			f.clock = f.clock.Add(d)
			return nil
		},
		say: func(string, ...any) {},
	}
}

// B8 (c): the backoff doubles from 1 s to 60 s, with up to half again at random, and resets only after a stream that
// lived more than 60 s: a server that answers « ready » and drops at once isn't asked again every second.
func TestLiveBackoffResetsOnlyAfterAStreamThatLived(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	short, long := 30*time.Second, 2*time.Minute
	f := &fakeLive{lives: []time.Duration{0, 0, short, 0, 0, 0, 0, 0, 0, long, 0}, err: errors.New("dropped")}
	ready := []api.Hint{{Kind: "ready"}}
	f.hints = [][]api.Hint{nil, nil, ready, ready}
	if err := f.hold(cancel).run(ctx, func(api.Hint) {}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60, 1, 2} // in seconds; the 30 s stream and « ready » don't reset
	if len(f.slept) != len(want) {
		t.Fatalf("slept %v", f.slept)
	}
	for i, w := range want {
		if d := f.slept[i]; d < w*time.Second || d > w*time.Second*3/2 {
			t.Errorf("wait %d: %v, want %ds to 1.5×", i, d, w)
		}
	}
}

func TestLiveEndsWhenTheSessionDoes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &fakeLive{lives: []time.Duration{0, 0}, err: &api.Error{Status: 401}}
	if err := f.hold(cancel).run(ctx, func(api.Hint) {}); err != errSessionEnded {
		t.Fatalf("%v", err)
	}
	if f.runs != 1 || len(f.slept) != 0 {
		t.Fatalf("runs %d, slept %v", f.runs, f.slept)
	}
}

// A wake (the server's hint for a private circle) syncs the core; the named feed's hints don't.
func TestOnlyAWakeSyncsTheCore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	woken := 0
	f := &fakeLive{lives: []time.Duration{time.Hour}, hints: [][]api.Hint{{{Kind: "ready"}, {Kind: "chat", CircleID: "c_1"}, {Kind: "wake"}, {Kind: "approved"}, {Kind: "wake"}}}}
	_ = f.hold(cancel).run(ctx, onWake(func() { woken++ }))
	if woken != 2 {
		t.Fatalf("woken %d", woken)
	}
	onWake(nil)(api.Hint{Kind: "wake"}) // a build without the core: nothing to call
}

// The core syncs once at start, then once per wake; wakes that come during a sync make one more after it, not one each.
func TestPrivateSyncsOneAtATime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var (
		mu      sync.Mutex
		running bool
		calls   int
	)
	release := make(chan struct{})
	reports := make(chan error, 10)
	p := newPrivateSyncer(func() (json.RawMessage, error) {
		mu.Lock()
		if running {
			t.Error("two syncs at once")
		}
		running = true
		calls++
		n := calls
		mu.Unlock()
		if n == 2 {
			<-release // the second sync is slow: wakes pile up behind it
		}
		mu.Lock()
		running = false
		mu.Unlock()
		if n == 3 {
			return nil, errors.New("offline")
		}
		return json.RawMessage(`{"chats":{"written":1}}`), nil
	}, func(_ json.RawMessage, err error) { reports <- err })
	p.resync = time.Hour
	go p.run(ctx)
	if err := <-reports; err != nil { // at start
		t.Fatal(err)
	}
	p.wake()
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return calls == 2 })
	for range 5 {
		p.wake()
	}
	close(release)
	if err := <-reports; err != nil {
		t.Fatal(err)
	}
	if err := <-reports; err == nil || err.Error() != "offline" { // the one for the five, its error reported
		t.Fatalf("%v", err)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls != 3 {
		t.Fatalf("%d syncs, want 3 (start, the wake, one for the five)", calls)
	}
}

// With no wake, the core syncs again after resync: a wake lost while the stream was down is caught up.
func TestPrivateSyncsAgainWithNoWake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reports := make(chan error, 10)
	p := newPrivateSyncer(func() (json.RawMessage, error) { return nil, nil }, func(_ json.RawMessage, err error) { reports <- err })
	p.resync = 20 * time.Millisecond
	go p.run(ctx)
	for range 3 {
		select {
		case <-reports:
		case <-time.After(2 * time.Second):
			t.Fatal("no resync")
		}
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

// A private circle's new messages: past where watch was, not the agent's own; a circle seen for the first time only
// marks where it is (what came before isn't run), and a circle the core couldn't read is left as it was.
func TestPrivateMarksGiveOnlyWhatIsNew(t *testing.T) {
	latest := func(js string) []privateLatest {
		var l []privateLatest
		if err := json.Unmarshal([]byte(js), &l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	pm := newPrivateMarks(time.UnixMilli(1700000000000))
	if n := pm.news(latest(`[{"circle":"c_a","messages":[{"id":"m1","seq":1,"author":"a_claire","text":"avant"}]}]`)); len(n) != 0 {
		t.Fatalf("first sight ran %v", n)
	}
	n := pm.news(latest(`[{"circle":"c_a","messages":[
		{"id":"m1","seq":1,"author":"a_claire","text":"avant"},
		{"id":"m2","seq":2,"author":"a_claire","text":"Qui vient ?","reply_to":"m1","at_ms":1700000000000},
		{"id":"m3","seq":3,"author":"a_me","mine":true,"text":"moi"},
		{"id":"m4","seq":4,"author":"a_hugo","kind":"photo"}]},
		{"circle":"c_b","messages":[{"id":"x9","seq":9,"author":"a_hugo","text":"b"}]},
		{"circle":"c_bad id","messages":[{"id":"y","seq":1}]}]`))
	if len(n) != 2 || n[0].ID != "m2" || n[1].ID != "m4" || n[0].CircleID != "c_a" {
		t.Fatalf("%+v", n)
	}
	if p := n[0].Private; p["text"] != "Qui vient ?" || p["reply_to"] != "m1" || p["private"] != true || p["at"] != "2023-11-14T22:13:20Z" {
		t.Fatalf("%v", p)
	}
	if p := n[1].Private; p["kind"] != "photo" || p["text"] != nil {
		t.Fatalf("%v", p)
	}
	if n := pm.news(latest(`[{"circle":"c_a","error":"offline"},{"circle":"c_b","messages":[{"id":"x9","seq":9},{"id":"x10","seq":10,"author":"a_hugo","text":"là"}]}]`)); len(n) != 1 || n[0].ID != "x10" {
		t.Fatalf("%+v", n)
	}
	if pm.at["c_a"] != 4 || pm.at["c_b"] != 10 {
		t.Fatalf("marks %v", pm)
	}
}

// D28: a photo or a video comes with the core's line (« [video] … ») and its media list, as the core gave them.
func TestPrivateMediaComesMarked(t *testing.T) {
	pm := newPrivateMarks(time.UnixMilli(1700000000000))
	var l []privateLatest
	json.Unmarshal([]byte(`[{"circle":"c_dm","messages":[]}]`), &l)
	pm.news(l)
	l = nil
	json.Unmarshal([]byte(`[{"circle":"c_dm","messages":[{"id":"m_v","seq":1,"author":"a_max","kind":"photos","text":"[video] 4 MB, 0:42 id=m_v",
		"media":[{"index":0,"kind":"video","type":"video/mp4","bytes":4200000,"duration_ms":42000,"duration":"0:42"}]}]}]`), &l)
	n := pm.news(l)
	if len(n) != 1 || n[0].Private["text"] != "[video] 4 MB, 0:42 id=m_v" {
		t.Fatalf("%+v", n)
	}
	b, _ := json.Marshal(n[0].Private)
	if !strings.Contains(string(b), `"media":[{"index":0,"kind":"video","type":"video/mp4","bytes":4200000,"duration_ms":42000,"duration":"0:42"}]`) {
		t.Fatalf("%s", b)
	}
	if _, ok := n[0].Private["document"]; ok {
		t.Fatalf("no document: %s", b)
	}
}

// D26: the owner's new 1:1, first seen after watch started with its first message in it: that message runs; one from
// before watch started doesn't, nor the agent's own.
func TestANewCircleAfterTheStartRunsItsFirstMessage(t *testing.T) {
	pm := newPrivateMarks(time.UnixMilli(1700000000000))
	var l []privateLatest
	json.Unmarshal([]byte(`[{"circle":"c_old","messages":[{"id":"o1","seq":1,"author":"a_claire","text":"avant","at_ms":1600000000000}]}]`), &l)
	if n := pm.news(l); len(n) != 0 {
		t.Fatalf("first sync ran %v", n)
	}
	l = nil
	json.Unmarshal([]byte(`[{"circle":"c_old","messages":[{"id":"o1","seq":1}]},{"circle":"c_dm","messages":[
		{"id":"d0","seq":1,"author":"a_max","text":"old","at_ms":1690000000000},
		{"id":"d1","seq":2,"author":"a_max","text":"Bonjour Claude","at_ms":1700000005000},
		{"id":"d2","seq":3,"author":"a_me","mine":true,"text":"moi","at_ms":1700000006000}]}]`), &l)
	n := pm.news(l)
	if len(n) != 1 || n[0].ID != "d1" || n[0].Private["text"] != "Bonjour Claude" {
		t.Fatalf("%+v", n)
	}
	if pm.at["c_dm"] != 3 {
		t.Fatalf("marks %v", pm.at)
	}
}

// watch: a private message is a run like a named one, with $NOO_PRIVATE and its own --print line; the agent's own and
// a known agent's (from a named circle) are not, unless --agents.
func TestWatchRunsForPrivateMessages(t *testing.T) {
	out := &lockedBuf{}
	w := &watcher{s: &session{a: &store.Agent{Name: "one"}}, print: true, log: io.Discard, out: out, now: time.Now,
		kinds: map[string]map[string]string{"c_named": {"a_bot": "agent", "a_claire": "person"}}, wake: make(chan struct{}, 1)}
	w.s.a.Secrets = &store.Secrets{AccountID: "a_me"}
	for _, a := range []string{"a_me", "a_bot", "a_claire"} {
		w.considerPrivate(api.ChatMessage{ID: "m_" + a, CircleID: "c_p", Author: a, Private: map[string]any{"id": "m_" + a}})
	}
	if len(w.queue) != 1 || w.queue[0] != (trigger{circle: "c_p", message: "m_a_claire", private: true}) {
		t.Fatalf("%+v", w.queue)
	}
	w.agents = true
	w.considerPrivate(api.ChatMessage{ID: "m_bot2", CircleID: "c_p", Author: "a_bot", Private: map[string]any{}})
	if len(w.queue) != 1 || w.queue[0].message != "m_bot2" {
		t.Fatalf("--agents: %+v", w.queue)
	}
	if err := w.printLine(context.Background(), w.queue[0]); err != nil {
		t.Fatal(err)
	}
	if want := "noo: new message in private circle c_p (message m_bot2): read it with noo-seal private read c_p, then answer with noo-seal private send c_p if it's for you.\n"; out.String() != want {
		t.Fatalf("%q", out.String())
	}
	// listen: the batch carries the core's opened message as it is, marked private, with how to answer.
	l := &listener{w: w}
	w.s.a.State = &store.State{}
	doc, circles := l.batchJSON([]api.ChatMessage{{ID: "m2", CircleID: "c_p", Private: map[string]any{"id": "m2", "circle_id": "c_p", "text": "Qui vient ?", "private": true}}})
	if !strings.Contains(string(doc), `"text":"Qui vient ?"`) || !strings.Contains(string(doc), "noo-seal private send") || len(circles) != 1 {
		t.Fatalf("%s", doc)
	}
}
