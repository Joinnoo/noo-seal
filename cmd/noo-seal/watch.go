package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/store"
)

// noo-seal watch --run "<command>": waits on Noo's live channel (GET /v1/live, the agent's own session) and, when a
// message comes for this agent in a circle it is ready in, runs the owner's command with the circle and message ids,
// one run at a time. The command gets ids only, never a word: the AI app reads the message through Noo's MCP and
// noo-seal open, as always. Ignored: its own messages, other agents' (unless --agents: two agents could answer each
// other forever), circles it isn't let in. At most watchMaxRuns runs an hour.
const (
	watchResync   = 60 * time.Second // re-read the chat even with no hint, in case one was dropped
	watchMaxRuns  = 30
	watchWaitPoll = 60 * time.Second // --wait: how often to look again for a pairing, or for the lock
)

const watchUsage = `noo-seal watch --run "<command>" [--timeout <duration>] [--agents]
noo-seal watch --print [--wait] [--agents]
  Runs <command> when a message comes for this agent, one run at a time. In it, {circle} and {message} are the ids
  (also $NOO_CIRCLE_ID and $NOO_MESSAGE_ID); never the message's words: the agent reads it through Noo's MCP.
    noo-seal watch --run 'claude -p "A new message in Noo circle {circle} (id {message}): read it and answer."'
  --print     instead of a command, one line on stdout per message, for an AI app that is already open (a Claude Code
              plugin monitor): ids only, never a word
  --wait      wait, quietly, until this agent is paired and no other watch runs for it, instead of stopping
  --timeout   stop a run after this long (default 15m)
  --agents    also wake for other agents' messages (off: two agents could answer each other forever)
  In a private circle (after noo-seal private setup) the same, on each wake: $NOO_PRIVATE is 1, and the agent reads
  with noo-seal private read {circle} and answers with noo-seal private send {circle}.`

var safeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

type trigger struct {
	circle, message string
	private         bool // W2: read with `noo-seal private read`, not Noo's MCP
}

type watcher struct {
	s       *session
	command string
	print   bool // --print: a line on out per message instead of a command (D13)
	timeout time.Duration
	agents  bool
	wait    bool // --wait: for the pairing (main.go) and for another watch's lock
	log     io.Writer
	out     io.Writer
	run     func(ctx context.Context, t trigger) error // the owner's command; a test puts its own
	now     func() time.Time
	// D17: listen takes each message that passes the filters here, instead of the one-run-per-circle queue.
	onMessage func(m api.ChatMessage)
	// W2: a wake for a private circle (kind "wake") syncs the core (startPrivate); nil in a build without it.
	onPrivate func()
	name      string     // "watch" or "listen", for the log
	stateMu   sync.Mutex // the agent's circles (s.a.State), synced by the reader, opened from by listen's batches

	mu      sync.Mutex
	cursor  int64
	ready   map[string]bool
	kindsMu sync.Mutex                   // kinds: the reader's, and the private syncer's (considerPrivate)
	kinds   map[string]map[string]string // circle → account → kind
	queue   []trigger                    // one per circle, the newest message, in arrival order
	wake    chan struct{}
	poke    chan struct{}
	started []time.Time
}

func watch(a *store.Agent, args []string, stdout, stderr io.Writer) error {
	w := &watcher{timeout: 15 * time.Minute, log: stderr, out: stdout, now: time.Now}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--run" && i+1 < len(args):
			w.command = args[i+1]
			i++
		case args[i] == "--timeout" && i+1 < len(args):
			d, err := time.ParseDuration(args[i+1])
			if err != nil || d <= 0 {
				return refuse("--timeout: a duration, like 15m")
			}
			w.timeout = d
			i++
		case args[i] == "--agents":
			w.agents = true
		case args[i] == "--print":
			w.print = true
		case args[i] == "--wait":
			w.wait = true
		default:
			fmt.Fprintln(stderr, watchUsage)
			return refuse("watch takes --run \"<command>\" or --print")
		}
	}
	if w.print == (strings.TrimSpace(w.command) != "") {
		fmt.Fprintln(stderr, watchUsage)
		return refuse("watch takes --run \"<command>\" or --print")
	}
	w.run = w.execRun
	if w.print {
		w.run = w.printLine
	}
	f, err := takeWatchLock(a, w.wait)
	if err != nil {
		return err
	}
	defer f.Close()
	s, err := newSession(a)
	if err != nil {
		return err
	}
	w.s = s
	w.onPrivate = startPrivate(context.Background(), a, w.say, w.considerPrivate)
	return w.loop(context.Background())
}

// takeWatchLock: one watch or listen per agent on this computer, so a message never wakes two of them (D17: listen
// shares watch's lock). With wait, it waits for the other one to end and takes over.
func takeWatchLock(a *store.Agent, wait bool) (*os.File, error) {
	if err := os.MkdirAll(a.Home, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(a.Home, "watch.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for lockFile(f) != nil {
		if !wait {
			f.Close()
			return nil, refuse("another noo-seal watch or listen already runs for agent %s", a.Name)
		}
		time.Sleep(watchWaitPoll) // another session's watch has it; take over when it ends
	}
	return f, nil
}

// loop: catch up (what came before watch started isn't run), then follow the live channel, reconnecting with backoff.
func (w *watcher) loop(ctx context.Context) error {
	w.ready, w.kinds = map[string]bool{}, map[string]map[string]string{}
	w.wake, w.poke = make(chan struct{}, 1), make(chan struct{}, 1)
	if err := w.syncCircles(); err != nil {
		return err
	}
	for {
		p, err := w.s.c.ChatSince(w.cursor)
		if err != nil {
			return err
		}
		w.cursor = max(w.cursor, p.Cursor)
		if !p.More {
			break
		}
	}
	switch {
	case w.onMessage != nil: // listen runs its own batcher
	case w.print:
		w.say("watching %d circle(s); a line on stdout per message", len(w.ready))
	default:
		w.say("watching %d circle(s); runs: %s", len(w.ready), w.command)
	}
	if w.onMessage == nil {
		go w.runner(ctx)
	}
	go w.reader(ctx)
	hold := newLiveHold(w.s.c, w.say)
	hold.now = w.now
	return hold.run(ctx, func(h api.Hint) {
		if h.Kind == "ready" || h.Kind == "chat" || h.Kind == "approved" {
			w.nudge(w.poke)
		}
		onWake(w.onPrivate)(h)
	})
}

func (w *watcher) say(f string, a ...any) {
	name := w.name
	if name == "" {
		name = "watch"
	}
	fmt.Fprintf(w.log, "noo-seal %s %s  "+f+"\n", append([]any{name, w.now().Format("15:04:05")}, a...)...)
}

func (w *watcher) nudge(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// reader reads the chat after the cursor on each hint, and every watchResync anyway.
func (w *watcher) reader(ctx context.Context) {
	t := time.NewTicker(watchResync)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.poke:
		case <-t.C:
		}
		if err := w.readNew(); err != nil {
			w.say("reading the chat: %v", err)
		}
	}
}

func (w *watcher) syncCircles() error {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	hs, err := w.s.sync("")
	if err != nil {
		return err
	}
	for _, h := range hs {
		w.ready[h.id] = h.status == "ready"
	}
	return nil
}

func (w *watcher) readNew() error {
	for {
		p, err := w.s.c.ChatSince(w.cursor)
		if err != nil {
			return err
		}
		for _, m := range p.Messages {
			w.consider(m)
		}
		w.cursor = max(w.cursor, p.Cursor)
		if !p.More {
			return nil
		}
	}
}

func (w *watcher) consider(m api.ChatMessage) {
	if m.Deleted || m.Author == w.s.a.Secrets.AccountID || !safeID.MatchString(m.CircleID) || !safeID.MatchString(m.ID) {
		return
	}
	if !w.ready[m.CircleID] {
		_ = w.syncCircles() // let in since? (the hint `approved`, or a key that just came)
		if !w.ready[m.CircleID] {
			return
		}
	}
	author := m.Author // who wrote it; m stays as served, so it still opens later
	if author == nc.SealedAuthorID {
		// K10: a sealed write (a circle with a send pass) is served as by no member: its author is signed inside. Judged
		// by a_5ea1ed…, it was "not known: an agent" and dropped, so an owner's every message there went unheard.
		var ok bool
		if author, ok = w.sealedAuthor(m); !ok {
			w.say("%s in %s: a sealed message that didn't open; left out", m.ID, m.CircleID)
			return
		}
		if author == w.s.a.Secrets.AccountID {
			return
		}
	}
	if !w.agents && w.kindOf(m.CircleID, author) == "agent" {
		return
	}
	w.take(m)
}

// sealedAuthor opens a sealed write with its circle's key and log to read who signed it.
func (w *watcher) sealedAuthor(m api.ChatMessage) (string, bool) {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	c := w.s.a.State.Circles[m.CircleID]
	if c == nil {
		return "", false
	}
	l, err := nc.MembershipLogFromExported(m.CircleID, c.Log)
	if err != nil {
		return "", false
	}
	r, err := nc.KeyringFromExported(c.Keyring)
	if err != nil || r.CircleID != m.CircleID {
		return "", false
	}
	cm, err := nc.ChatOpen(m.Ciphertext, r, m.ID, m.Author, l.State)
	if err != nil {
		return "", false
	}
	return cm.Author, true
}

// considerPrivate: a private circle's new message, from the core (startPrivate), past where watch was. The server
// doesn't say who in a private circle is an agent: an account seen as an agent in a named circle is one here too;
// otherwise it counts as a person (watchMaxRuns, or listen's --max-runs, still bounds two agents answering each other).
func (w *watcher) considerPrivate(m api.ChatMessage) {
	if m.Author == w.s.a.Secrets.AccountID {
		return
	}
	if !w.agents && w.knownAgent(m.Author) {
		return
	}
	w.take(m)
}

// take: a message past the filters, to listen's batcher, or to the one-run-per-circle queue.
func (w *watcher) take(m api.ChatMessage) {
	if w.onMessage != nil {
		w.onMessage(m)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for i, t := range w.queue {
		if t.circle == m.CircleID {
			w.queue[i].message = m.ID // one run per circle: the newest message; the agent reads what's before it
			return
		}
	}
	w.queue = append(w.queue, trigger{m.CircleID, m.ID, m.Private != nil})
	w.nudge(w.wake)
}

func (w *watcher) knownAgent(account string) bool {
	w.kindsMu.Lock()
	defer w.kindsMu.Unlock()
	for _, ks := range w.kinds {
		if ks[account] == "agent" {
			return true
		}
	}
	return false
}

func (w *watcher) kindOf(circle, account string) string {
	w.kindsMu.Lock()
	k, ok := w.kinds[circle][account]
	w.kindsMu.Unlock()
	if ok {
		return k
	}
	ms, err := w.s.c.Members(circle)
	if err != nil {
		return "agent" // not known: don't wake (safer than a loop)
	}
	w.kindsMu.Lock()
	defer w.kindsMu.Unlock()
	w.kinds[circle] = map[string]string{}
	for _, m := range ms {
		w.kinds[circle][m.AccountID] = m.Kind
	}
	if k, ok := w.kinds[circle][account]; ok {
		return k
	}
	return "agent"
}

// runner runs the queued triggers one at a time, at most watchMaxRuns an hour.
func (w *watcher) runner(ctx context.Context) {
	for {
		w.mu.Lock()
		if len(w.queue) == 0 {
			w.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-w.wake:
			}
			continue
		}
		t := w.queue[0]
		w.queue = w.queue[1:]
		hour := w.now().Add(-time.Hour)
		for len(w.started) > 0 && w.started[0].Before(hour) {
			w.started = w.started[1:]
		}
		var pause time.Duration
		if len(w.started) >= watchMaxRuns {
			pause = w.started[0].Sub(hour)
			w.queue = append([]trigger{t}, w.queue...)
		}
		w.mu.Unlock()
		if pause > 0 {
			w.say("%d runs in the last hour: waiting %s", watchMaxRuns, pause.Round(time.Second))
			select {
			case <-ctx.Done():
				return
			case <-time.After(pause):
			}
			continue
		}
		w.mu.Lock()
		w.started = append(w.started, w.now())
		w.mu.Unlock()
		w.say("run for circle %s, message %s", t.circle, t.message)
		rctx, cancel := context.WithTimeout(ctx, w.timeout)
		err := w.run(rctx, t)
		cancel()
		if err != nil {
			w.say("run ended: %v", err)
		} else {
			w.say("run done")
		}
	}
}

// execRun runs the owner's command through the shell, the ids put in ({circle}, {message}, and in the environment).
func (w *watcher) execRun(ctx context.Context, t trigger) error {
	command := strings.NewReplacer("{circle}", t.circle, "{message}", t.message).Replace(w.command)
	cmd, stop := shellCommand(command)
	cmd.Env = append(os.Environ(), "NOO_CIRCLE_ID="+t.circle, "NOO_MESSAGE_ID="+t.message, "NOO_SEAL_AGENT="+w.s.a.Name)
	if t.private {
		cmd.Env = append(cmd.Env, "NOO_PRIVATE=1") // read with `noo-seal private read`, answer with `private send`
	}
	cmd.Stdout, cmd.Stderr = w.out, w.log
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop()
		<-done
		return fmt.Errorf("stopped after %s", w.timeout)
	}
}

// printLine (--print): one line per message for an AI app that is already open, as a Claude Code plugin monitor reads
// it: the ids and what to do, never the message's words (the agent reads them through Noo's MCP and noo-seal open).
func (w *watcher) printLine(_ context.Context, t trigger) error {
	if t.private {
		_, err := fmt.Fprintf(w.out, "noo: new message in private circle %s (message %s): read it with noo-seal private read %s, then answer with noo-seal private send %s if it's for you.\n",
			t.circle, t.message, t.circle, t.circle)
		return err
	}
	_, err := fmt.Fprintf(w.out, "noo: new message in circle %s (message %s): fetch it with Noo's tools and noo-seal open, then answer if it's for you.\n",
		t.circle, t.message)
	return err
}
