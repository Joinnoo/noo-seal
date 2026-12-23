package main

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"time"

	"noo/seal/api"
)

// The live stream's rules (B8, docs/core/battery.md), the phones' and this side's alike:
//   - no byte for liveIdle and the stream is dead (the server pings every 45 s, under it);
//   - a reconnect waits from liveBackoff, doubling to liveBackoffMax, with up to half again at random;
//   - the backoff resets only after a stream that lived more than liveLived, so a server that accepts and drops at once
//     isn't hammered every second;
//   - a reconnect reloads nothing: the cursors are kept (watch's, and the core's in its store).
const (
	liveIdle       = 60 * time.Second
	liveLived      = 60 * time.Second
	liveBackoff    = time.Second
	liveBackoffMax = 60 * time.Second
)

// liveHold keeps one live stream open, reconnecting by B8, until ctx ends or the session does (401).
type liveHold struct {
	live  func(ctx context.Context, on func(api.Hint)) error // api.Client.Live with liveIdle; a test puts its own
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
	say   func(format string, a ...any)
}

func newLiveHold(c *api.Client, say func(string, ...any)) liveHold {
	return liveHold{
		live: func(ctx context.Context, on func(api.Hint)) error { return c.Live(ctx, liveIdle, on) },
		now:  time.Now,
		sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
				return nil
			}
		},
		say: say,
	}
}

var errSessionEnded = refuse("this agent's session ended (revoked, or expired): pair it again")

func (l liveHold) run(ctx context.Context, on func(api.Hint)) error {
	backoff := liveBackoff
	for {
		start := l.now()
		err := l.live(ctx, on)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var ae *api.Error
		if errors.As(err, &ae) && ae.Status == 401 {
			return errSessionEnded
		}
		if l.now().Sub(start) > liveLived {
			backoff = liveBackoff
		}
		wait := backoff + time.Duration(rand.Int64N(int64(backoff)/2+1))
		l.say("live channel closed (%v); again in %s", err, wait.Round(100*time.Millisecond))
		if err := l.sleep(ctx, wait); err != nil {
			return err
		}
		backoff = min(2*backoff, liveBackoffMax)
	}
}

// privateResync: the core syncs this often even with no wake, in case one was lost while the stream was down or the
// writer's phone didn't know this agent yet (an agent has no push to fall back on). A minute: an owner's 1:1 is a chat
// (D25: at 10 minutes « it took a while »).
const privateResync = time.Minute

// privateSyncer runs the core's `sync` (the mailbox, joins, circles, chats, the outbox): once at start, then on each
// wake, one at a time; wakes that come during a sync make one more after it, not one each.
type privateSyncer struct {
	sync   func() (json.RawMessage, error)
	done   func(report json.RawMessage, err error)
	resync time.Duration
	poke   chan struct{}
}

func newPrivateSyncer(sync func() (json.RawMessage, error), done func(json.RawMessage, error)) *privateSyncer {
	return &privateSyncer{sync: sync, done: done, resync: privateResync, poke: make(chan struct{}, 1)}
}

// wake asks for a sync; it never waits.
func (p *privateSyncer) wake() {
	select {
	case p.poke <- struct{}{}:
	default:
	}
}

func (p *privateSyncer) run(ctx context.Context) {
	t := time.NewTicker(p.resync)
	defer t.Stop()
	for {
		r, err := p.sync()
		p.done(r, err)
		select {
		case <-ctx.Done():
			return
		case <-p.poke:
		case <-t.C:
		}
	}
}

// onWake: the live stream's hint for a private circle (the server's wakeMailboxes): kind "wake", no circle named.
func onWake(wake func()) func(api.Hint) {
	return func(h api.Hint) {
		if h.Kind == "wake" && wake != nil {
			wake()
		}
	}
}

// privateLatest: one private circle as the core's `latest` gives it, its newest messages opened.
type privateLatest struct {
	Circle   string `json:"circle"`
	Error    string `json:"error"`
	Messages []struct {
		ID      string  `json:"id"`
		Seq     int64   `json:"seq"`
		Author  string  `json:"author"`
		Mine    bool    `json:"mine"`
		Kind    string  `json:"kind"`
		AtMs    int64   `json:"at_ms"`
		ReplyTo *string `json:"reply_to"`
		Text    *string `json:"text"`
		// D28: a photo, video or voice clip's files (kind, type, bytes, size, duration), as the core reads them.
		Media    json.RawMessage `json:"media"`
		Document json.RawMessage `json:"document"`
		// T16: a secret's label, NAME, last 4 and expiry (never its value, which stays in the core's store).
		Secret json.RawMessage `json:"secret"`
	} `json:"messages"`
}

// privateMarks: where watch and listen are in each private circle, in memory as watch's cursor is. At the first sync,
// a circle is only marked: what came before watch started isn't run. D26 (its local-stack run): a circle first seen
// after that is new since watch started, as the owner's 1:1 made by « Message » with its first « Bonjour » in the same
// sync: its messages from after watch started run (before, that first message was only marked, and never woke it).
type privateMarks struct {
	at     map[string]int64
	primed bool
	since  int64 // ms, when watch started
}

func newPrivateMarks(since time.Time) *privateMarks {
	return &privateMarks{at: map[string]int64{}, since: since.UnixMilli()}
}

// news: the messages past each circle's mark, oldest first, not the agent's own; the marks move past them.
func (pm *privateMarks) news(latest []privateLatest) []api.ChatMessage {
	var out []api.ChatMessage
	first := !pm.primed
	pm.primed = true
	for _, c := range latest {
		if c.Error != "" || !safeID.MatchString(c.Circle) {
			continue
		}
		mark, seen := pm.at[c.Circle]
		fresh := !seen && !first // a circle that came after watch started
		top := mark
		for _, m := range c.Messages {
			top = max(top, m.Seq)
			if fresh {
				if m.AtMs < pm.since {
					continue
				}
			} else if !seen || m.Seq <= mark {
				continue
			}
			if m.Mine || !safeID.MatchString(m.ID) {
				continue
			}
			o := map[string]any{"id": m.ID, "circle_id": c.Circle, "author": m.Author, "private": true,
				"at": time.UnixMilli(m.AtMs).UTC().Format(time.RFC3339)}
			if m.Text != nil {
				o["text"] = *m.Text
			} else {
				o["kind"] = m.Kind
			}
			if len(m.Media) > 0 && string(m.Media) != "null" {
				o["media"] = m.Media
			}
			if len(m.Document) > 0 && string(m.Document) != "null" {
				o["document"] = m.Document
			}
			if len(m.Secret) > 0 && string(m.Secret) != "null" {
				o["secret"] = m.Secret
			}
			if m.ReplyTo != nil && *m.ReplyTo != "" {
				o["reply_to"] = *m.ReplyTo
			}
			out = append(out, api.ChatMessage{ID: m.ID, CircleID: c.Circle, Author: m.Author, Cursor: m.Seq, Private: o})
		}
		pm.at[c.Circle] = top
	}
	return out
}
