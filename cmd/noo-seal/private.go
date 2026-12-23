//go:build nooagent

package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"noo/seal/agentcore"
	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/photo"
	"noo/seal/store"
)

// privateBuilt: whether this build links the core (`noo-seal version` says so).
const privateBuilt = true

// sendHeld: this process holds sendLocked (a send calls private again inside it).
var sendHeld bool

// private: a private circle (protocol 13) through the core the phones run (core/noo-agent).
//
//	noo-seal private setup                 once after pairing, and at each start: pins, mailbox, a week of credentials
//	noo-seal private join <link> [name]    come in by a door
//	noo-seal private sync                  the mailbox (keys, let-ins), joins left half-done, circles, chats, outbox
//	noo-seal private latest                each private circle's chat read, its newest messages (what watch runs for)
//	noo-seal private circles
//	noo-seal private read <circle> [n]
//	noo-seal private send <circle>         the text on stdin, sealed; no session goes with it
//	noo-seal private send <circle> --file <path> [--reply-to <id>]   one document (K7), through the core's send_document
//	noo-seal private file <circle> <message> --out <path>             a document in a chat, opened into a new file
//	noo-seal private media <circle> <message|post> [--index n] --out <path> a photo, video or voice clip in a chat (D28) or a post (D31)
//	noo-seal private post <circle> [--image <path>]…   a post, the text on stdin, as « Publier » sends it (Q13)
//	noo-seal private posts <circle> [n]    the circle's posts, newest first, as its page shows them (Q13)
//	noo-seal private members <circle>      with the names their sealed profiles give
//	noo-seal private profile <name> [about]
//	noo-seal private listen                holds the live stream; a sync on each wake, one JSON line per sync on stdout
func private(a *store.Agent, args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return usageErr{}
	}
	if !a.Paired() {
		return refuse("not paired: noo-seal pair first")
	}
	// D29: one send at a time on this computer, from before its core opens (sendLocked).
	if args[0] == "send" && !sendHeld {
		return sendLocked(a, func() error {
			sendHeld = true
			defer func() { sendHeld = false }()
			return private(a, args, stdin, stdout)
		})
	}
	// Q13: a post goes as `seal <circle> --post` does, through the core's publish (it opens the core itself).
	if args[0] == "post" {
		if len(args) < 2 {
			return usageErr{}
		}
		o, err := parseSeal(args[1:])
		if err != nil {
			return err
		}
		if o.file != "" || o.replyTo != "" {
			return refuse("private post takes the text on stdin and --image <path>, nothing else")
		}
		b, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
		if err != nil {
			return err
		}
		return sealThroughCore(a, o.circle, strings.TrimRight(string(b), "\n"), true, o.images, stdout)
	}
	core, err := openCore(a)
	if err != nil {
		return err
	}
	defer core.Close()
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	var cmd map[string]any
	switch args[0] {
	case "setup":
		if cmd, err = setupCmd(a); err != nil {
			return err
		}
	case "join":
		cmd = map[string]any{"cmd": "join", "link": arg(1), "name": arg(2)}
	case "read":
		n := 50
		fmt.Sscan(arg(2), &n)
		cmd = map[string]any{"cmd": "read", "circle": arg(1), "limit": n}
	case "members":
		cmd = map[string]any{"cmd": "members", "circle": arg(1)}
	case "posts":
		n := 20
		fmt.Sscan(arg(2), &n)
		cmd = map[string]any{"cmd": "posts", "circle": arg(1), "limit": n}
	case "send":
		if len(args) > 2 { // K7: send <circle> --file <path> [--reply-to <id>] [--lang fr]
			o, err := parseSeal(args[1:])
			if err != nil {
				return err
			}
			if o.file == "" || o.post || len(o.images) > 0 {
				return refuse("private send takes the text on stdin, or one --file <path>")
			}
			return sendDocument(a, core, o.circle, o.file, o.replyTo, o.lang, stdout)
		}
		b, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
		if err != nil {
			return err
		}
		return sendText(a, core, arg(1), strings.TrimRight(string(b), "\n"), stdout)
	case "file":
		return privateFile(core, args[1:], stdout)
	case "media":
		return privateMedia(core, args[1:], stdout)
	case "profile":
		cmd = map[string]any{"cmd": "profile", "name": arg(1)}
		if len(args) > 2 {
			cmd["about"] = args[2]
		}
	case "listen":
		return privateListen(a, core, stdout)
	case "sync", "circles", "latest":
		cmd = map[string]any{"cmd": args[0]}
	default:
		return usageErr{}
	}
	out, err := core.Call(cmd)
	if err != nil {
		return err
	}
	var v any
	_ = json.Unmarshal(out, &v)
	return printJSON(stdout, v)
}

// privateListen: `private listen`, for an agent with no watch running: the live stream (B8), the core synced at start,
// on each wake and every privateResync. It takes watch's lock: a watch already syncs the core on each wake.
func privateListen(a *store.Agent, core *agentcore.Agent, stdout io.Writer) error {
	f, err := takeWatchLock(a, false)
	if err != nil {
		return err
	}
	defer f.Close()
	s, err := newSession(a)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	say := func(f string, v ...any) {
		fmt.Fprintf(os.Stderr, "noo-seal private %s  "+f+"\n", append([]any{time.Now().Format("15:04:05")}, v...)...)
	}
	p := newPrivateSyncer(func() (json.RawMessage, error) { return core.Call(map[string]any{"cmd": "sync"}) },
		func(r json.RawMessage, err error) {
			if err != nil {
				_ = printJSON(stdout, map[string]any{"error": err.Error()})
				return
			}
			_ = printJSON(stdout, map[string]any{"synced": r})
		})
	synced := make(chan struct{})
	go func() { p.run(ctx); close(synced) }()
	err = newLiveHold(s.c, say).run(ctx, onWake(p.wake))
	stop()
	<-synced // the core closes after the last sync, not under it
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// setupCmd: the core's `setup` (at pairing and at each start): this agent's mailbox key, made once and kept, Noo's server's
// pinned keys, and its owner's phone card. Without it the mailbox where its owner's 1:1 and invites come is never
// read (D25: an agent paired with no `private setup` got none of its owner's 1:1).
func setupCmd(a *store.Agent) (map[string]any, error) {
	if len(a.Secrets.MailboxAccess) == 0 {
		a.Secrets.MailboxAccess = nc.RandomBytes(32)
		if err := a.SaveSecrets(); err != nil {
			return nil, err
		}
	}
	// Noo's server's keys, pinned as the apps' Release builds pin them; a local stack's are kept as first seen.
	pins, err := api.PinsFor(a.Secrets.API)
	if err != nil {
		return nil, err
	}
	cmd := map[string]any{"cmd": "setup", "device_id": a.Secrets.DeviceID, "mailbox_access": a.Secrets.MailboxAccess, "pins": pins.Keys}
	if pins.JoinAgents != "" {
		cmd["join_agents_public"] = pins.JoinAgents
	}
	// The owner's phone pinned at pairing: the core takes « Add my agent »'s door only signed by it (Osprey 203 B1).
	if len(a.Secrets.OwnerCard) > 0 {
		cmd["owner_card"] = a.Secrets.OwnerCard
	}
	return cmd, nil
}

// startPrivate: for watch and listen, the core synced on each wake (W2), when this agent's private circles are set up
// (`private setup` made its mailbox key). After each sync, the private circles' new messages go to news, as the named
// feed's go to consider (nil: sync only). It returns the wake, or nil; the core closes when ctx ends.
func startPrivate(ctx context.Context, a *store.Agent, say func(string, ...any), news func(api.ChatMessage)) func() {
	core, err := openCore(a)
	if err != nil {
		say("private circles: %v", err)
		return nil
	}
	// The core's setup at each start, as its `setup` says: an agent never set up gets its mailbox here (D25).
	first := len(a.Secrets.MailboxAccess) == 0
	cmd, err := setupCmd(a)
	if err == nil {
		_, err = core.Call(cmd)
	}
	if err != nil {
		say("private circles: setup: %v", err)
		if first {
			core.Close()
			return nil
		}
	} else if first {
		say("private circles: set up (a mailbox for your owner's 1:1 and private circles)")
	}
	marks := newPrivateMarks(time.Now()) // only the syncer's goroutine touches it
	p := newPrivateSyncer(func() (json.RawMessage, error) {
		r, err := core.Call(map[string]any{"cmd": "sync"})
		if err != nil || news == nil {
			return r, err
		}
		l, err := core.Call(map[string]any{"cmd": "latest"})
		if err != nil {
			return r, err
		}
		var latest []privateLatest
		if err := json.Unmarshal(l, &latest); err != nil {
			return r, err
		}
		for _, c := range latest {
			if c.Error != "" {
				say("private circles: reading %s: %s", c.Circle, c.Error)
			}
		}
		for _, m := range marks.news(latest) {
			news(m)
		}
		return r, nil
	},
		func(_ json.RawMessage, err error) {
			if err != nil {
				say("private circles: sync: %v", err)
			}
		})
	go func() {
		p.run(ctx)
		core.Close()
	}()
	return p.wake
}

func openCore(a *store.Agent) (*agentcore.Agent, error) {
	h, err := newCoreHost(a)
	if err != nil {
		return nil, err
	}
	session := a.Secrets.SessionToken
	core, err := agentcore.Open(agentcore.Config{
		Dir:        filepath.Join(a.Home, "core"),
		Account:    a.Secrets.AccountID,
		DeviceCard: h.me.Card.Encoded(),
		Session:    &session,
		BaseURL:    h.base,
	}, h)
	if err != nil {
		return nil, err
	}
	if _, err := core.Call(namedImport(a)); err != nil {
		core.Close()
		return nil, err
	}
	return core, nil
}

// namedImport (K9): the named circles this store holds, each with its verified log and keys, for the core's `import`
// (`import_circles`, as a phone's old store comes in at the switch). An agent joins a named circle by the old flows, so
// the core held none of them: what it sent there (`seal --file`) waited in its outbox for ever, said « sent ». Handed
// over at each open, so newer keys the old flows took go in too; a circle the core has since left stays out (the core's
// rule). A circle whose log or keys don't read is left out; the core verifies the log again from its first entry.
func namedImport(a *store.Agent) map[string]any {
	circles := []map[string]any{}
	for id, c := range a.State.Circles {
		entries, err := nc.DecodeExportedEntries(c.Log)
		if err != nil || len(entries) == 0 {
			continue
		}
		ring, err := nc.KeyringFromExported(c.Keyring)
		if err != nil || ring.CircleID != id {
			continue
		}
		log := make([]string, 0, len(entries))
		for _, e := range entries {
			log = append(log, base64.StdEncoding.EncodeToString(e.Encoded()))
		}
		keys := []map[string]any{}
		for _, epoch := range ring.Epochs() {
			if k, err := ring.Key(epoch); err == nil {
				keys = append(keys, map[string]any{"epoch": epoch, "key": base64.StdEncoding.EncodeToString(k), "covered": ring.CoveredLog(epoch)})
			}
		}
		circles = append(circles, map[string]any{"id": id, "kind": "circle", "name": c.Name, "log": log, "keys": keys})
	}
	return map[string]any{"cmd": "import", "circles": circles}
}

// coreHost moves the core's bytes and uses the keychain's device keys. Two HTTP clients: the session's, and one with no
// kept connections for private and sealed requests, so nothing on the wire ties a sealed request to the session.
type coreHost struct {
	base     string
	me       *nc.DeviceIdentity
	dh       *ecdh.PrivateKey
	storeKey []byte
	named    *http.Client
	sealed   *http.Client
}

func newCoreHost(a *store.Agent) (*coreHost, error) {
	if err := api.CheckServer(a.Secrets.API); err != nil {
		return nil, err
	}
	me, err := identity(a)
	if err != nil {
		return nil, err
	}
	dh, err := ecdh.X25519().NewPrivateKey(a.Secrets.X25519)
	if err != nil {
		return nil, err
	}
	// The core's store is sealed under a key of its own, derived from the vault's (never the vault's itself).
	k := sha256.Sum256(append([]byte("noo-seal.core-store.v1|"), a.Secrets.VaultKey...))
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &coreHost{
		base:     strings.TrimRight(a.Secrets.API, "/"),
		me:       me,
		dh:       dh,
		storeKey: k[:],
		named:    &http.Client{CheckRedirect: noRedirect},
		sealed:   &http.Client{CheckRedirect: noRedirect, Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyFromEnvironment}},
	}, nil
}

func (h *coreHost) Send(r agentcore.Request) (agentcore.Response, error) {
	if !strings.HasPrefix(r.Path, "/") {
		return agentcore.Response{}, fmt.Errorf("not a path: %q", r.Path)
	}
	req, err := http.NewRequest(r.Method, h.base+r.Path, bytes.NewReader(r.Body))
	if err != nil {
		return agentcore.Response{}, err
	}
	for _, kv := range r.Headers {
		req.Header.Add(kv[0], kv[1])
	}
	req.Header.Set("User-Agent", "noo-seal/"+api.Version)
	c := h.named
	if r.Connection != nil {
		c = h.sealed
		if req.Header.Get("Authorization") != "" {
			return agentcore.Response{}, fmt.Errorf("a sealed request never carries the session")
		}
	}
	timeout := time.Duration(r.DeadlineMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	cl := *c
	cl.Timeout = timeout
	resp, err := cl.Do(req)
	if err != nil {
		return agentcore.Response{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return agentcore.Response{}, err
	}
	out := agentcore.Response{Status: resp.StatusCode, Body: body}
	for k, vs := range resp.Header {
		for _, v := range vs {
			out.Headers = append(out.Headers, [2]string{k, v})
		}
	}
	return out, nil
}

func (h *coreHost) Sign(m []byte) ([]byte, error) { return h.me.Sign(m), nil }

func (h *coreHost) DH(their []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(their)
	if err != nil {
		return nil, err
	}
	return h.dh.ECDH(p)
}

func (h *coreHost) StoreKey() ([]byte, error) { return h.storeKey, nil }

// sealThroughCore: `seal --image` and `seal --post` (K3). Each picture is made here to the core's photo_plan (the phones'
// rule: its size, its preview's; only pixels, as a JPEG), written 0600 in the core's folder, and handed to the core's own
// send (`send_photos`) or post (`publish`), which seal, upload and send it as a phone does: sealed in a private circle,
// with the session in a named one. The core deletes each file once sealed. Nothing is left for the MCP to send.
func sealThroughCore(a *store.Agent, circle, text string, post bool, images []string, stdout io.Writer) error {
	if !a.Paired() {
		return refuse("not paired: noo-seal pair first")
	}
	if !strings.HasPrefix(circle, "c_") || !safeID.MatchString(circle) {
		return refuse("not a circle id (c_…): %s", circle)
	}
	core, err := openCore(a)
	if err != nil {
		return err
	}
	defer core.Close()
	// As a phone opening the app: the circles and their keys first, so the send goes under the current key.
	if _, err := core.Call(map[string]any{"cmd": "sync"}); err != nil {
		return err
	}
	dir := filepath.Join(a.Home, "core", "out")
	if err := mkPrivateDir(filepath.Join(a.Home, "core"), dir); err != nil {
		return err
	}
	var written []string
	defer func() { // what the core didn't take (a refusal, an error) goes too
		for _, f := range written {
			os.Remove(f)
		}
	}()
	photos := []map[string]string{}
	for _, p := range images {
		b, err := os.ReadFile(p)
		if err != nil {
			return refuse("can't read %s", p)
		}
		if len(b) > photo.MaxInputBytes {
			return refuse("%s is over 64 MB", p)
		}
		format, w, h, err := photo.Config(b)
		if err != nil {
			return refuse("%s: %v", p, err)
		}
		raw, err := core.Call(map[string]any{"cmd": "photo_plan", "format": format, "width": w, "height": h, "bytes": len(b)})
		if err != nil {
			return err
		}
		var plan photo.Plan
		if err := json.Unmarshal(raw, &plan); err != nil {
			return err
		}
		m, err := photo.MakeWith(b, plan)
		if err != nil {
			return refuse("%s: %v", p, err)
		}
		for _, f := range []struct {
			role  string
			bytes []byte
		}{{"full", m.Photo}, {"preview", m.Preview}} {
			if f.bytes == nil {
				continue // no preview small enough: the photo still goes, as the apps do
			}
			out := filepath.Join(dir, nc.Hex(nc.RandomBytes(12))+".jpg")
			if err := os.WriteFile(out, f.bytes, 0o600); err != nil {
				return err
			}
			written = append(written, out)
			photos = append(photos, map[string]string{"path": out, "role": f.role})
		}
	}
	cmd := map[string]any{"cmd": "send", "circle": circle, "text": text, "photos": photos}
	if post {
		cmd["cmd"] = "post"
	}
	raw, err := core.Call(cmd)
	if err != nil {
		return refuse("didn't send (%v)", err)
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return printJSON(stdout, map[string]any{"circle_id": circle, "sent": out["id"], "outbox": out["outbox"],
		"note": "sent from this computer through Noo's core, as a phone sends: no MCP send or post to call"})
}

// readInvite (D26): the server, the invitation's id and its secret k from the owner's link, by the core's rule.
func readInvite(link string) (server, invite string, secret []byte, err error) {
	raw, err := agentcore.Pure(map[string]string{"cmd": "read_invite", "link": link})
	if err != nil {
		return "", "", nil, err
	}
	var v struct {
		Server string `json:"server"`
		Invite string `json:"invite"`
		Secret []byte `json:"secret"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", "", nil, err
	}
	return v.Server, v.Invite, v.Secret, nil
}

// inviteWords (D26): the 4 words the owner's phone shows for this card, by the core's rule, in lang's words (F4: a
// French phone shows them in French, "fr"; "" or any other is English).
func inviteWords(secret, card []byte, lang string) (string, error) {
	raw, err := agentcore.Pure(map[string]any{"cmd": "invite_words", "secret": secret, "card": card, "lang": lang})
	if err != nil {
		return "", err
	}
	var w string
	return w, json.Unmarshal(raw, &w)
}

// sealDocument (K7): `seal <circle> --file`, as `private send <circle> --file`: one path, the core's.
func sealDocument(a *store.Agent, circle, path, replyTo, lang string, stdout io.Writer) error {
	if !a.Paired() {
		return refuse("not paired: noo-seal pair first")
	}
	if f, err := openDocument(path); err != nil {
		return err
	} else {
		f.Close()
	}
	return sendLocked(a, func() error { return sealDocumentLocked(a, circle, path, replyTo, lang, stdout) })
}

func sealDocumentLocked(a *store.Agent, circle, path, replyTo, lang string, stdout io.Writer) error {
	core, err := openCore(a)
	if err != nil {
		return err
	}
	defer core.Close()
	return sendDocument(a, core, circle, path, replyTo, lang, stdout)
}

// sendText: `private send <circle>`, the text on stdin, as a phone's ➤. D29: under the id an unfinished send of the same
// text left (once.go), so a retry never posts it twice; « sent » (exit 0) only once it went, whoever's flush wrote it.
func sendText(a *store.Agent, core *agentcore.Agent, circle, text string, stdout io.Writer) error {
	key := onceKey(circle, "text", []byte(text))
	id, _, err := onceID(a, key, time.Now())
	if err != nil {
		return err
	}
	raw, err := core.Call(map[string]any{"cmd": "send", "circle": circle, "text": text, "id": id})
	if err != nil {
		return refuse("didn't send %s (%v): the same command again sends it under the same id, never twice", id, err)
	}
	var sent map[string]any
	_ = json.Unmarshal(raw, &sent)
	if went, _ := sent["went"].(bool); !went {
		why := "it goes at the next noo-seal command that syncs (offline, or behind an earlier send)"
		if known, ok := sent["circle_known"].(bool); ok && !known {
			why = "this agent's core doesn't hold this circle"
		}
		_ = printJSON(stdout, map[string]any{"circle_id": circle, "waiting": id, "waiting_behind": sent["waiting_behind"],
			"note": "NOT sent yet: " + why + ". The same command again sends it under the same id; noo-seal outbox " + circle + " lists what waits"})
		return refuse("not sent yet: %s", why)
	}
	if onceLoseAnswer() {
		return refuse("didn't send %s (server answered 409): the same command again sends it under the same id, never twice", id)
	}
	_ = onceDone(a, key, time.Now())
	out := map[string]any{"circle_id": circle, "id": id, "went": true, "sent": id, "outbox": sent["outbox"]}
	// The core's word, not this file's: it held the message already (an earlier try queued or sent it).
	if again, _ := sent["again"].(bool); again {
		out["note"] = "sent once: an earlier try of this same text had already queued it under this id"
	}
	return printJSON(stdout, out)
}

// sendDocument (K7; U148's documents, now the phones' way, as K3 did for photos): the file is copied, 0600, into the core's
// folder and handed to the core's `send_document`, which seals it under its own key, uploads it and sends the message
// that names it, as « + › Document » on a phone: sealed in a private circle, a 1:1 or a group, with the session in a named
// one. Its name and type travel only inside the seal; the core deletes the copy, sent or refused.
func sendDocument(a *store.Agent, core *agentcore.Agent, circle, path, replyTo, lang string, stdout io.Writer) error {
	if !strings.HasPrefix(circle, "c_") || !safeID.MatchString(circle) {
		return refuse("not a circle id (c_…): %s", circle)
	}
	if replyTo != "" && !nc.IsMessageID(replyTo) {
		return refuse("--reply-to takes a message id (m_…)")
	}
	in, err := openDocument(path)
	if err != nil {
		return err
	}
	defer in.Close()
	// As a phone opening the app: the circles and their keys first, so the send goes under the current key.
	if _, err := core.Call(map[string]any{"cmd": "sync"}); err != nil {
		return err
	}
	dir := filepath.Join(a.Home, "core", "out")
	if err := mkPrivateDir(filepath.Join(a.Home, "core"), dir); err != nil {
		return err
	}
	copied := filepath.Join(dir, nc.Hex(nc.RandomBytes(12)))
	defer os.Remove(copied) // the core deletes it; this is for an error before it took it
	out, err := os.OpenFile(copied, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, nc.DocumentMaxBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return refuse("can't read %s", path)
	} else if n > nc.DocumentMaxBytes {
		return refuse("%s is over 100 MB: a document can be at most 100 MiB", path)
	}
	name := nc.CleanDocumentName(path)
	// D29: a retry of this same document (name, bytes, reply) reuses the id an unfinished try left.
	key := onceKey(circle, "document", []byte(name), []byte(replyTo), h.Sum(nil))
	id, _, err := onceID(a, key, time.Now())
	if err != nil {
		return err
	}
	cmd := map[string]any{"cmd": "send", "circle": circle, "document": copied, "name": name, "id": id}
	if replyTo != "" {
		cmd["reply_to"] = replyTo
	}
	if lang == "fr" {
		cmd["fallback"] = nc.DocumentFallback(name, n, "fr")
	}
	raw, err := core.Call(cmd)
	if err != nil {
		return refuse("didn't send %s (%v): the same command again sends it under the same id, never twice", id, err)
	}
	var sent map[string]any
	_ = json.Unmarshal(raw, &sent)
	// K9: « sent » only once it went; else it waits in this computer's outbox and says so (exit 1).
	if went, _ := sent["went"].(bool); !went {
		why := "it goes at the next noo-seal command that syncs (offline, or behind an earlier send)"
		if known, ok := sent["circle_known"].(bool); ok && !known {
			why = "this agent's core doesn't hold this circle"
		}
		_ = printJSON(stdout, map[string]any{"circle_id": circle, "waiting": sent["id"], "name": name, "waiting_behind": sent["waiting_behind"],
			"note": "NOT sent yet: " + why + ". noo-seal outbox " + circle + " lists what waits; --clear takes it back"})
		return refuse("not sent yet: %s", why)
	}
	_ = onceDone(a, key, time.Now())
	return printJSON(stdout, map[string]any{"circle_id": circle, "sent": sent["id"], "name": name, "outbox": sent["outbox"],
		"note": "sent from this computer through Noo's core, as a phone sends: no MCP send to call"})
}

// outboxCmd (K9): `outbox <circle> [--clear]`: this agent's sends in a circle that haven't gone, oldest first; --clear takes
// each back as a phone's pending bubble is deleted (it never goes; nothing reaches the server) and logs what it dropped.
func outboxCmd(a *store.Agent, args []string, stdout, stderr io.Writer) error {
	var circle string
	clear := false
	for _, x := range args {
		switch {
		case x == "--clear":
			clear = true
		case circle == "" && strings.HasPrefix(x, "c_") && safeID.MatchString(x):
			circle = x
		default:
			return usageErr{}
		}
	}
	if circle == "" {
		return usageErr{}
	}
	core, err := openCore(a)
	if err != nil {
		return err
	}
	defer core.Close()
	raw, err := core.Call(map[string]any{"cmd": "outbox", "circle": circle, "clear": clear})
	if err != nil {
		return err
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return err
	}
	for _, r := range rows {
		at := time.UnixMilli(int64(asFloat(r["at_ms"]))).UTC().Format(time.RFC3339)
		if clear {
			fmt.Fprintf(stderr, "noo-seal outbox: dropped=%v %s %s queued %s\n", r["dropped"], r["id"], r["kind"], at)
		}
	}
	return printJSON(stdout, map[string]any{"circle_id": circle, "waiting": rows, "cleared": clear})
}

func asFloat(v any) float64 {
	f, _ := v.(float64)
	return f
}

// privateFile (K7): `private file <circle> <message> --out <path>`: a document in a chat, opened as a phone's tap opens it
// (fetched, decrypted a chunk at a time) into a new file, 0600 ("-": to stdout). Never over a file already there, and
// never under the document's own name.
func privateFile(core *agentcore.Agent, args []string, stdout io.Writer) error {
	var circle, message, out string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--out" && i+1 < len(args):
			out = args[i+1]
			i++
		case circle == "" && !strings.HasPrefix(args[i], "-"):
			circle = args[i]
		case message == "" && !strings.HasPrefix(args[i], "-"):
			message = args[i]
		default:
			return usageErr{}
		}
	}
	if circle == "" || message == "" || out == "" {
		return usageErr{}
	}
	if !nc.IsMessageID(message) {
		return refuse("private file takes a message id (m_…), as listen and read show it")
	}
	dst := out
	if out == "-" {
		f, err := os.CreateTemp("", "noo-seal-file-")
		if err != nil {
			return err
		}
		dst = f.Name()
		f.Close()
		os.Remove(dst) // the core writes a new file only
		defer os.Remove(dst)
	}
	raw, err := core.Call(map[string]any{"cmd": "document", "circle": circle, "message": message, "out": dst})
	if err != nil {
		return refuse("%v", err)
	}
	var info map[string]any
	_ = json.Unmarshal(raw, &info)
	if out == "-" {
		f, err := os.Open(dst)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(stdout, f)
		return err
	}
	return printJSON(stdout, map[string]any{"message_id": message, "name": info["name"], "type": info["type"], "size": info["bytes"], "saved": out})
}

// privateMedia (D28): `private media <circle> <message> [--index n] --out <path>`: a photo, a video or a voice clip in a
// chat (listen marks them « [video] … »), or (D31) in a post (`<post>`, p_…: `private posts` lists its `media`), fetched and decrypted through the core as a phone's tap plays it, into a new file,
// 0600 ("-": to stdout). --index picks one of a message's files (0, the first, by default). Never over a file already there.
func privateMedia(core *agentcore.Agent, args []string, stdout io.Writer) error {
	var circle, message, out string
	index := 0
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--out" && i+1 < len(args):
			out = args[i+1]
			i++
		case args[i] == "--index" && i+1 < len(args):
			if _, err := fmt.Sscan(args[i+1], &index); err != nil || index < 0 {
				return refuse("--index takes a number, 0 for the first file")
			}
			i++
		case circle == "" && !strings.HasPrefix(args[i], "-"):
			circle = args[i]
		case message == "" && !strings.HasPrefix(args[i], "-"):
			message = args[i]
		default:
			return usageErr{}
		}
	}
	if circle == "" || message == "" || out == "" {
		return usageErr{}
	}
	// D31: a post's (p_…, as `private posts` lists it) as a message's (m_…).
	post := nc.IsPostID(message)
	if !nc.IsMessageID(message) && !post {
		return refuse("private media takes a message id (m_…, as listen and read show it) or a post id (p_…, as private posts shows it)")
	}
	dst := out
	if out == "-" {
		f, err := os.CreateTemp("", "noo-seal-media-")
		if err != nil {
			return err
		}
		dst = f.Name()
		f.Close()
		os.Remove(dst) // the core writes a new file only
		defer os.Remove(dst)
	}
	raw, err := core.Call(map[string]any{"cmd": "media", "circle": circle, "message": message, "index": index, "out": dst})
	if err != nil {
		return refuse("%v", err)
	}
	var info map[string]any
	_ = json.Unmarshal(raw, &info)
	if out == "-" {
		f, err := os.Open(dst)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(stdout, f)
		return err
	}
	idKey := "message_id"
	if post {
		idKey = "post_id"
	}
	return printJSON(stdout, map[string]any{idKey: message, "index": index, "kind": info["kind"], "type": info["type"], "size": info["bytes"],
		"duration_ms": info["duration_ms"], "saved": out})
}

// openPrivatePosts (D31): `open` given what `private posts` printed: each post's photos and videos fetched and decrypted
// through the core, as a chat's are, into <agent folder>/media/<circle>/<post>-<n>.<ext> (folders 0700, files 0600, gone
// after mediaKeep). The page is read for its circle and post ids only: the posts, their files and their types are the
// core's own read (`posts`), never what the page says. Each post's "media" entries then carry their "path", or why not
// ("error"); --no-media reads them without fetching.
func openPrivatePosts(a *store.Agent, b []byte, noMedia bool, stdout io.Writer) error {
	var page struct {
		Circle string `json:"circle"`
		Posts  []struct {
			ID string `json:"id"`
		} `json:"posts"`
	}
	if err := json.Unmarshal(b, &page); err != nil || !safeID.MatchString(page.Circle) {
		return refuse("not a private posts page")
	}
	asked := map[string]bool{}
	for _, p := range page.Posts {
		if nc.IsPostID(p.ID) {
			asked[p.ID] = true
		}
	}
	core, err := openCore(a)
	if err != nil {
		return err
	}
	defer core.Close()
	raw, err := core.Call(map[string]any{"cmd": "posts", "circle": page.Circle, "limit": max(len(page.Posts), 20)})
	if err != nil {
		return refuse("%v", err)
	}
	var read struct {
		Posts []map[string]any `json:"posts"`
		Stale any              `json:"stale"`
	}
	if err := json.Unmarshal(raw, &read); err != nil {
		return err
	}
	posts := []map[string]any{}
	for _, p := range read.Posts {
		if id, _ := p["id"].(string); asked[id] {
			posts = append(posts, p)
		}
	}
	if !noMedia {
		root := mediaRoot(a)
		sweepMedia(root, time.Now())
		dir := filepath.Join(root, page.Circle)
		dirErr := mkPrivateDir(root, dir)
		for _, p := range posts {
			id, _ := p["id"].(string)
			list, _ := p["media"].([]any)
			for n, v := range list {
				m, ok := v.(map[string]any)
				if !ok || n >= mediaMaxEach {
					break
				}
				typ, _ := m["type"].(string)
				path := filepath.Join(dir, fmt.Sprintf("%s-%d%s", id, n+1, mediaExt(typ, "")))
				if dirErr != nil {
					m["error"] = "couldn't make the media folder"
					continue
				}
				// Opened before (the same page twice): the file is there whole.
				if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && float64(fi.Size()) == asFloat(m["bytes"]) {
					m["path"] = path
					continue
				}
				os.Remove(path) // a part left by a fetch that stopped: the core writes a new file only
				if _, err := core.Call(map[string]any{"cmd": "media", "circle": page.Circle, "message": id, "index": n, "out": path}); err != nil {
					m["error"] = err.Error()
					continue
				}
				m["path"] = path
				if w, h, ok := imageSize(path, typ); ok {
					m["w"], m["h"] = w, h
				}
			}
			delete(p, "fetch") // the files are here: nothing to fetch
		}
	}
	return printJSON(stdout, map[string]any{"circle": page.Circle, "posts": posts, "stale": read.Stale})
}
