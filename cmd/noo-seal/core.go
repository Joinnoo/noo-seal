package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/photo"
	"noo/seal/store"
)

// A circle as this agent holds it: the log verified from the owner's add, and the keys a device of that log wrapped.
type held struct {
	id     string
	add    *nc.AgentAdd
	log    *nc.MembershipLog
	ring   *nc.CircleKeyring
	name   string
	status string // "ready", "waiting" (not let in yet), "no_key" (let in, no key wrapped yet), "refused: …"
}

type session struct {
	a     *store.Agent
	c     *api.Client
	me    *nc.DeviceIdentity
	owner *nc.DeviceCard
}

func newSession(a *store.Agent) (*session, error) {
	if err := api.CheckServer(a.Secrets.API); err != nil {
		return nil, err
	}
	me, err := identity(a)
	if err != nil {
		return nil, err
	}
	owner, err := nc.DecodeDeviceCard(a.Secrets.OwnerCard)
	if err != nil {
		return nil, refuse("no owner's phone pinned: pair again (noo-seal forget, then noo-seal pair)")
	}
	c, err := api.New(a.Secrets.API, a.Secrets.SessionToken)
	if err != nil {
		return nil, err
	}
	return &session{a: a, c: c, me: me, owner: owner}, nil
}

// sync reads every circle the owner added this agent to, verifies each log from the owner's signed add, takes the keys
// wrapped for this device by a device of that log, and keeps them in circles.sealed. only, if set, limits it to one.
func (s *session) sync(only string) ([]*held, error) {
	adds, err := s.c.Adds()
	if err != nil {
		return nil, err
	}
	var out []*held
	for _, add := range adds {
		if only != "" && add.CircleID != only {
			continue
		}
		h := s.syncCircle(add)
		out = append(out, h)
		if h.status == "ready" || h.status == "no_key" {
			s.a.State.Circles[h.id] = &store.Circle{Log: h.log.Exported(), Keyring: h.ring.Exported(), Name: h.name}
			if s.a.Secrets.OwnerUnconfirmed { // the owner's signed add and the circle's log both check out against the pin
				s.a.Secrets.OwnerUnconfirmed = false
				if err := s.a.SaveSecrets(); err != nil {
					return nil, err
				}
			}
		}
	}
	// A circle the agent is no longer in (no add any more) is forgotten here too.
	if only == "" {
		kept := map[string]bool{}
		for _, h := range out {
			kept[h.id] = true
		}
		for id := range s.a.State.Circles {
			if !kept[id] {
				delete(s.a.State.Circles, id)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out, s.a.Save()
}

func (s *session) syncCircle(add api.Add) *held {
	h := &held{id: add.CircleID}
	fail := func(why string, err error) *held {
		h.status = "refused: " + why
		if err != nil {
			h.status += " (" + errName(err) + ")"
		}
		return h
	}
	req, err := nc.DecodeAgentAdd(add.Request)
	if err != nil {
		return fail("the add request is malformed", err)
	}
	if err := req.Check(add.CircleID, s.a.Secrets.AccountID, s.me.Card, s.owner); err != nil {
		if s.a.Secrets.OwnerUnconfirmed {
			// D10: paired by the typed code, the owner's card came from the server: this is where a swapped one shows.
			return fail("owner card does not match — pair again (noo-seal forget, then noo-seal pair)", err)
		}
		return fail("the add request isn't your owner's, for this agent", err)
	}
	h.add = req
	raw, err := s.c.Log(add.CircleID)
	var ae *api.Error
	if errors.As(err, &ae) && (ae.Code == "asking" || ae.Status == 403) {
		h.status = "waiting"
		return h
	} else if err != nil {
		return fail("the log didn't load", err)
	}
	entries := make([]*nc.MembershipEntry, 0, len(raw))
	for _, b := range raw {
		e, err := nc.DecodeMembershipEntry(b)
		if err != nil {
			return fail("the log is malformed", err)
		}
		entries = append(entries, e)
	}
	ring := nc.NewCircleKeyring(add.CircleID)
	if kept := s.a.State.Circles[add.CircleID]; kept != nil {
		// What was verified before is the anchor now: the server may only extend it.
		if h.log, err = nc.MembershipLogFromExported(add.CircleID, kept.Log); err == nil {
			err = h.log.Sync(entries, nil)
		}
		if err != nil {
			return fail("the circle's log doesn't extend the one verified before", err)
		}
		if r, err := nc.KeyringFromExported(kept.Keyring); err == nil && r.CircleID == add.CircleID {
			ring = r
		}
	} else if h.log, err = nc.VerifyMembershipLog(add.CircleID, entries, req.Anchor()); err != nil {
		return fail("the circle's log doesn't verify from your owner's add", err)
	}
	// I5: an admin let this agent in after the owner's head, and nothing since removed it.
	if err := req.CheckLog(h.log); errors.Is(err, nc.ErrAgentNotLetIn) {
		h.status = "waiting"
		return h
	} else if err != nil {
		return fail("the circle's log doesn't let this agent in as your owner asked", err)
	}
	if m, ok := h.log.State.Devices[s.me.Card.Fingerprint()]; !ok || m.Account != s.a.Secrets.AccountID {
		return fail("this agent isn't a member of the circle", nil)
	}
	keys, err := s.c.Keys(add.CircleID)
	if err != nil {
		return fail("the keys didn't load", err)
	}
	trusted := h.log.State.TrustedSenders()
	for _, k := range keys.Keys {
		_ = ring.Accept(k.WrappedKey, k.Epoch, s.me, trusted) // a key no device of the log wrapped is left out
	}
	h.ring = ring
	if len(ring.Epochs()) == 0 {
		h.status = "no_key"
		return h
	}
	_ = ring.Follow(keys.KeyEpoch)
	h.status = "ready"
	if c, err := s.c.Circle(add.CircleID); err == nil {
		if meta, err := nc.OpenCircleMeta(c.EncryptedMeta, ring); err == nil {
			h.name = meta.Name
		}
	}
	return h
}

func errName(err error) string {
	if n := nc.ErrorName(err); n != "" {
		return n
	}
	var ae *api.Error
	if errors.As(err, &ae) {
		return fmt.Sprintf("%d %s", ae.Status, ae.Code)
	}
	return err.Error()
}

var statusWords = map[string]string{
	"ready":   "ready",
	"waiting": "waiting: an admin's phone lets this agent in",
	"no_key":  "let in; waiting for a member's phone to send it the circle's key",
}

func circles(a *store.Agent, stdout io.Writer) error {
	s, err := newSession(a)
	if err != nil {
		return err
	}
	hs, err := s.sync("")
	if err != nil {
		return err
	}
	list := []map[string]any{}
	for _, h := range hs {
		st := statusWords[h.status]
		if st == "" {
			st = h.status
		}
		m := map[string]any{"circle_id": h.id, "status": st}
		if h.name != "" {
			m["name"] = h.name
		}
		list = append(list, m)
	}
	return printJSON(stdout, map[string]any{"circles": list})
}

// loaded is the circles as kept in circles.sealed (re-verified when read).
func (s *session) loaded() map[string]*held {
	out := map[string]*held{}
	for id, c := range s.a.State.Circles {
		l, err := nc.MembershipLogFromExported(id, c.Log)
		if err != nil {
			continue
		}
		r, err := nc.KeyringFromExported(c.Keyring)
		if err != nil || r.CircleID != id {
			continue
		}
		out[id] = &held{id: id, log: l, ring: r, name: c.Name, status: "ready"}
	}
	return out
}

const maxInput = 8 << 20

func readInput(src string, stdin io.Reader) ([]byte, error) {
	var r io.Reader = stdin
	if src != "-" {
		f, err := os.Open(src)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxInput+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInput {
		return nil, refuse("more than 8 MB: not a page fetch gave")
	}
	return b, nil
}

// unwrapMCP takes fetch's JSON as given, or the MCP's {"content":[{"type":"text","text":"…"}]} around it.
func unwrapMCP(b []byte) []byte {
	var w struct {
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(b, &w) == nil && len(w.Content) == 1 && strings.HasPrefix(strings.TrimSpace(w.Content[0].Text), "{") {
		return []byte(w.Content[0].Text)
	}
	return b
}

func open(a *store.Agent, src string, noMedia bool, stdin io.Reader, stdout io.Writer) error {
	b, err := readInput(src, stdin)
	if err != nil {
		return err
	}
	b = unwrapMCP(b)
	var probe map[string]json.RawMessage
	if json.Unmarshal(b, &probe) != nil {
		return refuse("not JSON: give open what fetch or wait_for_messages answered")
	}
	s, err := newSession(a)
	if err != nil {
		return err
	}
	if _, err := s.sync(""); err != nil {
		return err
	}
	hs := s.loaded()
	switch {
	case probe["messages"] != nil:
		var page api.ChatPage
		if err := json.Unmarshal(b, &page); err != nil {
			return refuse("not a chat page")
		}
		out, jobs := s.openChat(page, hs)
		if !noMedia {
			s.saveMedia(jobs)
		}
		return printJSON(stdout, out)
	case probe["routed_posts"] != nil:
		var page api.PostsPage
		if err := json.Unmarshal(b, &page); err != nil {
			return refuse("not a posts page")
		}
		out, jobs := s.openPosts(page, hs)
		if !noMedia {
			s.saveMedia(jobs)
		}
		return printJSON(stdout, out)
	}
	return refuse("neither a chat page (messages) nor a posts page (routed_posts)")
}

// openChat opens a chat page; jobs are the files its messages carry, for saveMedia (D19).
func (s *session) openChat(page api.ChatPage, hs map[string]*held) (map[string]any, []mediaJob) {
	msgs := []map[string]any{}
	opened := make([]*nc.ChatMessage, len(page.Messages)) // D21: for the polls and lists
	var jobs []mediaJob
	for i, m := range page.Messages {
		o := map[string]any{"id": m.ID, "circle_id": m.CircleID}
		h := hs[m.CircleID]
		if h != nil && h.name != "" {
			o["circle"] = h.name
		}
		switch {
		case m.Deleted:
			o["deleted"] = true
		case h == nil:
			o["error"] = "not a circle this agent holds a key for"
		default:
			cm, err := nc.ChatOpen(m.Ciphertext, h.ring, m.ID, m.Author, h.log.State)
			if err != nil {
				o["error"] = "didn't open (" + errName(err) + ")"
				break
			}
			opened[i] = cm
			o["author"] = m.Author
			o["at"] = time.UnixMilli(cm.CreatedAtMillis).UTC().Format(time.RFC3339)
			if cm.Thread != "" {
				o["thread"] = cm.Thread
			}
			if cm.Ref != "" && cm.Kind == nc.ChatKindMessage {
				o["reply_to"] = cm.Ref // the message it quotes (U125)
			}
			if m.Author == s.a.Secrets.AccountID {
				o["mine"] = true
			}
			if c := cm.Content(); c != nil && c.File != nil {
				// U148: a document. Its name, size and type are inside the seal; the file stays sealed on the server
				// until noo-seal file fetches it. The fallback text is for old apps only.
				o["text"] = documentLine(c.File, m.ID)
				o["document"] = map[string]any{"name": c.File.Name, "size": c.File.Media.PlaintextSize,
					"type": c.File.Media.ContentType, "open": "noo-seal file " + m.ID + " --out <path>"}
				jobs = append(jobs, mediaJob{o: o, circle: m.CircleID, id: m.ID, keys: []nc.MediaKey{c.File.Media}, doc: c.File.Name})
			} else if c != nil {
				o["text"] = c.Text
				if len(c.Mentions) > 0 {
					o["mentions"] = c.Mentions
				}
			} else if media, _, text, ok := nc.ChatPhotosOf(cm); ok {
				o["media"] = len(media) // D15: how many; D19: saveMedia replaces it with each saved file
				jobs = append(jobs, mediaJob{o: o, circle: m.CircleID, id: m.ID, keys: media})
				if text != "" {
					o["text"] = text
				}
			} else {
				o["kind"] = cm.Kind
			}
		}
		msgs = append(msgs, o)
	}
	s.togetherInPage(msgs, opened, hs)
	return map[string]any{"messages": msgs, "cursor": page.Cursor, "more": page.More}, jobs
}

func (s *session) openPosts(page api.PostsPage, hs map[string]*held) (map[string]any, []mediaJob) {
	posts := []map[string]any{}
	var jobs []mediaJob
	for _, p := range page.RoutedPosts {
		o := map[string]any{"id": p.ID, "author": p.Author}
		var err error = refused{"not routed to a circle this agent holds a key for"}
		for _, r := range p.Routes {
			h := hs[r.CircleID]
			if h == nil {
				continue
			}
			var keys *nc.CircleKeyring
			var post *nc.OpenedPost
			if keys, err = nc.PostKeySlipOpen(r.Slip, p.ID, p.Author, h.ring); err != nil {
				continue
			}
			if post, err = nc.PostBodyOpen(p.Body, keys, p.Author, h.log.State); err != nil {
				continue
			}
			if err = nc.PostCheckRoute(post, r.CircleID, nil); err != nil {
				continue
			}
			o["circle_id"] = r.CircleID
			if h.name != "" {
				o["circle"] = h.name
			}
			o["at"] = time.UnixMilli(post.CreatedAtMillis).UTC().Format(time.RFC3339)
			if post.Payload.Title != "" {
				o["title"] = post.Payload.Title
			}
			o["text"] = post.Payload.Caption
			if n := len(post.Payload.Media); n > 0 {
				o["media"] = n
				j := mediaJob{o: o, circle: r.CircleID, id: p.ID}
				for _, k := range post.Payload.Media {
					j.keys = append(j.keys, nc.MediaKey(k))
				}
				jobs = append(jobs, j)
			}
			break
		}
		if o["text"] == nil {
			o["error"] = "didn't open (" + errName(err) + ")"
		}
		posts = append(posts, o)
	}
	return map[string]any{"posts": posts}, jobs
}

const maxSealText = 16 << 10

func seal(a *store.Agent, circle, replyTo string, post bool, images []string, stdin io.Reader, stdout io.Writer) error {
	b, err := io.ReadAll(io.LimitReader(stdin, maxSealText+1))
	if err != nil {
		return err
	}
	if len(b) > maxSealText {
		return refuse("the text is longer than 16 KB")
	}
	text := strings.TrimSpace(string(b))
	if text == "" && len(images) == 0 {
		return refuse("nothing to seal: the text comes on stdin")
	}
	// D15: the pictures are cleaned (EXIF and GPS gone) before anything goes to the server.
	if len(images) > maxSealImages {
		return refuse("at most %d pictures at once", maxSealImages)
	}
	if len(images) > 0 && replyTo != "" {
		return refuse("a photo can't quote a message: send it without --reply-to")
	}
	pics, err := makePhotos(images)
	if err != nil {
		return err
	}
	s, h, err := sealSession(a, circle)
	if err != nil {
		return err
	}
	author, now := s.a.Secrets.AccountID, time.Now().UnixMilli()
	media, previews, err := uploadPhotos(s.c, pics)
	if err != nil {
		return err
	}
	if !post && len(media) > 0 {
		in, err := nc.SealChatPhotos(media, previews, text, author, h.ring, s.me, now)
		if err != nil {
			return refuse("didn't seal (%s)", errName(err))
		}
		return printJSON(stdout, map[string]any{"circle_id": circle, "message": in})
	}
	if !post {
		if replyTo != "" && !nc.IsMessageID(replyTo) {
			return refuse("--reply-to takes a message id (m_…)")
		}
		in, err := nc.SealChatText(text, replyTo, author, h.ring, s.me, now)
		if err != nil {
			return refuse("didn't seal (%s)", errName(err))
		}
		return printJSON(stdout, map[string]any{"circle_id": circle, "message": in})
	}
	id := nc.NewPostID()
	keys := nc.NewPostKeys(id)
	meta := nc.RoutedCircle{ID: circle, Name: h.name}
	payload := nc.PostOncePayload{Caption: text, Circles: []nc.RoutedCircle{meta}}
	hashes, small := []string{}, []string{}
	for _, k := range media {
		payload.Media = append(payload.Media, nc.PostMediaKey(k))
		hashes = append(hashes, k.Sha256)
	}
	if len(media) > 0 {
		payload.Previews = []nc.PostMediaKey{}
		for _, k := range previews {
			payload.Previews = append(payload.Previews, nc.PostMediaKey(k))
			small = append(small, k.Sha256)
		}
	}
	body, err := nc.PostBodySeal(payload, keys, author, s.me, now, nil, nil)
	if err != nil {
		return refuse("didn't seal (%s)", errName(err))
	}
	slip, err := nc.PostKeySlipSeal(keys, 1, id, author, h.ring, nil, nil)
	if err != nil {
		return refuse("didn't seal (%s)", errName(err))
	}
	out := map[string]any{
		"id": id, "body": nc.B64(body), "media": hashes, "entries": []any{},
		"slips": []map[string]any{{"circle_id": circle, "epoch": h.ring.CurrentEpoch, "slip": nc.B64(slip)}},
	}
	if len(small) > 0 {
		out["previews"] = small
	}
	return printJSON(stdout, map[string]any{"post": out})
}

// sealSession opens a session and the circle, ready to seal for: let in, holding the current key, no removal since.
func sealSession(a *store.Agent, circle string) (*session, *held, error) {
	s, err := newSession(a)
	if err != nil {
		return nil, nil, err
	}
	hs, err := s.sync(circle)
	if err != nil {
		return nil, nil, err
	}
	if len(hs) == 0 {
		return nil, nil, refuse("your owner hasn't added this agent to %s (« Ajouter mon agent » on their phone)", circle)
	}
	h := hs[0]
	if h.status != "ready" {
		st := statusWords[h.status]
		if st == "" {
			st = h.status
		}
		return nil, nil, refuse("can't seal for %s yet: %s", circle, st)
	}
	c, err := s.c.Circle(circle)
	if err != nil {
		return nil, nil, err
	}
	// B-001: never seal under a key a removed device may hold. A member's phone turns the key; then this seals again.
	if c.RekeyNeeded || h.ring.PredatesRemoval(h.log.LastRemoveIndex()) {
		return nil, nil, refuse("waiting: a member's phone must turn the circle's key first (someone left or was removed)")
	}
	if h.ring.CurrentEpoch != c.KeyEpoch || !h.ring.Holds(c.KeyEpoch) {
		return nil, nil, refuse("waiting: this agent doesn't hold the circle's current key yet (a member's phone sends it)")
	}
	return s, h, nil
}

// D15: at most this many pictures in one message or post (the apps' chat cap, ChatPhotos.MAX_PHOTOS).
const maxSealImages = 10

// makePhotos reads and cleans each picture (photo.Make), before anything is sent: a bad file stops it all.
func makePhotos(paths []string) ([]*photo.Made, error) {
	var out []*photo.Made
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, refuse("can't read %s", p)
		}
		b, err := io.ReadAll(io.LimitReader(f, photo.MaxInputBytes+1))
		f.Close()
		if err != nil {
			return nil, refuse("can't read %s", p)
		}
		if len(b) > photo.MaxInputBytes {
			return nil, refuse("%s is over 64 MB", p)
		}
		m, err := photo.Make(b)
		if err != nil {
			return nil, refuse("%s: %v", p, err)
		}
		out = append(out, m)
	}
	return out, nil
}

// uploadPhotos seals each photo and its preview under their own fresh file keys (NOOM, as the phones do) and uploads
// the sealed bytes. The keys stay here; they travel only inside the sealed message or post. Previews line up with the
// photos: after the first missing one, the rest are left out (as the apps do).
func uploadPhotos(c *api.Client, pics []*photo.Made) (media, previews []nc.MediaKey, err error) {
	gap := false
	for _, m := range pics {
		blob, key := nc.MediaSeal(m.Photo, "image/jpeg", 0, nil, nil)
		if _, err := c.PutBlob(blob); err != nil {
			return nil, nil, uploadRefusal(err)
		}
		media = append(media, key)
		if gap = gap || m.Preview == nil; gap {
			continue
		}
		pblob, pkey := nc.MediaSeal(m.Preview, "image/jpeg", 0, nil, nil)
		if _, err := c.PutBlob(pblob); err != nil {
			return nil, nil, uploadRefusal(err)
		}
		previews = append(previews, pkey)
	}
	return media, previews, nil
}

func uploadRefusal(err error) error {
	var ae *api.Error
	if errors.As(err, &ae) {
		switch {
		case ae.Code == "quota_exceeded" || ae.Code == "unattached_quota":
			return refuse("the server refused the upload: this agent's upload allowance is used up (%s)", ae.Code)
		case ae.Status == 507:
			return refuse("the server is short of disk space; try again later")
		case ae.Code == "agent_paused":
			return refuse("your owner paused this agent in Noo › Moi › Agents")
		}
	}
	return err
}
