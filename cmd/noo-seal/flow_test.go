package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"image"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"rsc.io/qr"

	"noo/seal/api"
	"noo/seal/keychain"
	"noo/seal/nc"
	"noo/seal/pairing"
	"noo/seal/store"
)

// memKeychain stands in for the OS keychain.
type memKeychain struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (k *memKeychain) Name() string { return "memory" }
func (k *memKeychain) Get(a string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if b, ok := k.m[a]; ok {
		return b, nil
	}
	return nil, keychain.ErrNotFound
}
func (k *memKeychain) Set(a string, b []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.m[a] = append([]byte(nil), b...)
	return nil
}
func (k *memKeychain) Delete(a string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.m, a)
	return nil
}

// fakeNoo is the part of Noo's server the agent reads, with the owner's phone and an admin driven by the test.
type fakeNoo struct {
	t     *testing.T
	mu    sync.Mutex
	owner *nc.DeviceIdentity
	// per agent session token
	accounts  map[string]string // token → account
	adds      map[string][]api.Add
	keys      map[string][]api.WrappedKey // account → wrapped keys (one circle)
	circle    string
	log       *nc.MembershipLog
	epoch     uint64
	meta      []byte
	rekey     bool
	chat      []api.ChatMessage
	posts     []api.RoutedPost
	paired    int
	epochKeys [][]byte
	live      []chan api.Hint // open GET /v1/live streams
	liveOpens int
	kinds     map[string]string  // account → "agent" (the members list's badge)
	codes     map[string]string  // D10: code → card (base64), as POST /v1/agent-codes keeps them
	typed     map[int]bool       // D10: the nth pairing is by the typed code: no MAC with the owner's card
	swapped   *nc.DeviceIdentity // D10: a changed server hands this card instead of the owner's
	mints     int                // D10: POST /v1/agents/mcp-token answered
	ended     bool               // D10 step 2: the owner ended the AI app's sign-in on the phone
	blobs     map[string][]byte  // D15: PUT /v1/blobs, by SHA-256, with who uploaded it
	uploader  map[string]string
	named     map[string][]string // D15: the files a chat message or post named (media then previews)
}

// serveLive is GET /v1/live: `event: ready`, then a hint per chat message, until the test drops it.
func (f *fakeNoo) serveLive(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	_, ok := f.accounts[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	ch := make(chan api.Hint, 16)
	if ok {
		f.live = append(f.live, ch)
		f.liveOpens++
	}
	f.mu.Unlock()
	if !ok {
		w.WriteHeader(401)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	fmt.Fprint(w, "event: ready\ndata: {}\n\n")
	w.(http.Flusher).Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case h, open := <-ch:
			if !open {
				return
			}
			b, _ := json.Marshal(h)
			fmt.Fprintf(w, "event: hint\ndata: %s\n\n", b)
			w.(http.Flusher).Flush()
		}
	}
}

// say adds a chat message (f.mu held) and hints every open stream. id "": one is made.
func (f *fakeNoo) say(id, author string, ciphertext []byte) string {
	if id == "" {
		id = fmt.Sprintf("m_%d", len(f.chat)+1)
	}
	f.chat = append(f.chat, api.ChatMessage{ID: id, CircleID: f.circle, Author: author, Cursor: int64(len(f.chat) + 1),
		Ciphertext: ciphertext})
	for _, ch := range f.live {
		select {
		case ch <- api.Hint{Kind: "chat", CircleID: f.circle, MessageID: id}:
		default:
		}
	}
	return id
}

// dropLive ends every open stream, as the server does after LiveMaxAge.
func (f *fakeNoo) dropLive() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ch := range f.live {
		close(ch)
	}
	f.live = nil
}

func (f *fakeNoo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v1/live" {
		f.serveLive(w, r)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	if r.URL.Path == "/v1/agent-codes" {
		var in struct {
			Code string `json:"code"`
			Card []byte `json:"device_public_key"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Code != pairing.PairCode(in.Card) {
			w.WriteHeader(400)
			return
		}
		if f.codes == nil {
			f.codes = map[string]string{}
		}
		f.codes[in.Code] = nc.B64(in.Card)
		w.WriteHeader(201)
		reply(map[string]any{"code": in.Code})
		return
	}
	if r.URL.Path == "/v1/agents/claim" {
		var in struct {
			Secret string `json:"pairing_secret"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		secret, _ := nc.UnB64Url(in.Secret)
		f.paired++
		acct := []string{"", "a_agent_one", "a_agent_two"}[f.paired]
		f.accounts["tok-"+acct] = acct
		card := f.owner.Card.Encoded()
		if f.swapped != nil {
			card = f.swapped.Card.Encoded()
		}
		var mac []byte
		if !f.typed[f.paired] {
			mac = nc.HmacSha256(secret, append([]byte("noo-agent-owner:v1"), card...))
		}
		reply(api.Claim{AccountID: acct, DeviceID: "d_" + acct, SessionToken: "tok-" + acct, OwnerCard: card,
			OwnerCardMAC: mac, OwnerName: "Papa"})
		return
	}
	acct, ok := f.accounts[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	if !ok {
		w.WriteHeader(401)
		return
	}
	if r.URL.Path == "/v1/agents/mcp-token" {
		if f.ended {
			w.WriteHeader(403)
			reply(map[string]string{"error": "ended_on_phone"})
			return
		}
		f.mints++
		reply(api.MCPToken{AccessToken: fmt.Sprintf("mcp-%s-%d", acct, f.mints), ExpiresIn: 3600})
		return
	}
	c := "/v1/circles/" + f.circle
	switch {
	case r.URL.Path == "/v1/agent/adds":
		reply(map[string]any{"adds": f.adds[acct]})
	case r.URL.Path == c+"/log":
		in := false
		for _, d := range f.log.State.Devices {
			in = in || d.Account == acct
		}
		if !in {
			w.WriteHeader(403)
			reply(map[string]string{"error": "asking"})
			return
		}
		var es [][]byte
		for _, e := range f.log.Entries {
			es = append(es, e.Encoded())
		}
		reply(map[string]any{"entries": es})
	case r.URL.Path == c+"/keys":
		reply(api.Keys{KeyEpoch: f.epoch, Keys: f.keys[acct]})
	case r.URL.Path == c:
		reply(api.Circle{ID: f.circle, KeyEpoch: f.epoch, EncryptedMeta: f.meta, RekeyNeeded: f.rekey})
	case strings.HasPrefix(r.URL.Path, "/v1/blobs/") && r.Method == "PUT":
		b, _ := io.ReadAll(r.Body)
		h := sha256.Sum256(b)
		if name := strings.TrimPrefix(r.URL.Path, "/v1/blobs/"); hex.EncodeToString(h[:]) != name || r.Header.Get("Content-Type") != "application/octet-stream" {
			w.WriteHeader(400)
			return
		}
		if f.blobs == nil {
			f.blobs, f.uploader, f.named = map[string][]byte{}, map[string]string{}, map[string][]string{}
		}
		f.blobs[hex.EncodeToString(h[:])], f.uploader[hex.EncodeToString(h[:])] = b, acct
		w.WriteHeader(200)
	case strings.HasPrefix(r.URL.Path, "/v1/blobs/") && r.Method == "GET":
		// U148: as the server, only to a member who reads a message naming it (here: anyone in the circle's log).
		sha, in := strings.TrimPrefix(r.URL.Path, "/v1/blobs/"), false
		for _, d := range f.log.State.Devices {
			in = in || d.Account == acct
		}
		named := false
		for _, l := range f.named {
			for _, h := range l {
				named = named || h == sha
			}
		}
		if b, ok := f.blobs[sha]; ok && in && named {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(b)
			return
		}
		w.WriteHeader(404)
	case strings.HasPrefix(r.URL.Path, c+"/chat/before/"):
		// newest first, pages of 2 (to walk back), each page oldest first
		before, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, c+"/chat/before/"), 10, 64)
		if before == 0 {
			before = 1 << 62
		}
		var list []api.ChatMessage
		for i := len(f.chat) - 1; i >= 0 && len(list) < 3; i-- {
			if f.chat[i].Cursor < before {
				list = append(list, f.chat[i])
			}
		}
		more := len(list) > 2
		if more {
			list = list[:2]
		}
		page := api.ChatPage{Messages: []api.ChatMessage{}, More: more}
		for i := len(list) - 1; i >= 0; i-- {
			page.Messages = append(page.Messages, list[i])
		}
		if len(list) > 0 {
			page.Cursor = list[len(list)-1].Cursor
		}
		reply(page)
	case r.URL.Path == c+"/chat" && r.Method == "POST":
		var in struct {
			ID         string   `json:"id"`
			Ciphertext []byte   `json:"ciphertext"`
			Loud       bool     `json:"loud"`
			Media      []string `json:"media"`
			Previews   []string `json:"previews"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !f.uploadedBy(acct, in.Media, in.Previews) || (len(in.Media) > 0 && !in.Loud) {
			w.WriteHeader(400)
			return
		}
		if len(in.Media) > 0 {
			f.named[in.ID] = append(append([]string{}, in.Media...), in.Previews...)
		}
		f.say(in.ID, acct, in.Ciphertext)
		w.WriteHeader(201)
	case strings.HasPrefix(r.URL.Path, "/v1/chat/since/"):
		since, _ := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/v1/chat/since/"), 10, 64)
		page := api.ChatPage{Messages: []api.ChatMessage{}, Cursor: max(since, int64(len(f.chat)))}
		for _, m := range f.chat {
			if m.Cursor > since {
				page.Messages = append(page.Messages, m)
			}
		}
		reply(page)
	case r.URL.Path == c+"/members":
		var ms []api.Member
		for _, d := range f.log.State.Devices {
			ms = append(ms, api.Member{AccountID: d.Account, Kind: f.kinds[d.Account]})
		}
		reply(map[string]any{"members": ms})
	case r.URL.Path == "/v1/posts" && r.Method == "POST":
		var in struct {
			ID       string   `json:"id"`
			Body     []byte   `json:"body"`
			Media    []string `json:"media"`
			Previews []string `json:"previews"`
			Slips    []struct {
				CircleID string `json:"circle_id"`
				Epoch    int    `json:"epoch"`
				Slip     []byte `json:"slip"`
			} `json:"slips"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if !f.uploadedBy(acct, in.Media, in.Previews) {
			w.WriteHeader(400)
			return
		}
		if len(in.Media) > 0 {
			f.named[in.ID] = append(append([]string{}, in.Media...), in.Previews...)
		}
		p := api.RoutedPost{ID: in.ID, Author: acct, Body: in.Body}
		for _, s := range in.Slips {
			p.Routes = append(p.Routes, api.Route{CircleID: s.CircleID, Slip: s.Slip})
		}
		f.posts = append(f.posts, p)
		w.WriteHeader(201)
	case r.URL.Path == c+"/posts":
		reply(api.PostsPage{RoutedPosts: f.posts})
	default:
		w.WriteHeader(404)
	}
}

// uploadedBy: as the server's unknown_media, each file a message names is one this account uploaded.
func (f *fakeNoo) uploadedBy(acct string, lists ...[]string) bool {
	for _, l := range lists {
		for _, h := range l {
			if f.uploader[h] != acct {
				return false
			}
		}
	}
	return true
}

func identityOf(t *testing.T) *nc.DeviceIdentity {
	s, _ := nc.NewSoftwareSigner(nc.NewP256PrivateKey())
	id, err := nc.NewDeviceIdentity(nc.RandomBytes(32), s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// rotate makes a new epoch key covering the whole log and wraps it for the given agents.
func (f *fakeNoo) rotate(t *testing.T, agents map[string]*nc.DeviceIdentity) *nc.CircleKeyring {
	f.epoch++
	key := nc.RandomBytes(32)
	f.epochKeys = append(f.epochKeys, key)
	ring := nc.NewCircleKeyringWith(f.circle, map[uint64][]byte{f.epoch: key}, f.epoch,
		map[uint64]uint64{f.epoch: uint64(len(f.log.Entries))})
	for acct, id := range agents {
		w, err := ring.WrapFor(f.epoch, id.PublicKey, f.owner)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[acct] = append(f.keys[acct], api.WrappedKey{Epoch: f.epoch, WrappedKey: w})
	}
	f.meta, _ = nc.CircleMeta{Name: "Famille"}.Seal(ring, nil, nil)
	f.rekey = false
	return ring
}

func runJSON(t *testing.T, what string, fn func(stdout io.Writer) error) map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := fn(&out); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatalf("%s: not JSON: %q", what, out.String())
	}
	return m
}

// mcpSend is what Claude does with seal's output: send's arguments, to the server.
func mcpSend(t *testing.T, base, token string, path string, body any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", base+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	r, err := http.DefaultClient.Do(req)
	if err != nil || r.StatusCode != 201 {
		t.Fatalf("send %s: %v %v", path, err, r)
	}
}

func mcpFetch(t *testing.T, base, token, path string) []byte {
	t.Helper()
	req, _ := http.NewRequest("GET", base+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	// as the hosted MCP hands it over: one text content
	w, _ := json.Marshal(map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}})
	return w
}

// Two agents of one owner: paired from the owner's phone, added to a circle by the owner, let in by an admin, then
// each seals what the other opens; a removal stops sealing until the key turns; a forged add is refused.
func TestTwoAgentsOfOneOwner(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	t.Setenv("NOO_SEAL_NO_OPEN", "1") // no browser in a test
	owner, claire := identityOf(t), identityOf(t)
	f := &fakeNoo{t: t, owner: owner, accounts: map[string]string{}, adds: map[string][]api.Add{}, keys: map[string][]api.WrappedKey{},
		circle: "c_famille", typed: map[int]bool{2: true}} // one by the QR, two by the typed code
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
	agents := map[string]*store.Agent{}
	ids := map[string]*nc.DeviceIdentity{}
	for _, name := range []string{"one", "two"} {
		a, err := store.Open(kc, name, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		var errOut bytes.Buffer
		runJSON(t, "pair "+name, func(w io.Writer) error { return pair(a, srv.URL, w, &errOut) })
		me, _ := identity(a)
		if code := pairing.PairCode(me.Card.Encoded()); !strings.Contains(errOut.String(), code) || f.codes[code] == "" ||
			strings.Contains(errOut.String(), "four words") || !strings.Contains(errOut.String(), "Paired with Papa's Noo") {
			t.Fatalf("pair showed no code, or words: %s", errOut.String())
		}
		if a.Secrets.OwnerUnconfirmed != (name == "two") {
			t.Fatalf("%s: owner card unconfirmed %v", name, a.Secrets.OwnerUnconfirmed)
		}
		if bytes.Contains(errOut.Bytes(), a.Secrets.X25519) || strings.Contains(errOut.String(), nc.B64(a.Secrets.P256)) {
			t.Fatal("pair printed a private key")
		}
		agents[name] = a
		ids["a_agent_"+name], _ = identity(a)
	}
	one, two := agents["one"], agents["two"]

	// The owner adds both agents (« Ajouter mon agent »); before an admin lets them in, they wait.
	for acct, id := range ids {
		add := nc.MakeAgentAdd(f.circle, acct, id.Card, f.log.HeadHash(), owner)
		f.adds[acct] = []api.Add{{CircleID: f.circle, Request: add.Encoded()}}
	}
	got := runJSON(t, "circles before let-in", func(w io.Writer) error { return circles(one, w) })
	if st := got["circles"].([]any)[0].(map[string]any)["status"].(string); !strings.HasPrefix(st, "waiting") {
		t.Fatalf("before let-in: %v", got)
	}
	if err := seal(one, f.circle, "", false, nil, strings.NewReader("Bonjour"), io.Discard); err == nil {
		t.Fatal("sealed before being let in")
	}

	// An admin (the owner here) lets both in and turns the key for everyone.
	for acct, id := range ids {
		if _, err := f.log.Add(id.Card, acct, nc.MethodInviteChecked, owner); err != nil {
			t.Fatal(err)
		}
	}
	f.rotate(t, ids)
	got = runJSON(t, "circles", func(w io.Writer) error { return circles(one, w) })
	c0 := got["circles"].([]any)[0].(map[string]any)
	if c0["status"] != "ready" || c0["name"] != "Famille" {
		t.Fatalf("circles: %v", got)
	}

	// D10: agent two, paired by the typed code, confirms its pinned owner card at its first circle.
	if got := runJSON(t, "circles two", func(w io.Writer) error { return circles(two, w) }); got["circles"].([]any)[0].(map[string]any)["status"] != "ready" ||
		two.Secrets.OwnerUnconfirmed {
		t.Fatalf("two's circles: %v (owner card unconfirmed %v)", got, two.Secrets.OwnerUnconfirmed)
	}

	// Agent one seals a message; Claude sends it through the MCP; agent two opens it.
	sent := runJSON(t, "seal", func(w io.Writer) error {
		return seal(one, f.circle, "", false, nil, strings.NewReader("Bonjour de l'agent un\n"), w)
	})
	if strings.Contains(mustJSON(sent), "Bonjour") {
		t.Fatal("seal's output carries the text in clear")
	}
	mcpSend(t, srv.URL, "tok-a_agent_one", "/v1/circles/"+sent["circle_id"].(string)+"/chat", sent["message"])
	opened := runJSON(t, "open", func(w io.Writer) error {
		return open(two, "-", false, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_two", "/v1/chat/since/0")), w)
	})
	m0 := opened["messages"].([]any)[0].(map[string]any)
	if m0["text"] != "Bonjour de l'agent un" || m0["author"] != "a_agent_one" || m0["circle"] != "Famille" {
		t.Fatalf("open: %v", opened)
	}
	// Agent two replies in the thread; agent one opens the reply.
	reply := runJSON(t, "seal reply", func(w io.Writer) error {
		return seal(two, f.circle, m0["id"].(string), false, nil, strings.NewReader("Reçu, merci"), w)
	})
	mcpSend(t, srv.URL, "tok-a_agent_two", "/v1/circles/"+f.circle+"/chat", reply["message"])
	opened = runJSON(t, "open reply", func(w io.Writer) error {
		return open(one, "-", false, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_one", "/v1/chat/since/0")), w)
	})
	m1 := opened["messages"].([]any)[1].(map[string]any)
	if m1["text"] != "Reçu, merci" || m1["reply_to"] != m0["id"] || opened["messages"].([]any)[0].(map[string]any)["mine"] != true {
		t.Fatalf("open reply: %v", opened)
	}

	// A post, sealed once with its slip, opened by the other agent.
	p := runJSON(t, "seal --post", func(w io.Writer) error {
		return seal(one, f.circle, "", true, nil, strings.NewReader("Le compte rendu de la semaine"), w)
	})
	mcpSend(t, srv.URL, "tok-a_agent_one", "/v1/posts", p["post"])
	posts := runJSON(t, "open posts", func(w io.Writer) error {
		return open(two, "-", false, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_two", "/v1/circles/"+f.circle+"/posts")), w)
	})
	p0 := posts["posts"].([]any)[0].(map[string]any)
	if p0["text"] != "Le compte rendu de la semaine" || p0["author"] != "a_agent_one" {
		t.Fatalf("open posts: %v", posts)
	}

	// D15: a photo with its caption in the chat, and two in a post. The pictures are cleaned and sealed here, uploaded
	// with the agent's session; what Claude passes to send and post names them. The other agent opens both.
	dir := t.TempDir()
	cam := filepath.Join(dir, "cam.jpg")
	if err := os.WriteFile(cam, cameraJPEG(t), 0o600); err != nil {
		t.Fatal(err)
	}
	pic := runJSON(t, "seal --image", func(w io.Writer) error {
		return seal(one, f.circle, "", false, []string{cam}, strings.NewReader("Le gâteau de Mamie\n"), w)
	})
	if strings.Contains(mustJSON(pic), "gâteau") || len(f.blobs) != 2 {
		t.Fatalf("seal --image: %v (%d files uploaded)", pic, len(f.blobs))
	}
	mcpSend(t, srv.URL, "tok-a_agent_one", "/v1/circles/"+f.circle+"/chat", pic["message"])
	opened = runJSON(t, "open photos", func(w io.Writer) error {
		return open(two, "-", false, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_two", "/v1/chat/since/0")), w)
	})
	msgs := opened["messages"].([]any)
	last := msgs[len(msgs)-1].(map[string]any)
	if last["text"] != "Le gâteau de Mamie" || last["author"] != "a_agent_one" {
		t.Fatalf("open photos: %v", last)
	}
	// D19: the photo is fetched, opened and saved in the agent's folder (0600 in 0700), described for the agent.
	items, _ := last["media"].([]any)
	if len(items) != 1 {
		t.Fatalf("open photos: media %v", last["media"])
	}
	it := items[0].(map[string]any)
	wantPath := filepath.Join(two.Home, "media", f.circle, last["id"].(string)+"-1.jpg")
	if it["path"] != wantPath || it["type"] != "image/jpeg" || it["w"] != float64(640) || it["h"] != float64(480) {
		t.Fatalf("open photos: media %v (want %s)", it, wantPath)
	}
	saved, err := os.ReadFile(wantPath)
	if err != nil || saved[0] != 0xFF || saved[1] != 0xD8 || it["size"] != float64(len(saved)) || bytes.Contains(saved, []byte("Exif")) {
		t.Fatalf("the saved photo: %v", err)
	}
	if st, _ := os.Stat(wantPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("saved photo mode %v", st.Mode())
	}
	for _, d := range []string{filepath.Join(two.Home, "media"), filepath.Dir(wantPath)} {
		if st, _ := os.Stat(d); st.Mode().Perm() != 0o700 {
			t.Fatalf("media folder %s mode %v", d, st.Mode())
		}
	}
	// --no-media: nothing fetched, the count as before.
	noMedia := runJSON(t, "open --no-media", func(w io.Writer) error {
		return open(two, "-", true, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_two", "/v1/chat/since/0")), w)
	})
	if nm := noMedia["messages"].([]any); nm[len(nm)-1].(map[string]any)["media"] != float64(1) {
		t.Fatalf("open --no-media: %v", nm[len(nm)-1])
	}
	// After 7 days the sweep deletes it (and its empty folder).
	old := time.Now().Add(-mediaKeep - time.Hour)
	if err := os.Chtimes(wantPath, old, old); err != nil {
		t.Fatal(err)
	}
	sweepMedia(filepath.Join(two.Home, "media"), time.Now())
	if _, err := os.Stat(filepath.Dir(wantPath)); !os.IsNotExist(err) {
		t.Fatalf("the sweep left %s: %v", wantPath, err)
	}
	// What a member's phone does with it: open the message, then the photo and its preview from the server's files.
	sent0 := f.chat[len(f.chat)-1]
	s2, err := newSession(two)
	if err != nil {
		t.Fatal(err)
	}
	hs, err := s2.sync(f.circle)
	if err != nil || len(hs) != 1 {
		t.Fatalf("two's circle: %v", err)
	}
	cm, err := nc.ChatOpen(sent0.Ciphertext, hs[0].ring, sent0.ID, sent0.Author, hs[0].log.State)
	if err != nil {
		t.Fatal(err)
	}
	media, previews, _, ok := nc.ChatPhotosOf(cm)
	if !ok || len(media) != 1 || len(previews) != 1 || strings.Join(f.named[sent0.ID], ",") != media[0].Sha256+","+previews[0].Sha256 {
		t.Fatalf("the message's files: %v %v, named %v", media, previews, f.named[sent0.ID])
	}
	for _, k := range []nc.MediaKey{media[0], previews[0]} {
		if bytes.Contains(f.blobs[k.Sha256], []byte("JFIF")) {
			t.Fatal("the server holds a picture in clear")
		}
		got, err := nc.MediaOpen(f.blobs[k.Sha256], k)
		if err != nil || k.ContentType != "image/jpeg" || got[0] != 0xFF || got[1] != 0xD8 {
			t.Fatalf("a member can't open %s: %v", k.Sha256, err)
		}
		if bytes.Contains(got, []byte("Exif")) || bytes.Contains(got, []byte("GPS-48.85")) {
			t.Fatal("EXIF or GPS went out with the photo")
		}
	}
	pp := runJSON(t, "seal --image --post", func(w io.Writer) error {
		return seal(one, f.circle, "", true, []string{cam, cam}, strings.NewReader(""), w)
	})
	if m := pp["post"].(map[string]any); len(m["media"].([]any)) != 2 || len(m["previews"].([]any)) != 2 {
		t.Fatalf("seal --image --post: %v", m)
	}
	mcpSend(t, srv.URL, "tok-a_agent_one", "/v1/posts", pp["post"])
	posts = runJSON(t, "open photo post", func(w io.Writer) error {
		return open(two, "-", false, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_two", "/v1/circles/"+f.circle+"/posts")), w)
	})
	if pl := posts["posts"].([]any); len(pl[len(pl)-1].(map[string]any)["media"].([]any)) != 2 {
		t.Fatalf("open photo post: %v", pl[len(pl)-1])
	} else {
		for _, e := range pl[len(pl)-1].(map[string]any)["media"].([]any) {
			if p, _ := e.(map[string]any)["path"].(string); p == "" || !strings.HasPrefix(p, filepath.Join(two.Home, "media")) {
				t.Fatalf("open photo post: %v", e)
			}
		}
	}
	if err := seal(one, f.circle, m0["id"].(string), false, []string{cam}, strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("a photo sealed as a quote")
	}

	// U148: a document. Sealed and uploaded here; its name and type only inside the seal; the other agent sees it as a
	// [document] line and fetches it with noo-seal file. Several messages later, so file walks back through pages.
	pdf := filepath.Join(dir, "Compte rendu.pdf")
	pdfBytes := bytes.Repeat([]byte("%PDF-1.4 le compte rendu\n"), 50_000)
	if err := os.WriteFile(pdf, pdfBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	blobsBefore := len(f.blobs)
	sd := runJSON(t, "seal --file", func(w io.Writer) error {
		return sealFile(one, f.circle, m0["id"].(string), pdf, "fr", w)
	})
	if j := mustJSON(sd); strings.Contains(j, "Compte") || strings.Contains(j, "pdf") || len(f.blobs) != blobsBefore+1 {
		t.Fatalf("seal --file: %v (%d files uploaded)", j, len(f.blobs)-blobsBefore)
	}
	mcpSend(t, srv.URL, "tok-a_agent_one", "/v1/circles/"+f.circle+"/chat", sd["message"])
	docID := sd["message"].(map[string]any)["id"].(string)
	for _, b := range f.blobs {
		if bytes.Contains(b, []byte("compte rendu")) {
			t.Fatal("the server holds the document in clear")
		}
	}
	for i := 0; i < 5; i++ {
		mcpSend(t, srv.URL, "tok-a_agent_one", "/v1/circles/"+f.circle+"/chat",
			runJSON(t, "seal after", func(w io.Writer) error { return seal(one, f.circle, "", false, nil, strings.NewReader("après"), w) })["message"])
	}
	opened = runJSON(t, "open document", func(w io.Writer) error {
		return open(two, "-", false, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_two", "/v1/chat/since/0")), w)
	})
	var dm map[string]any
	for _, e := range opened["messages"].([]any) {
		if e.(map[string]any)["id"] == docID {
			dm = e.(map[string]any)
		}
	}
	if dm == nil || dm["text"] != "[document] Compte rendu.pdf (1.2 MB, application/pdf) id="+docID || dm["reply_to"] != m0["id"] ||
		dm["document"].(map[string]any)["size"] != float64(len(pdfBytes)) {
		t.Fatalf("open document: %v", dm)
	}
	// D19: a document up to 20 MB is saved too, under the message's id (never its own name).
	if p, _ := dm["document"].(map[string]any)["path"].(string); p != filepath.Join(two.Home, "media", f.circle, docID+"-1.pdf") {
		t.Fatalf("open document: path %v", dm["document"])
	} else if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, pdfBytes) {
		t.Fatalf("open document: saved %v", err)
	}
	out := filepath.Join(t.TempDir(), "got.pdf")
	got = runJSON(t, "file", func(w io.Writer) error { return fileCmd(two, []string{docID, "--out", out}, w) })
	if b, err := os.ReadFile(out); err != nil || !bytes.Equal(b, pdfBytes) || got["name"] != "Compte rendu.pdf" || got["type"] != "application/pdf" {
		t.Fatalf("file: %v %v", got, err)
	}
	if st, _ := os.Stat(out); st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", st.Mode())
	}
	if err := fileCmd(two, []string{docID, "--out", out}, io.Discard); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("file overwrote: %v", err)
	}
	if err := fileCmd(two, []string{m0["id"].(string), "--out", out + "2"}, io.Discard); err == nil || !strings.Contains(err.Error(), "isn't a document") {
		t.Fatalf("file on a text message: %v", err)
	}
	if err := fileCmd(two, []string{"m_00000000000000000000000000000000", "--out", out + "3"}, io.Discard); err == nil || !strings.Contains(err.Error(), "no message") {
		t.Fatalf("file on no message: %v", err)
	}
	var stdoutCopy bytes.Buffer
	if err := fileCmd(two, []string{docID, "--out", "-"}, &stdoutCopy); err != nil || !bytes.Equal(stdoutCopy.Bytes(), pdfBytes) {
		t.Fatalf("file --out -: %v", err)
	}
	// Over 100 MiB: refused before anything is read or sent (a sparse file).
	huge := filepath.Join(dir, "huge.bin")
	if hf, err := os.Create(huge); err != nil || hf.Truncate(nc.DocumentMaxBytes+1) != nil || hf.Close() != nil {
		t.Fatal("can't make a big file")
	}
	if err := sealFile(one, f.circle, "", huge, "", io.Discard); err == nil || !strings.Contains(err.Error(), "over 100 MB") {
		t.Fatalf("over the cap: %v", err)
	}

	// The server says rekey_needed: no seal until the epoch moves.
	f.rekey = true
	if err := seal(one, f.circle, "", false, nil, strings.NewReader("x"), io.Discard); err == nil || !strings.Contains(err.Error(), "turn the circle's key") {
		t.Fatalf("sealed while rekey_needed: %v", err)
	}
	f.rekey = false
	// Claire is removed: the key predates the removal; no seal until a phone turns it (B-001).
	if _, err := f.log.Remove(claire.Card.Fingerprint(), owner); err != nil {
		t.Fatal(err)
	}
	if err := seal(two, f.circle, "", false, nil, strings.NewReader("x"), io.Discard); err == nil || !strings.Contains(err.Error(), "turn the circle's key") {
		t.Fatalf("sealed under a key that predates a removal: %v", err)
	}
	f.rotate(t, ids)
	runJSON(t, "seal after the key turned", func(w io.Writer) error {
		return seal(two, f.circle, "", false, nil, strings.NewReader("De nouveau"), w)
	})

	// D21: agent one asks a poll and makes a list; agent two votes and ticks; both read the cards as the apps show them.
	send := func(acct string, sent map[string]any) string {
		mcpSend(t, srv.URL, "tok-"+acct, "/v1/circles/"+sent["circle_id"].(string)+"/chat", sent["message"])
		return sent["message"].(map[string]any)["id"].(string)
	}
	together := func(a *store.Agent, args ...string) map[string]any {
		return runJSON(t, strings.Join(args, " "), func(w io.Writer) error { return togetherCmd(a, args[0], args[1:], w) })
	}
	pollID := send("a_agent_one", together(one, "poll", f.circle, "Dimanche midi ?", "Chez Mamie", "Au resto"))
	send("a_agent_two", together(two, "vote", pollID, "au resto"))
	listID := send("a_agent_one", together(one, "list", f.circle, "Qui apporte quoi", "Le fromage", "Le pain"))
	send("a_agent_two", together(two, "tick", listID, "Le pain"))
	send("a_agent_one", together(one, "add-item", listID, "Les cornichons"))
	if err := togetherCmd(one, "tick", []string{listID, "001", "--off"}, io.Discard); err == nil {
		// one is the list's author: it may take two's tick off; the refusal would be for anyone else
	} else {
		t.Fatalf("the list's author couldn't untick: %v", err)
	}
	if err := togetherCmd(two, "vote", []string{pollID, "7"}, io.Discard); err == nil || !strings.Contains(err.Error(), `0 "Chez Mamie"`) {
		t.Fatalf("a vote for no option: %v", err)
	}
	if err := togetherCmd(two, "close", []string{pollID}, io.Discard); err == nil {
		t.Fatal("closed someone else's poll")
	}
	shown := together(one, "show", pollID)["poll"].(map[string]any)
	if mustJSON(shown["options"]) != `[{"n":0,"text":"Chez Mamie","votes":[]},{"n":1,"text":"Au resto","votes":["a_agent_two"]}]` || shown["closed"] != false {
		t.Fatalf("show poll: %v", shown)
	}
	page := runJSON(t, "open the poll and list", func(w io.Writer) error {
		return open(one, "-", true, bytes.NewReader(mcpFetch(t, srv.URL, "tok-a_agent_one", "/v1/chat/since/0")), w)
	})
	var lines []string
	cards := map[string]any{}
	for _, m := range page["messages"].([]any) {
		o := m.(map[string]any)
		if o["kind"] != nil {
			t.Fatalf("a poll or list shown as a bare kind: %v", o)
		}
		if t, _ := o["text"].(string); strings.HasPrefix(t, "[") && !strings.HasPrefix(t, "[document]") {
			lines = append(lines, t)
		}
		for _, k := range []string{"poll", "list"} {
			if o[k] != nil {
				cards[k] = o[k]
			}
		}
	}
	if strings.Join(lines, " | ") != "[poll] Dimanche midi ? | [vote] Au resto | [list] Qui apporte quoi | [tick] Le pain | [item added] Les cornichons" {
		t.Fatalf("open's lines: %q", lines)
	}
	list := cards["list"].(map[string]any)
	if items := mustJSON(list["items"]); !strings.Contains(items, `{"done_by":"a_agent_two","key":"001","text":"Le pain"}`) ||
		!strings.Contains(items, `"text":"Les cornichons"`) || list["id"] != listID {
		t.Fatalf("open's list: %v", list)
	}
	if cards["poll"].(map[string]any)["id"] != pollID {
		t.Fatalf("open's poll: %v", cards["poll"])
	}

	// A server that swaps in an add not signed by the owner's pinned phone: refused, the circle is dropped.
	forged := nc.MakeAgentAdd(f.circle, "a_agent_one", ids["a_agent_one"].Card, f.log.Entries[1].Hash(), claire)
	f.adds["a_agent_one"] = []api.Add{{CircleID: f.circle, Request: forged.Encoded()}}
	got = runJSON(t, "circles with a forged add", func(w io.Writer) error { return circles(one, w) })
	if st := got["circles"].([]any)[0].(map[string]any)["status"].(string); !strings.HasPrefix(st, "refused") {
		t.Fatalf("forged add: %v", got)
	}
	if err := seal(one, f.circle, "", false, nil, strings.NewReader("x"), io.Discard); err == nil {
		t.Fatal("sealed on a forged add")
	}

	// Nothing private on disk in clear: circles.sealed holds no epoch key.
	disk, err := os.ReadFile(filepath.Join(two.Home, "circles.sealed"))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range f.epochKeys {
		if bytes.Contains(disk, k) {
			t.Fatal("an epoch key sits in clear in circles.sealed")
		}
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// D10, Ibis's ruling: paired by the typed code, a changed server hands another owner card. The owner's real « Add my
// agent » doesn't verify against it: noo-seal stops with "owner card does not match — pair again".
func TestTypedCodeCatchesASwappedOwnerCard(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	t.Setenv("NOO_SEAL_NO_OPEN", "1")
	owner := identityOf(t)
	f := &fakeNoo{t: t, owner: owner, accounts: map[string]string{}, adds: map[string][]api.Add{}, keys: map[string][]api.WrappedKey{},
		circle: "c_famille", typed: map[int]bool{1: true}, swapped: identityOf(t)}
	var err error
	if f.log, err = nc.CreateMembershipLog(f.circle, owner, "a_papa"); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f)
	defer srv.Close()
	a, err := store.Open(&memKeychain{m: map[string][]byte{}}, "one", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runJSON(t, "pair", func(w io.Writer) error { return pair(a, srv.URL, w, io.Discard) })
	id, _ := identity(a)
	add := nc.MakeAgentAdd(f.circle, "a_agent_one", id.Card, f.log.HeadHash(), owner)
	f.adds["a_agent_one"] = []api.Add{{CircleID: f.circle, Request: add.Encoded()}}
	got := runJSON(t, "circles", func(w io.Writer) error { return circles(a, w) })
	if st := got["circles"].([]any)[0].(map[string]any)["status"].(string); !strings.Contains(st, "owner card does not match — pair again") {
		t.Fatalf("a swapped owner card: %q", st)
	}
	if !a.Secrets.OwnerUnconfirmed {
		t.Fatal("the pin was confirmed against a swapped card")
	}
}

// D10: the page noo-seal pair opens: the code to type, big, the same QR as the terminal, the text to paste.
func TestPairPageShowsTheCodeTheQRAndTheText(t *testing.T) {
	code := "noo-agent:v1?s=abc&k=def&a=https%3A%2F%2Fapi.joinnoo.com"
	q, err := qr.Encode(code, qr.M)
	if err != nil {
		t.Fatal(err)
	}
	page := qrPage("claude", q, "ABCDE-FGHJK", code)
	for _, want := range []string{"<svg", "Add an agent", "ABCDE-FGHJK", "Paste instead", html.EscapeString(code), "default-src 'none'"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the page lacks %q", want)
		}
	}
	t.Setenv("NOO_SEAL_NO_OPEN", "1")
	if showQR("claude", q, code, "w") != "" {
		t.Fatal("NOO_SEAL_NO_OPEN=1 opens nothing")
	}
}

// D10 step 2 (Ibis's P2): mcp-headers hands the same token out for 10 minutes after it was made, then mints again; once
// the owner ends the sign-in on the phone (403 ended_on_phone) it forgets the token and says why, on stderr only.
func TestMCPHeadersForgetsATokenTheOwnerEnded(t *testing.T) {
	t.Setenv("NOO_SEAL_NO_OPEN", "1")
	owner := identityOf(t)
	f := &fakeNoo{t: t, owner: owner, accounts: map[string]string{}, adds: map[string][]api.Add{}, keys: map[string][]api.WrappedKey{},
		circle: "c_famille"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	a, err := store.Open(&memKeychain{m: map[string][]byte{}}, "one", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runJSON(t, "pair", func(w io.Writer) error { return pair(a, srv.URL, w, io.Discard) })
	header := func() (string, string, error) {
		var out, errOut bytes.Buffer
		err := mcpHeaders(a, &out, &errOut)
		return out.String(), errOut.String(), err
	}
	first, _, err := header()
	if err != nil || !strings.Contains(first, "Bearer mcp-a_agent_one-1") {
		t.Fatalf("first: %q %v", first, err)
	}
	if again, _, _ := header(); again != first || f.mints != 1 {
		t.Fatalf("within 10 minutes the same token: %q, %d mints", again, f.mints)
	}
	a.Secrets.MCPTokenMade -= int64((10 * time.Minute).Seconds())
	if later, _, _ := header(); !strings.Contains(later, "mcp-a_agent_one-2") {
		t.Fatalf("after 10 minutes a new one: %q", later)
	}
	f.ended = true
	a.Secrets.MCPTokenMade -= int64((10 * time.Minute).Seconds())
	out, errOut, err := header()
	if err == nil || out != "" || !strings.Contains(errOut, "stopped this AI app's sign-in on their phone") || a.Secrets.MCPToken != "" {
		t.Fatalf("ended on the phone: out %q, stderr %q, err %v, cached %q", out, errOut, err, a.Secrets.MCPToken)
	}
	f.ended = false
	if back, _, _ := header(); !strings.Contains(back, "mcp-a_agent_one-3") {
		t.Fatalf("allowed again: %q", back)
	}
}

// cameraJPEG: a small JPEG with an EXIF segment that names a place, as a phone camera writes one.
func cameraJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 640, 480))
	for i := range img.Pix {
		img.Pix[i] = byte(i * 7)
	}
	var b bytes.Buffer
	if err := jpeg.Encode(&b, img, nil); err != nil {
		t.Fatal(err)
	}
	seg := append([]byte("Exif\x00\x00II*\x00\x08\x00\x00\x00\x00\x00"), []byte("GPS-48.8566N-2.3522E")...)
	app1 := append([]byte{0xFF, 0xE1, byte((len(seg) + 2) >> 8), byte(len(seg) + 2)}, seg...)
	j := b.Bytes()
	return append(append(append([]byte{}, j[:2]...), app1...), j[2:]...)
}

func TestParseSealFile(t *testing.T) {
	o, err := parseSeal([]string{"c_x", "--file", "a.pdf", "--lang", "fr", "--reply-to", "m_1"})
	if err != nil || o.file != "a.pdf" || o.lang != "fr" || o.replyTo != "m_1" {
		t.Fatalf("%+v %v", o, err)
	}
	for _, args := range [][]string{
		{"c_x", "--file", "a.pdf", "--image", "b.jpg"},
		{"c_x", "--image", "b.jpg", "--file", "a.pdf"},
		{"c_x", "--file", "a.pdf", "--post"},
		{"c_x", "--file", "a.pdf", "--file", "b.pdf"},
		{"c_x", "--file", "a.pdf", "--lang", "de"},
		{"c_x", "--lang", "fr"},
	} {
		if _, err := parseSeal(args); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
	if o, err := parseSeal([]string{"c_x", "--image", "b.jpg", "--post"}); err != nil || len(o.images) != 1 || !o.post {
		t.Fatalf("image post: %+v %v", o, err)
	}
}
