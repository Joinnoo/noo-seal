package main

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"noo/seal/nc"
	"noo/seal/photo"
	"noo/seal/store"
)

// K3: noo-seal no longer seals photos or posts of its own (the core does, as a phone). These tests still need a member to
// send them, for open and its saved media (D19): phonePhotos is that member, sealing as the phones' format says
// (kind 7, NOOM files, a post's body and key slip), on the test server. Test code only: nothing ships it.
func phonePhotos(t *testing.T, a *store.Agent, circle string, paths []string, text string, post bool) map[string]any {
	t.Helper()
	s, h, err := sealSession(a, circle)
	if err != nil {
		t.Fatal(err)
	}
	var media, previews []nc.MediaKey
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		m, err := photo.Make(b)
		if err != nil {
			t.Fatal(err)
		}
		blob, key := nc.MediaSeal(m.Photo, "image/jpeg", 0, nil, nil)
		if _, err := s.c.PutBlob(blob); err != nil {
			t.Fatal(err)
		}
		media = append(media, key)
		pblob, pkey := nc.MediaSeal(m.Preview, "image/jpeg", 0, nil, nil)
		if _, err := s.c.PutBlob(pblob); err != nil {
			t.Fatal(err)
		}
		previews = append(previews, pkey)
	}
	author, now := a.Secrets.AccountID, time.Now().UnixMilli()
	if !post {
		ms, ps := []any{}, []any{}
		for _, k := range media {
			ms = append(ms, k.JSON())
		}
		for _, k := range previews {
			ps = append(ps, k.JSON())
		}
		o := map[string]any{"media": ms, "previews": ps}
		if text = strings.TrimSpace(text); text != "" {
			o["text"] = text
		}
		id := nc.NewMessageID()
		sealed, err := nc.ChatSeal(nc.ChatKindPhotos, id, author, "", "", "", nc.SwiftJSON(o), h.ring, s.me, now, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		in := nc.ChatMessageIn{ID: id, Ciphertext: nc.B64(sealed), Loud: true}
		for _, k := range media {
			in.Media = append(in.Media, k.Sha256)
		}
		for _, k := range previews {
			in.Previews = append(in.Previews, k.Sha256)
		}
		return asPrinted(t, map[string]any{"circle_id": circle, "message": in})
	}
	id := nc.NewPostID()
	keys := nc.NewPostKeys(id)
	payload := nc.PostOncePayload{Caption: text, Circles: []nc.RoutedCircle{{ID: circle, Name: h.name}}}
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
		t.Fatal(err)
	}
	slip, err := nc.PostKeySlipSeal(keys, 1, id, author, h.ring, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{"id": id, "body": nc.B64(body), "media": hashes, "entries": []any{},
		"slips": []map[string]any{{"circle_id": circle, "epoch": h.ring.CurrentEpoch, "slip": nc.B64(slip)}}}
	if len(small) > 0 {
		out["previews"] = small
	}
	return asPrinted(t, map[string]any{"post": out})
}

// K7: noo-seal no longer seals documents of its own either (`seal --file` goes through the core). phoneDocument is the
// member that sends one in the named-circle tests, as U148's `seal --file` did: a NOOM file, a kind-1 message with `file`.
func phoneDocument(t *testing.T, a *store.Agent, circle, replyTo, path, lang string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, h, err := sealSession(a, circle)
	if err != nil {
		t.Fatal(err)
	}
	blob, key := nc.MediaSeal(b, "application/pdf", 0, nil, nil)
	if _, err := s.c.PutBlob(blob); err != nil {
		t.Fatal(err)
	}
	in, err := nc.SealChatDocument(key, nc.CleanDocumentName(path), lang, replyTo, a.Secrets.AccountID, h.ring, s.me, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	return asPrinted(t, map[string]any{"circle_id": circle, "message": in})
}

// K3: in a build without the core, seal --image and --post refuse, and say why; nothing goes up.
func TestPhotosAndPostsNeedTheCore(t *testing.T) {
	if privateBuilt {
		t.Skip("this build links the core")
	}
	a := &store.Agent{}
	for _, c := range []struct {
		post   bool
		images []string
	}{{true, nil}, {false, []string{"a.png"}}, {true, []string{"a.png"}}} {
		err := seal(a, "c_x", "", c.post, c.images, strings.NewReader("Les maquettes"), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "need the core") {
			t.Fatalf("seal post=%v images=%v: %v", c.post, c.images, err)
		}
	}
	// K7: and seal --file, and private send --file.
	if err := sealDocument(a, "c_x", "a.pdf", "", "", io.Discard); err == nil || !strings.Contains(err.Error(), "need the core") {
		t.Fatalf("seal --file: %v", err)
	}
}

// asPrinted is what seal printed and the agent read back: the JSON, as the tests parsed it before.
func asPrinted(t *testing.T, v map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
