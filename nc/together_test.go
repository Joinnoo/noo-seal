package nc

import (
	"bytes"
	"reflect"
	"testing"
)

// D21: polls and lists in a chat, against vectors/together.json (made by NooCore's TogetherVectors.swift).
func TestTogetherVectors(t *testing.T) {
	v := load(t, "together.json")
	var msgs []*ChatMessage
	bodies := map[string][]byte{}
	for _, raw := range v["messages"].([]any) {
		m := J(raw.(map[string]any))
		msgs = append(msgs, &ChatMessage{Kind: int(m.L("kind")), ID: m.S("id"), Author: m.S("author"), Ref: m.S("ref"),
			CreatedAtMillis: m.L("created_ms"), Body: m.H("body")})
		bodies[m.S("name")] = m.H("body")
		if ChatIsLoud(int(m.L("kind"))) != m.B("loud") {
			t.Errorf("%s: loud", m.S("name"))
		}
	}
	// The fold: each tool's state, byte for byte.
	states := ChatToolsFold(msgs)
	want := J(v["fold"].(map[string]any))["tools"].(map[string]any)
	if len(states) != len(want) {
		t.Fatalf("%d tools, want %d", len(states), len(want))
	}
	for id, w := range want {
		if got := string(states[id].JSON()); got != w.(string) {
			t.Errorf("%s:\n got %s\nwant %s", id, got, w)
		}
	}
	// The cards.
	p := J(v["poll"].(map[string]any))
	poll := PollOf(states[p.S("id")])
	wantVotes := [][]string{}
	for _, o := range p["votes"].([]any) {
		names := []string{}
		for _, a := range o.([]any) {
			names = append(names, a.(string))
		}
		wantVotes = append(wantVotes, names)
	}
	for i := range poll.Votes {
		if poll.Votes[i] == nil {
			poll.Votes[i] = []string{}
		}
	}
	if poll == nil || poll.Question != p.S("question") || !reflect.DeepEqual(poll.Votes, wantVotes) || poll.Closed != p.B("closed") ||
		!reflect.DeepEqual(poll.Options, []string{"Oui", "Non"}) || poll.Choice("a_papa") != 0 || poll.Choice("a_nathalie") != -1 {
		t.Errorf("poll %+v", poll)
	}
	l := J(v["list"].(map[string]any))
	list := ChecklistOf(states[l.S("id")])
	var items []ChecklistItem
	for _, raw := range l["items"].([]any) {
		it := J(raw.(map[string]any))
		by, _ := it.SOr("done_by")
		items = append(items, ChecklistItem{Key: it.S("key"), Text: it.S("text"), DoneBy: by})
	}
	if list == nil || list.Title != l.S("title") || !reflect.DeepEqual(list.Items, items) {
		t.Errorf("list %+v", list)
	}
	// The writers: the same bytes as the phones.
	same := func(name string, got []byte, err error) {
		t.Helper()
		if err != nil || !bytes.Equal(got, bodies[name]) {
			t.Errorf("%s: %s (%v), want %s", name, got, err, bodies[name])
		}
	}
	b, err := PollBody("Dimanche midi chez Mamie ?", nil)
	same("claire-asks", b, err)
	same("papa-says-yes", VoteBody(0), nil)
	same("hugo-says-no", VoteBody(1), nil)
	same("nathalie-takes-it-back", VoteBody(-1), nil)
	same("claire-closes", CloseBody(true), nil)
	b, err = ListBody("Qui apporte quoi", []string{"Le fromage", "Le pain", "Le vin"})
	same("nathalie-lists", b, err)
	b, err = TickBody("000", true)
	same("hugo-ticks-the-cheese", b, err)
	b, err = TickBody("000", false)
	same("nathalie-unticks-the-cheese", b, err)
	b, err = ItemBody("1764000000620-a1b2c3", "Les cornichons")
	same("papa-adds-gherkins", b, err)
	b, err = ItemBody("002", "")
	same("claire-removes-the-wine", b, err)
	// Refused input.
	if _, err := PollBody("Deux\nlignes", nil); err == nil {
		t.Error("a question on two lines")
	}
	if _, err := PollBody("Q ?", []string{"Seul"}); err == nil {
		t.Error("one option")
	}
	if _, err := TickBody("BAD KEY", true); err == nil {
		t.Error("a bad key")
	}
}

// What an agent seals opens as the phones' kinds, loud for a new tool and quiet for an update.
func TestSealTogether(t *testing.T) {
	f := load(t, "discussions.json")
	st, ring := familyState(t), discussionRing(f, 2)
	first := f.Objs("messages")[0]
	author, dev := first.S("author"), device(t, first.S("signer")).KotlinIdentity
	body, _ := PollBody("On mange où ?", []string{"Chez Mamie", "Au resto"})
	in, err := SealChatTool(body, author, ring, dev, 1764000000000)
	if err != nil || !in.Loud {
		t.Fatal(err, in.Loud)
	}
	sealed, _ := Unb64(in.Ciphertext)
	m, err := ChatOpen(sealed, ring, in.ID, author, st)
	if err != nil || m.Kind != ChatKindTool || !bytes.Equal(m.Body, body) {
		t.Fatal(err)
	}
	up, err := SealChatToolUpdate(in.ID, VoteBody(1), author, ring, dev, 1764000000100)
	if err != nil || up.Loud {
		t.Fatal(err, up.Loud)
	}
	sealedUp, _ := Unb64(up.Ciphertext)
	u, err := ChatOpen(sealedUp, ring, up.ID, author, st)
	if err != nil || u.Kind != ChatKindToolUpdate || u.Ref != in.ID {
		t.Fatal(err)
	}
	p := PollOf(ChatToolsFold([]*ChatMessage{m, u})[in.ID])
	if p == nil || p.Choice(author) != 1 {
		t.Fatalf("%+v", p)
	}
	if _, err := SealChatToolUpdate("not-an-id", VoteBody(0), author, ring, dev, 1); err == nil {
		t.Error("an update on no message id")
	}
}
