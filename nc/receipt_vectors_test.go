package nc

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// docs/protocol/vectors/sealed-receipts.json (sealed sender step 2b): « vu » as sealed receipts (NORC, version 2 only; a story « vu » as NOSV, to the author only),
// for NooCore and noo-core to check against. NOO_WRITE_VECTORS=1 writes the file; otherwise the test checks it is what
// this code makes. Signatures are RFC 6979 (deterministic), from the KotlinIdentity of each signer.

type rvSeal struct {
	Name     string `json:"name"`
	Kind     int    `json:"kind"`
	Signer   string `json:"signer"`
	Author   string `json:"author"`
	Target   string `json:"target"`
	Circle   string `json:"circle_id"`
	UpTo     string `json:"up_to"`
	UpToAtMs int64  `json:"up_to_at_ms"`
	Epoch    uint64 `json:"epoch"`
	Key      string `json:"epoch_key"`
	Salt     string `json:"salt"`
	Nonce    string `json:"gcm_nonce"`
	AAD      string `json:"aad"`
	Inner    string `json:"inner_plaintext"`
	Sealed   string `json:"sealed"`
}

type svView struct {
	Name         string   `json:"name"`
	Signer       string   `json:"signer"`
	Viewer       string   `json:"viewer"`
	Post         string   `json:"post_id"`
	Circle       string   `json:"circle_id"`
	AuthorSigner string   `json:"author_phone"`
	AuthorPhones []string `json:"author_agreement_keys"`
	Sender       string   `json:"sender_private_key"`
	Ephemerals   []string `json:"hpke_ephemeral_private_keys"`
	Info         string   `json:"hpke_info"`
	Sealed       string   `json:"sealed"`
}

type rvRefused struct {
	Name   string `json:"name"`
	Seal   string `json:"seal"`
	Target string `json:"served_for_target"`
	Error  string `json:"error"`
}

func TestSealedReceiptVectors(t *testing.T) {
	salt := bytes.Repeat([]byte{0x5a}, 32)
	nonce := bytes.Repeat([]byte{0xa5}, 12)
	out := struct {
		About       string      `json:"about"`
		Spec        string      `json:"spec"`
		MadeBy      string      `json:"made_by"`
		Encoding    string      `json:"encoding"`
		Seals       []rvSeal    `json:"seals"`
		Refused     []rvRefused `json:"refused"`
		StoryViews  []svView    `json:"story_views"`
		ViewRefused []rvRefused `json:"story_views_refused"`
		SignerNotes string      `json:"signer_notes"`
	}{
		About: "Sealed receipts (sealed sender step 2b). A chat read mark (kind 1) is EpochSeal version 2 \"NORC\", " +
			"info \"noo.receipt.v1\", binding string(target) | \"\". Inner: u8 1 | u8 kind | string target | string circle | string author | " +
			"string up_to | u64 up_to_at_ms | lp(card) | lp(sig), sig over \"noo.receipt-sig.v1\" | epoch u32 | prefix; target = the " +
			"circle id, up_to = an m_ message or an r_ reply, up_to_at_ms = that message's time. A story « vu » is \"NOSV\", sealed to the " +
			"author's phones only: \"NOSV\" | 1 | sender pk 32 | u8 n (4..6) | n × (enc 32 | u32 len | ct), RFC 9180 auth mode from a fresh " +
			"sender key, info \"noo.story-view.v1|\" + post id; padding copies are HKDF(sender key, \"noo.story-view-pad.v1|\" + i); inner " +
			"u8 1 | u8 2 | string post | string circle | string viewer | lp(card) | lp(sig), sig over \"noo.story-view-sig.v1\" | prefix.",
		Spec:        "docs/privacy/sealed-sender.md, step 2b (I22 forum 102, 104, 111)",
		MadeBy:      "tools/noo-seal/nc/receipt_vectors_test.go (NOO_WRITE_VECTORS=1)",
		Encoding:    "bytes are lowercase hex; text is UTF-8",
		SignerNotes: "signers are device-cards.json devices; signatures are RFC 6979, so a phone whose signer is randomized (CryptoKit) compares the inner plaintext without its last 68 bytes (lp(signature)) and checks that its own seal opens",
	}
	refuseView := func(name string, seal []byte, post, want string, err error) {
		if err == nil || ErrorName(err) != want {
			t.Errorf("%s: want %s, got %v", name, want, err)
		}
		out.ViewRefused = append(out.ViewRefused, rvRefused{name, Hex(seal), post, want})
	}
	refuse := func(name string, seal []byte, target, want string, err error) {
		if err == nil || ErrorName(err) != want {
			t.Errorf("%s: want %s, got %v", name, want, err)
		}
		out.Refused = append(out.Refused, rvRefused{name, Hex(seal), target, want})
	}

	f := load(t, "discussions.json")
	circle := f.O("circle").S("id")
	log := familyState(t)
	ring := discussionRing(f, 2)
	k2, _ := ring.Key(2)
	o := f.Objs("messages")[0]
	signer, author_ := o.S("signer"), o.S("author")
	id := device(t, signer).KotlinIdentity
	postID := "p_" + Hex(bytes.Repeat([]byte{0x0b}, 16))

	for _, c := range []struct {
		name         string
		kind         int
		target, upTo string
		at           int64
	}{
		{"read mark", ReceiptRead, circle, o.S("id"), o.L("created_at_ms")},
		{"read mark in an older 1:1 (a reply)", ReceiptRead, circle, "r_" + Hex(bytes.Repeat([]byte{0x0d}, 16)), 1793125960000},
	} {
		sealed, err := ReceiptSeal(c.kind, c.target, author_, c.upTo, c.at, ring, id, salt, nonce)
		if err != nil {
			t.Fatal(c.name, err)
		}
		inner, err := EpochOpenV2(sealed, SealReceipt, ring, IDAuthorBinding(c.target, ""))
		if err != nil {
			t.Fatal(c.name, err)
		}
		r, err := ReceiptOpen(sealed, ring, c.target, log)
		if err != nil || r.Author != author_ || r.Kind != c.kind || r.UpTo != c.upTo || r.UpToAtMs != c.at {
			t.Fatal(c.name, "opens to its reader:", err)
		}
		out.Seals = append(out.Seals, rvSeal{Name: c.name, Kind: c.kind, Signer: signer, Author: author_, Target: c.target, Circle: circle,
			UpTo: c.upTo, UpToAtMs: c.at, Epoch: 2, Key: Hex(k2), Salt: Hex(salt), Nonce: Hex(nonce),
			AAD: Hex(EpochSealAAD(sealed[:EpochSealHeaderSize], circle, IDAuthorBinding(c.target, ""))), Inner: Hex(inner), Sealed: Hex(sealed)})
	}

	other, err := ReceiptSeal(ReceiptRead, circle, "a_00000000000000000000000000000abc", o.S("id"), o.L("created_at_ms"), ring, id, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ReceiptOpen(other, ring, circle, log)
	refuse("receipt signed by a card that isn't the named reader's", other, circle, "bad_signature", err)

	// A version-1 header on a receipt: never valid.
	v1, err := EpochSeal([]byte{1}, SealReceipt, ring, IDAuthorBinding(circle, ""), salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ReceiptOpen(v1, ring, circle, log)
	refuse("receipt with a version-1 header", v1, circle, "bad_format", err)

	// A story « vu » (NOSV), sealed to the author's phones: Mamie saw Claire's story through the circle.
	author := device(t, "claire-phone").KotlinIdentity
	sender := bytes.Repeat([]byte{0x31}, 32)
	eph := bytes.Repeat([]byte{0x32}, 32)
	view, err := StoryViewSeal(postID, circle, author_, id, []DevicePublicKey{author.PublicKey}, sender, [][]byte{eph})
	if err != nil {
		t.Fatal(err)
	}
	logFor := func(c string) *MembershipState {
		if c == circle {
			return log
		}
		return nil
	}
	r, err := StoryViewOpen(view, postID, author, logFor)
	if err != nil || r.Author != author_ || r.CircleID != circle {
		t.Fatal("story view opens to its viewer:", err)
	}
	out.StoryViews = append(out.StoryViews, svView{Name: "story seen", Signer: signer, Viewer: author_, Post: postID, Circle: circle,
		AuthorSigner: "claire-phone", AuthorPhones: []string{Hex(author.PublicKey[:])}, Sender: Hex(sender), Ephemerals: []string{Hex(eph)},
		Info: string(StoryViewInfo(postID)), Sealed: Hex(view)})
	_, err = StoryViewOpen(view, postID, device(t, "mamie-phone").KotlinIdentity, logFor)
	refuseView("story view opened by a phone that isn't the author's", view, postID, "decryption_failed", err)
	otherPost := "p_" + Hex(bytes.Repeat([]byte{0x0c}, 16))
	_, err = StoryViewOpen(view, otherPost, author, logFor)
	refuseView("story view served for another post", view, otherPost, "decryption_failed", err)
	forged, _ := StoryViewSeal(postID, circle, "a_00000000000000000000000000000abc", id, []DevicePublicKey{author.PublicKey}, sender, [][]byte{eph})
	_, err = StoryViewOpen(forged, postID, author, logFor)
	refuseView("story view signed by a card that isn't the named viewer's", forged, postID, "bad_signature", err)

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join(vectorsDir, "sealed-receipts.json")
	if os.Getenv("NOO_WRITE_VECTORS") == "1" {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	had, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(had, b) {
		t.Fatalf("%s is not what this code makes: run with NOO_WRITE_VECTORS=1 (%v)", path, err)
	}
}
