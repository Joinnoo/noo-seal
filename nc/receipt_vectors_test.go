package nc

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// docs/protocol/vectors/sealed-receipts.json (sealed sender step 2b): « vu » as sealed receipts (NOOK, version 2 only),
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
		SignerNotes string      `json:"signer_notes"`
	}{
		About: "Sealed receipts (sealed sender step 2b): a read mark (kind 1) or a story « vu » (kind 2) as EpochSeal version 2 \"NOOK\", " +
			"info \"noo.receipt.v1\", binding string(target) | \"\". Inner: u8 1 | u8 kind | string target | string circle | string author | " +
			"string up_to | u64 up_to_at_ms | lp(card) | lp(sig), sig over \"noo.receipt-sig.v1\" | epoch u32 | prefix. Kind 1: target = the " +
			"circle id, up_to = a message id, up_to_at_ms = that message's time. Kind 2: target = the post id, up_to = \"\", up_to_at_ms = 0.",
		Spec:        "docs/privacy/sealed-sender.md, step 2b (I22 forum 102)",
		MadeBy:      "tools/noo-seal/nc/receipt_vectors_test.go (NOO_WRITE_VECTORS=1)",
		Encoding:    "bytes are lowercase hex; text is UTF-8",
		SignerNotes: "signers are device-cards.json devices; signatures are RFC 6979, so a phone whose signer is randomized (CryptoKit) compares the inner plaintext without its last 68 bytes (lp(signature)) and checks that its own seal opens",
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
	signer, author := o.S("signer"), o.S("author")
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
		{"story seen", ReceiptStorySeen, postID, "", 0},
	} {
		sealed, err := ReceiptSeal(c.kind, c.target, author, c.upTo, c.at, ring, id, salt, nonce)
		if err != nil {
			t.Fatal(c.name, err)
		}
		inner, err := EpochOpenV2(sealed, SealReceipt, ring, IDAuthorBinding(c.target, ""))
		if err != nil {
			t.Fatal(c.name, err)
		}
		r, err := ReceiptOpen(sealed, ring, c.target, log)
		if err != nil || r.Author != author || r.Kind != c.kind || r.UpTo != c.upTo || r.UpToAtMs != c.at {
			t.Fatal(c.name, "opens to its reader:", err)
		}
		out.Seals = append(out.Seals, rvSeal{Name: c.name, Kind: c.kind, Signer: signer, Author: author, Target: c.target, Circle: circle,
			UpTo: c.upTo, UpToAtMs: c.at, Epoch: 2, Key: Hex(k2), Salt: Hex(salt), Nonce: Hex(nonce),
			AAD: Hex(EpochSealAAD(sealed[:EpochSealHeaderSize], circle, IDAuthorBinding(c.target, ""))), Inner: Hex(inner), Sealed: Hex(sealed)})
		if c.kind == ReceiptStorySeen {
			_, err = ReceiptOpen(sealed, ring, "p_"+Hex(bytes.Repeat([]byte{0x0c}, 16)), log)
			refuse("story receipt served for another post", sealed, "p_"+Hex(bytes.Repeat([]byte{0x0c}, 16)), "decryption_failed", err)
		}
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

	// A story receipt that carries a time of seeing.
	w := NewWriter().U8(1).U8(ReceiptStorySeen).String(postID).String(circle).String(author).String("").U64(1).LP(id.Card.Encoded())
	signed := w.Data()
	timed, _ := EpochSealV2(NewWriter().Bytes(signed).LP(id.Sign(ReceiptSignedBytes(signed, 2))).Data(), SealReceipt, ring,
		IDAuthorBinding(postID, ""), salt, nonce)
	_, err = ReceiptOpen(timed, ring, postID, log)
	refuse("story receipt with a time of seeing", timed, postID, "bad_format", err)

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
