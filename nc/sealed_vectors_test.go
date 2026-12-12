package nc

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// docs/protocol/vectors/sealed-sender.json (I22, docs/privacy/sealed-sender.md): the send pass, delete codes and
// version-2 seals, for NooCore and noo-core to check against. NOO_WRITE_VECTORS=1 writes the file; otherwise the test
// checks it is what this code makes. Signatures are RFC 6979 (deterministic), from the KotlinIdentity of each signer.

type svSeal struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Signer      string `json:"signer"`
	Author      string `json:"author"`
	ServedAs    string `json:"served_as"`
	ID          string `json:"id"`
	AADKey      string `json:"aad_circle_or_post"`
	Epoch       uint64 `json:"epoch_or_generation"`
	Key         string `json:"key"`
	CreatedAtMs int64  `json:"created_at_ms,omitempty"`
	Salt        string `json:"salt"`
	Nonce       string `json:"gcm_nonce"`
	AAD         string `json:"aad"`
	Inner       string `json:"inner_plaintext"`
	Sealed      string `json:"sealed"`
	DeleteCheck string `json:"delete_check,omitempty"`
}

type svRefused struct {
	Name     string `json:"name"`
	Seal     string `json:"seal"`
	ServedAs string `json:"served_as"`
	Error    string `json:"error"`
}

func TestSealedSenderVectors(t *testing.T) {
	salt := bytes.Repeat([]byte{0x5a}, 32)
	nonce := bytes.Repeat([]byte{0xa5}, 12)
	secret := Unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	type passV struct {
		Circle string `json:"circle_id"`
		Epoch  uint64 `json:"epoch"`
		Key    string `json:"epoch_key"`
		Pass   string `json:"send_pass"`
		Check  string `json:"pass_check"`
		Header string `json:"header"`
	}
	type codeV struct {
		ID    string `json:"id"`
		Code  string `json:"code"`
		Check string `json:"delete_check"`
	}
	out := struct {
		About       string      `json:"about"`
		Spec        string      `json:"spec"`
		MadeBy      string      `json:"made_by"`
		Encoding    string      `json:"encoding"`
		SealedAuth  string      `json:"sealed_author_id"`
		Passes      []passV     `json:"send_passes"`
		Secret      string      `json:"delete_secret"`
		Codes       []codeV     `json:"delete_codes"`
		Seals       []svSeal    `json:"seals"`
		Refused     []svRefused `json:"refused"`
		SignerNotes string      `json:"signer_notes"`
	}{
		About: "Sealed sender (I22, protocol 12): the send pass and its check, the Noo-Send-Pass header, delete codes and their checks, " +
			"and EpochSeal version 2 (magic | 0x02 | epoch u32 | salt32 | nonce12 | ciphertext | tag; the AAD's author is \"\") for chat, thread entries, post bodies and post key slips. " +
			"A v2 seal opens only when the server serves it as by sealed_author_id; its author is the one signed inside.",
		Spec:        "docs/privacy/sealed-sender.md §2.1, §2.3, §2.4",
		MadeBy:      "tools/noo-seal/nc/sealed_vectors_test.go (NOO_WRITE_VECTORS=1)",
		Encoding:    "bytes are lowercase hex; text is UTF-8",
		SealedAuth:  SealedAuthorID,
		Secret:      Hex(secret),
		SignerNotes: "signers are device-cards.json devices; signatures are RFC 6979, so a phone whose signer is randomized (CryptoKit) compares the inner plaintext without its last 68 bytes (lp(signature)) and checks that its own seal opens",
	}

	// Send passes: the discussions circle at epochs 1 and 2.
	f := load(t, "discussions.json")
	circle := f.O("circle").S("id")
	for _, e := range []uint64{1, 2} {
		k := f.O("circle").O("epoch_keys").H(map[uint64]string{1: "1", 2: "2"}[e])
		p := SendPass(k, circle, e)
		out.Passes = append(out.Passes, passV{circle, e, Hex(k), Hex(p), Hex(PassCheck(p)), SendPassHeader(circle, e, p)})
	}

	add := func(s svSeal, sealed []byte, inner []byte, binding []byte) svSeal {
		s.Salt, s.Nonce, s.Sealed, s.Inner = Hex(salt), Hex(nonce), Hex(sealed), Hex(inner)
		s.AAD = Hex(EpochSealAAD(sealed[:EpochSealHeaderSize], s.AADKey, binding))
		s.ServedAs = SealedAuthorID
		code := DeleteCode(secret, s.ID)
		s.DeleteCheck = Hex(DeleteCheck(code))
		out.Codes = append(out.Codes, codeV{s.ID, Hex(code), s.DeleteCheck})
		return s
	}
	refuse := func(name string, seal []byte, servedAs, want string, err error) {
		if err == nil || ErrorName(err) != want {
			t.Errorf("%s: want %s, got %v", name, want, err)
		}
		out.Refused = append(out.Refused, svRefused{name, Hex(seal), servedAs, want})
	}

	// Chat: the discussions' first message, sealed at epoch 2.
	log := familyState(t)
	ring := discussionRing(f, 2)
	o := f.Objs("messages")[0]
	signer := o.S("signer")
	chat, err := ChatSealV2(int(o.L("kind")), o.S("id"), o.S("author"), o.S("channel"), o.S("thread"), o.S("ref"), o.H("body"),
		ring, device(t, signer).KotlinIdentity, o.L("created_at_ms"), salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := EpochOpenV2(chat, SealChatMessage, ring, IDAuthorBinding(o.S("id"), ""))
	if err != nil {
		t.Fatal(err)
	}
	m, err := ChatOpen(chat, ring, o.S("id"), SealedAuthorID, log)
	if err != nil || m.Author != o.S("author") {
		t.Fatal("chat v2 opens to its author:", err)
	}
	k2, _ := ring.Key(2)
	out.Seals = append(out.Seals, add(svSeal{Name: "chat", Kind: "NOOH chat message", Signer: signer, Author: o.S("author"), ID: o.S("id"),
		AADKey: circle, Epoch: 2, Key: Hex(k2), CreatedAtMs: o.L("created_at_ms")}, chat, inner, IDAuthorBinding(o.S("id"), "")))
	_, err = ChatOpen(chat, ring, o.S("id"), o.S("author"), log)
	refuse("chat v2 served as by its author", chat, o.S("author"), "bad_format", err)
	_, err = ChatOpen(o.H("sealed"), ring, o.S("id"), SealedAuthorID, log)
	refuse("chat v1 served as sealed", o.H("sealed"), SealedAuthorID, "bad_format", err)
	other, _ := ChatSealV2(int(o.L("kind")), o.S("id"), "a_00000000000000000000000000000abc", o.S("channel"), o.S("thread"), o.S("ref"), o.H("body"),
		ring, device(t, signer).KotlinIdentity, o.L("created_at_ms"), salt, nonce)
	_, err = ChatOpen(other, ring, o.S("id"), SealedAuthorID, log)
	refuse("chat v2 signed by a card that isn't the named author's", other, SealedAuthorID, "bad_signature", err)

	// A thread entry: quotes-and-reactions.json's first entry.
	q := newQuotes(t)
	keys := q.keys()
	e := q.q.Objs("entries")[0]
	entry, err := ThreadEntrySealV2(int(e.L("kind")), e.S("id"), e.S("author"), e.S("via"), e.S("ref"), e.H("body"), keys,
		q.device(e.S("signer")).KotlinIdentity, e.L("created_at_ms"), salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	inner, _ = EpochOpenV2(entry, SealThreadEntry, keys, IDAuthorBinding(e.S("id"), ""))
	te, err := ThreadEntryOpen(entry, keys, e.S("id"), SealedAuthorID, q.logs())
	if err != nil || te.Author != e.S("author") {
		t.Fatal("entry v2 opens to its author:", err)
	}
	pk, _ := keys.Key(1)
	out.Seals = append(out.Seals, add(svSeal{Name: "thread entry", Kind: "NOOR thread entry", Signer: e.S("signer"), Author: e.S("author"), ID: e.S("id"),
		AADKey: q.postID(), Epoch: 1, Key: Hex(pk), CreatedAtMs: e.L("created_at_ms")}, entry, inner, IDAuthorBinding(e.S("id"), "")))
	_, err = ThreadEntryOpen(entry, keys, e.S("id"), e.S("author"), q.logs())
	refuse("entry v2 served as by its author", entry, e.S("author"), "bad_format", err)

	// A post: post-once.json's, its body and the Famille slip.
	v := newPostOnce(t)
	post := v.file.O("post")
	postID := post.S("post_id")
	payload, _ := DecodePostOncePayload([]byte(post.S("payload_json")))
	postKeys := v.postKeys(1)
	body, err := PostBodySealV2(payload, postKeys, "a_claire", v.device("claire-phone").KotlinIdentity, post.L("created_at_ms"), salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	inner, _ = EpochOpenV2(body, SealPostBody, postKeys, PostBodyBinding(""))
	bk, _ := postKeys.Key(1)
	out.Seals = append(out.Seals, add(svSeal{Name: "post body", Kind: "NOOB post body", Signer: "claire-phone", Author: "a_claire", ID: postID,
		AADKey: postID, Epoch: 1, Key: Hex(bk), CreatedAtMs: post.L("created_at_ms")}, body, inner, PostBodyBinding("")))
	fam := v.ring("family")
	slip, err := PostKeySlipSealV2(postKeys, 1, postID, fam, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	inner, _ = EpochOpenV2(slip, SealPostKeySlip, fam, IDAuthorBinding(postID, ""))
	opened, err := PostKeySlipOpen(slip, postID, SealedAuthorID, fam)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PostBodyOpen(body, opened, SealedAuthorID, familyState(t))
	if err != nil || p.Author != "a_claire" {
		t.Fatal("post v2 opens to its author:", err)
	}
	fk, _ := fam.Key(fam.CurrentEpoch)
	s := svSeal{Name: "post key slip (Famille)", Kind: "NOOW post key slip", Author: "", ID: postID, AADKey: fam.CircleID, Epoch: fam.CurrentEpoch,
		Key: Hex(fk), Salt: Hex(salt), Nonce: Hex(nonce), Sealed: Hex(slip), Inner: Hex(inner), ServedAs: SealedAuthorID}
	s.AAD = Hex(EpochSealAAD(slip[:EpochSealHeaderSize], fam.CircleID, IDAuthorBinding(postID, "")))
	out.Seals = append(out.Seals, s)
	_, err = PostBodyOpen(body, postKeys, "a_claire", familyState(t))
	refuse("post body v2 served as by its author", body, "a_claire", "bad_format", err)
	_, err = PostBodyOpen(post.H("sealed"), postKeys, SealedAuthorID, familyState(t))
	refuse("post body v1 served as sealed", post.H("sealed"), SealedAuthorID, "bad_format", err)
	_, err = PostKeySlipOpen(slip, postID, "a_claire", fam)
	refuse("slip v2 served as by its author", slip, "a_claire", "bad_format", err)

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join(vectorsDir, "sealed-sender.json")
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
