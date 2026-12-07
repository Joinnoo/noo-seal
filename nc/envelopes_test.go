package nc

import (
	"bytes"
	"strings"
	"testing"
)

func strp(s string) *string { return &s }

func TestPostEnvelopeVectors(t *testing.T) {
	file := load(t, "post-envelope.json")
	members := familyState(t)
	for _, o := range file.Objs("cases") {
		name := o.S("name")
		signer := device(t, o.S("signer"))
		ring := NewCircleKeyringWith(o.S("circle_id"), map[uint64][]byte{o.U("epoch"): o.H("epoch_key")}, o.U("epoch"), nil)
		payload, err := DecodePostPayload([]byte(o.S("payload_json")))
		if err != nil {
			t.Fatal(name, err)
		}
		eq(t, o.S("payload_json"), string(payload.Encoded()), name+" payload json")
		sealed, err := PostEnvelopeSeal(payload, ring, o.S("author"), signer.Identity, o.L("created_at_ms"), o.H("post_nonce"), o.H("salt"), o.H("gcm_nonce"))
		if err != nil {
			t.Fatal(name, err)
		}
		eqHex(t, o.S("sealed"), sealed, name+" sealed")
		inner, err := EpochOpen(sealed, SealPost, ring, []byte(o.S("author")))
		if err != nil {
			t.Fatal(name, err)
		}
		eqHex(t, o.S("inner_plaintext"), inner, name+" inner")
		eqHex(t, o.S("aad"), EpochSealAAD(sealed[:EpochSealHeaderSize], o.S("circle_id"), []byte(o.S("author"))), name+" aad")
		eqHex(t, o.S("signed_bytes"), PostSignedBytes(inner[:len(inner)-4-64], o.S("circle_id"), o.U("epoch")), name+" signed")
		eqHex(t, o.S("signature"), inner[len(inner)-64:], name+" signature")
		opened, err := PostEnvelopeOpen(o.H("sealed"), ring, o.S("author"), members)
		if err != nil {
			t.Fatalf("%s open: %v", name, err)
		}
		eq(t, o.S("payload_json"), string(opened.Payload.Encoded()), name+" open")
		eq(t, o.L("created_at_ms"), opened.CreatedAtMillis, name+" at")
		eqHex(t, o.S("post_nonce"), opened.Nonce, name+" nonce")
		eq(t, true, opened.Signer.Card.Equal(signer.Identity.Card), name+" signer")
		// What an Android phone with the same keys seals (RFC 6979, fresh salt and nonces) opens the same.
		mine, err := PostEnvelopeSeal(payload, ring, o.S("author"), signer.KotlinIdentity, o.L("created_at_ms"), nil, nil, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		back, err := PostEnvelopeOpen(mine, ring, o.S("author"), members)
		eq(t, true, err == nil && string(back.Payload.Encoded()) == o.S("payload_json"), name+" RFC 6979")
	}
	for _, o := range file.Objs("refused") {
		ring := NewCircleKeyringWith(o.S("circle_id"), map[uint64][]byte{1: o.H("epoch_key")}, 1, nil)
		_, err := PostEnvelopeOpen(o.H("sealed"), ring, o.S("author_named_by_server"), members)
		fails(t, strings.SplitN(o.S("error"), " ", 2)[0], err, o.S("name"))
	}
}

func TestMediaVectors(t *testing.T) {
	for _, o := range load(t, "media.json").Objs("cases") {
		name := o.S("name")
		plain := make([]byte, o.L("length"))
		for i := range plain {
			plain[i] = byte(i % 251)
		}
		blob, key := MediaSeal(plain, o.S("content_type"), int(o.L("chunk_size")), o.H("file_key"), nil)
		if o.Has("blob") {
			eqHex(t, o.S("blob"), blob, name+" blob")
		} else {
			eq(t, o.L("blob_length"), int64(len(blob)), name+" length")
			head, tail := o.S("blob_head"), o.S("blob_tail")
			eqHex(t, head, blob[:len(head)/2], name+" head")
			eqHex(t, tail, blob[len(blob)-len(tail)/2:], name+" tail")
		}
		eq(t, o.S("sha256"), key.Sha256, name+" sha")
		eq(t, o.S("media_key_json"), string(SwiftJSON(key.JSON())), name+" key json")
		v, _ := ParseJSON([]byte(o.S("media_key_json")))
		back, err := MediaKeyFromJSON(v)
		eq(t, true, err == nil && back.Equal(key), name+" key back")
		got, err := MediaOpen(blob, key)
		eq(t, true, err == nil && bytes.Equal(got, plain), name+" open")
	}
}

func TestRefusedVectors(t *testing.T) {
	file := load(t, "refused.json")
	ring := func(id string) *CircleKeyring {
		return NewCircleKeyringWith(id, map[uint64][]byte{1: file.H("epoch_key_1"), 2: file.H("epoch_key_2")}, 2, nil)
	}
	for _, o := range file.Objs("seals") {
		kind := SealCircleMeta
		if o.S("kind") == "post" {
			kind = SealPost
		}
		var binding []byte
		if b, ok := o.SOr("binding"); ok {
			binding = []byte(b)
		}
		_, err := EpochOpen(o.H("sealed"), kind, ring(o.S("circle_id")), binding)
		fails(t, o.S("error"), err, o.S("name"))
	}
	for _, o := range file.Objs("blobs") {
		key := MediaKey{Sha256: o.S("sha256"), FileKey: o.H("file_key"), ContentType: "image/jpeg", PlaintextSize: o.L("plaintext_size")}
		_, err := MediaOpen(o.H("blob"), key)
		fails(t, o.S("error"), err, o.S("name"))
	}
}

func TestEverySealIsFresh(t *testing.T) {
	ring := NewCircleKeyringWith("c_aaaa", map[uint64][]byte{1: RandomBytes(32)}, 1, nil)
	meta := CircleMeta{Name: "Family"}
	seen := map[string]bool{}
	for i := 0; i < 32; i++ {
		s, err := meta.Seal(ring, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		seen[Hex(s[9:EpochSealHeaderSize])] = true
		seen[Hex(s[EpochSealHeaderSize:EpochSealHeaderSize+12])] = true
		_, k := MediaSeal([]byte("same photo"), "image/jpeg", 0, nil, nil)
		seen[Hex(k.FileKey)] = true
	}
	eq(t, 96, len(seen), "salts, nonces and file keys all fresh")
}

func TestFromKotlinMetaPostMedia(t *testing.T) {
	f := load(t, "from-kotlin.json")
	ring := NewCircleKeyringWith(f.S("circle_id"), map[uint64][]byte{1: f.H("epoch_key")}, 1, nil)
	m := f.O("circle_meta")
	meta, err := OpenCircleMeta(m.H("sealed"), ring)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, m.S("plaintext_json"), string(meta.Encoded()), "kotlin meta")
	// The Kotlin log adds Mamie and Papa's phone; only the signer's card matters here.
	s := NewMembershipState()
	p := f.O("post")
	papa := device(t, p.S("signer")).Identity.Card
	s.EverAdded[papa.Fingerprint()] = Membership{Account: p.S("author"), Card: papa}
	post, err := PostEnvelopeOpen(p.H("sealed"), ring, p.S("author"), s)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, p.S("payload_json"), string(post.Payload.Encoded()), "kotlin post")
	eq(t, p.L("created_at_ms"), post.CreatedAtMillis, "kotlin post at")
	_, err = PostEnvelopeOpen(p.H("sealed"), ring, p.S("author"), NewMembershipState())
	fails(t, "", err, "kotlin post, signer unknown")
	md := f.O("media")
	v, _ := ParseJSON([]byte(md.S("media_key_json")))
	key, err := MediaKeyFromJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	got, err := MediaOpen(md.H("blob"), key)
	eq(t, true, err == nil && bytes.Equal(got, md.H("plaintext")), "kotlin media")
	eq(t, md.S("media_key_json"), string(SwiftJSON(key.JSON())), "kotlin media key json")
}
