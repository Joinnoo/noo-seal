package nc

import (
	"bytes"
	"testing"
)

// discussionRing holds the Famille epochs up to current.
func discussionRing(f J, current uint64) *CircleKeyring {
	k := f.O("circle").O("epoch_keys")
	keys := map[uint64][]byte{1: k.H("1")}
	if current == 2 {
		keys[2] = k.H("2")
	}
	return NewCircleKeyringWith(f.O("circle").S("id"), keys, current, nil)
}

func TestDiscussionMessages(t *testing.T) {
	f := load(t, "discussions.json")
	log := familyState(t)
	ring := discussionRing(f, 2)
	for _, o := range f.Objs("messages") {
		name := o.S("name")
		epoch := o.U("epoch")
		sealRing := discussionRing(f, epoch)
		signer := device(t, o.S("signer"))
		sealed, err := ChatSeal(int(o.L("kind")), o.S("id"), o.S("author"), o.S("channel"), o.S("thread"), o.S("ref"), o.H("body"),
			sealRing, signer.Identity, o.L("created_at_ms"), o.H("salt"), o.H("gcm_nonce"))
		if err != nil {
			t.Errorf("%s seal: %v", name, err)
			continue
		}
		eqHex(t, o.S("sealed"), sealed, name+" sealed")
		binding := IDAuthorBinding(o.S("id"), o.S("author"))
		inner, err := EpochOpen(sealed, SealChatMessage, ring, binding)
		if err != nil {
			t.Fatal(name, err)
		}
		eqHex(t, o.S("inner_plaintext"), inner, name+" inner")
		eq(t, 0, len(inner)%256, name+" padded to 256")
		eqHex(t, o.S("signed_bytes"), ChatSignedBytes(inner[:len(inner)-4-64], epoch), name+" signed")
		eqHex(t, o.S("signature"), inner[len(inner)-64:], name+" signature")
		eqHex(t, o.S("aad"), EpochSealAAD(sealed[:EpochSealHeaderSize], ring.CircleID, binding), name+" aad")
		m, err := ChatOpen(o.H("sealed"), ring, o.S("id"), o.S("author"), log)
		if err != nil {
			t.Errorf("%s open: %v", name, err)
			continue
		}
		eqHex(t, o.S("body"), m.Body, name+" body")
		eq(t, epoch, m.Epoch, name+" epoch")
		eq(t, o.B("loud"), m.Loud(), name+" loud")
		eq(t, o.L("created_at_ms"), m.CreatedAtMillis, name+" at")
		eq(t, o.S("channel")+"|"+o.S("thread")+"|"+o.S("ref"), m.Channel+"|"+m.Thread+"|"+m.Ref, name+" fields")
		eq(t, true, m.Card.Equal(signer.Identity.Card), name+" card")
		mine, err := ChatSeal(m.Kind, m.ID, m.Author, m.Channel, m.Thread, m.Ref, m.Body, sealRing, signer.KotlinIdentity, m.CreatedAtMillis, nil, nil)
		if err != nil {
			t.Fatal(name, err)
		}
		back, err := ChatOpen(mine, ring, m.ID, m.Author, log)
		eq(t, true, err == nil && bytes.Equal(back.Body, m.Body), name+" RFC 6979")
		_, err = ChatOpen(o.H("sealed"), ring, "m_00000000000000000000000000000000", o.S("author"), log)
		fails(t, "decryption_failed", err, name+" other id")
	}
}

func TestDiscussionRefused(t *testing.T) {
	f := load(t, "discussions.json")
	log := familyState(t)
	k := f.O("circle").O("epoch_keys")
	for _, o := range f.Objs("refused") {
		ring := NewCircleKeyringWith(o.S("circle_id"), map[uint64][]byte{1: k.H("1"), 2: k.H("2")}, 2, nil)
		state := log
		if o.S("circle_id") != f.O("circle").S("id") {
			state = NewMembershipState() // another circle: refused before any signer is looked up
		}
		_, err := ChatOpen(o.H("sealed"), ring, o.S("id"), o.S("author"), state)
		fails(t, o.S("error"), err, o.S("name"))
	}
}

func channelsOf(list []J) []ChatChannel {
	var out []ChatChannel
	for _, o := range list {
		c := ChatChannel{ID: o.S("id"), Name: o.S("name")}
		if s, ok := o.SOr("colour"); ok {
			c.Colour = &s
		}
		out = append(out, c)
	}
	return out
}

func sameChannels(a, b []ChatChannel) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

func TestDiscussionChannels(t *testing.T) {
	f := load(t, "discussions.json")
	c := f.O("channels")
	ring := discussionRing(f, 2)
	meta, err := DecodeCircleMeta([]byte(c.S("meta_json")))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, true, sameChannels(channelsOf(c.Objs("meta")), meta.Channels), "meta channels")
	eq(t, c.S("meta_json"), string(meta.Encoded()), "meta json")
	sealed, err := meta.Seal(ring, c.H("salt"), c.H("gcm_nonce"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, c.S("sealed"), sealed, "meta sealed")
	back, err := OpenCircleMeta(c.H("sealed"), ring)
	eq(t, true, err == nil && back.Equal(meta), "meta open")
	dropped := meta
	dropped.Channels = nil
	eq(t, c.S("dropped_meta_json"), string(dropped.Encoded()), "an older phone's rewrite drops them")
	lenient, err := DecodeCircleMeta([]byte(c.S("lenient_json")))
	if err != nil {
		t.Fatal("lenient", err)
	}
	eq(t, true, sameChannels(channelsOf(c.Objs("lenient_valid")), ChatChannelsValid(lenient.Channels)), "lenient")
	for _, n := range c.Objs("names") {
		eq(t, n.B("valid"), ChatChannelNameValid(n.S("name")), "name "+n.S("name"))
	}
	for _, m := range c.Objs("merges") {
		eq(t, true, sameChannels(channelsOf(m.Objs("shown")), ChatChannelsMerge(channelsOf(m.Objs("meta")), channelsOf(m.Objs("remembered")))), m.S("name"))
	}
	id := "ch_11111111111111111111111111111111"
	added, ok := ChatChannelsAdding("vacances", strp("leaf"), meta, nil, id)
	eq(t, true, ok && added.Channels[len(added.Channels)-1].Equal(ChatChannel{ID: id, Name: "vacances", Colour: strp("leaf")}), "adding")
	eq(t, true, ok && added.Name == meta.Name, "adding keeps the name")
	for _, n := range []string{"NOËL", "général", "Général", "GENERAL", "general", "général", "", " x", "a\nb"} {
		_, ok = ChatChannelsAdding(n, nil, meta, nil, id)
		eq(t, false, ok, "adding "+n)
	}
	_, ok = ChatChannelsAdding("généralités", nil, meta, nil, id)
	eq(t, true, ok, "adding généralités")
	_, ok = ChatChannelsAdding("x", strp("purple"), meta, nil, id)
	eq(t, false, ok, "unknown colour")
}

func TestChatBodiesAndSealText(t *testing.T) {
	b, err := ChatMessageBody("  Salut ", []string{"a_papa", "a_claire", "a_papa"}, false)
	eq(t, true, err == nil, "body")
	eq(t, `{"mentions":["a_claire","a_papa"],"text":"Salut"}`, string(b), "mentions sorted, once each")
	_, err = ChatMessageBody("   ", nil, false)
	fails(t, "bad_entry", err, "empty")
	_, err = ChatMessageBody("Salut", []string{"Papa"}, false)
	fails(t, "bad_entry", err, "not an account")
	// What noo-seal sends: a text, replying to a message or not, opens back the same; a reply is a quote (ref), never a
	// thread (U125).
	f := load(t, "discussions.json")
	ring := discussionRing(f, 2)
	claire := device(t, "claire-phone")
	thread := "m_f7b8676545dcfa353d1bd3da15a6b261"
	in, err := SealChatText("Bonjour / à tous", thread, "a_claire", ring, claire.KotlinIdentity, 1793125900000)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := Unb64(in.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ChatOpen(sealed, ring, in.ID, "a_claire", familyState(t))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "Bonjour / à tous", m.Content().Text, "text")
	eq(t, "", m.Thread, "not in a thread")
	eq(t, thread, m.Ref, "quotes the message it answers")
	eq(t, uint64(2), m.Epoch, "current epoch")
	eq(t, true, IsMessageID(in.ID) && in.Loud, "id and loud")
	_, err = ChatOpen(sealed, ring, in.ID, "a_papa", familyState(t))
	fails(t, "decryption_failed", err, "served as Papa's")
}

// Sealed sender (protocol 12, sealed-sender.md §2.3): a version-2 seal leaves the author out of the AAD; the server serves
// it as by SealedAuthorID, and the reader takes the author signed inside.
func TestChatSealedV2(t *testing.T) {
	f := load(t, "discussions.json")
	log := familyState(t)
	ring := discussionRing(f, 2)
	o := f.Objs("messages")[0]
	sealRing := discussionRing(f, o.U("epoch"))
	signer := device(t, o.S("signer"))
	seal := func(author string) []byte {
		b, err := ChatSealV2(int(o.L("kind")), o.S("id"), author, o.S("channel"), o.S("thread"), o.S("ref"), o.H("body"),
			sealRing, signer.KotlinIdentity, o.L("created_at_ms"), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	v2 := seal(o.S("author"))
	eq(t, byte(EpochSealVersion2), v2[4], "version byte")
	m, err := ChatOpen(v2, ring, o.S("id"), SealedAuthorID, log)
	if err != nil {
		t.Fatal("open v2:", err)
	}
	eq(t, o.S("author"), m.Author, "the author signed inside")
	eqHex(t, o.S("body"), m.Body, "body")
	// The AAD's binding names no author: the same seal never opens as by its real author, nor a v1 as sealed.
	_, err = ChatOpen(v2, ring, o.S("id"), o.S("author"), log)
	fails(t, "bad_format", err, "v2 served as by its author")
	_, err = ChatOpen(o.H("sealed"), ring, o.S("id"), SealedAuthorID, log)
	fails(t, "bad_format", err, "v1 served as sealed")
	_, err = ChatOpen(v2, ring, "m_00000000000000000000000000000000", SealedAuthorID, log)
	fails(t, "decryption_failed", err, "v2 under another id")
	// A member signing as someone else: the card isn't theirs in the log.
	_, err = ChatOpen(seal("a_00000000000000000000000000000abc"), ring, o.S("id"), SealedAuthorID, log)
	fails(t, "bad_signature", err, "v2 naming another author")
	_, err = ChatOpen(seal(SealedAuthorID), ring, o.S("id"), SealedAuthorID, log)
	fails(t, "bad_signature", err, "v2 naming the sealed author")
}
