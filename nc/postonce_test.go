package nc

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// docs/protocol/vectors/post-once.json (T401), as android/noo-core's PostOnceVectorsTest: one post sealed once for
// several circles, its thread. The tools' state (ToolFold.fold, ToolSummary) isn't ported: noo-seal doesn't show tools.

type postOnceVectors struct {
	t    *testing.T
	file J
	hugo *VectorDevice
}

func newPostOnce(t *testing.T) *postOnceVectors {
	devices(t)
	file := load(t, "post-once.json")
	o := file.O("hugo_phone")
	soft, err := NewSoftwareSigner(o.H("p256_private"))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := NewDeviceIdentity(o.H("x25519_private"), bookSigner{"hugo-phone", soft, vecSigs})
	kid, _ := NewDeviceIdentity(o.H("x25519_private"), soft)
	hugo := &VectorDevice{"hugo-phone", o.H("x25519_private"), o.H("p256_private"), o, soft, id, kid}
	return &postOnceVectors{t, file, hugo}
}

func (v *postOnceVectors) device(name string) *VectorDevice {
	if name == "hugo-phone" {
		return v.hugo
	}
	return device(v.t, name)
}

func ringOf(o J, id string) *CircleKeyring {
	keys := map[uint64][]byte{}
	var max uint64
	for e, k := range o.O("epoch_keys") {
		n, _ := strconv.ParseUint(e, 10, 64)
		keys[n] = Unhex(k.(string))
		if n > max {
			max = n
		}
	}
	covered := map[uint64]uint64{}
	if o.Has("covered_log") {
		for e, c := range o.O("covered_log") {
			n, _ := strconv.ParseUint(e, 10, 64)
			covered[n] = J{"c": c}.U("c")
		}
	}
	return NewCircleKeyringWith(id, keys, max, covered)
}

func (v *postOnceVectors) ring(name string) *CircleKeyring {
	o := v.file.O(name)
	return ringOf(o, o.S("circle_id"))
}

var postMethodByName = map[string]VerificationMethod{"creator": MethodCreator, "in_person": MethodInPerson, "invite_link": MethodInviteLink,
	"own_device": MethodOwnDevice, "invite_checked": MethodInviteChecked, "shared_circle": MethodSharedCircle}

// familyState is membership-log.json's state, built by hand (the log's verification is ported and tested apart).
func familyState(t testing.TB) *MembershipState {
	st := load(t, "membership-log.json").O("state")
	s := NewMembershipState()
	s.Owner = st.S("owner")
	add := func(into map[Fingerprint]Membership, o J) {
		d := device(t, o.S("device"))
		into[d.Identity.Card.Fingerprint()] = Membership{Account: o.S("account"), Card: d.Identity.Card, Method: postMethodByName[o.S("method")],
			ApprovedBy: device(t, o.S("approved_by")).Identity.Card.Fingerprint()}
	}
	for _, o := range st.Objs("devices") {
		add(s.Devices, o)
	}
	for _, o := range st.Objs("ever_added") {
		add(s.EverAdded, o)
	}
	return s
}

// friendsState reads the Friends log's two entries (Claire creates, Hugo is added) without verifying them:
// u8 2 | string circle | u64 seq | previous (32) | u8 action | u8 method | subject (32) | signer (32) | lp signature
// | u8 0 | string account | lp card.
func (v *postOnceVectors) friendsState() *MembershipState {
	s := NewMembershipState()
	for _, h := range v.file.O("friends").Strs("log_entries") {
		r := NewReader(Unhex(h))
		r.U8()
		r.String()
		r.U64()
		r.Bytes(32)
		r.U8()
		method, _ := r.U8()
		r.Bytes(64)
		r.LP()
		r.U8()
		account, _ := r.String()
		cardBytes, _ := r.LP()
		card, err := DecodeDeviceCard(cardBytes)
		if err != nil || !r.AtEnd() {
			v.t.Fatalf("friends log entry: %v", err)
		}
		m := Membership{Account: account, Card: card, Method: VerificationMethod(method)}
		s.Devices[card.Fingerprint()] = m
		s.EverAdded[card.Fingerprint()] = m
	}
	return s
}

func (v *postOnceVectors) postKeys(generations uint64) *CircleKeyring {
	post := v.file.O("post")
	keys := map[uint64][]byte{}
	for g, k := range post.O("post_keys") {
		n, _ := strconv.ParseUint(g, 10, 64)
		if n <= generations {
			keys[n] = Unhex(k.(string))
		}
	}
	return NewCircleKeyringWith(post.S("post_id"), keys, generations, nil)
}

func (v *postOnceVectors) openAll(known []*MembershipState) map[string]*ThreadEntry {
	out := map[string]*ThreadEntry{}
	for _, o := range v.file.O("thread").Objs("entries") {
		e, err := ThreadEntryOpen(o.H("sealed"), v.postKeys(o.U("generation")), o.S("id"), o.S("author"), known)
		if err != nil {
			v.t.Fatalf("%s: %v", o.S("name"), err)
		}
		out[o.S("name")] = e
	}
	return out
}

// entriesNewestFirst is the thread's entries in the file's reverse order, as the Kotlin tests fold them.
func (v *postOnceVectors) entriesNewestFirst(opened map[string]*ThreadEntry) []*ThreadEntry {
	var all []*ThreadEntry
	objs := v.file.O("thread").Objs("entries")
	for i := len(objs) - 1; i >= 0; i-- {
		all = append(all, opened[objs[i].S("name")])
	}
	return all
}

func TestPostBodyIsSealedOnce(t *testing.T) {
	v := newPostOnce(t)
	post := v.file.O("post")
	postID := post.S("post_id")
	eqHex(t, v.file.O("hugo_phone").S("card"), v.hugo.Identity.Card.Encoded(), "hugo card")
	payload, err := DecodePostOncePayload([]byte(post.S("payload_json")))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, post.S("payload_json"), string(payload.Encoded()), "payload json")
	keys := v.postKeys(1)
	sealed, err := PostBodySeal(payload, keys, "a_claire", v.device("claire-phone").Identity, post.L("created_at_ms"), post.H("salt"), post.H("gcm_nonce"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, post.S("sealed"), sealed, "body sealed")
	inner, err := EpochOpen(sealed, SealPostBody, keys, PostBodyBinding("a_claire"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, post.S("inner_plaintext"), inner, "body inner")
	eq(t, 0, len(inner)%256, "body padded")
	eqHex(t, post.S("signed_bytes"), cat([]byte("noo.post-body-sig.v1"), inner[:len(inner)-68]), "body signed")
	eqHex(t, post.S("aad"), EpochSealAAD(sealed[:EpochSealHeaderSize], postID, PostBodyBinding("a_claire")), "body aad")

	logs := map[string]*MembershipState{"family": familyState(t), "friends": v.friendsState()}
	rings := map[string]*CircleKeyring{"family": v.ring("family"), "friends": v.ring("friends")}
	for _, o := range v.file.Objs("slips") {
		name := o.S("name")
		circle := rings[name]
		eq(t, o.U("circle_epoch"), circle.CurrentEpoch, name+" epoch")
		slip, err := PostKeySlipSeal(keys, 1, postID, "a_claire", circle, o.H("salt"), o.H("gcm_nonce"))
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, o.S("sealed"), slip, name+" slip")
		pt, _ := PostKeySlipPlaintext(keys, 1)
		eqHex(t, o.S("inner_plaintext"), pt, name+" slip inner")
		eqHex(t, o.S("aad"), EpochSealAAD(slip[:EpochSealHeaderSize], circle.CircleID, IDAuthorBinding(postID, "a_claire")), name+" aad")
		opened, err := PostKeySlipOpen(o.H("sealed"), postID, "a_claire", circle)
		if err != nil {
			t.Fatal(err)
		}
		k1, _ := keys.Key(1)
		o1, _ := opened.Key(1)
		eqHex(t, Hex(k1), o1, name+" post key")
		p, err := PostBodyOpen(post.H("sealed"), opened, "a_claire", logs[name])
		if err != nil {
			t.Fatalf("%s body: %v", name, err)
		}
		eq(t, string(payload.Encoded()), string(p.Payload.Encoded()), name+" payload")
		eq(t, post.L("created_at_ms"), p.CreatedAtMillis, name+" created at")
		if err := PostCheckRoute(p, circle.CircleID, nil); err != nil {
			t.Errorf("%s route: %v", name, err)
		}
	}
	// An Android phone's own signature opens the same way.
	mine, err := PostBodySeal(payload, keys, "a_claire", v.device("claire-phone").KotlinIdentity, -1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PostBodyOpen(mine, keys, "a_claire", logs["family"])
	eq(t, true, err == nil && string(p.Payload.Encoded()) == string(payload.Encoded()), "RFC 6979 body opens")
}

func TestPostTitledByteForByte(t *testing.T) {
	v := newPostOnce(t)
	titled, post := v.file.O("titled_post"), v.file.O("post")
	payload, err := DecodePostOncePayload([]byte(titled.S("payload_json")))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "Week-end au Jura", payload.Title, "title")
	eq(t, titled.S("payload_json"), string(payload.Encoded()), "titled json")
	plain, _ := DecodePostOncePayload([]byte(post.S("payload_json")))
	plain.Title = "Week-end au Jura"
	eq(t, string(plain.Encoded()), string(payload.Encoded()), "title is the only change")
	keys := v.postKeys(1)
	sealed, err := PostBodySeal(payload, keys, "a_claire", v.device("claire-phone").Identity, post.L("created_at_ms"), titled.H("salt"), titled.H("gcm_nonce"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, titled.S("sealed"), sealed, "titled body")
	p, err := PostBodyOpen(sealed, keys, "a_claire", familyState(t))
	eq(t, true, err == nil && p.Payload.Title == "Week-end au Jura", "titled opens")

	eq(t, "", PostTitle("  \n "), "empty title")
	eq(t, "Jura", PostTitle("  Jura \n"), "trimmed title")
	eq(t, true, IsValidTitle(strings.Repeat("é", 80)), "80 é")
	eq(t, true, IsValidTitle(strings.Repeat("é", 80)), "80 e + accent")
	eq(t, true, IsValidTitle(strings.Repeat("👨‍👩‍👧", 80)), "80 families")
	eq(t, false, IsValidTitle(strings.Repeat("é", 81)), "81 é")
	eq(t, false, IsValidTitle("Week-end au Jura"), "two lines")
	eq(t, false, IsValidTitle(" Jura"), "edge space")
	eq(t, false, IsValidTitle(""), "empty")
	payload.Title = "Week-end\nau Jura"
	_, err = PostBodySeal(payload, keys, "a_claire", v.device("claire-phone").KotlinIdentity, -1, nil, nil)
	fails(t, "bad_title", err, "seal a bad title")
}

func TestPostThreadByteForByte(t *testing.T) {
	v := newPostOnce(t)
	postID := v.file.O("post").S("post_id")
	family, friends := familyState(t), v.friendsState()
	for _, o := range v.file.O("thread").Objs("entries") {
		name := o.S("name")
		keys := v.postKeys(o.U("generation"))
		d := v.device(o.S("signer"))
		kind := int(o.L("kind"))
		sealed, err := ThreadEntrySeal(kind, o.S("id"), o.S("author"), o.S("via"), o.S("ref"), o.H("body"), keys, d.Identity,
			o.L("created_at_ms"), o.H("salt"), o.H("gcm_nonce"))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		eqHex(t, o.S("sealed"), sealed, name+" sealed")
		binding := IDAuthorBinding(o.S("id"), o.S("author"))
		inner, err := EpochOpen(sealed, SealThreadEntry, keys, binding)
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, o.S("inner_plaintext"), inner, name+" inner")
		eq(t, 0, len(inner)%256, name+" padded")
		eqHex(t, o.S("signed_bytes"), ThreadSignedBytes(inner[:len(inner)-68], o.U("generation")), name+" signed")
		eqHex(t, o.S("signature"), inner[len(inner)-64:], name+" signature")
		eqHex(t, o.S("aad"), EpochSealAAD(sealed[:EpochSealHeaderSize], postID, binding), name+" aad")

		forPapa, err := ThreadEntryOpen(o.H("sealed"), keys, o.S("id"), o.S("author"), []*MembershipState{family})
		if err != nil {
			t.Fatalf("%s open: %v", name, err)
		}
		forHugo, err := ThreadEntryOpen(o.H("sealed"), keys, o.S("id"), o.S("author"), []*MembershipState{friends})
		if err != nil {
			t.Fatalf("%s open: %v", name, err)
		}
		eq(t, o.S("trust_for_papa"), string(forPapa.Signer), name+" papa trust")
		eq(t, o.S("trust_for_hugo"), string(forHugo.Signer), name+" hugo trust")
		eqHex(t, o.S("body"), forPapa.Body, name+" body")
		eq(t, o.S("via"), forPapa.Via, name+" via")
		eq(t, o.S("ref"), forPapa.Ref, name+" ref")
		if txt, ok := o.SOr("body_text"); ok && kind == EntryReply {
			got, _ := forPapa.Text()
			eq(t, txt, got, name+" text")
		}
		mine, err := ThreadEntrySeal(kind, o.S("id"), o.S("author"), o.S("via"), o.S("ref"), o.H("body"), keys, d.KotlinIdentity, -1, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ThreadEntryOpen(mine, keys, o.S("id"), o.S("author"), nil)
		eq(t, true, err == nil && Hex(back.Body) == o.S("body"), name+" RFC 6979 entry opens")
	}
	opened := v.openAll([]*MembershipState{family})
	all := v.entriesNewestFirst(opened)
	var order []string
	for _, e := range OrderedEntries(all) {
		order = append(order, e.ID)
	}
	eq(t, strings.Join(v.file.O("thread").Strs("order"), ","), strings.Join(order, ","), "thread order")
	hearts := map[string][]string{}
	for k, people := range HeartsFold(all) {
		if k == "" {
			k = "post"
		}
		hearts[k] = people
	}
	want := map[string][]string{}
	for k, people := range v.file.O("thread").O("hearts") {
		want[k] = J{"p": people}.Strs("p")
	}
	eq(t, true, reflect.DeepEqual(want, hearts), "hearts")
}

func TestPostEditsByteForByte(t *testing.T) {
	v := newPostOnce(t)
	family := familyState(t)
	p, err := PostBodyOpen(v.file.O("post").H("sealed"), v.postKeys(1), "a_claire", family)
	if err != nil {
		t.Fatal(err)
	}
	opened := v.openAll([]*MembershipState{family})
	ed := v.file.O("edits")
	check := func(want J, got PostText, what string) {
		eq(t, want.S("caption"), got.Caption, what+" caption")
		wt, _ := want.SOr("title")
		eq(t, wt, got.Title, what+" title")
		if want.Has("edited_at_ms") {
			eq(t, true, got.EditedAtMillis != nil && *got.EditedAtMillis == want.L("edited_at_ms"), what+" edited at")
		} else {
			eq(t, true, got.EditedAtMillis == nil, what+" never edited")
		}
	}
	check(ed.O("text"), PostEditsText(p, v.entriesNewestFirst(opened)), "text")
	for _, o := range ed.Objs("cases") {
		err := PostEditCheck(opened[o.S("name")], p)
		if o.S("result") == "ok" {
			eq(t, nil, err, o.S("name"))
		} else {
			fails(t, o.S("result"), err, o.S("name"))
		}
	}
	check(ed.O("text_with_only_hugos_edit"), PostEditsText(p, []*ThreadEntry{opened["hugo-edits-the-post"]}), "only hugo's")
	for _, name := range []string{"claire-edits-the-post", "hugo-edits-the-post"} {
		e := opened[name]
		d, err := DecodePostEdit(e.Body)
		eq(t, true, err == nil && string(d.Encoded()) == string(e.Body), name+" edit body")
	}
	bad := PostEdit{"x", "Week-end\nau Jura"}.Encoded()
	_, err = ThreadEntrySeal(EntryEdit, "r_x", "a_claire", "c_x", "", bad, v.postKeys(1), v.device("claire-phone").KotlinIdentity, -1, nil, nil)
	fails(t, "bad_title", err, "edit with a bad title")
}

func TestPostRoutesRekeyAndRefusals(t *testing.T) {
	v := newPostOnce(t)
	postID := v.file.O("post").S("post_id")
	family := familyState(t)
	keys := v.postKeys(1)
	running := v.ring("running")
	r := v.file.O("routes")
	runSlip, err := PostKeySlipSeal(keys, 1, postID, "a_claire", running, r.H("running_slip_salt"), r.H("running_slip_gcm_nonce"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, r.S("running_slip"), runSlip, "running slip")
	pk, err := PostKeySlipOpen(runSlip, postID, "a_claire", running)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PostBodyOpen(v.file.O("post").H("sealed"), pk, "a_claire", family)
	if err != nil {
		t.Fatal(err)
	}
	opened := v.openAll([]*MembershipState{family})
	for _, o := range r.Objs("cases") {
		var audience []*ThreadEntry
		for _, n := range o.Strs("audience") {
			audience = append(audience, opened[n])
		}
		err := PostCheckRoute(p, running.CircleID, audience)
		if o.S("result") == "ok" {
			eq(t, nil, err, o.S("name"))
		} else {
			fails(t, o.S("result"), err, o.S("name"))
		}
	}

	k := v.file.O("rekey")
	family1 := v.ring("family")
	lastRemove := int(load(t, "key-wrap.json").O("rotation_rule").L("last_remove_index")) // the Family log's
	for _, o := range k.Objs("cases") {
		eq(t, o.B("needs_rekey"), PostNeedsRekey(o.U("slip_epoch"), family1, lastRemove), "needs rekey")
	}
	g2 := k.O("slip_gen2")
	slip2, err := PostKeySlipSeal(v.postKeys(2), 1, postID, "a_claire", family1, g2.H("salt"), g2.H("gcm_nonce"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, g2.S("sealed"), slip2, "gen 2 slip")
	pt, _ := PostKeySlipPlaintext(v.postKeys(2), 1)
	eqHex(t, g2.S("inner_plaintext"), pt, "gen 2 inner")
	back, err := PostKeySlipOpen(slip2, postID, "a_claire", family1)
	eq(t, true, err == nil && back.CurrentEpoch == 2, "gen 2 opens")
	ep, _ := PostKeySlipEpoch(slip2)
	eq(t, family1.CurrentEpoch, ep, "slip epoch")

	k1, _ := keys.Key(1)
	for _, o := range v.file.Objs("refused") {
		var err error
		switch o.S("what") {
		case "body":
			_, err = PostBodyOpen(o.H("sealed"), keys, o.S("author_named_by_server"), family)
		case "slip":
			_, err = PostKeySlipOpen(o.H("sealed"), o.S("post_id"), "a_claire", family1)
		default:
			ring := NewCircleKeyringWith(o.S("post_id"), map[uint64][]byte{1: k1}, 1, nil)
			_, err = ThreadEntryOpen(o.H("sealed"), ring, o.S("id"), o.S("author_named_by_server"), nil)
		}
		fails(t, o.S("error"), err, o.S("name"))
	}
}

func TestPostBadBodiesAreRefused(t *testing.T) {
	v := newPostOnce(t)
	keys := v.postKeys(1)
	claire := v.device("claire-phone").KotlinIdentity
	for kind, body := range map[int]string{1: "  ", 2: "\x02", 3: `{"tool":"x"}`, 4: `{"set":{"me.x":1.5}}`} {
		_, err := ThreadEntrySeal(kind, "r_x", "a_claire", "c_x", "", []byte(body), keys, claire, -1, nil, nil)
		fails(t, "bad_entry", err, "kind "+strconv.Itoa(kind))
	}
	// A kind this version doesn't know is kept, not refused.
	unknown, err := ThreadEntrySeal(11, "r_x", "a_claire", "c_x", "", []byte{1, 2, 3}, keys, claire, -1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := ThreadEntryOpen(unknown, keys, "r_x", "a_claire", nil)
	eq(t, true, err == nil && e.Kind == 11, "unknown kind kept")
}

// A sealed post (sealed-sender.md §2.3): body and slips in EpochSeal version 2, no author in their AADs; the body's
// signed author is the one a reader gets, and only when the server serves it as by SealedAuthorID.
func TestPostSealedV2(t *testing.T) {
	v := newPostOnce(t)
	post := v.file.O("post")
	postID := post.S("post_id")
	payload, err := DecodePostOncePayload([]byte(post.S("payload_json")))
	if err != nil {
		t.Fatal(err)
	}
	keys := v.postKeys(1)
	claire := v.device("claire-phone").KotlinIdentity
	body, err := PostBodySealV2(payload, keys, "a_claire", claire, -1, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, byte(EpochSealVersion2), body[4], "body version byte")
	family, ring := familyState(t), v.ring("family")
	slip, err := PostKeySlipSealV2(keys, 1, postID, ring, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, byte(EpochSealVersion2), slip[4], "slip version byte")
	e, _ := PostKeySlipEpoch(slip)
	eq(t, ring.CurrentEpoch, e, "slip epoch")
	opened, err := PostKeySlipOpen(slip, postID, SealedAuthorID, ring)
	if err != nil {
		t.Fatal("slip v2:", err)
	}
	p, err := PostBodyOpen(body, opened, SealedAuthorID, family)
	if err != nil {
		t.Fatal("body v2:", err)
	}
	eq(t, "a_claire", p.Author, "the author signed inside")
	eq(t, string(payload.Encoded()), string(p.Payload.Encoded()), "payload")
	// Served as by its real author, or a v1 served as sealed: refused both ways.
	_, err = PostBodyOpen(body, keys, "a_claire", family)
	fails(t, "bad_format", err, "v2 body served as by its author")
	_, err = PostBodyOpen(post.H("sealed"), keys, SealedAuthorID, family)
	fails(t, "bad_format", err, "v1 body served as sealed")
	_, err = PostKeySlipOpen(slip, postID, "a_claire", ring)
	fails(t, "bad_format", err, "v2 slip served as by its author")
	_, err = PostKeySlipOpen(slip, "p_00000000000000000000000000000000", SealedAuthorID, ring)
	fails(t, "decryption_failed", err, "v2 slip under another post")
	// A member signing as someone else: the card isn't theirs in the log; nor may anyone sign as the sealed author.
	other, _ := PostBodySealV2(payload, keys, "a_00000000000000000000000000000abc", claire, -1, nil, nil)
	_, err = PostBodyOpen(other, keys, SealedAuthorID, family)
	fails(t, "bad_signature", err, "v2 naming another author")
	self, _ := PostBodySealV2(payload, keys, SealedAuthorID, claire, -1, nil, nil)
	_, err = PostBodyOpen(self, keys, SealedAuthorID, family)
	fails(t, "bad_format", err, "v2 naming the sealed author")
}
