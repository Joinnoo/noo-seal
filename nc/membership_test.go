package nc

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// ProtocolVectorsTest.membershipLog, AdminVectorsTest, and the log parts of KotlinVectorsTest.

func decodeEntries(t testing.TB, hexes []string) []*MembershipEntry {
	t.Helper()
	out := make([]*MembershipEntry, len(hexes))
	for i, h := range hexes {
		e, err := DecodeMembershipEntry(Unhex(h))
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		out[i] = e
	}
	return out
}

func entryHexes(o J, k string) []string {
	var out []string
	for _, e := range o.A(k) {
		switch v := e.(type) {
		case string:
			out = append(out, v)
		case map[string]any:
			out = append(out, v["encoded"].(string))
		}
	}
	return out
}

func knownAnchorAtGenesis(entries []*MembershipEntry) LogAnchor {
	return KnownAnchor{0, entries[0].Hash()}
}

// fullLog is membership-log.json's log, verified from its genesis.
func fullLog(t testing.TB) *MembershipLog {
	t.Helper()
	f := load(t, "membership-log.json")
	entries := decodeEntries(t, entryHexes(f, "entries"))
	l, err := VerifyMembershipLog(f.S("circle_id"), entries, knownAnchorAtGenesis(entries))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func methodByName(t testing.TB, name string) VerificationMethod {
	for m, n := range methodNames {
		if n == name {
			return m
		}
	}
	t.Fatalf("no method %s", name)
	return 0
}

func vectorAnchor(t testing.TB, o J) LogAnchor {
	if o.Has("known_seq") {
		return KnownAnchor{o.U("known_seq"), o.H("known_hash")}
	}
	return InviteAnchor{o.H("invite_head"), device(t, o.S("inviter")).Identity.Card.Fingerprint()}
}

func sortedHexes(fps map[Fingerprint]bool) []string {
	var out []string
	for fp, in := range fps {
		if in {
			out = append(out, Hex(fp[:]))
		}
	}
	sort.Strings(out)
	return out
}

func eqStrings(t testing.TB, want, got []string, what string) {
	t.Helper()
	if strings.Join(want, ",") != strings.Join(got, ",") || len(want) != len(got) {
		t.Errorf("%s: want %v, got %v", what, want, got)
	}
}

func assertState(t *testing.T, want J, s *MembershipState, what string) {
	t.Helper()
	eq(t, want.S("owner"), s.Owner, what+" owner")
	check := func(list string, m map[Fingerprint]Membership) {
		ws := want.Objs(list)
		wantFps := map[Fingerprint]bool{}
		for _, w := range ws {
			fp := NewFingerprint(w.H("fingerprint"))
			wantFps[fp] = true
			got, ok := m[fp]
			if !ok {
				t.Errorf("%s %s: missing %s", what, list, w.S("fingerprint"))
				continue
			}
			eq(t, w.S("account"), got.Account, what+" "+list+" account")
			eq(t, methodByName(t, w.S("method")), got.Method, what+" "+list+" method")
			eq(t, device(t, w.S("approved_by")).Identity.Card.Fingerprint(), got.ApprovedBy, what+" "+list+" approved by")
			if !device(t, w.S("device")).Identity.Card.Equal(got.Card) {
				t.Errorf("%s %s: card of %s", what, list, w.S("device"))
			}
		}
		eq(t, len(wantFps), len(m), what+" "+list+" count")
	}
	check("devices", s.Devices)
	check("ever_added", s.EverAdded)
	wantErased := map[Fingerprint]bool{}
	for _, n := range want.Strs("erased") {
		wantErased[device(t, n).Identity.Card.Fingerprint()] = true
	}
	eqStrings(t, sortedHexes(wantErased), sortedHexes(s.Erased), what+" erased")
}

func TestMembershipLogVectors(t *testing.T) {
	f := load(t, "membership-log.json")
	circle := f.S("circle_id")
	claire, mamie, papa, tablet := device(t, "claire-phone"), device(t, "mamie-phone"), device(t, "papa-phone"), device(t, "papa-tablet")

	// The same story, built here: every entry byte for byte.
	l, err := CreateMembershipLog(circle, claire.Identity, "a_claire")
	must := func(_ *MembershipEntry, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	must(l.Add(mamie.Identity.Card, "a_mamie", MethodInviteLink, claire.Identity))
	must(l.Add(papa.Identity.Card, "a_papa", MethodInPerson, claire.Identity))
	must(l.Add(tablet.Identity.Card, "a_papa", MethodOwnDevice, papa.Identity))
	must(l.Remove(mamie.Identity.Card.Fingerprint(), mamie.Identity))
	want := f.Objs("entries")
	eq(t, len(want), len(l.Entries), "entries")
	for i, w := range want {
		e := l.Entries[i]
		what := fmt.Sprintf("entry %d", w.L("seq"))
		eqHex(t, w.S("previous"), e.Previous, what+" previous")
		eqHex(t, w.S("personal_digest"), e.PersonalDigest, what+" digest")
		eqHex(t, w.S("signed_bytes"), e.SignedBytes(), what+" signed bytes")
		eqHex(t, w.S("signature"), e.Signature, what+" signature")
		eqHex(t, w.S("encoded"), e.Encoded(), what+" encoded")
		eqHex(t, w.S("hash"), e.Hash(), what+" hash")
		eqHex(t, w.S("tombstone_encoded"), e.Tombstoned().Encoded(), what+" tombstone")
		if !bytes.Equal(e.Hash(), e.Tombstoned().Hash()) {
			t.Errorf("%s: tombstone hash differs", what)
		}
		back, err := DecodeMembershipEntry(e.Encoded())
		if err != nil || !back.Equal(e) {
			t.Errorf("%s: decode: %v", what, err)
		}
		tb, err := DecodeMembershipEntry(e.Tombstoned().Encoded())
		if err != nil || !tb.IsTombstone || !bytes.Equal(tb.Hash(), e.Hash()) {
			t.Errorf("%s: decode tombstone: %v", what, err)
		}
		eq(t, w.S("action"), e.Action.String(), what+" action")
	}
	head := f.O("head")
	eq(t, head.U("seq"), l.HeadSeq(), "head seq")
	eqHex(t, head.S("hash"), l.HeadHash(), "head")
	assertState(t, f.O("state"), l.State, "state")

	// What the iPhone made, verified here from the genesis entry, and read back from its export.
	fetched := decodeEntries(t, entryHexes(f, "entries"))
	v, err := VerifyMembershipLog(circle, fetched, knownAnchorAtGenesis(fetched))
	if err != nil {
		t.Fatal(err)
	}
	assertState(t, f.O("state"), v.State, "verified")
	x, err := MembershipLogFromExported(circle, l.Exported())
	if err != nil {
		t.Fatal(err)
	}
	assertState(t, f.O("state"), x.State, "exported")
	eqHex(t, Hex(l.Exported()), x.Exported(), "exported again")

	// The rotation rule: the index of the log's last REMOVE (mamie removes her own phone, entry 4).
	eq(t, 4, l.LastRemoveIndex(), "last remove index")
	eq(t, 4, v.LastRemoveIndex(), "last remove index, verified")
	ring := NewCircleKeyringWith(circle, map[uint64][]byte{1: make([]byte, 32)}, 1, map[uint64]uint64{1: 4})
	eq(t, true, ring.PredatesRemovalOf(v), "a key covering 4 entries predates the removal at 4")
	ring = NewCircleKeyringWith(circle, map[uint64][]byte{1: make([]byte, 32)}, 1, map[uint64]uint64{1: 5})
	eq(t, false, ring.PredatesRemovalOf(v), "a key covering 5 entries covers it")

	// Papa deleted his account: his entries come back as tombstones with the same hashes.
	after := f.O("after_tombstones")
	tomb := decodeEntries(t, after.Strs("entries"))
	at, err := VerifyMembershipLog(circle, tomb, vectorAnchor(t, after.O("anchor")))
	if err != nil {
		t.Fatal(err)
	}
	assertState(t, after.O("state"), at.State, "after tombstones")
	if err := l.Sync(tomb, nil); err != nil {
		t.Fatal(err)
	}
	assertState(t, after.O("state"), l.State, "synced tombstones")

	for _, o := range f.Objs("refused") {
		entries := decodeEntries(t, o.Strs("entries"))
		_, err := VerifyMembershipLog(circle, entries, vectorAnchor(t, o.O("anchor")))
		if err == nil {
			t.Errorf("%s: verified", o.S("name"))
			continue
		}
		if _, ok := err.(*MembershipException); !ok {
			t.Errorf("%s: not a membership error: %v", o.S("name"), err)
		}
		eq(t, o.S("error"), err.Error(), o.S("name"))
	}

	// Kept for the chain but not applied (RT-I-07): verify succeeds and flags these entries.
	for _, o := range f.Objs("flagged") {
		name := o.S("name")
		entries := decodeEntries(t, o.Strs("entries"))
		r, err := VerifyMembershipLog(circle, entries, vectorAnchor(t, o.O("anchor")))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		eq(t, len(entries), len(r.Entries), name+" kept for the chain")
		var wantSeqs, gotSeqs, wantWhy, gotWhy []string
		for _, w := range o.Objs("flagged") {
			wantSeqs, wantWhy = append(wantSeqs, fmt.Sprint(w.L("seq"))), append(wantWhy, w.S("error"))
		}
		for _, g := range r.Flagged {
			gotSeqs, gotWhy = append(gotSeqs, fmt.Sprint(g.Seq())), append(gotWhy, string(g.Reason))
		}
		eqStrings(t, wantSeqs, gotSeqs, name+" flagged seqs")
		eqStrings(t, wantWhy, gotWhy, name+" flag reasons")
		assertState(t, o.O("state"), r.State, name+" state")
	}
}

func TestMembershipLogRefusesWhatItMustNot(t *testing.T) {
	f := load(t, "membership-log.json")
	circle := f.S("circle_id")
	entries := decodeEntries(t, entryHexes(f, "entries"))
	if _, err := VerifyMembershipLog(circle, nil, KnownAnchor{0, make([]byte, 32)}); ErrorName(err) != "log_rolled_back" {
		t.Errorf("empty log: %v", err)
	}
	if _, err := VerifyMembershipLog(circle, entries[:2], KnownAnchor{3, entries[3].Hash()}); ErrorName(err) != "log_rolled_back" {
		t.Errorf("shorter than known: %v", err)
	}
	if _, err := VerifyMembershipLog(circle, entries, KnownAnchor{2, entries[3].Hash()}); ErrorName(err) != "log_forked" {
		t.Errorf("forked: %v", err)
	}
	if _, err := VerifyMembershipLog("c_other", entries, knownAnchorAtGenesis(entries)); err == nil || err.Error() != "invalid_entry seq 0" {
		t.Errorf("another circle: %v", err)
	}
	l, _ := VerifyMembershipLog(circle, entries, knownAnchorAtGenesis(entries))
	if err := l.Sync(entries[:3], nil); ErrorName(err) != "log_rolled_back" {
		t.Errorf("sync shorter: %v", err)
	}
	if _, err := MembershipLogFromExported(circle, nil); ErrorName(err) != "malformed_entry" {
		t.Errorf("empty export: %v", err)
	}
	if _, err := MembershipLogFromExported(circle, []byte{0, 0, 0, 9, 1}); ErrorName(err) != "malformed_entry" {
		t.Errorf("short export: %v", err)
	}
	if _, err := DecodeMembershipEntry(append(entries[1].Encoded(), 0)); ErrorName(err) != "malformed_entry" {
		t.Errorf("trailing byte: %v", err)
	}
	// A server that sends the log back with one entry's subject swapped breaks the subject fingerprint.
	bad := entries[1].Encoded()
	bad[len(bad)-1] ^= 1
	if _, err := DecodeMembershipEntry(bad); ErrorName(err) != "malformed_entry" {
		t.Errorf("swapped subject: %v", err)
	}
}

func TestAdminVectors(t *testing.T) {
	f := load(t, "admins.json")
	circle := f.S("circle_id")
	for _, o := range f.Objs("logs") {
		name := o.S("name")
		entries := decodeEntries(t, o.Strs("entries"))
		l, err := VerifyMembershipLog(circle, entries, knownAnchorAtGenesis(entries))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var admins []string
		for a := range l.State.Admins {
			if l.State.IsAdmin(a) {
				admins = append(admins, a)
			}
		}
		sort.Strings(admins)
		eqStrings(t, o.Strs("admins"), admins, name+" admins")
		devs := map[Fingerprint]bool{}
		for fp := range l.State.Devices {
			devs[fp] = true
		}
		eqStrings(t, o.Strs("devices"), sortedHexes(devs), name+" devices")
		var want, got []string
		for _, s := range o.A("flagged") {
			want = append(want, fmt.Sprint(s))
		}
		for _, g := range l.Flagged {
			got = append(got, fmt.Sprint(g.Seq()))
		}
		eqStrings(t, want, got, name+" flagged")
	}
}

// kotlinBytes is KotlinVectorsTest.bytes: SHA-256("noo-kotlin-vectors/<label>/<n>") chained, cut to count.
func kotlinBytes(label string, count int) []byte {
	var out []byte
	for n := 0; len(out) < count; n++ {
		out = append(out, Sha256([]byte(fmt.Sprintf("noo-kotlin-vectors/%s/%d", label, n)))...)
	}
	return out[:count]
}

// TestFromKotlinLog is KotlinVectorsTest's log, invite and rotation parts, made here byte for byte with RFC 6979.
func TestFromKotlinLog(t *testing.T) {
	f := load(t, "from-kotlin.json")
	circle := f.S("circle_id")
	claire, mamie, papa := device(t, "claire-phone").KotlinIdentity, device(t, "mamie-phone").KotlinIdentity, device(t, "papa-phone").KotlinIdentity

	l, err := CreateMembershipLog(circle, claire, "a_claire")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Add(mamie.Card, "a_mamie", MethodInviteLink, claire); err != nil {
		t.Fatal(err)
	}
	headAfterMamie := l.HeadHash()
	if _, err := l.Add(papa.Card, "a_papa", MethodInPerson, claire); err != nil {
		t.Fatal(err)
	}
	wantLog := f.O("log")
	var got []string
	for _, e := range l.Entries {
		got = append(got, Hex(e.Encoded()))
	}
	eqStrings(t, wantLog.Strs("entries"), got, "log entries")
	eqHex(t, wantLog.S("head"), l.HeadHash(), "log head")
	// And the Kotlin log verifies here, as the iPhone's does.
	fetched := decodeEntries(t, wantLog.Strs("entries"))
	if _, err := VerifyMembershipLog(circle, fetched, knownAnchorAtGenesis(fetched)); err != nil {
		t.Fatal(err)
	}

	// The invite: link, sealed preview, join request.
	inv := f.O("invite")
	link := &InviteLink{"tok_android", kotlinBytes("invite/secret", 32), claire.Card.Fingerprint(), headAfterMamie}
	u, err := link.URL(inv.S("server"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, inv.S("url"), u, "invite url")
	meta := &InvitePreviewContent{Name: "Famille Martin / été", Emoji: "🏡", Kind: "family"}
	preview, err := SealInvitePreview(meta, link.Secret, kotlinBytes("invite/nonce", 12))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, inv.S("sealed_preview"), preview, "sealed preview")
	opened := link.OpenPreview(preview)
	if opened == nil || opened.Name != meta.Name || opened.Emoji != "🏡" || opened.Kind != "family" {
		t.Errorf("preview opens to %+v", opened)
	}
	join := MakeJoinRequest(circle, "a_papa", papa.Card, link.Secret)
	eqHex(t, inv.S("join_request"), join.Encoded(), "join request")

	// Papa leaves on his Android phone; the key covering 3 entries predates the removal.
	afterLeave, err := MembershipLogFromExported(circle, l.Exported())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := afterLeave.Remove(papa.Card.Fingerprint(), papa); err != nil {
		t.Fatal(err)
	}
	rot := f.O("rotation")
	eqHex(t, rot.S("removal"), afterLeave.Entries[len(afterLeave.Entries)-1].Encoded(), "rotation removal")
	eq(t, 3, afterLeave.LastRemoveIndex(), "last remove index")
	ring := NewCircleKeyringWith(circle, map[uint64][]byte{1: kotlinBytes("epoch-key/1", 32)}, 1, map[uint64]uint64{1: 3})
	eq(t, true, ring.PredatesRemovalOf(afterLeave), "predates removal")
	eq(t, rot.L("covered_log"), int64(len(afterLeave.Entries)), "covered log")
}
