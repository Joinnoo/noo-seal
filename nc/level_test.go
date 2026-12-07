package nc

import (
	"testing"
)

// ProtocolVectorsTest.circleLevels (statements, schedule; not the public cards) and InvitedJoinVectorsTest.

func levelResult(err error) string {
	if err == nil {
		return "ok"
	}
	if e, ok := err.(*CircleLevelException); ok {
		return string(e.Err)
	}
	return err.Error()
}

func TestCircleLevelVectors(t *testing.T) {
	f := load(t, "circle-levels.json")
	circle := f.S("circle_id")
	log := fullLog(t)
	ring := NewCircleKeyringWith(circle, map[uint64][]byte{f.U("epoch"): f.H("epoch_key")}, f.U("epoch"), nil)
	for _, o := range f.Objs("statements") {
		name := o.S("name")
		level, ok := CircleLevelFromWire(o.S("level"))
		if !ok {
			t.Fatalf("%s: level %s", name, o.S("level"))
		}
		var secret []byte
		token := ""
		if level.CarriesSecret() {
			secret, token = o.H("join_secret"), o.S("link_token")
		}
		st := MakeLevelStatement(circle, o.U("version"), level, o.H("log_head"), device(t, o.S("signer")).Identity, secret, token)
		eqHex(t, o.S("signed_bytes"), cat(levelDomain, st.SignedPart()), name+" signed bytes")
		eqHex(t, o.S("encoded"), st.Encoded(), name+" encoded")
		back, err := DecodeLevelStatement(o.H("encoded"))
		if err != nil || Hex(back.Encoded()) != o.S("encoded") {
			t.Errorf("%s decode: %v", name, err)
		}
		sealed, err := st.Seal(ring, o.H("salt"), o.H("gcm_nonce"))
		if err != nil {
			t.Fatal(err)
		}
		eqHex(t, o.S("sealed"), sealed, name+" sealed")
		kind, _ := o.SOr("server_kind")
		opened, err := OpenLevelStatement(o.H("sealed"), ring, log, o.S("server_level"), kind, o.U("at_least"))
		if err == nil && Hex(opened.Encoded()) != Hex(st.Encoded()) {
			t.Errorf("%s: opened another statement", name)
		}
		eq(t, o.S("result"), levelResult(err), name+" result")
	}
	for _, o := range f.Objs("not_statements") {
		_, err := DecodeLevelStatement(o.H("encoded"))
		eq(t, "malformed", levelResult(err), o.S("name"))
	}

	removal, err := DecodeMembershipEntry(f.H("owner_removal_entry"))
	if err != nil {
		t.Fatal(err)
	}
	removed, err := VerifyMembershipLog(circle, append(append([]*MembershipEntry{}, log.Entries...), removal), KnownAnchor{0, log.Entries[0].Hash()})
	if err != nil {
		t.Fatal(err)
	}
	if r := removed.RemovedByOthers(); len(r) != 1 || !r["a_papa"] {
		t.Errorf("removed by others: %v", r)
	}
	if r := log.RemovedByOthers(); len(r) != 0 {
		t.Errorf("removed by others, before: %v", r)
	}
	eq(t, len(log.Entries), removed.LastRemovalByOwner("a_papa"), "last removal by owner")
	eq(t, -1, log.LastRemovalByOwner("a_mamie"), "a self-leave isn't by the owner")
	for _, o := range f.Objs("schedule") {
		r := NewCircleKeyringWith(circle, map[uint64][]byte{2: f.H("epoch_key")}, 2, map[uint64]uint64{2: o.U("covered_log")})
		l := log
		if o.B("owner_removal") {
			l = removed
		}
		level, _ := CircleLevelFromWire(o.S("level"))
		var started *int64
		if o.Has("epoch_started_at") {
			s := o.L("epoch_started_at") * 1000
			started = &s
		}
		eq(t, o.B("due"), r.RotationDue(l, level, started, o.L("now")*1000, nil), o.S("name"))
	}
}

func TestInvitedJoinVectors(t *testing.T) {
	f := load(t, "invited-joins.json")
	circle := f.S("circle_id")
	reader := device(t, f.S("reader")).Identity.Card.Fingerprint()
	logs := map[string]*MembershipLog{}
	for _, o := range f.Objs("logs") {
		name := o.S("name")
		entries := decodeEntries(t, o.Strs("entries"))
		l, err := VerifyMembershipLog(circle, entries, knownAnchorAtGenesis(entries))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		logs[name] = l
		eqStrings(t, o.Strs("checked"), sortedHexes(l.State.Checked), name+" checked")
		eqStrings(t, o.Strs("first_phones"), sortedHexes(l.State.FirstPhones), name+" first phones")
		known := DirectKnownDevices([]*MembershipState{l.State}, reader, nil, nil)
		eqKnown(t, o.Objs("known"), known, name)
	}
	for _, o := range f.Objs("cases") {
		name := o.S("name")
		l := logs[o.S("log")]
		var head []byte
		if h, ok := o.SOr("after_head"); ok {
			head = Unhex(h)
		}
		ring := NewCircleKeyringWith(circle, map[uint64][]byte{2: f.H("epoch_key_for_cases")}, 2, map[uint64]uint64{2: o.U("covered_log")})
		arrivals := l.Arrivals(head)
		want := o.Objs("arrivals")
		eq(t, len(want), len(arrivals), name+" arrivals")
		for _, a := range want {
			at, ok := arrivals[NewFingerprint(a.H("fingerprint"))]
			if !ok || int64(at) != a.L("at") {
				t.Errorf("%s: arrival of %s: want %d, got %d (%v)", name, a.S("fingerprint"), a.L("at"), at, ok)
			}
			eq(t, a.B("key_predates"), ring.Predates(int(a.L("at"))), name+" key predates")
		}
		join, removal := o.B("predates_join"), o.B("predates_removal")
		eq(t, join, ring.PredatesJoin(l, head), name+" join")
		eq(t, removal, ring.PredatesRemovalOf(l), name+" removal")
		for _, level := range []CircleLevel{LevelInvited, LevelAsk} {
			eq(t, join || removal, ring.RotationDue(l, level, nil, 0, head), name+" due")
		}
	}
}

// eqKnown compares DirectKnownDevices' devices with a vector's [{fingerprint, account}].
func eqKnown(t *testing.T, want []J, k *KnownDevices, what string) {
	t.Helper()
	eq(t, len(want), len(k.Devices), what+" known count")
	for _, w := range want {
		if a, ok := k.Devices[NewFingerprint(w.H("fingerprint"))]; !ok || a != w.S("account") {
			t.Errorf("%s: known %s: want %s, got %q", what, w.S("fingerprint"), w.S("account"), a)
		}
	}
}
