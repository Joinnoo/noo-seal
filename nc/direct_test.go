package nc

import (
	"sort"
	"testing"
)

// DirectLogVectorsTest, and GroupLog's rules.

func TestDirectLogVectors(t *testing.T) {
	f := load(t, "direct-log.json")
	id := f.S("circle_id")
	claire, papa, tablet := device(t, "claire-phone"), device(t, "papa-phone"), device(t, "papa-tablet")

	// Built here, byte for byte.
	l, err := CreateMembershipLog(id, claire.Identity, "a_claire")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Add(papa.Identity.Card, "a_papa", MethodSharedCircle, claire.Identity); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Add(tablet.Identity.Card, "a_papa", MethodSharedCircle, papa.Identity); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range l.Entries {
		got = append(got, Hex(e.Encoded()))
	}
	eqStrings(t, entryHexes(f, "entries"), got, "entries")

	known := DirectKnownDevices([]*MembershipState{fullLog(t).State}, claire.Identity.Card.Fingerprint(), nil, nil)
	eqKnown(t, f.Objs("known"), known, "known")
	v, err := VerifyDirectLog(id, decodeEntries(t, got), known)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, f.O("head").U("seq"), v.HeadSeq(), "head seq")
	eqHex(t, f.O("head").S("hash"), v.HeadHash(), "head hash")
	accounts := v.State.Accounts()
	eq(t, 2, len(accounts), "accounts")
	eq(t, true, accounts["a_claire"] && accounts["a_papa"], "accounts")
	methods := map[VerificationMethod]bool{}
	for _, m := range v.State.Devices {
		methods[m.Method] = true
	}
	eq(t, true, len(methods) == 2 && methods[MethodCreator] && methods[MethodSharedCircle], "methods")

	for _, o := range f.Objs("refused") {
		_, err := VerifyDirectLog(id, decodeEntries(t, o.Strs("entries")), known)
		if _, ok := err.(*DirectException); !ok {
			t.Errorf("%s: want a direct error, got %v", o.S("name"), err)
			continue
		}
		eq(t, o.S("error"), err.Error(), o.S("name"))
	}

	own := f.O("own_phone")
	added := device(t, own.S("device")).Identity.Card.Fingerprint()
	for _, k := range []string{"entries", "their_tap"} {
		r, err := VerifyDirectLog(id, decodeEntries(t, own.Strs(k)), known)
		if err != nil {
			t.Errorf("own phone %s: %v", k, err)
			continue
		}
		eq(t, MethodOwnDevice, r.State.Devices[added].Method, "own phone "+k)
	}
}

func TestDirectWhoCounts(t *testing.T) {
	w := load(t, "direct-log.json").O("who_counts")
	names := map[Fingerprint]string{}
	for _, n := range []string{"claire-phone", "mamie-phone", "papa-phone", "papa-tablet", "outsider"} {
		names[device(t, n).Identity.Card.Fingerprint()] = n
	}
	sorted := func(fps []Fingerprint) []string {
		var out []string
		for _, fp := range fps {
			out = append(out, names[fp])
		}
		sort.Strings(out)
		return out
	}
	keys := func(m map[Fingerprint]bool) []Fingerprint {
		var out []Fingerprint
		for fp, in := range m {
			if in {
				out = append(out, fp)
			}
		}
		return out
	}
	logs := map[string]*MembershipState{}
	for _, o := range w.Objs("logs") {
		entries := decodeEntries(t, o.Strs("entries"))
		l, err := VerifyMembershipLog(o.S("circle_id"), entries, knownAnchorAtGenesis(entries))
		if err != nil {
			t.Fatalf("%s: %v", o.S("name"), err)
		}
		eqStrings(t, o.Strs("checked"), sorted(keys(l.State.Checked)), o.S("name")+" checked")
		eqStrings(t, o.Strs("first_phones"), sorted(keys(l.State.FirstPhones)), o.S("name")+" first phones")
		logs[o.S("name")] = l.State
	}
	held := map[string][]string{"claire-phone": {"family", "club", "keeper"}, "mamie-phone": {"club", "keeper"}}
	for _, o := range w.Objs("readers") {
		reader := o.S("reader")
		me := device(t, reader).Identity.Card.Fingerprint()
		var states []*MembershipState
		for _, n := range held[reader] {
			states = append(states, logs[n])
		}
		k := DirectKnownDevices(states, me, nil, nil)
		wantKnown := o.Objs("known")
		eq(t, len(wantKnown), len(k.Devices), reader+" known count")
		for _, wk := range wantKnown {
			if a := k.Devices[device(t, wk.S("device")).Identity.Card.Fingerprint()]; a != wk.S("account") {
				t.Errorf("%s: %s counts as %q, want %s", reader, wk.S("device"), a, wk.S("account"))
			}
		}
		eqStrings(t, o.Strs("starters"), sorted(keys(k.Starters)), reader+" starters")
		var firsts []Fingerprint
		for _, c := range DirectFirstCards("a_papa", states, me, nil) {
			firsts = append(firsts, c.Fingerprint())
		}
		eqStrings(t, o.Strs("first_cards_of_papa"), sorted(firsts), reader+" first cards of papa")
	}
}

func TestGroupLog(t *testing.T) {
	claire, papa, tablet, mamie := device(t, "claire-phone"), device(t, "papa-phone"), device(t, "papa-tablet"), device(t, "mamie-phone")
	known := DirectKnownDevices([]*MembershipState{fullLog(t).State}, papa.Identity.Card.Fingerprint(), nil, nil)
	build := func(method VerificationMethod) []*MembershipEntry {
		l, err := CreateMembershipLog("g_test", claire.KotlinIdentity, "a_claire")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Add(papa.Identity.Card, "a_papa", MethodSharedCircle, claire.KotlinIdentity); err != nil {
			t.Fatal(err)
		}
		if _, err := l.Add(tablet.Identity.Card, "a_papa", method, papa.KotlinIdentity); err != nil {
			t.Fatal(err)
		}
		return l.Entries
	}
	entries := build(MethodOwnDevice)
	g, err := VerifyGroupLog("g_test", entries, "a_papa", known)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, 3, len(g.State.Devices), "group devices")
	if _, err := VerifyGroupLog("g_test", build(MethodInviteLink), "a_papa", known); ErrorName(err) != "not_through_shared_circle" {
		t.Errorf("by a link: %v", err)
	}
	if _, err := VerifyGroupLog("g_test", entries, "a_mamie", known); ErrorName(err) != "adder_unknown" {
		t.Errorf("not added: %v", err)
	}
	// Claire's phone adds Mamie's card under Papa's account: Papa's phone knows it's Mamie's.
	l, _ := VerifyGroupLog("g_test", entries[:1], "a_claire", known)
	if _, err := l.Add(mamie.Identity.Card, "a_papa", MethodSharedCircle, claire.KotlinIdentity); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyGroupLog("g_test", l.Entries, "a_papa", known); ErrorName(err) != "card_mismatch" {
		t.Errorf("a card for another account: %v", err)
	}
	// Syncing on.
	more, _ := VerifyGroupLog("g_test", entries[:2], "a_papa", known)
	if err := SyncGroupLog(more, entries, known); err != nil || len(more.Entries) != 3 {
		t.Errorf("sync: %v", err)
	}
}
