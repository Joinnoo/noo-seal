package nc

import (
	"bytes"
	"strings"
	"testing"
)

// ProtocolVectorsTest.invites, and PendingJoin.

func TestInviteVectors(t *testing.T) {
	f := load(t, "invites.json")
	server := f.S("server")
	l := f.O("invite_link")
	link := &InviteLink{l.S("token"), l.H("secret"), device(t, l.S("inviter")).Identity.Card.Fingerprint(), l.H("log_head")}
	u, err := link.URL(server)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, l.S("url"), u, "url")
	parsed := ParseInviteLink(l.S("url"), server)
	if parsed == nil {
		t.Fatal("link refused")
	}
	eq(t, link.Token, parsed.Token, "token")
	eqHex(t, Hex(link.Secret), parsed.Secret, "secret")
	eq(t, link.Inviter, parsed.Inviter, "inviter")
	eqHex(t, Hex(link.LogHead), parsed.LogHead, "head")
	// Protocol 2: `/join#…` (before L4) and v1 links are refused.
	for _, bad := range []string{strings.Replace(l.S("url"), "/i#", "/join#", 1), strings.Replace(l.S("url"), "#v2.", "#v1.", 1),
		strings.Replace(l.S("url"), "/i#", "/i/#", 1), strings.Replace(l.S("url"), "/i#", "/i?#", 1),
		strings.Replace(l.S("url"), "https://", "https://x@", 1)} {
		if ParseInviteLink(bad, server) != nil {
			t.Errorf("took %s", bad)
		}
	}
	for _, bad := range f.Strs("links_refused") {
		if ParseInviteLink(bad, server) != nil {
			t.Errorf("took %s", bad)
		}
	}
	// Scheme and host compare without case.
	if ParseInviteLink(strings.Replace(l.S("url"), "https://noo-home", "HTTPS://NOO-HOME", 1), server) == nil {
		t.Error("refused an upper-case host")
	}

	p := f.O("sealed_preview")
	meta, err := DecodeInvitePreviewContent([]byte(p.S("meta_json")))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, p.S("meta_json"), string(meta.Encoded()), "meta json")
	eqHex(t, p.S("key"), HkdfSha256(link.Secret, []byte("noo-invite-preview-v1"), []byte(p.S("aad")), 32), "preview key")
	padded := append(meta.Encoded(), bytes.Repeat([]byte{' '}, int(p.L("padded_length"))-len(meta.Encoded()))...)
	eqHex(t, p.S("padded_plaintext"), padded, "padded")
	sealed, err := SealInvitePreview(meta, link.Secret, p.H("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, p.S("sealed"), sealed, "sealed preview")
	if o := link.OpenPreview(p.H("sealed")); o == nil || string(o.Encoded()) != p.S("meta_json") {
		t.Errorf("opened %+v", o)
	}
	if (&InviteLink{l.S("token"), make([]byte, 32), link.Inviter, link.LogHead}).OpenPreview(p.H("sealed")) != nil {
		t.Error("opened with another secret")
	}

	// T371: who's in the circle and the invitee's first name, sealed the same way.
	pp := f.O("sealed_preview_people")
	six := 6
	people := &InvitePreviewContent{Name: "Famille", Emoji: "🏡", Kind: "family", HasPeople: true,
		People: []string{"Claire", "Papa", "Léo", "Inès", "Marie-Christine-Éléonore", "Jules"}, Count: &six, Invitee: "Mamie"}
	fitted, err := people.Fitted(512)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, pp.S("content"), string(fitted), "people content")
	eqHex(t, pp.S("padded_plaintext"), append(fitted, bytes.Repeat([]byte{' '}, 512-len(fitted))...), "people padded")
	sealed, err = SealInvitePreview(people, link.Secret, pp.H("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, pp.S("sealed"), sealed, "people sealed")
	opened := link.OpenPreview(pp.H("sealed"))
	if opened == nil {
		t.Fatal("people preview doesn't open")
	}
	eq(t, "Claire,Papa,Léo,Inès,Marie-Christine-Éléo", strings.Join(opened.People, ","), "people")
	eq(t, "Mamie", opened.Invitee, "invitee")
	eq(t, 6, *opened.Count, "count")
	eq(t, "Famille|🏡|family", opened.Name+"|"+opened.Emoji+"|"+opened.Kind, "meta")
	forty := 40
	crowded := &InvitePreviewContent{Name: strings.Repeat("🏡", 80), HasPeople: true, Count: &forty, Invitee: "Jeanne"}
	for i := 0; i < 5; i++ {
		crowded.People = append(crowded.People, strings.Repeat("👵", 20))
	}
	cf, err := crowded.Fitted(512)
	if err != nil {
		t.Fatal(err)
	}
	fit, err := DecodeInvitePreviewContent(cf)
	if err != nil {
		t.Fatal(err)
	}
	tooLong := pp.O("too_long")
	eq(t, tooLong.L("people_kept"), int64(len(fit.People)), "people kept")
	eq(t, tooLong.B("invitee_kept"), fit.Invitee != "", "invitee kept")

	j := f.O("join_request")
	dev := device(t, j.S("device")).Identity
	req := MakeJoinRequest(j.S("circle_id"), j.S("account"), dev.Card, link.Secret)
	eqHex(t, j.S("hmac_message"), JoinRequestMessage(j.S("circle_id"), j.S("account"), dev.Card), "hmac message")
	eqHex(t, j.S("proof"), req.Proof, "proof")
	eqHex(t, j.S("encoded"), req.Encoded(), "join encoded")
	dec, err := DecodeJoinRequest(j.H("encoded"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, true, dec.IsValid(link.Secret), "valid")
	eq(t, false, dec.IsValid(make([]byte, 32)), "valid with another secret")

	// Protocol 2: a device let in after its safety code was checked, byte for byte.
	li := f.O("let_in")
	entries := li.Objs("entries")
	var hexes []string
	for _, e := range entries {
		hexes = append(hexes, e.S("encoded"))
	}
	letIn, err := VerifyMembershipLog(j.S("circle_id"), decodeEntries(t, hexes), KnownAnchor{1, entries[1].H("hash")})
	if err != nil {
		t.Fatal(err)
	}
	added := letIn.Entries[1]
	eq(t, MethodInviteChecked, added.Method, "method")
	for i, e := range entries {
		eqHex(t, e.S("encoded"), letIn.Entries[i].Encoded(), "let_in entry")
		eqHex(t, e.S("hash"), letIn.Entries[i].Hash(), "let_in hash")
	}
	eq(t, MethodInviteChecked, letIn.State.Devices[added.SubjectFingerprint].Method, "state method")
	eq(t, li.S("safety_code"), dev.Card.SafetyCode(), "safety code")

	a := f.O("approval")
	approval := Approval{a.S("circle_id"), a.H("log_head"), device(t, a.S("approver")).Identity.Card.Fingerprint()}
	eq(t, a.S("qr_payload"), approval.QRPayload(), "qr payload")
	back, ok := ParseApproval(" " + a.S("qr_payload") + "\n")
	if !ok || back.QRPayload() != approval.QRPayload() {
		t.Errorf("approval parsed to %+v", back)
	}
	if _, ok := ParseApproval("noo-device:v1:" + a.S("qr_payload")); ok {
		t.Error("took a device QR as an approval")
	}
}

func TestPendingJoin(t *testing.T) {
	f := load(t, "membership-log.json")
	circle := f.S("circle_id")
	entries := decodeEntries(t, entryHexes(f, "entries"))
	claire, papa := device(t, "claire-phone").Identity.Card, device(t, "papa-phone").Identity.Card

	// A link made after Mamie came in (head at seq 1), by Claire.
	link := &InviteLink{"tok", make([]byte, 32), claire.Fingerprint(), entries[1].Hash()}
	p := PendingJoinFromLink(circle, link)
	kept, err := PendingJoinFromExported(circle, p.Exported())
	if err != nil {
		t.Fatal(err)
	}
	eqHex(t, Hex(p.Exported()), kept.Exported(), "link anchor kept")
	eq(t, "NPJ1", string(p.Exported()[:4]), "magic")
	l, err := kept.Verify(entries)
	if err != nil {
		t.Fatal(err)
	}
	assertState(t, f.O("state"), l.State, "opened from a link")
	// The inviter wasn't in at that head: refused.
	if _, err := PendingJoinFromLink(circle, &InviteLink{"tok", nil, papa.Fingerprint(), entries[1].Hash()}).Verify(entries); ErrorName(err) != "invite_anchor_missing" {
		t.Errorf("inviter not in: %v", err)
	}

	// An owner's card: Claire made the circle; Papa didn't.
	o, err := PendingJoinFromExported(circle, PendingJoinFromOwner(circle, entries[2].Hash(), claire).Exported())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Verify(entries); err != nil {
		t.Fatal(err)
	}
	if _, err := PendingJoinFromOwner(circle, entries[2].Hash(), papa).Verify(entries); ErrorName(err) != "not_by_owner" {
		t.Errorf("not the owner: %v", err)
	}

	// A kept log stays a log, and syncs on.
	first, err := VerifyMembershipLog(circle, entries[:3], knownAnchorAtGenesis(entries))
	if err != nil {
		t.Fatal(err)
	}
	k, err := PendingJoinFromExported(circle, first.Exported())
	if err != nil || k.Log == nil {
		t.Fatalf("kept log: %v", err)
	}
	if l, err := k.Verify(entries); err != nil || len(l.Entries) != len(entries) {
		t.Errorf("kept log syncs: %v", err)
	}
	if _, err := k.Verify(entries[:2]); ErrorName(err) != "log_rolled_back" {
		t.Errorf("rolled back: %v", err)
	}
	if _, err := PendingJoinFromExported(circle, append([]byte("NPJ1"), 3)); ErrorName(err) != "malformed_entry" {
		t.Errorf("bad anchor: %v", err)
	}
}

func TestGraphemePrefix(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"abc", 2, "ab"}, {"abc", 5, "abc"}, {"ée", 1, "é"}, {"👍🏽x", 1, "👍🏽"}, {"👨‍👩‍👧x", 1, "👨‍👩‍👧"},
		{"🇫🇷🇩🇪", 1, "🇫🇷"}, {"❤️x", 1, "❤️"}} {
		eq(t, c.want, GraphemePrefix(c.in, c.n), c.in)
	}
}
