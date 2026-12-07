package nc

import (
	"bytes"
	"testing"
)

func freshIdentity(t *testing.T) *DeviceIdentity {
	s, err := NewSoftwareSigner(NewP256PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewDeviceIdentity(RandomBytes(32), s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The agent's side of « Ajouter mon agent »: the owner signs an add at the log's head, an admin lets the agent in
// after it, and the agent verifies the log from that anchor alone.
func TestAgentAdd(t *testing.T) {
	admin, owner, agent, stranger := freshIdentity(t), freshIdentity(t), freshIdentity(t), freshIdentity(t)
	const circle = "c_famille"
	log, err := CreateMembershipLog(circle, admin, "a_claire")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.Add(owner.Card, "a_papa", MethodInPerson, admin); err != nil {
		t.Fatal(err)
	}
	add := MakeAgentAdd(circle, "a_papas_agent", agent.Card, log.HeadHash(), owner)
	if _, err := log.Add(agent.Card, "a_papas_agent", MethodInviteChecked, admin); err != nil {
		t.Fatal(err)
	}

	got, err := DecodeAgentAdd(add.Encoded())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Encoded(), add.Encoded()) {
		t.Fatal("re-encoding differs")
	}
	if err := got.Check(circle, "a_papas_agent", agent.Card, owner.Card); err != nil {
		t.Fatalf("check: %v", err)
	}
	verified, err := VerifyMembershipLog(circle, log.Entries, got.Anchor())
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if m, ok := verified.State.Devices[agent.Card.Fingerprint()]; !ok || m.Account != "a_papas_agent" {
		t.Fatal("the agent's device isn't in the verified log")
	}
	if !verified.State.TrustedSenders()[admin.PublicKey] {
		t.Fatal("the admin who let the agent in isn't a trusted key sender")
	}

	if err := got.CheckLog(verified); err != nil {
		t.Fatalf("anchor rules: %v", err)
	}

	// I5's anchor rules: not let in yet; let in by a member who isn't an admin; removed after (a replayed add).
	early, _ := VerifyMembershipLog(circle, log.Entries[:len(log.Entries)-1], got.Anchor())
	if err := got.CheckLog(early); err != ErrAgentNotLetIn {
		t.Fatalf("before the let-in: want not let in, got %v", err)
	}
	plain, _ := CreateMembershipLog(circle, admin, "a_claire")
	plain.Add(owner.Card, "a_papa", MethodInPerson, admin)
	byOwner := MakeAgentAdd(circle, "a_papas_agent", agent.Card, plain.HeadHash(), owner)
	if _, err := plain.Add(agent.Card, "a_papas_agent", MethodInviteChecked, owner); err == nil {
		fails(t, "invalid_entry", byOwner.CheckLog(plain), "let in by a member who isn't an admin")
	}
	if _, err := log.Remove(agent.Card.Fingerprint(), admin); err != nil {
		t.Fatal(err)
	}
	fails(t, "not_a_member", got.CheckLog(log), "removed after the add")

	// Refused: another circle, another agent, another card, a card other than the pinned owner's, a changed head.
	fails(t, "invalid_entry", got.Check("c_other", "a_papas_agent", agent.Card, owner.Card), "other circle")
	fails(t, "invalid_entry", got.Check(circle, "a_other", agent.Card, owner.Card), "other account")
	fails(t, "invalid_entry", got.Check(circle, "a_papas_agent", stranger.Card, owner.Card), "other card")
	fails(t, "bad_signature", got.Check(circle, "a_papas_agent", agent.Card, stranger.Card), "not the pinned owner")
	forged := *got
	forged.Head = log.Entries[0].Hash()
	fails(t, "bad_signature", forged.Check(circle, "a_papas_agent", agent.Card, owner.Card), "head changed")
	byStranger := MakeAgentAdd(circle, "a_papas_agent", agent.Card, got.Head, stranger)
	fails(t, "bad_signature", byStranger.Check(circle, "a_papas_agent", agent.Card, owner.Card), "signed by a stranger")

	// Truncated or padded bytes.
	enc := add.Encoded()
	for _, b := range [][]byte{enc[:len(enc)-1], append(append([]byte(nil), enc...), 0), append([]byte{1}, enc[1:]...)} {
		if _, err := DecodeAgentAdd(b); err == nil {
			t.Fatal("malformed add accepted")
		}
	}
}

// docs/protocol/vectors/agent-add.json (D7): one valid add, refused ones; signatures are random, so checked, not remade.
func TestAgentAddVectors(t *testing.T) {
	v := load(t, "agent-add.json")
	b64 := func(s string) []byte {
		b, err := Unb64(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	agentCard, err := DecodeDeviceCard(b64(v.S("agent_card_b64")))
	if err != nil {
		t.Fatalf("agent card: %v", err)
	}
	ownerCard, err := DecodeDeviceCard(b64(v.S("owner_card_b64")))
	if err != nil {
		t.Fatalf("owner card: %v", err)
	}
	for _, c := range v.Objs("cases") {
		raw := b64(c.S("request_b64"))
		a, err := DecodeAgentAdd(raw)
		if err == nil {
			err = a.Check(v.S("circle"), v.S("agent_account"), agentCard, ownerCard)
		}
		if !c.B("valid") {
			if err == nil {
				t.Errorf("%s: accepted", c.S("name"))
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.S("name"), err)
		}
		eqHex(t, Hex(b64(c.S("signed_b64"))), a.SignedBytes(), "signed bytes")
		eqHex(t, Hex(b64(c.S("signature_b64"))), a.Signature, "signature")
		eqHex(t, Hex(raw), a.Encoded(), "re-encoded")
		eqHex(t, Hex(b64(v.S("head_b64"))), a.Head, "head")
		// Re-signed here with the owner's key (RFC 6979): still a valid add.
		s, err := NewSoftwareSigner(Unhex(v.S("owner_private_scalar_hex")))
		if err != nil {
			t.Fatal(err)
		}
		again := *a
		again.Signature = s.Sign(a.SignedBytes())
		if err := again.Check(v.S("circle"), v.S("agent_account"), agentCard, ownerCard); err != nil {
			t.Fatalf("re-signed: %v", err)
		}
	}
}
