package nc

import (
	"bytes"
	"errors"
)

// AgentAdd is the owner's « Ajouter mon agent » (docs/protocol/agents.md, join request version 2):
//
//	u8 2 | string(circle) | string(agent account) | lp(agent card) | head (32) | owner fingerprint (32) | lp(signature)
//	signature = ECDSA P-256 (raw r|s), the owner's device key, over "noo.agent-add.v1" | everything before lp(signature)
//
// The agent's sealer anchors the circle's log on (head, owner fingerprint), after checking the signature against the
// owner card it pinned at pairing.
type AgentAdd struct {
	CircleID     string
	AgentAccount string
	AgentCard    *DeviceCard
	Head         []byte
	Owner        Fingerprint
	Signature    []byte
}

var agentAddDomain = []byte("noo.agent-add.v1")

const agentAddVersion = 2

func (a *AgentAdd) unsigned() []byte {
	return NewWriter().U8(agentAddVersion).String(a.CircleID).String(a.AgentAccount).LP(a.AgentCard.Encoded()).
		Bytes(a.Head).Bytes(a.Owner[:]).Data()
}

// SignedBytes is what the owner's device signs.
func (a *AgentAdd) SignedBytes() []byte { return cat(agentAddDomain, a.unsigned()) }

func (a *AgentAdd) Encoded() []byte { return NewWriter().Bytes(a.unsigned()).LP(a.Signature).Data() }

// MakeAgentAdd is the owner's side (tests: noo-seal never adds anyone).
func MakeAgentAdd(circleID, agentAccount string, agentCard *DeviceCard, head []byte, owner *DeviceIdentity) *AgentAdd {
	a := &AgentAdd{CircleID: circleID, AgentAccount: agentAccount, AgentCard: agentCard, Head: append([]byte(nil), head...),
		Owner: owner.Card.Fingerprint()}
	a.Signature = owner.Sign(a.SignedBytes())
	return a
}

func DecodeAgentAdd(data []byte) (*AgentAdd, error) {
	bad := memberErr(MalformedEntry)
	r := NewReader(data)
	v, ok := r.U8()
	if !ok || v != agentAddVersion {
		return nil, bad
	}
	a := &AgentAdd{}
	if a.CircleID, ok = r.String(); !ok {
		return nil, bad
	}
	if a.AgentAccount, ok = r.String(); !ok {
		return nil, bad
	}
	card, ok := r.LP()
	if !ok {
		return nil, bad
	}
	c, err := DecodeDeviceCard(card)
	if err != nil {
		return nil, err
	}
	a.AgentCard = c
	if a.Head, ok = r.Bytes(32); !ok {
		return nil, bad
	}
	fp, ok := r.Bytes(32)
	if !ok {
		return nil, bad
	}
	a.Owner = NewFingerprint(fp)
	if a.Signature, ok = r.LP(); !ok || len(a.Signature) != 64 || !r.AtEnd() {
		return nil, bad
	}
	return a, nil
}

// Check is what the agent's sealer asks of an add before trusting a circle's log from it: made for this circle and
// this agent (account and card), and signed by the owner card pinned at pairing.
func (a *AgentAdd) Check(circleID, agentAccount string, agentCard, ownerCard *DeviceCard) error {
	switch {
	case a.CircleID != circleID, a.AgentAccount != agentAccount, !a.AgentCard.Equal(agentCard):
		return memberErr(InvalidEntry)
	case a.Owner != ownerCard.Fingerprint(), !ownerCard.Verify(a.Signature, a.SignedBytes()):
		return memberErr(MBadSignature)
	}
	return nil
}

// Anchor is where the circle's log is trusted from: invite(head, owner fingerprint).
func (a *AgentAdd) Anchor() LogAnchor {
	return InviteAnchor{Head: append([]byte(nil), a.Head...), Inviter: a.Owner}
}

// ErrAgentNotLetIn: the log doesn't add the agent after the owner's head yet; an admin's phone lets it in.
var ErrAgentNotLetIn = errors.New("not let in yet")

// CheckLog is I5's anchor rules on a log verified from Anchor(): the entry that adds this agent (its account and card)
// comes after head and is signed by a device of an admin at that point; no later entry removes it. A replayed add after
// a removal, or an add by a plain member, is refused.
func (a *AgentAdd) CheckLog(l *MembershipLog) error {
	head := -1
	for i, e := range l.Entries {
		if bytes.Equal(e.Hash(), a.Head) {
			head = i
			break
		}
	}
	if head < 0 {
		return memberErr(InviteAnchorMissing)
	}
	fp := a.AgentCard.Fingerprint()
	added := -1
	for j := head + 1; j < len(l.Entries); j++ {
		e := l.Entries[j]
		if e.Action == ActionAdd && e.SubjectFingerprint == fp {
			if added >= 0 || e.Account != a.AgentAccount {
				return memberErr(InvalidEntry)
			}
			added = j
		}
		if e.Action == ActionRemove && e.SubjectFingerprint == fp {
			return memberErr(NotAMember)
		}
	}
	if added < 0 {
		return ErrAgentNotLetIn
	}
	before, err := VerifyMembershipLog(l.CircleID, l.Entries[:added], a.Anchor())
	if err != nil {
		return err
	}
	by, ok := before.State.Devices[l.Entries[added].Signer]
	if !ok || !before.State.IsAdmin(by.Account) {
		return memberErr(InvalidEntry)
	}
	return nil
}
