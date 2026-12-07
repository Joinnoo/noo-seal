package nc

import "bytes"

// PendingJoin is a circle this phone asked to join, before a member let it in (I4), as NooCore's `PendingJoin`. While
// it waits the phone doesn't read the log: it keeps where it will start trusting it (the link's head and inviter, or
// the head and owner's device a circle's card signed) and checks the log against that once it holds the circle key.
type PendingJoin struct {
	CircleID string
	// One of: a link (Head, Inviter), an owner's card (Head, OwnerCard), or a log kept by an app from before I4 (Log).
	Head      []byte
	Inviter   Fingerprint
	OwnerCard *DeviceCard
	Log       *MembershipLog
}

var pendingJoinMagic = []byte("NPJ1")

// PendingJoinFromLink waits on an invite or group link: the log head when it was made, and the inviter's device.
func PendingJoinFromLink(circleID string, link *InviteLink) *PendingJoin {
	return &PendingJoin{CircleID: circleID, Head: append([]byte(nil), link.LogHead...), Inviter: link.Inviter}
}

// PendingJoinFromOwner waits on a search result: the head the owner signed in the circle's card, and the owner's device.
func PendingJoinFromOwner(circleID string, head []byte, ownerCard *DeviceCard) *PendingJoin {
	return &PendingJoin{CircleID: circleID, Head: append([]byte(nil), head...), OwnerCard: ownerCard}
}

// Verify checks the log the server sent once this phone was let in against what it kept while asking.
func (p *PendingJoin) Verify(fetched []*MembershipEntry) (*MembershipLog, error) {
	switch {
	case p.Log != nil:
		// A copy: the kept one stays as it was if the fetch doesn't extend it.
		l, err := MembershipLogFromExported(p.CircleID, p.Log.Exported())
		if err != nil {
			return nil, err
		}
		return l, l.Sync(fetched, nil)
	case p.OwnerCard != nil:
		fp := p.OwnerCard.Fingerprint()
		l, err := VerifyMembershipLog(p.CircleID, fetched, InviteAnchor{p.Head, fp})
		if err != nil {
			return nil, err
		}
		m, ok := l.State.EverAdded[fp]
		if !ok || m.Account != l.State.Owner || !m.Card.Equal(p.OwnerCard) {
			return nil, levelErr(LevelNotByOwner)
		}
		return l, nil
	default:
		return VerifyMembershipLog(p.CircleID, fetched, InviteAnchor{p.Head, p.Inviter})
	}
}

// Exported is for the secret store, in the slot of the circle's log; the same bytes as on iPhone.
func (p *PendingJoin) Exported() []byte {
	switch {
	case p.Log != nil:
		return p.Log.Exported()
	case p.OwnerCard != nil:
		return NewWriter().Bytes(pendingJoinMagic).U8(2).Bytes(p.Head).LP(p.OwnerCard.Encoded()).Data()
	default:
		return NewWriter().Bytes(pendingJoinMagic).U8(1).Bytes(p.Head).LP(p.Inviter[:]).Data()
	}
}

// IsPendingJoinAnchor: a kept slot holding what a link or card vouches for, not yet a log.
func IsPendingJoinAnchor(data []byte) bool { return bytes.HasPrefix(data, pendingJoinMagic) }

func PendingJoinFromExported(circleID string, data []byte) (*PendingJoin, error) {
	if !IsPendingJoinAnchor(data) {
		l, err := MembershipLogFromExported(circleID, data)
		if err != nil {
			return nil, err
		}
		return &PendingJoin{CircleID: circleID, Log: l}, nil
	}
	bad := memberErr(MalformedEntry)
	r := NewReader(data[len(pendingJoinMagic):])
	kind, ok1 := r.U8()
	head, ok2 := r.Bytes(32)
	rest, ok3 := r.LP()
	if !ok1 || !ok2 || !ok3 || !r.AtEnd() {
		return nil, bad
	}
	switch kind {
	case 1:
		if len(rest) != 32 {
			return nil, bad
		}
		return &PendingJoin{CircleID: circleID, Head: head, Inviter: NewFingerprint(rest)}, nil
	case 2:
		card, err := DecodeDeviceCard(rest)
		if err != nil {
			return nil, err
		}
		return &PendingJoin{CircleID: circleID, Head: head, OwnerCard: card}, nil
	}
	return nil, bad
}
