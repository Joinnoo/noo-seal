package nc

// GroupError is NooCore's `GroupError`, same cases (docs/protocol/discussions.md#trusting-a-groups-log).
type GroupError string

const (
	GroupAdderUnknown           GroupError = "adder_unknown"
	GroupNotThroughSharedCircle GroupError = "not_through_shared_circle"
	GroupCardMismatch           GroupError = "card_mismatch"
)

type GroupException struct{ Err GroupError }

func (e *GroupException) Error() string { return string(e.Err) }
func (e *GroupException) Name() string  { return string(e.Err) }

// VerifyGroupLog verifies a group's log fetched for the first time by me, whose verified logs gave known
// (DirectKnownDevices). The phone trusts it through the entry that added its own account: someone it already knows
// from a verified log let it in. Every add is method 5 or 3.
func VerifyGroupLog(circleID string, entries []*MembershipEntry, me string, known *KnownDevices) (*MembershipLog, error) {
	var mine *MembershipEntry
	for _, e := range entries {
		if !e.IsTombstone && e.Account == me && e.Action != ActionRemove {
			mine = e
			break
		}
	}
	if mine == nil {
		return nil, &GroupException{GroupAdderUnknown}
	}
	adder, ok := known.account(mine.Signer)
	if !ok {
		return nil, &GroupException{GroupAdderUnknown}
	}
	if err := groupCheck(entries, nil, known); err != nil {
		return nil, err
	}
	l, err := VerifyMembershipLog(circleID, entries, InviteAnchor{mine.Hash(), mine.Signer})
	if err != nil {
		return nil, err
	}
	if m, ok := l.State.EverAdded[mine.Signer]; !ok || m.Account != adder {
		return nil, &GroupException{GroupAdderUnknown}
	}
	return l, nil
}

// SyncGroupLog adds newer entries to a group log this phone already verified; the same rules again.
func SyncGroupLog(l *MembershipLog, fetched []*MembershipEntry, known *KnownDevices) error {
	var fresh []*MembershipEntry
	for _, e := range fetched {
		if e.Seq >= uint64(len(l.Entries)) {
			fresh = append(fresh, e)
		}
	}
	already := map[Fingerprint]bool{}
	for fp := range l.State.EverAdded {
		already[fp] = true
	}
	if err := groupCheck(fresh, already, known); err != nil {
		return err
	}
	return l.Sync(fetched, nil)
}

// groupCheck: already, the devices the log already had. One that never was in the log stops nothing.
func groupCheck(entries []*MembershipEntry, already map[Fingerprint]bool, known *KnownDevices) error {
	holders := map[Fingerprint]bool{}
	for fp := range already {
		holders[fp] = true
	}
	for _, e := range entries {
		if e.Action != ActionGenesis && !holders[e.Signer] {
			continue
		}
		if e.Action == ActionAdd && !e.IsTombstone {
			if e.Method != MethodSharedCircle && e.Method != MethodOwnDevice {
				return &GroupException{GroupNotThroughSharedCircle}
			}
			if a, ok := known.account(e.SubjectFingerprint); ok && a != e.Account {
				return &GroupException{GroupCardMismatch}
			}
		}
		if e.Action != ActionRemove {
			holders[e.SubjectFingerprint] = true
		}
	}
	return nil
}
