package nc

import "sort"

// DirectError is NooCore's `DirectError`, same cases (docs/protocol/post-once.md#direct-messages).
type DirectError string

const (
	DirectCreatorUnknown         DirectError = "creator_unknown"
	DirectNotThroughSharedCircle DirectError = "not_through_shared_circle"
	DirectThirdPerson            DirectError = "third_person"
)

type DirectException struct{ Err DirectError }

func (e *DirectException) Error() string { return string(e.Err) }
func (e *DirectException) Name() string  { return string(e.Err) }

// KnownDevices is what a phone trusts a direct log with (DirectLog.Known).
type KnownDevices struct {
	// The devices that count, with their accounts, even if removed since.
	Devices map[Fingerprint]string
	// The devices that may start a thread: those still in a circle.
	Starters map[Fingerprint]bool
	// The people with a phone on this phone's list today.
	Listed map[string]bool
	// The phones this person said no to.
	Refused map[Fingerprint]bool
}

func (k *KnownDevices) account(fp Fingerprint) (string, bool) { a, ok := k.Devices[fp]; return a, ok }

func directMembers(s *MembershipState, standing bool) map[Fingerprint]Membership {
	if standing {
		return s.Devices
	}
	return s.EverAdded
}

// directCompared: person's phones this phone compared, by its own signature.
func directCompared(person string, logs []*MembershipState, me Fingerprint, standing bool) map[Fingerprint]bool {
	out := map[Fingerprint]bool{}
	for _, s := range logs {
		for fp, m := range directMembers(s, standing) {
			if m.Account == person && m.ApprovedBy == me && (m.Method == MethodInPerson || m.Method == MethodInviteChecked) {
				out[fp] = true
			}
		}
	}
	return out
}

// directSigned: phones, and person's phones they signed in, in any log. An open join signs nobody in.
func directSigned(phones map[Fingerprint]bool, person string, logs []*MembershipState, standing bool) map[Fingerprint]bool {
	out := map[Fingerprint]bool{}
	for fp := range phones {
		out[fp] = true
	}
	for grew := true; grew; {
		grew = false
		for _, s := range logs {
			for fp, m := range directMembers(s, standing) {
				if m.Account == person && out[m.ApprovedBy] && m.Method != MethodInviteLink && !out[fp] {
					out[fp], grew = true, true
				}
			}
		}
	}
	return out
}

func directPhones(person string, logs []*MembershipState, me Fingerprint, seen map[Fingerprint]bool, hasSeen, standing bool) map[Fingerprint]bool {
	start := directCompared(person, logs, me, standing)
	mine := false
	for _, s := range logs {
		if m, ok := s.EverAdded[me]; ok && m.Account == person {
			mine = true
		}
	}
	if mine {
		start = map[Fingerprint]bool{me: true}
		for _, s := range logs {
			for fp, m := range s.EverAdded {
				if m.Account == person && (s.FirstPhones[fp] || s.Checked[fp]) {
					start[fp] = true
				}
			}
		}
	} else if hasSeen {
		for fp := range seen {
			start[fp] = true
		}
	} else if len(directCompared(person, logs, me, false)) == 0 {
		for _, s := range logs {
			for fp, m := range s.EverAdded {
				if m.Account == person && s.FirstPhones[fp] {
					start[fp] = true
				}
			}
		}
	}
	return directSigned(start, person, logs, standing)
}

// directCurrent: the cards of those of phones still in a circle, in log order, then by fingerprint.
func directCurrent(phones map[Fingerprint]bool, person string, logs []*MembershipState) []*DeviceCard {
	var out []*DeviceCard
	have := map[Fingerprint]bool{}
	for _, s := range logs {
		var fps []Fingerprint
		for fp, m := range s.Devices {
			if m.Account == person && phones[fp] && !have[fp] {
				fps = append(fps, fp)
			}
		}
		sortFingerprints(fps)
		for _, fp := range fps {
			have[fp] = true
			out = append(out, s.Devices[fp].Card)
		}
	}
	return out
}

func sortFingerprints(fps []Fingerprint) {
	sort.Slice(fps, func(i, j int) bool { return string(fps[i][:]) < string(fps[j][:]) })
}

// DirectKnownDevices is everyone's phones that count, from this phone's verified logs (DirectLog.knownDevices). seen:
// the phones of each person this phone had a thread with (nil: none).
func DirectKnownDevices(logs []*MembershipState, me Fingerprint, seen map[string]map[Fingerprint]bool, refused map[Fingerprint]bool) *KnownDevices {
	k := &KnownDevices{map[Fingerprint]string{}, map[Fingerprint]bool{}, map[string]bool{}, refused}
	if k.Refused == nil {
		k.Refused = map[Fingerprint]bool{}
	}
	set := map[string]bool{}
	for _, s := range logs {
		for _, m := range s.EverAdded {
			set[m.Account] = true
		}
	}
	var people []string
	for p := range set {
		people = append(people, p)
	}
	sort.Strings(people)
	// A phone two accounts claim goes to the last read, so a person with a list keeps theirs.
	var order []string
	for _, p := range people {
		if _, ok := seen[p]; !ok {
			order = append(order, p)
		}
	}
	for _, p := range people {
		if _, ok := seen[p]; ok {
			order = append(order, p)
		}
	}
	for _, person := range order {
		list, hasSeen := seen[person]
		for fp := range directPhones(person, logs, me, list, hasSeen, false) {
			k.Devices[fp] = person
		}
		today := directCurrent(directPhones(person, logs, me, list, hasSeen, true), person, logs)
		for _, c := range today {
			k.Starters[c.Fingerprint()] = true
		}
		if hasSeen && len(today) > 0 {
			k.Listed[person] = true
		}
	}
	return k
}

// DirectFirstCards is the devices to start a thread or a group with: who person is, today. seen nil: no list.
func DirectFirstCards(person string, logs []*MembershipState, me Fingerprint, seen map[Fingerprint]bool) []*DeviceCard {
	return directCurrent(directPhones(person, logs, me, seen, seen != nil, true), person, logs)
}

// DirectLaterCards is person's phones that join a thread that exists on their own.
func DirectLaterCards(person string, logs []*MembershipState, me Fingerprint, theirs map[Fingerprint]bool) []*DeviceCard {
	start := directCompared(person, logs, me, true)
	for fp := range theirs {
		start[fp] = true
	}
	return directCurrent(directSigned(start, person, logs, true), person, logs)
}

// IsDirectThread: two people at most, every phone by method 5 or 3.
func IsDirectThread(s *MembershipState) bool {
	accounts := map[string]bool{}
	for _, m := range s.EverAdded {
		accounts[m.Account] = true
		if m.Method != MethodCreator && m.Method != MethodSharedCircle && m.Method != MethodOwnDevice {
			return false
		}
	}
	return len(accounts) <= 2
}

// VerifyDirectLog verifies a direct circle's log fetched for the first time: genesis by a known device of its
// account, then as any circle's.
func VerifyDirectLog(circleID string, entries []*MembershipEntry, known *KnownDevices) (*MembershipLog, error) {
	if len(entries) == 0 {
		return nil, memberErr(LogRolledBack)
	}
	g := entries[0]
	if a, ok := known.account(g.Signer); g.IsTombstone || !ok || a != g.Account || !known.Starters[g.Signer] {
		return nil, &DirectException{DirectCreatorUnknown}
	}
	l, err := VerifyMembershipLog(circleID, entries[:1], InviteAnchor{g.Hash(), g.Signer})
	if err != nil {
		return nil, err
	}
	return l, SyncDirectLog(l, entries, known)
}

// SyncDirectLog adds newer entries to a direct log this phone already verified; the same rule again.
func SyncDirectLog(l *MembershipLog, fetched []*MembershipEntry, known *KnownDevices) error {
	return l.Sync(fetched, func(e *MembershipEntry, s *MembershipState) error { return directCheck(e, s, known) })
}

func directCheck(e *MembershipEntry, s *MembershipState, known *KnownDevices) error {
	if _, ok := s.Devices[e.Signer]; !ok || s.LetIn[e.Signer] {
		return nil
	}
	if e.IsTombstone {
		return &DirectException{DirectThirdPerson}
	}
	accounts := map[string]bool{e.Account: true}
	for _, m := range s.EverAdded {
		accounts[m.Account] = true
	}
	if len(accounts) > 2 {
		return &DirectException{DirectThirdPerson}
	}
	if e.Action == ActionAdd {
		a, ok := known.account(e.SubjectFingerprint)
		vouched := e.Method == MethodSharedCircle && ok && a == e.Account
		if !vouched && e.Method != MethodOwnDevice {
			return &DirectException{DirectNotThroughSharedCircle}
		}
	}
	return nil
}
