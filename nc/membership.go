package nc

import (
	"bytes"
	"sort"
	"strings"
)

// MembershipAction is what one log entry does. 3 and 4 since protocol 8 (U80): an admin names a member admin, or
// takes the role back (never the creator's).
type MembershipAction int

const (
	ActionGenesis      MembershipAction = 0
	ActionAdd          MembershipAction = 1
	ActionRemove       MembershipAction = 2
	ActionMakeAdmin    MembershipAction = 3
	ActionDismissAdmin MembershipAction = 4
)

var actionNames = map[MembershipAction]string{ActionGenesis: "genesis", ActionAdd: "add", ActionRemove: "remove",
	ActionMakeAdmin: "make_admin", ActionDismissAdmin: "dismiss_admin"}

func (a MembershipAction) String() string { return actionNames[a] }

// NamesAFingerprint: its subject is a device's fingerprint, not a card.
func (a MembershipAction) NamesAFingerprint() bool {
	return a == ActionRemove || a == ActionMakeAdmin || a == ActionDismissAdmin
}

var methodNames = map[VerificationMethod]string{MethodCreator: "creator", MethodInPerson: "in_person", MethodInviteLink: "invite_link",
	MethodOwnDevice: "own_device", MethodInviteChecked: "invite_checked", MethodSharedCircle: "shared_circle"}

func (m VerificationMethod) String() string { return methodNames[m] }

// MembershipEntry is one signed change to a circle's member devices (format v2):
//
//	u8 2 | string circle | u64 seq | previous (32) | u8 action | u8 method
//	     | subject fingerprint (32) | signer (32) | lp signature
//	     | u8 0 | string account | lp subject        (a full entry)
//	     | u8 1 | personal digest (32)              (a tombstone)
//
// The signature and the hash cover the clear part and the personal digest only, so an entry and its tombstone have
// the same hash.
type MembershipEntry struct {
	CircleID           string
	Seq                uint64
	Previous           []byte
	Action             MembershipAction
	Account            string
	Subject            []byte
	Method             VerificationMethod
	SubjectFingerprint Fingerprint
	Signer             Fingerprint
	Signature          []byte
	PersonalDigest     []byte
	IsTombstone        bool
}

const membershipEntryVersion = 2

var (
	membershipDomain         = []byte("noo.membership.v2")
	membershipPersonalDomain = []byte("noo.membership.v2.personal")
)

// ClearBytes is everything but the signature and the personal part.
func (e *MembershipEntry) ClearBytes() []byte {
	return NewWriter().U8(membershipEntryVersion).String(e.CircleID).U64(e.Seq).Bytes(e.Previous).U8(int(e.Action)).
		U8(int(e.Method)).Bytes(e.SubjectFingerprint[:]).Bytes(e.Signer[:]).Data()
}

func (e *MembershipEntry) SignedBytes() []byte {
	return cat(membershipDomain, e.ClearBytes(), e.PersonalDigest)
}

// Encoded is what the server stores, as opaque bytes.
func (e *MembershipEntry) Encoded() []byte {
	w := NewWriter().Bytes(e.ClearBytes()).LP(e.Signature)
	if e.IsTombstone {
		w.U8(1).Bytes(e.PersonalDigest)
	} else {
		w.U8(0).String(e.Account).LP(e.Subject)
	}
	return w.Data()
}

// Hash is the same for an entry and its tombstone.
func (e *MembershipEntry) Hash() []byte {
	return Sha256(NewWriter().Bytes(e.ClearBytes()).Bytes(e.PersonalDigest).LP(e.Signature).Data())
}

// Tombstoned is this entry with its personal part erased, as the server stores it after an account deletion.
func (e *MembershipEntry) Tombstoned() *MembershipEntry {
	t := *e
	t.Account, t.Subject, t.IsTombstone = "", nil, true
	return &t
}

func (e *MembershipEntry) Equal(o *MembershipEntry) bool {
	return bytes.Equal(e.Encoded(), o.Encoded())
}

func MembershipDigest(account string, subject []byte) []byte {
	return Sha256(NewWriter().Bytes(membershipPersonalDomain).String(account).LP(subject).Data())
}

func DecodeMembershipEntry(data []byte) (*MembershipEntry, error) {
	bad := memberErr(MalformedEntry)
	r := NewReader(data)
	if v, ok := r.U8(); !ok || v != membershipEntryVersion {
		return nil, bad
	}
	e := &MembershipEntry{}
	var ok bool
	if e.CircleID, ok = r.String(); !ok {
		return nil, bad
	}
	if e.Seq, ok = r.U64(); !ok {
		return nil, bad
	}
	if e.Previous, ok = r.Bytes(32); !ok {
		return nil, bad
	}
	a, ok := r.U8()
	if !ok || a > 4 {
		return nil, bad
	}
	e.Action = MembershipAction(a)
	m, ok := r.U8()
	if !ok {
		return nil, bad
	}
	if e.Method, ok = VerificationMethodOf(m); !ok {
		return nil, bad
	}
	subjectFp, ok := r.Bytes(32)
	if !ok {
		return nil, bad
	}
	signer, ok := r.Bytes(32)
	if !ok {
		return nil, bad
	}
	if e.Signature, ok = r.LP(); !ok {
		return nil, bad
	}
	form, ok := r.U8()
	if !ok {
		return nil, bad
	}
	switch form {
	case 0:
		if e.Account, ok = r.String(); !ok {
			return nil, bad
		}
		if e.Subject, ok = r.LP(); !ok {
			return nil, bad
		}
		e.PersonalDigest = MembershipDigest(e.Account, e.Subject)
		fp := e.Subject
		if !e.Action.NamesAFingerprint() {
			fp = Sha256(e.Subject)
		}
		if !bytes.Equal(fp, subjectFp) {
			return nil, bad
		}
	case 1:
		if e.PersonalDigest, ok = r.Bytes(32); !ok {
			return nil, bad
		}
		e.IsTombstone = true
	default:
		return nil, bad
	}
	if !r.AtEnd() {
		return nil, bad
	}
	e.SubjectFingerprint, e.Signer = NewFingerprint(subjectFp), NewFingerprint(signer)
	return e, nil
}

// NewMembershipEntry makes and signs an entry.
func NewMembershipEntry(circleID string, seq uint64, previous []byte, action MembershipAction, account string, subject []byte,
	method VerificationMethod, by *DeviceIdentity) *MembershipEntry {
	fp := subject
	if !action.NamesAFingerprint() {
		fp = Sha256(subject)
	}
	e := &MembershipEntry{CircleID: circleID, Seq: seq, Previous: append([]byte(nil), previous...), Action: action, Account: account,
		Subject: append([]byte(nil), subject...), Method: method, SubjectFingerprint: NewFingerprint(fp),
		Signer: by.Card.Fingerprint(), PersonalDigest: MembershipDigest(account, subject)}
	e.Signature = by.Sign(e.SignedBytes())
	return e
}

// LogAnchor is where a phone that has never seen a circle's log starts trusting it: KnownAnchor (the log as this phone
// last verified it) or InviteAnchor (an invite link or approval QR: the log head and the device that vouched for it).
type LogAnchor interface{ isAnchor() }

type KnownAnchor struct {
	Seq  uint64
	Hash []byte
}

type InviteAnchor struct {
	Head    []byte
	Inviter Fingerprint
}

func (KnownAnchor) isAnchor()  {}
func (InviteAnchor) isAnchor() {}

// FlaggedEntry is a relayed entry kept for the hash chain but not applied.
type FlaggedEntry struct {
	Entry  *MembershipEntry
	Reason MembershipError
}

func (f FlaggedEntry) Seq() uint64 { return f.Entry.Seq }

// MembershipLog is a circle's membership log, verified entry by entry. The server's member list is only a hint: the
// phone accepts keys only from devices this log vouches for, and checks signatures against them.
type MembershipLog struct {
	CircleID string
	Entries  []*MembershipEntry
	State    *MembershipState
	// Relayed entries kept for the hash chain but not applied (RT-I-07): stepped over, vouching for nothing.
	Flagged []FlaggedEntry
}

func newLog(circleID string) *MembershipLog {
	return &MembershipLog{CircleID: circleID, State: NewMembershipState()}
}

func (l *MembershipLog) HeadSeq() uint64  { return uint64(len(l.Entries) - 1) }
func (l *MembershipLog) HeadHash() []byte { return l.Entries[len(l.Entries)-1].Hash() }

// Exported is the entries, for the secret store (noo-core's `exported`); re-verified when read back.
func (l *MembershipLog) Exported() []byte {
	w := NewWriter()
	for _, e := range l.Entries {
		w.LP(e.Encoded())
	}
	return w.Data()
}

// LastRemoveIndex is the index of the log's last REMOVE entry, or -1 (CircleKeyring.PredatesRemoval).
func (l *MembershipLog) LastRemoveIndex() int {
	for i := len(l.Entries) - 1; i >= 0; i-- {
		if l.Entries[i].Action == ActionRemove {
			return i
		}
	}
	return -1
}

// Signer is the device that may have signed something as account: any device the log ever added (posts signed before a
// removal still verify), or nil.
func (s *MembershipState) Signer(fp Fingerprint, account string) *Membership {
	m, ok := s.EverAdded[fp]
	if !ok || m.Account != account {
		return nil
	}
	return &m
}

// Sync adds newer entries fetched from the server. They must extend this log exactly. vet (may be nil) sees each new
// entry on the state before it, and may refuse the whole fetch.
func (l *MembershipLog) Sync(fetched []*MembershipEntry, vet func(*MembershipEntry, *MembershipState) error) error {
	if len(fetched) < len(l.Entries) {
		return memberErr(LogRolledBack)
	}
	for i := range l.Entries {
		if !bytes.Equal(l.Entries[i].Hash(), fetched[i].Hash()) {
			return memberErr(LogForked)
		}
	}
	// An entry may come back as its tombstone (same hash): keep the tombstone, never take an erased part back.
	known := make([]*MembershipEntry, len(l.Entries))
	same := true
	for i := range l.Entries {
		if fetched[i].IsTombstone && !l.Entries[i].IsTombstone {
			known[i], same = fetched[i], false
		} else {
			known[i] = l.Entries[i]
		}
	}
	if same {
		known = l.Entries
	}
	next, err := verifiedLog(l.CircleID, known)
	if err != nil {
		return err
	}
	for _, e := range fetched[len(l.Entries):] {
		if vet != nil {
			if err := vet(e, next.State); err != nil {
				return err
			}
		}
		if err := next.apply(e, false, false); err != nil {
			return err
		}
	}
	*l = *next
	return nil
}

// Add vouches for a device. by must be a member device; the entry is what to upload.
func (l *MembershipLog) Add(card *DeviceCard, account string, method VerificationMethod, by *DeviceIdentity) (*MembershipEntry, error) {
	e := NewMembershipEntry(l.CircleID, uint64(len(l.Entries)), l.HeadHash(), ActionAdd, account, card.Encoded(), method, by)
	return e, l.apply(e, false, true)
}

func (l *MembershipLog) MakeAdmin(account string, by *DeviceIdentity) (*MembershipEntry, error) {
	return l.role(ActionMakeAdmin, account, by)
}

func (l *MembershipLog) DismissAdmin(account string, by *DeviceIdentity) (*MembershipEntry, error) {
	return l.role(ActionDismissAdmin, account, by)
}

func (l *MembershipLog) role(action MembershipAction, account string, by *DeviceIdentity) (*MembershipEntry, error) {
	var best *Fingerprint
	var target Membership
	for fp, m := range l.State.Devices {
		if m.Account != account {
			continue
		}
		if best == nil || bytes.Compare(fp[:], best[:]) < 0 {
			f := fp
			best, target = &f, m
		}
	}
	if best == nil {
		return nil, memberErr(NotAMember)
	}
	e := NewMembershipEntry(l.CircleID, uint64(len(l.Entries)), l.HeadHash(), action, account, best[:], target.Method, by)
	return e, l.apply(e, false, true)
}

// Remove withdraws a device: your own, or anyone's if you're an admin (never the creator's).
func (l *MembershipLog) Remove(fp Fingerprint, by *DeviceIdentity) (*MembershipEntry, error) {
	target, ok := l.State.Devices[fp]
	if !ok {
		return nil, memberErr(NotAMember)
	}
	e := NewMembershipEntry(l.CircleID, uint64(len(l.Entries)), l.HeadHash(), ActionRemove, target.Account, fp[:], target.Method, by)
	return e, l.apply(e, false, true)
}

// apply checks the chain strictly (a wrong circle, sequence or `previous` link throws, whoever it came from), then
// the entry's content: strict (an entry this phone built) rethrows a content error; so does one whose signer the log
// has since erased; otherwise the entry is kept for the chain, not applied, and flagged (RT-I-07).
func (l *MembershipLog) apply(e *MembershipEntry, anchored, strict bool) error {
	seq := uint64(len(l.Entries))
	previous := make([]byte, 32)
	if len(l.Entries) > 0 {
		previous = l.Entries[len(l.Entries)-1].Hash()
	}
	if e.CircleID != l.CircleID || e.Seq != seq || !bytes.Equal(e.Previous, previous) {
		return memberErrSeq(InvalidEntry, e.Seq)
	}
	_, signerCurrent := l.State.Devices[e.Signer]
	signerErased := l.State.ErasedCurrent[e.Signer] && !signerCurrent
	if strict {
		if err := l.applyContent(e, anchored); err != nil {
			return err
		}
	} else {
		snapshot := l.State.snapshot()
		if err := l.applyContent(e, anchored); err != nil {
			me, ok := err.(*MembershipException)
			if !ok || signerErased {
				return err
			}
			l.State = snapshot
			l.Flagged = append(l.Flagged, FlaggedEntry{e, me.Err})
		}
	}
	l.Entries = append(l.Entries, e)
	return nil
}

// passesTheCheckOn: whether this add carries a check. The method byte says nothing by itself, since any member can
// sign any method, so the signer must be checked too, and "my own device" holds for its own account.
func (l *MembershipLog) passesTheCheckOn(e *MembershipEntry) bool {
	s := l.State
	if !s.Checked[e.Signer] {
		return false
	}
	switch e.Method {
	case MethodInPerson, MethodInviteChecked:
		return true
	case MethodOwnDevice:
		if e.IsTombstone {
			return true
		}
		m, ok := s.EverAdded[e.Signer]
		return ok && m.Account == e.Account
	}
	return false
}

func (l *MembershipLog) applyContent(e *MembershipEntry, anchored bool) error {
	s := l.State
	invalid := memberErrSeq(InvalidEntry, e.Seq)
	badSignature := memberErr(MBadSignature)
	var signerCard *DeviceCard
	if e.Action == ActionGenesis {
		if e.Seq != 0 || e.Method != MethodCreator || e.SubjectFingerprint != e.Signer {
			return invalid
		}
		if !e.IsTombstone {
			c, err := DecodeDeviceCard(e.Subject)
			if err != nil {
				return err
			}
			signerCard = c
		}
	} else {
		if e.Seq == 0 {
			return invalid
		}
		if d, ok := s.Devices[e.Signer]; ok {
			signerCard = d.Card
		} else if !s.ErasedCurrent[e.Signer] {
			return badSignature
		}
	}
	if signerCard != nil {
		if !signerCard.Verify(e.Signature, e.SignedBytes()) {
			return badSignature
		}
	} else {
		harmless := e.IsTombstone && (e.Action != ActionRemove || s.ErasedCurrent[e.SubjectFingerprint])
		if !anchored && !harmless {
			return badSignature
		}
	}

	target := e.SubjectFingerprint
	switch e.Action {
	case ActionGenesis:
		s.Owner = e.Account
		s.Checked[target] = true
		if signerCard != nil {
			m := Membership{e.Account, signerCard, MethodCreator, e.Signer}
			s.Devices[target], s.EverAdded[target] = m, m
			s.FirstPhones[target] = true
			s.phoneIn(e.Account, e.Seq)
			s.Admins[e.Account] = true
		} else {
			s.erase(target)
		}
	case ActionAdd:
		if e.Method == MethodCreator || s.HasSeen(target) {
			return invalid
		}
		by, hasBy := s.EverAdded[e.Signer]
		// A phone let in speaks for itself alone: its own next phone, as its own, and nobody else.
		if s.LetIn[e.Signer] && !e.IsTombstone && (e.Method != MethodOwnDevice || !hasBy || by.Account != e.Account) {
			return invalid
		}
		if l.passesTheCheckOn(e) {
			s.Checked[target] = true
		}
		if s.LetIn[e.Signer] || (e.Method == MethodOwnDevice && hasBy && by.Account != e.Account) {
			s.LetIn[target] = true
		}
		if e.IsTombstone {
			s.erase(target)
		} else {
			card, err := DecodeDeviceCard(e.Subject)
			if err != nil {
				return err
			}
			m := Membership{e.Account, card, e.Method, e.Signer}
			brought := e.Method == MethodOwnDevice && hasBy && by.Account == e.Account && s.FirstPhones[e.Signer]
			if s.Phones[e.Account] == 0 || brought {
				s.FirstPhones[target] = true
			}
			s.Devices[target], s.EverAdded[target] = m, m
			s.phoneIn(e.Account, e.Seq)
		}
	case ActionRemove:
		signer, hasSigner := s.Devices[e.Signer]
		removed, hasRemoved := s.Devices[target]
		if hasRemoved {
			if !e.IsTombstone && removed.Account != e.Account {
				return invalid
			}
			if hasSigner && signer.Account != removed.Account && signer.Account != s.Owner &&
				!(s.IsAdmin(signer.Account) && removed.Account != s.Owner) {
				return invalid
			}
			if hasSigner && s.LetIn[e.Signer] && !s.LetIn[target] {
				return invalid
			}
			delete(s.Devices, target)
			s.phoneOut(removed.Account)
		} else if s.ErasedCurrent[target] {
			if hasSigner && signer.Account != s.Owner && !s.IsAdmin(signer.Account) &&
				(e.IsTombstone || signer.Account != e.Account) {
				return invalid
			}
			delete(s.ErasedCurrent, target)
		} else {
			return invalid
		}
	case ActionMakeAdmin, ActionDismissAdmin:
		if !e.IsTombstone { // a tombstone: its person deleted their account since, nothing left to name
			named, ok := s.Devices[target]
			if !ok || named.Account != e.Account {
				return invalid
			}
			// A signer erased since was let through by the anchor; a current one must be an admin, not a phone let in.
			if signer, ok := s.Devices[e.Signer]; ok && (!s.IsAdmin(signer.Account) || s.LetIn[e.Signer]) {
				return invalid
			}
			if e.Action == ActionMakeAdmin {
				if s.Admins[e.Account] {
					return invalid
				}
				s.Admins[e.Account] = true
			} else {
				if !s.Admins[e.Account] || e.Account == s.Owner {
					return invalid
				}
				delete(s.Admins, e.Account)
			}
		}
	}
	s.keepAnAdmin()
	return nil
}

// CreateMembershipLog starts a circle's log with the creating device.
func CreateMembershipLog(circleID string, creator *DeviceIdentity, account string) (*MembershipLog, error) {
	l := newLog(circleID)
	e := NewMembershipEntry(circleID, 0, make([]byte, 32), ActionGenesis, account, creator.Card.Encoded(), MethodCreator, creator)
	return l, l.apply(e, false, true)
}

// VerifyMembershipLog verifies a log fetched from the server against what this phone already trusts.
func VerifyMembershipLog(circleID string, fetched []*MembershipEntry, anchor LogAnchor) (*MembershipLog, error) {
	l := newLog(circleID)
	// The entries up to the anchor are vouched for by its hash, through the chain.
	anchorAt := -1
	switch a := anchor.(type) {
	case KnownAnchor:
		if a.Seq < uint64(len(fetched)) && bytes.Equal(fetched[a.Seq].Hash(), a.Hash) {
			anchorAt = int(a.Seq)
		}
	case InviteAnchor:
		for i, e := range fetched {
			if bytes.Equal(e.Hash(), a.Head) {
				anchorAt = i
				break
			}
		}
	}
	inviterWasMember := false
	for i, e := range fetched {
		if err := l.apply(e, i <= anchorAt, false); err != nil {
			return nil, err
		}
		if a, ok := anchor.(InviteAnchor); ok && i == anchorAt {
			_, inviterWasMember = l.State.Devices[a.Inviter]
		}
	}
	if len(l.Entries) == 0 {
		return nil, memberErr(LogRolledBack)
	}
	switch a := anchor.(type) {
	case KnownAnchor:
		if a.Seq >= uint64(len(l.Entries)) {
			return nil, memberErr(LogRolledBack)
		}
		if anchorAt < 0 {
			return nil, memberErr(LogForked)
		}
	case InviteAnchor:
		if !inviterWasMember {
			return nil, memberErr(InviteAnchorMissing)
		}
	}
	return l, nil
}

func verifiedLog(circleID string, entries []*MembershipEntry) (*MembershipLog, error) {
	l := newLog(circleID)
	for _, e := range entries {
		if err := l.apply(e, true, false); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// MembershipLogFromExported reads what Exported wrote, re-verifying it.
func MembershipLogFromExported(circleID string, data []byte) (*MembershipLog, error) {
	entries, err := DecodeExportedEntries(data)
	if err != nil {
		return nil, err
	}
	l, err := verifiedLog(circleID, entries)
	if err != nil {
		return nil, err
	}
	if len(l.Entries) == 0 {
		return nil, memberErr(MalformedEntry)
	}
	return l, nil
}

// DecodeExportedEntries reads lp(entry)…, the layout of Exported.
func DecodeExportedEntries(data []byte) ([]*MembershipEntry, error) {
	r := NewReader(data)
	var out []*MembershipEntry
	for !r.AtEnd() {
		b, ok := r.LP()
		if !ok {
			return nil, memberErr(MalformedEntry)
		}
		e, err := DecodeMembershipEntry(b)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// JoinRequest is a new device asking to join through an invite link: `u8 1 | string circle | string account | lp card |
// lp proof`, proof = HMAC-SHA256(link secret, "noo.join.v2" | string circle | string account | card). A valid proof
// makes it a candidate, never a member (RT-301).
type JoinRequest struct {
	CircleID string
	Account  string
	Card     *DeviceCard
	Proof    []byte
}

func JoinRequestMessage(circleID, account string, card *DeviceCard) []byte {
	return NewWriter().Bytes([]byte("noo.join.v2")).String(circleID).String(account).Bytes(card.Encoded()).Data()
}

// MakeJoinRequest proves the device holds the invite link's secret.
func MakeJoinRequest(circleID, account string, card *DeviceCard, secret []byte) *JoinRequest {
	return &JoinRequest{circleID, account, card, HmacSha256(secret, JoinRequestMessage(circleID, account, card))}
}

func (j *JoinRequest) IsValid(secret []byte) bool {
	return SameAs(j.Proof, HmacSha256(secret, JoinRequestMessage(j.CircleID, j.Account, j.Card)))
}

func (j *JoinRequest) Encoded() []byte {
	return NewWriter().U8(1).String(j.CircleID).String(j.Account).LP(j.Card.Encoded()).LP(j.Proof).Data()
}

func DecodeJoinRequest(data []byte) (*JoinRequest, error) {
	bad := memberErr(MalformedEntry)
	r := NewReader(data)
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	circle, ok1 := r.String()
	account, ok2 := r.String()
	card, ok3 := r.LP()
	proof, ok4 := r.LP()
	if !ok1 || !ok2 || !ok3 || !ok4 || len(proof) != 32 || !r.AtEnd() {
		return nil, bad
	}
	c, err := DecodeDeviceCard(card)
	if err != nil {
		return nil, err
	}
	return &JoinRequest{circle, account, c, proof}, nil
}

// Approval is what the approving phone shows as a QR code once the safety codes matched:
// `noo-approval:v1:<circle id>.<log head b64url>.<approver fingerprint b64url>`.
type Approval struct {
	CircleID string
	LogHead  []byte
	Approver Fingerprint
}

const ApprovalPrefix = "noo-approval:v1:"

func (a Approval) QRPayload() string {
	return ApprovalPrefix + a.CircleID + "." + B64Url(a.LogHead) + "." + B64Url(a.Approver[:])
}

func ParseApproval(qr string) (*Approval, bool) {
	s := strings.TrimSpace(qr)
	if !strings.HasPrefix(s, ApprovalPrefix) {
		return nil, false
	}
	parts := strings.Split(s[len(ApprovalPrefix):], ".")
	if len(parts) != 3 || parts[0] == "" {
		return nil, false
	}
	head, err := UnB64Url(parts[1])
	if err != nil || len(head) != 32 {
		return nil, false
	}
	fp, err := UnB64Url(parts[2])
	if err != nil || len(fp) != 32 {
		return nil, false
	}
	return &Approval{parts[0], head, NewFingerprint(fp)}, true
}

// snapshot is a value copy, so a half-applied relayed entry can be rolled back.
func (s *MembershipState) snapshot() *MembershipState {
	c := NewMembershipState()
	c.Owner = s.Owner
	for k, v := range s.Devices {
		c.Devices[k] = v
	}
	for k, v := range s.EverAdded {
		c.EverAdded[k] = v
	}
	for _, p := range []struct{ from, to map[Fingerprint]bool }{{s.Checked, c.Checked}, {s.FirstPhones, c.FirstPhones},
		{s.LetIn, c.LetIn}, {s.Erased, c.Erased}, {s.ErasedCurrent, c.ErasedCurrent}} {
		for k, v := range p.from {
			p.to[k] = v
		}
	}
	for k, v := range s.Phones {
		c.Phones[k] = v
	}
	for k, v := range s.Admins {
		c.Admins[k] = v
	}
	for k, v := range s.Since {
		c.Since[k] = v
	}
	return c
}

// keepAnAdmin: a circle never ends up with no admin; the longest-standing member becomes one.
func (s *MembershipState) keepAnAdmin() {
	for a := range s.Admins {
		if s.Phones[a] > 0 {
			return
		}
	}
	var accounts []string
	for a := range s.Since {
		if s.Phones[a] > 0 {
			accounts = append(accounts, a)
		}
	}
	if len(accounts) == 0 {
		return
	}
	sort.Slice(accounts, func(i, j int) bool {
		if s.Since[accounts[i]] != s.Since[accounts[j]] {
			return s.Since[accounts[i]] < s.Since[accounts[j]]
		}
		return accounts[i] < accounts[j]
	})
	s.Admins[accounts[0]] = true
}

func (s *MembershipState) phoneIn(account string, seq uint64) {
	if s.Phones[account] == 0 {
		s.Since[account] = seq
	}
	s.Phones[account]++
}

func (s *MembershipState) phoneOut(account string) {
	left, ok := s.Phones[account]
	if !ok {
		left = 1
	}
	left--
	if left <= 0 {
		delete(s.Phones, account)
		delete(s.Since, account)
		delete(s.Admins, account)
	} else {
		s.Phones[account] = left
	}
}

func (s *MembershipState) erase(fp Fingerprint) {
	s.Erased[fp] = true
	s.ErasedCurrent[fp] = true
}
