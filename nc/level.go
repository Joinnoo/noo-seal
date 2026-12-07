package nc

import (
	"bytes"
	"errors"
)

// CircleLevel is how someone gets into a circle (docs/protocol/circle-levels.md). NooCore's `CircleLevel`.
type CircleLevel int

const (
	LevelPrivate CircleLevel = 0 // a single-use invite, or in person
	LevelLink    CircleLevel = 1 // a standing link: anyone who has it joins
	LevelPublic  CircleLevel = 2 // listed in Search circles with a public card
	LevelInvited CircleLevel = 3 // by invitation (protocol 6): a new key at each join
	LevelAsk     CircleLevel = 4 // on request (protocol 6): a member's tap, a new key at each join
)

var levelWires = []string{"private", "link", "public", "invited", "ask"}

func (l CircleLevel) Wire() string { return levelWires[l] }

// IsOpen: any member's phone lets people in, with the key of the moment.
func (l CircleLevel) IsOpen() bool { return l == LevelLink || l == LevelPublic }

// CarriesSecret: the statement carries a join secret and a link token.
func (l CircleLevel) CarriesSecret() bool { return l.IsOpen() || l == LevelAsk }

// KeyAtEachJoin: a person let in reads from their join, by the key.
func (l CircleLevel) KeyAtEachJoin() bool { return l == LevelInvited || l == LevelAsk }

func CircleLevelFromWire(wire string) (CircleLevel, bool) {
	for i, w := range levelWires {
		if w == wire {
			return CircleLevel(i), true
		}
	}
	return 0, false
}

func CircleLevelFromRaw(raw int) (CircleLevel, bool) {
	if raw < 0 || raw >= len(levelWires) {
		return 0, false
	}
	return CircleLevel(raw), true
}

// CircleLevelError is NooCore's `CircleLevelError`, same cases.
type CircleLevelError string

const (
	LevelMalformed      CircleLevelError = "malformed"
	LevelNotByOwner     CircleLevelError = "not_by_owner"
	LevelRolledBack     CircleLevelError = "rolled_back"
	LevelServerMismatch CircleLevelError = "server_mismatch"
	LevelNotACircle     CircleLevelError = "not_a_circle"
)

type CircleLevelException struct{ Err CircleLevelError }

func (e *CircleLevelException) Error() string { return string(e.Err) }
func (e *CircleLevelException) Name() string  { return string(e.Err) }

func levelErr(e CircleLevelError) error { return &CircleLevelException{e} }

// LevelStatement is the owner's signed word on a circle's level, stored sealed under the circle's key
// (`level_statement`):
//
//	u8 1 | string(circle) | u64 version | u8 level | lp(join secret) | string(link token)
//	     | log head (32) | signer fingerprint (32) | lp(signature)
//
// The signature covers `noo.level.v1` and everything before it.
type LevelStatement struct {
	CircleID   string
	Version    uint64
	Level      CircleLevel
	JoinSecret []byte
	LinkToken  string
	LogHead    []byte
	Signer     Fingerprint
	Signature  []byte
}

var levelDomain = []byte("noo.level.v1")

func (s *LevelStatement) SignedPart() []byte {
	return NewWriter().U8(1).String(s.CircleID).U64(s.Version).U8(int(s.Level)).LP(s.JoinSecret).String(s.LinkToken).
		Bytes(s.LogHead).Bytes(s.Signer[:]).Data()
}

func (s *LevelStatement) Encoded() []byte {
	return NewWriter().Bytes(s.SignedPart()).LP(s.Signature).Data()
}

// IsSignedByOwner: signed by a current device of the circle's owner (the log's genesis account).
func (s *LevelStatement) IsSignedByOwner(log *MembershipLog) bool {
	d, ok := log.State.Devices[s.Signer]
	return ok && log.CircleID == s.CircleID && d.Account == log.State.Owner && d.Card.Verify(s.Signature, cat(levelDomain, s.SignedPart()))
}

// Seal seals under the circle's current key (salt, nonce nil: fresh).
func (s *LevelStatement) Seal(keyring *CircleKeyring, salt, nonce []byte) ([]byte, error) {
	return EpochSeal(s.Encoded(), SealCircleLevel, keyring, nil, salt, nonce)
}

// Link is the standing link every member can show, for an open level.
func (s *LevelStatement) Link() *InviteLink {
	if !s.Level.IsOpen() {
		return nil
	}
	return &InviteLink{s.LinkToken, s.JoinSecret, s.Signer, s.LogHead}
}

// MakeLevelStatement signs on the owner's phone. A level that carries them gets a fresh secret and token unless given.
func MakeLevelStatement(circle string, version uint64, level CircleLevel, logHead []byte, by *DeviceIdentity, joinSecret []byte,
	linkToken string) *LevelStatement {
	secret, token := []byte{}, ""
	if level.CarriesSecret() {
		secret, token = joinSecret, linkToken
		if secret == nil {
			secret = RandomBytes(32)
		}
		if token == "" {
			token = B64Url(RandomBytes(32))
		}
	}
	s := &LevelStatement{circle, version, level, secret, token, append([]byte(nil), logHead...), by.Card.Fingerprint(), nil}
	s.Signature = by.Sign(cat(levelDomain, s.SignedPart()))
	return s
}

func DecodeLevelStatement(data []byte) (*LevelStatement, error) {
	bad := levelErr(LevelMalformed)
	r := NewReader(data)
	if v, ok := r.U8(); len(data) > 1024 || !ok || v != 1 {
		return nil, bad
	}
	circle, ok1 := r.String()
	version, ok2 := r.U64()
	raw, ok3 := r.U8()
	level, ok4 := CircleLevelFromRaw(raw)
	secret, ok5 := r.LP()
	token, ok6 := r.String()
	head, ok7 := r.Bytes(32)
	signer, ok8 := r.Bytes(32)
	sig, ok9 := r.LP()
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9) || !r.AtEnd() {
		return nil, bad
	}
	if level.CarriesSecret() {
		if len(secret) != 32 || !isLevelToken(token) {
			return nil, bad
		}
	} else if len(secret) != 0 || token != "" {
		return nil, bad
	}
	return &LevelStatement{circle, version, level, secret, token, head, NewFingerprint(signer), sig}, nil
}

func isLevelToken(t string) bool {
	if len(t) != 43 {
		return false
	}
	for _, c := range t {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// OpenLevelStatement opens a sealed statement and checks everything a phone needs before acting on it
// (circle-levels.md §1): this circle, the owner's signature, no rollback below atLeast, and the server's `level` and
// `kind` agreeing. serverKind "" means absent.
func OpenLevelStatement(sealed []byte, keyring *CircleKeyring, log *MembershipLog, serverLevel, serverKind string,
	atLeast uint64) (*LevelStatement, error) {
	if serverKind != "" && serverKind != "circle" {
		return nil, levelErr(LevelNotACircle)
	}
	plaintext, err := EpochOpen(sealed, SealCircleLevel, keyring, nil)
	if err != nil {
		var ce *CircleCryptoException
		if errors.As(err, &ce) && ce.Err == MissingEpochKey {
			return nil, err
		}
		return nil, levelErr(LevelMalformed)
	}
	s, err := DecodeLevelStatement(plaintext)
	if err != nil {
		return nil, err
	}
	if s.CircleID != keyring.CircleID {
		return nil, levelErr(LevelMalformed)
	}
	if !s.IsSignedByOwner(log) {
		return nil, levelErr(LevelNotByOwner)
	}
	if s.Version < atLeast {
		return nil, levelErr(LevelRolledBack)
	}
	if serverLevel != s.Level.Wire() {
		return nil, levelErr(LevelServerMismatch)
	}
	return s, nil
}

// Open circles change key on a schedule (circle-levels.md §6).
const (
	LevelLeaves          = 10                          // self-leaves that force a new key in an open circle
	LevelMaxEpochAgeMsec = int64(7 * 24 * 3600 * 1000) // the longest an open circle keeps a key after someone left
)

// PredatesRemovalOf is CircleKeyring.predatesRemoval(log).
func (k *CircleKeyring) PredatesRemovalOf(log *MembershipLog) bool {
	return k.PredatesRemoval(log.LastRemoveIndex())
}

// RotationDue: open circles change key when the owner removed someone, after 10 leaves, or once the epoch is 7 days
// old; private circles at every leave; `invited` and `ask` also at every join after statementHead (nil: all).
// epochStartedAtMillis nil: unknown.
func (k *CircleKeyring) RotationDue(log *MembershipLog, level CircleLevel, epochStartedAtMillis *int64, nowMillis int64,
	statementHead []byte) bool {
	if level.KeyAtEachJoin() {
		return k.PredatesRemovalOf(log) || k.PredatesJoin(log, statementHead)
	}
	if !level.IsOpen() {
		return k.PredatesRemovalOf(log)
	}
	uncovered := log.uncoveredRemovals(int(k.CurrentCoveredLog()))
	if len(uncovered) == 0 {
		return false
	}
	for _, u := range uncovered {
		if u.byOther {
			return true
		}
	}
	if len(uncovered) >= LevelLeaves || epochStartedAtMillis == nil {
		return true
	}
	return nowMillis-*epochStartedAtMillis >= LevelMaxEpochAgeMsec
}

// Predates: the current key is older than a device's arrival (arrival < 0: none).
func (k *CircleKeyring) Predates(arrival int) bool {
	return arrival >= 0 && uint64(arrival) >= k.CurrentCoveredLog()
}

// PredatesJoin: someone in the log now arrived after the current key.
func (k *CircleKeyring) PredatesJoin(log *MembershipLog, head []byte) bool {
	for fp, at := range log.Arrivals(head) {
		if _, ok := log.State.Devices[fp]; ok && k.Predates(at) {
			return true
		}
	}
	return false
}

// Arrivals is where each device starts reading in a circle that changes key at each join, counting only what comes
// after head (nil: all). See noo-core's MembershipLog.arrivals.
func (l *MembershipLog) Arrivals(head []byte) map[Fingerprint]int {
	at := -1
	if head != nil {
		for i, e := range l.Entries {
			if bytes.Equal(e.Hash(), head) {
				at = i
				break
			}
		}
	}
	start := 0
	if at >= 0 {
		start = at + 1
	}
	skipped := map[uint64]bool{}
	for _, f := range l.Flagged {
		skipped[f.Seq()] = true
	}
	accounts := map[Fingerprint]string{}
	out := map[Fingerprint]int{}
	for i, e := range l.Entries {
		if skipped[e.Seq] || e.IsTombstone || e.Action == ActionRemove {
			continue
		}
		target := e.SubjectFingerprint
		accounts[target] = e.Account
		if e.Action != ActionAdd || i < start {
			continue
		}
		switch {
		case e.Method == MethodOwnDevice && hasAccount(accounts, e.Signer, e.Account):
			if v, ok := out[e.Signer]; ok {
				out[target] = v
			}
		case e.Method == MethodInPerson || e.Method == MethodInviteChecked:
			if !l.State.Checked[target] {
				out[target] = i
			}
		default:
			out[target] = i
		}
	}
	return out
}

func hasAccount(m map[Fingerprint]string, fp Fingerprint, account string) bool {
	a, ok := m[fp]
	return ok && a == account
}

type removal struct {
	at      int
	byOther bool
}

// uncoveredRemovals: the removals at start or later, and whether someone else signed each.
func (l *MembershipLog) uncoveredRemovals(start int) []removal {
	signers := map[Fingerprint]string{}
	var out []removal
	for i, e := range l.Entries {
		if (e.Action == ActionGenesis || e.Action == ActionAdd) && !e.IsTombstone {
			signers[e.SubjectFingerprint] = e.Account
		}
		if e.Action != ActionRemove || i < start {
			continue
		}
		s, ok := signers[e.Signer]
		out = append(out, removal{i, !e.IsTombstone && ok && s != e.Account})
	}
	return out
}

// RemovedByOthers is the accounts an admin removed: they stay out of an open circle even if the server lets them in.
func (l *MembershipLog) RemovedByOthers() map[string]bool {
	signers := map[Fingerprint]string{}
	out := map[string]bool{}
	for _, e := range l.Entries {
		if (e.Action == ActionGenesis || e.Action == ActionAdd) && !e.IsTombstone {
			signers[e.SubjectFingerprint] = e.Account
		}
		if e.Action == ActionRemove && !e.IsTombstone {
			if s, ok := signers[e.Signer]; ok && s != e.Account {
				out[e.Account] = true
			}
		}
	}
	return out
}

// LastRemovalByOwner is where in the log an admin last removed account, or -1.
func (l *MembershipLog) LastRemovalByOwner(account string) int {
	signers := map[Fingerprint]string{}
	out := -1
	for i, e := range l.Entries {
		if (e.Action == ActionGenesis || e.Action == ActionAdd) && !e.IsTombstone {
			signers[e.SubjectFingerprint] = e.Account
		}
		if e.Action == ActionRemove && !e.IsTombstone && e.Account == account {
			if s, ok := signers[e.Signer]; ok && s != account {
				out = i
			}
		}
	}
	return out
}
