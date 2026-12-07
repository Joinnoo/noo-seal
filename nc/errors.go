package nc

import (
	"fmt"
	"strings"
)

// CircleCryptoError is NooCore's `CircleCryptoError`, same cases; Error() is the lowercase name the vectors use.
type CircleCryptoError string

const (
	MissingEpochKey   CircleCryptoError = "missing_epoch_key"
	BadFormat         CircleCryptoError = "bad_format"
	UntrustedSender   CircleCryptoError = "untrusted_sender"
	EpochNotAdoptable CircleCryptoError = "epoch_not_adoptable"
	DecryptionFailed  CircleCryptoError = "decryption_failed"
	BadSignature      CircleCryptoError = "bad_signature"
	TooLarge          CircleCryptoError = "too_large"
)

type CircleCryptoException struct {
	Err   CircleCryptoError
	Epoch *uint64
}

func (e *CircleCryptoException) Error() string {
	if e.Epoch != nil {
		return fmt.Sprintf("%s (epoch %d)", e.Err, *e.Epoch)
	}
	return string(e.Err)
}

func cryptoErr(e CircleCryptoError) error { return &CircleCryptoException{Err: e} }

func cryptoErrEpoch(e CircleCryptoError, epoch uint64) error {
	return &CircleCryptoException{Err: e, Epoch: &epoch}
}

// MembershipError is NooCore's `MembershipError`, same cases.
type MembershipError string

const (
	MalformedCard       MembershipError = "malformed_card"
	MalformedEntry      MembershipError = "malformed_entry"
	MBadSignature       MembershipError = "bad_signature"
	InvalidEntry        MembershipError = "invalid_entry"
	LogRolledBack       MembershipError = "log_rolled_back"
	LogForked           MembershipError = "log_forked"
	InviteAnchorMissing MembershipError = "invite_anchor_missing"
	UnverifiedDevice    MembershipError = "unverified_device"
	NotAMember          MembershipError = "not_a_member"
)

type MembershipException struct {
	Err MembershipError
	Seq *uint64
}

func (e *MembershipException) Error() string {
	if e.Seq != nil {
		return fmt.Sprintf("%s seq %d", e.Err, *e.Seq)
	}
	return string(e.Err)
}

func memberErr(e MembershipError) error { return &MembershipException{Err: e} }

func memberErrSeq(e MembershipError, seq uint64) error {
	return &MembershipException{Err: e, Seq: &seq}
}

// ErrorName is the lowercase name the vectors' "error" fields hold, for any of this package's errors.
func ErrorName(err error) string {
	switch e := err.(type) {
	case *CircleCryptoException:
		return string(e.Err)
	case *MembershipException:
		return string(e.Err)
	case interface{ Name() string }:
		return e.Name()
	}
	return strings.ToLower(err.Error())
}
