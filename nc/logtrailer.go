package nc

import (
	"bytes"
)

// The NOMA trailer (I22 forum 128): inside a sealed log entry (v3), after the signed v2 entry, the mailbox access keys
// of the entry's account and of its signer's account, so members can wake each other in a private circle:
//
//	v3 plaintext = v2 entry | subject key (32) | signer key (32) | u8 1 | "NOMA"
//
// 32 zero bytes: not known, or not carried (the subject key only counts on a full genesis or add). The trailer sits
// under the log key with the rest; the signature doesn't cover it. A plaintext with no trailer (written before) is the
// v2 entry alone.

const (
	nomaMagic      = "NOMA"
	nomaVersion    = 1
	NomaTrailerLen = 32 + 32 + 1 + len(nomaMagic)
)

var nomaZero = make([]byte, 32)

// NomaTrailer: the 69 bytes a writer appends to the v2 entry before sealing it. nil: zeros.
func NomaTrailer(subjectKey, signerKey []byte) []byte {
	out := make([]byte, 0, NomaTrailerLen)
	for _, k := range [][]byte{subjectKey, signerKey} {
		if len(k) == 32 {
			out = append(out, k...)
		} else {
			out = append(out, nomaZero...)
		}
	}
	return append(append(out, nomaVersion), nomaMagic...)
}

// SplitLogPlaintext: a sealed entry's plaintext to its v2 entry and the keys it carries (nil when zero, absent or of an
// unknown version). With a trailer only if it ends with "NOMA" and what comes before parses as a v2 entry; otherwise
// the whole plaintext is the v2 entry.
func SplitLogPlaintext(pt []byte) (v2, subjectKey, signerKey []byte) {
	n := len(pt) - NomaTrailerLen
	if n <= 0 || !bytes.HasSuffix(pt, []byte(nomaMagic)) {
		return pt, nil, nil
	}
	if _, err := DecodeMembershipEntry(pt[:n]); err != nil {
		return pt, nil, nil
	}
	t := pt[n:]
	if t[64] != nomaVersion {
		return pt[:n], nil, nil
	}
	key := func(k []byte) []byte {
		if bytes.Equal(k, nomaZero) {
			return nil
		}
		return append([]byte(nil), k...)
	}
	return pt[:n], key(t[:32]), key(t[32:64])
}

// LearnAccessKeys: what a phone keeps from a verified log's trailers, by account, the last in log order winning.
// signerAccount gives the account of the device that signed each entry (EverAdded). own: this phone's account, never
// learnt here.
func LearnAccessKeys(entries []*MembershipEntry, trailers [][2][]byte, signerAccount func(*MembershipEntry) string, own string) map[string][]byte {
	out := map[string][]byte{}
	for i, e := range entries {
		subject, signer := trailers[i][0], trailers[i][1]
		if a := signerAccount(e); signer != nil && a != "" && a != own {
			out[a] = signer
		}
		full := !e.IsTombstone && (e.Action == ActionGenesis || e.Action == ActionAdd)
		if subject != nil && full && e.Account != own {
			out[e.Account] = subject
		}
	}
	return out
}
