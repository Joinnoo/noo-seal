package nc

import "strings"

// Sealed receipts (sealed sender step 2b, docs/privacy/sealed-sender.md): « vu » without the server learning who read
// what. A receipt is a sealed write (no session, the circle's send pass) whose row has a fresh id and no author; the
// reader is named and signed inside, so only members see who read.
//
//	EpochSeal version 2 "NOOK", info "noo.receipt.v1", the circle id, its current epoch, binding string(target) | "":
//	(string = u32 big-endian length | UTF-8; lp = u32 big-endian length | bytes)
//	u8 1 | u8 kind | string target | string circle id | string author | string up to | up to at (ms, u64)
//	     | lp(device card) | lp(signature)
//	signature over "noo.receipt-sig.v1" | epoch u32 | everything before lp(signature)
//
// Kinds:
//   - ReceiptRead: a chat read mark. target = the circle id, up to = the last message read (m_…, or r_… in an older
//     1:1, whose chat is a thread), up to at = that message's own time (not the time of reading), as named read marks
//     are today. A phone keeps the newest receipt per author, its own account's too: that is « my mark » on my other
//     phones.
//   - ReceiptStorySeen: a story's « vu ». target = the post id (p_…), up to = "", up to at = 0 (no time of seeing).
//
// There is no version 1: a receipt is only ever a sealed write.
var SealReceipt = EpochSealKind{"NOOK", "noo.receipt.v1"}

var receiptSignatureDomain = []byte("noo.receipt-sig.v1")

const (
	ReceiptRead      = 1
	ReceiptStorySeen = 2
)

// Receipt is an opened receipt: who (Author, signed by Card) read Target up to UpTo.
type Receipt struct {
	Kind     int
	Target   string
	CircleID string
	Author   string
	UpTo     string
	UpToAtMs int64
	Epoch    uint64
	Card     *DeviceCard
}

func receiptCheck(kind int, target, circle, upTo string, upToAtMs int64) bool {
	switch kind {
	case ReceiptRead:
		reply := strings.HasPrefix(upTo, "r_") && hex32.MatchString(upTo[2:])
		return target == circle && (IsMessageID(upTo) || reply) && upToAtMs >= 0
	case ReceiptStorySeen:
		return strings.HasPrefix(target, "p_") && hex32.MatchString(target[2:]) && upTo == "" && upToAtMs == 0
	}
	return false
}

// ReceiptSeal seals a receipt by author (signed by device) under the circle's current epoch; salt and nonce nil: fresh.
func ReceiptSeal(kind int, target, author, upTo string, upToAtMs int64, circle *CircleKeyring, device *DeviceIdentity,
	salt, nonce []byte) ([]byte, error) {
	if !receiptCheck(kind, target, circle.CircleID, upTo, upToAtMs) || !IsAccountID(author) || author == SealedAuthorID {
		return nil, cryptoErr(BadFormat)
	}
	w := NewWriter().U8(1).U8(kind).String(target).String(circle.CircleID).String(author).String(upTo).
		U64(uint64(upToAtMs)).LP(device.Card.Encoded())
	signed := w.Data()
	inner := NewWriter().Bytes(signed).LP(device.Sign(ReceiptSignedBytes(signed, circle.CurrentEpoch))).Data()
	return EpochSealV2(inner, SealReceipt, circle, IDAuthorBinding(target, ""), salt, nonce)
}

// ReceiptOpen opens a receipt the server served for target in circle's circle. log: the circle's verified log, which
// must have ever added the signing card for the signed author.
func ReceiptOpen(data []byte, circle *CircleKeyring, target string, log *MembershipState) (*Receipt, error) {
	_, epoch, _, _, err := EpochSealHeaderAny(data, SealReceipt)
	if err != nil {
		return nil, err
	}
	plaintext, err := EpochOpenV2(data, SealReceipt, circle, IDAuthorBinding(target, ""))
	if err != nil {
		return nil, err
	}
	bad := cryptoErr(BadFormat)
	r := NewReader(plaintext)
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	kind, ok := r.U8()
	if !ok {
		return nil, bad
	}
	var strs [4]string
	for i := range strs {
		if strs[i], ok = r.String(); !ok {
			return nil, bad
		}
	}
	signedTarget, circleID, author, upTo := strs[0], strs[1], strs[2], strs[3]
	ms, ok := r.U64()
	if !ok || ms > 1<<53 {
		return nil, bad
	}
	cardBytes, ok := r.LP()
	if !ok {
		return nil, bad
	}
	signed := ReceiptSignedBytes(plaintext[:r.Offset], epoch)
	sig, ok := r.LP()
	if !ok || !r.AtEnd() {
		return nil, bad
	}
	card, err := DecodeDeviceCard(cardBytes)
	if err != nil {
		return nil, bad
	}
	if !receiptCheck(int(kind), signedTarget, circleID, upTo, int64(ms)) {
		return nil, bad
	}
	if signedTarget != target || circleID != circle.CircleID || !IsAccountID(author) || author == SealedAuthorID ||
		!card.Verify(sig, signed) {
		return nil, cryptoErr(BadSignature)
	}
	m, found := log.EverAdded[card.Fingerprint()]
	if !found || !m.Card.Equal(card) || m.Account != author {
		return nil, cryptoErr(BadSignature)
	}
	return &Receipt{int(kind), signedTarget, circleID, author, upTo, int64(ms), epoch, card}, nil
}

func ReceiptSignedBytes(body []byte, epoch uint64) []byte {
	return cat(receiptSignatureDomain, BigEndian32(epoch), body)
}
