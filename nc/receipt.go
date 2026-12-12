package nc

import (
	"bytes"
	"crypto/ecdh"
	"sort"
	"strconv"
	"strings"
)

// Sealed receipts (sealed sender step 2b, docs/privacy/sealed-sender.md): « vu » without the server learning who read
// what. A receipt is a sealed write (no session, the circle's send pass) whose row has a fresh id and no author; the
// reader is named and signed inside, so only members see who read.
//
//	EpochSeal version 2 "NORC" (not "NOOK", the kept-media vault file), info "noo.receipt.v1", the circle id, its
//	current epoch, binding string(target) | "":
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
//
// There is no version 1: a receipt is only ever a sealed write. A story's « vu » is not a NORC: it goes to the story's
// author only (StoryViewSeal below), since every member holds the circle key.
var SealReceipt = EpochSealKind{"NORC", "noo.receipt.v1"}

var receiptSignatureDomain = []byte("noo.receipt-sig.v1")

const (
	ReceiptRead      = 1
	ReceiptStorySeen = 2 // a StoryViewSeal's inner kind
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

// Story views (I22 106): a story's « vu » is sealed to its author's phones, so only the author learns who saw it. The
// server stores it for the post with no account, and can't tell who wrote it or who it is for.
//
//	"NOSV" | u8 1 | sender X25519 public key (32, fresh per view) | u8 n | n × (HPKE enc (32) | u32 BE length | ciphertext)
//
// Each copy is RFC 9180 auth mode (as KeyWrap) from the fresh sender key to one of the author's current phones in the
// circle's log, info "noo.story-view.v1|" + post id. The fresh sender key proves nothing; the signed inner does, and
// names the circle the view came through. Copies come sorted by the recipient's public key, and random copies of the same length pad n up to
// StoryViewCopies, so n doesn't count the author's phones; at most StoryViewMaxCopies. Inner:
//
//	u8 1 | u8 2 | string post id | string circle id | string viewer | lp(device card) | lp(signature)
//	signature over "noo.story-view-sig.v1" | everything before lp(signature)
var storyViewSignatureDomain = []byte("noo.story-view-sig.v1")

const (
	StoryViewMagic     = "NOSV"
	StoryViewCopies    = 4
	StoryViewMaxCopies = 6
)

func StoryViewInfo(postID string) []byte { return []byte("noo.story-view.v1|" + postID) }

func isPostID(s string) bool { return strings.HasPrefix(s, "p_") && hex32.MatchString(s[2:]) }

// StoryViewSeal seals viewer's « vu » of postID, seen in circle, to the author's phones (their agreement keys, from
// the circle's log). sender and ephemerals nil: fresh ones (the vectors fix them).
func StoryViewSeal(postID, circleID, viewer string, device *DeviceIdentity, authorPhones []DevicePublicKey,
	sender []byte, ephemerals [][]byte) ([]byte, error) {
	if !isPostID(postID) || !IsAccountID(viewer) || viewer == SealedAuthorID || len(authorPhones) == 0 {
		return nil, cryptoErr(BadFormat)
	}
	phones := append([]DevicePublicKey(nil), authorPhones...)
	sort.Slice(phones, func(i, j int) bool { return bytes.Compare(phones[i][:], phones[j][:]) < 0 })
	if len(phones) > StoryViewMaxCopies {
		phones = phones[:StoryViewMaxCopies]
	}
	w := NewWriter().U8(1).U8(ReceiptStorySeen).String(postID).String(circleID).String(viewer).LP(device.Card.Encoded())
	signed := w.Data()
	inner := NewWriter().Bytes(signed).LP(device.Sign(cat(storyViewSignatureDomain, signed))).Data()
	if sender == nil {
		sender = RandomBytes(32)
	}
	from, err := ecdh.X25519().NewPrivateKey(sender)
	if err != nil {
		return nil, err
	}
	out := NewWriter().Bytes([]byte(StoryViewMagic)).U8(1).Bytes(from.PublicKey().Bytes())
	n := max(len(phones), StoryViewCopies)
	out.U8(n)
	for i := 0; i < n; i++ {
		if i >= len(phones) {
			pad := HkdfSha256(sender, nil, []byte("noo.story-view-pad.v1|"+strconv.Itoa(i)), 32+len(inner)+16)
			out.Bytes(pad[:32]).U32(uint64(len(inner) + 16)).Bytes(pad[32:])
			continue
		}
		var eph []byte
		if i < len(ephemerals) {
			eph = ephemerals[i]
		}
		t, err := HpkeAuthSeal(inner, phones[i][:], StoryViewInfo(postID), from, eph)
		if err != nil {
			return nil, err
		}
		out.Bytes(t.Enc).U32(uint64(len(t.Ciphertext))).Bytes(t.Ciphertext)
	}
	return out.Data(), nil
}

// StoryViewOpen opens a story view the server served for postID with me, one of the author's phones. log: the
// verified log of the circle named inside, which must have ever added the viewer's card for the viewer.
func StoryViewOpen(data []byte, postID string, me *DeviceIdentity, logFor func(circleID string) *MembershipState) (*Receipt, error) {
	bad := cryptoErr(BadFormat)
	r := NewReader(data)
	magic, ok := r.Bytes(4)
	if !ok || string(magic) != StoryViewMagic {
		return nil, bad
	}
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	sender, ok := r.Bytes(32)
	if !ok {
		return nil, bad
	}
	n, ok := r.U8()
	if !ok || n < StoryViewCopies || n > StoryViewMaxCopies {
		return nil, bad
	}
	var inner []byte
	for i := 0; i < int(n); i++ {
		enc, ok1 := r.Bytes(32)
		size, ok2 := r.U32()
		ct, ok3 := r.Bytes(int(size))
		if !ok1 || !ok2 || !ok3 {
			return nil, bad
		}
		if inner == nil {
			if pt, err := HpkeAuthOpen(enc, ct, me.agreement, StoryViewInfo(postID), sender); err == nil {
				inner = pt
			}
		}
	}
	if !r.AtEnd() {
		return nil, bad
	}
	if inner == nil {
		return nil, cryptoErr(DecryptionFailed)
	}
	ir := NewReader(inner)
	if v, ok := ir.U8(); !ok || v != 1 {
		return nil, bad
	}
	if k, ok := ir.U8(); !ok || k != ReceiptStorySeen {
		return nil, bad
	}
	var strs [3]string
	for i := range strs {
		if strs[i], ok = ir.String(); !ok {
			return nil, bad
		}
	}
	signedPost, circleID, viewer := strs[0], strs[1], strs[2]
	cardBytes, ok := ir.LP()
	if !ok {
		return nil, bad
	}
	signed := cat(storyViewSignatureDomain, inner[:ir.Offset])
	sig, ok := ir.LP()
	if !ok || !ir.AtEnd() {
		return nil, bad
	}
	card, err := DecodeDeviceCard(cardBytes)
	if err != nil {
		return nil, bad
	}
	if signedPost != postID || !IsAccountID(viewer) || viewer == SealedAuthorID || !card.Verify(sig, signed) {
		return nil, cryptoErr(BadSignature)
	}
	log := logFor(circleID)
	if log == nil {
		return nil, cryptoErr(BadSignature)
	}
	m, found := log.EverAdded[card.Fingerprint()]
	if !found || !m.Card.Equal(card) || m.Account != viewer {
		return nil, cryptoErr(BadSignature)
	}
	return &Receipt{Kind: ReceiptStorySeen, Target: postID, CircleID: circleID, Author: viewer, Card: card}, nil
}
