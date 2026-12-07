package nc

import (
	"crypto/aes"
	"crypto/cipher"
)

// GcmSeal is AES-256-GCM, output ciphertext | tag (16).
func GcmSeal(key, nonce, plaintext, aad []byte) []byte {
	a := gcm(key)
	return a.Seal(nil, nonce, plaintext, aad)
}

func GcmOpen(key, nonce, sealed, aad []byte) ([]byte, error) {
	out, err := gcm(key).Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, cryptoErr(DecryptionFailed)
	}
	return out, nil
}

func gcm(key []byte) cipher.AEAD {
	b, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return a
}

// EpochSealKind is a sealed thing's magic and HKDF info. Never reuse a retired magic ("NOOT", "NOOE", "NOOY").
type EpochSealKind struct{ Magic, Info string }

var (
	SealPost             = EpochSealKind{"NOOP", "noo.post.v1"}
	SealCircleMeta       = EpochSealKind{"NOOC", "noo.circle-meta.v1"}
	SealCircleLevel      = EpochSealKind{"NOOL", "noo.circle-level.v1"}
	SealInviteShare      = EpochSealKind{"NOOI", "noo.invite-share.v1"}
	SealPostKeySlip      = EpochSealKind{"NOOW", "noo.post-key.v1"}
	SealPostBody         = EpochSealKind{"NOOB", "noo.post-body.v1"}
	SealThreadEntry      = EpochSealKind{"NOOR", "noo.thread.v1"}
	SealViewOnceKey      = EpochSealKind{"NOOV", "noo.view-once.v1"}
	SealScreenshotNotice = EpochSealKind{"NOOX", "noo.screenshot.v1"}
	SealChatMessage      = EpochSealKind{"NOOH", "noo.chat.v1"}
	SealMemberProfile    = EpochSealKind{"NOOA", "noo.member-profile.v2"}
)

const (
	EpochSealVersion    = 1
	EpochSealHeaderSize = 4 + 1 + 4 + 32
)

// EpochSeal seals bytes with a circle's current epoch key:
//
//	magic | 0x01 | epoch u32 BE | salt (32) | nonce (12) | ciphertext | tag (16)
//
// key = HKDF-SHA256(epoch key, salt, info, 32); AAD = header (41) | string circle id | [lp binding].
// salt and nonce nil: fresh ones.
func EpochSeal(plaintext []byte, kind EpochSealKind, keyring *CircleKeyring, binding, salt, nonce []byte) ([]byte, error) {
	if salt == nil {
		salt = RandomBytes(32)
	}
	if nonce == nil {
		nonce = RandomBytes(12)
	}
	epoch := keyring.CurrentEpoch
	ek, err := keyring.Key(epoch)
	if err != nil {
		return nil, err
	}
	header := cat([]byte(kind.Magic), []byte{EpochSealVersion}, BigEndian32(epoch), salt)
	key := HkdfSha256(ek, salt, []byte(kind.Info), 32)
	return cat(header, nonce, GcmSeal(key, nonce, plaintext, EpochSealAAD(header, keyring.CircleID, binding))), nil
}

func EpochOpen(data []byte, kind EpochSealKind, keyring *CircleKeyring, binding []byte) ([]byte, error) {
	epoch, salt, header, err := EpochSealHeader(data, kind)
	if err != nil {
		return nil, err
	}
	ek, err := keyring.Key(epoch)
	if err != nil {
		return nil, err
	}
	key := HkdfSha256(ek, salt, []byte(kind.Info), 32)
	nonce := data[EpochSealHeaderSize : EpochSealHeaderSize+12]
	return GcmOpen(key, nonce, data[EpochSealHeaderSize+12:], EpochSealAAD(header, keyring.CircleID, binding))
}

func EpochSealAAD(header []byte, circleID string, binding []byte) []byte {
	w := NewWriter().Bytes(header).String(circleID)
	if len(binding) > 0 {
		w.LP(binding)
	}
	return w.Data()
}

// EpochSealHeader is the epoch, the salt and the header (41 bytes) of a seal of this kind.
func EpochSealHeader(data []byte, kind EpochSealKind) (uint64, []byte, []byte, error) {
	if len(data) < EpochSealHeaderSize+28 || string(data[:4]) != kind.Magic || data[4] != EpochSealVersion {
		return 0, nil, nil, cryptoErr(BadFormat)
	}
	epoch := uint64(data[5])<<24 | uint64(data[6])<<16 | uint64(data[7])<<8 | uint64(data[8])
	return epoch, append([]byte(nil), data[9:EpochSealHeaderSize]...), append([]byte(nil), data[:EpochSealHeaderSize]...), nil
}

// IDAuthorBinding is lp(id) | lp(author): what chat messages, post key slips and thread entries are bound to.
func IDAuthorBinding(id, author string) []byte { return NewWriter().String(id).String(author).Data() }
