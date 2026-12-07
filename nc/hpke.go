package nc

import (
	"crypto/ecdh"

	"golang.org/x/crypto/chacha20poly1305"
)

// RFC 9180 in mode_auth with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, written out (Go's
// crypto/hpke has no auth mode), single-shot: one seal per context, sequence number 0, empty aad.

var (
	kemSuite  = cat([]byte("KEM"), []byte{0x00, 0x20})
	hpkeSuite = cat([]byte("HPKE"), []byte{0x00, 0x20, 0x00, 0x01, 0x00, 0x03})
	hpkeV1    = []byte("HPKE-v1")
)

func labeledExtract(suite, salt []byte, label string, ikm []byte) []byte {
	return HmacSha256(salt, cat(hpkeV1, suite, []byte(label), ikm))
}

func labeledExpand(suite, prk []byte, label string, info []byte, length int) []byte {
	labeled := cat([]byte{byte(length >> 8), byte(length)}, hpkeV1, suite, []byte(label), info)
	var out, t []byte
	for counter := byte(1); len(out) < length; counter++ {
		t = HmacSha256(prk, cat(t, labeled, []byte{counter}))
		out = append(out, t...)
	}
	return out[:length]
}

// HpkeTrace is what one auth-mode seal computed, for the vectors.
type HpkeTrace struct {
	Enc, SharedSecret, Key, BaseNonce, Ciphertext []byte
}

func x25519(priv *ecdh.PrivateKey, pub []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(p)
}

func hpkeKeySchedule(shared, info []byte) (key, nonce []byte) {
	pskIDHash := labeledExtract(hpkeSuite, nil, "psk_id_hash", nil)
	infoHash := labeledExtract(hpkeSuite, nil, "info_hash", info)
	ks := cat([]byte{0x02}, pskIDHash, infoHash)
	secret := labeledExtract(hpkeSuite, shared, "secret", nil)
	return labeledExpand(hpkeSuite, secret, "key", ks, 32), labeledExpand(hpkeSuite, secret, "base_nonce", ks, 12)
}

func authShared(dh, enc, recipient, sender []byte) []byte {
	eaePrk := labeledExtract(kemSuite, nil, "eae_prk", dh)
	return labeledExpand(kemSuite, eaePrk, "shared_secret", cat(enc, recipient, sender), 32)
}

// HpkeAuthSeal seals plaintext for recipient from sender, with the ephemeral key given (nil: a fresh one).
func HpkeAuthSeal(plaintext, recipient, info []byte, sender *ecdh.PrivateKey, ephemeral []byte) (*HpkeTrace, error) {
	if ephemeral == nil {
		ephemeral = RandomBytes(32)
	}
	eph, err := ecdh.X25519().NewPrivateKey(ephemeral)
	if err != nil {
		return nil, err
	}
	enc := eph.PublicKey().Bytes()
	dh1, err := x25519(eph, recipient)
	if err != nil {
		return nil, err
	}
	dh2, err := x25519(sender, recipient)
	if err != nil {
		return nil, err
	}
	shared := authShared(cat(dh1, dh2), enc, recipient, sender.PublicKey().Bytes())
	key, nonce := hpkeKeySchedule(shared, info)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return &HpkeTrace{Enc: enc, SharedSecret: shared, Key: key, BaseNonce: nonce, Ciphertext: aead.Seal(nil, nonce, plaintext, nil)}, nil
}

// HpkeAuthOpen opens what HpkeAuthSeal sealed for recipient, checking it came from sender.
func HpkeAuthOpen(enc, ciphertext []byte, recipient *ecdh.PrivateKey, info, sender []byte) ([]byte, error) {
	dh1, err := x25519(recipient, enc)
	if err != nil {
		return nil, err
	}
	dh2, err := x25519(recipient, sender)
	if err != nil {
		return nil, err
	}
	shared := authShared(cat(dh1, dh2), enc, recipient.PublicKey().Bytes(), sender)
	key, nonce := hpkeKeySchedule(shared, info)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, nil)
}
