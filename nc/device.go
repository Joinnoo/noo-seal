package nc

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"math/big"
	"strings"
)

// A device's two keys (docs/protocol/README.md, "Device keys and cards"): an X25519 key that receives circle keys
// (HPKE) and a P-256 key that signs posts, log entries and delete notices.

var p256N = elliptic.P256().Params().N

// P256PublicKey parses an uncompressed x9.63 point (65 bytes), or nil.
func P256PublicKey(x963 []byte) *ecdsa.PublicKey {
	if len(x963) != 65 || x963[0] != 0x04 {
		return nil
	}
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), x963)
	if err != nil {
		return nil
	}
	return k
}

// P256Verify checks an ECDSA signature over SHA-256(data), as r || s (64 bytes), like CryptoKit's rawRepresentation.
func P256Verify(pub *ecdsa.PublicKey, sig, data []byte) bool {
	if len(sig) != 64 {
		return false
	}
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if r.Sign() == 0 || s.Sign() == 0 || r.Cmp(p256N) >= 0 || s.Cmp(p256N) >= 0 {
		return false
	}
	return ecdsa.Verify(pub, Sha256(data), r, s)
}

// DeviceSigner signs for this device: ECDSA P-256 over SHA-256(data), as r || s.
type DeviceSigner interface {
	PublicKeyX963() []byte
	Sign(data []byte) []byte
}

// SoftwareSigner signs with RFC 6979 nonces, as noo-core's: no dependence on the random generator.
type SoftwareSigner struct {
	key *ecdsa.PrivateKey
	raw []byte
}

func NewSoftwareSigner(raw []byte) (*SoftwareSigner, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("not a P-256 private key")
	}
	return &SoftwareSigner{key: k, raw: append([]byte(nil), raw...)}, nil
}

// NewP256PrivateKey draws a private key in [1, n).
func NewP256PrivateKey() []byte {
	for {
		k := RandomBytes(32)
		v := new(big.Int).SetBytes(k)
		if v.Sign() > 0 && v.Cmp(p256N) < 0 {
			return k
		}
	}
}

func (s *SoftwareSigner) Raw() []byte { return append([]byte(nil), s.raw...) }

func (s *SoftwareSigner) PublicKeyX963() []byte {
	b, err := s.key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	return b
}

func (s *SoftwareSigner) Sign(data []byte) []byte {
	der, err := s.key.Sign(nil, Sha256(data), crypto.SHA256) // nil: deterministic, RFC 6979
	if err != nil {
		panic(err)
	}
	r, sv, err := parseDERSignature(der)
	if err != nil {
		panic(err)
	}
	return append(fixed32(r), fixed32(sv)...)
}

func fixed32(v *big.Int) []byte { return v.FillBytes(make([]byte, 32)) }

// parseDERSignature reads SEQUENCE { INTEGER r, INTEGER s }.
func parseDERSignature(der []byte) (*big.Int, *big.Int, error) {
	bad := fmt.Errorf("bad DER signature")
	if len(der) < 8 || der[0] != 0x30 {
		return nil, nil, bad
	}
	i := 2
	if der[1]&0x80 != 0 {
		i = 2 + int(der[1]&0x7f)
	}
	read := func() (*big.Int, error) {
		if i+2 > len(der) || der[i] != 0x02 {
			return nil, bad
		}
		n := int(der[i+1])
		i += 2
		if i+n > len(der) {
			return nil, bad
		}
		v := new(big.Int).SetBytes(der[i : i+n])
		i += n
		return v, nil
	}
	r, err := read()
	if err != nil {
		return nil, nil, err
	}
	s, err := read()
	if err != nil {
		return nil, nil, err
	}
	return r, s, nil
}

// DevicePublicKey is a device's X25519 public key.
type DevicePublicKey [32]byte

func NewDevicePublicKey(raw []byte) (DevicePublicKey, error) {
	var k DevicePublicKey
	if len(raw) != 32 {
		return k, fmt.Errorf("not an X25519 public key")
	}
	copy(k[:], raw)
	return k, nil
}

func (k DevicePublicKey) Raw() []byte { return append([]byte(nil), k[:]...) }

// DeviceIdentity is this device: its X25519 private key and its signer.
type DeviceIdentity struct {
	agreement *ecdh.PrivateKey
	Signer    DeviceSigner
	PublicKey DevicePublicKey
	Card      *DeviceCard
}

func NewDeviceIdentity(agreementPrivate []byte, signer DeviceSigner) (*DeviceIdentity, error) {
	k, err := ecdh.X25519().NewPrivateKey(agreementPrivate)
	if err != nil {
		return nil, err
	}
	pub, _ := NewDevicePublicKey(k.PublicKey().Bytes())
	card, err := NewDeviceCard(pub, signer.PublicKeyX963())
	if err != nil {
		return nil, err
	}
	return &DeviceIdentity{agreement: k, Signer: signer, PublicKey: pub, Card: card}, nil
}

// PrivateKeyData is the X25519 private key: never send it anywhere.
func (d *DeviceIdentity) PrivateKeyData() []byte { return d.agreement.Bytes() }

func (d *DeviceIdentity) Sign(data []byte) []byte { return d.Signer.Sign(data) }

// DeviceCard is a device's public keys, as the API's `device_public_key`:
//
//	0x02 | X25519 public key (32) | P-256 public key, x9.63 (65)
type DeviceCard struct {
	AgreementKey   DevicePublicKey
	SigningKeyX963 []byte
	signing        *ecdsa.PublicKey
}

const (
	DeviceCardVersion     = 2
	DeviceCardEncodedSize = 1 + 32 + 65
)

func NewDeviceCard(agreement DevicePublicKey, signingX963 []byte) (*DeviceCard, error) {
	p := P256PublicKey(signingX963)
	if p == nil {
		return nil, memberErr(MalformedCard)
	}
	return &DeviceCard{AgreementKey: agreement, SigningKeyX963: append([]byte(nil), signingX963...), signing: p}, nil
}

func DecodeDeviceCard(data []byte) (*DeviceCard, error) {
	if len(data) != DeviceCardEncodedSize || data[0] != DeviceCardVersion {
		return nil, memberErr(MalformedCard)
	}
	var k DevicePublicKey
	copy(k[:], data[1:33])
	return NewDeviceCard(k, data[33:])
}

func (c *DeviceCard) Encoded() []byte {
	return NewWriter().U8(DeviceCardVersion).Bytes(c.AgreementKey[:]).Bytes(c.SigningKeyX963).Data()
}

func (c *DeviceCard) Fingerprint() Fingerprint { return NewFingerprint(Sha256(c.Encoded())) }

func (c *DeviceCard) SafetyCode() string { return c.Fingerprint().SafetyCode() }

func (c *DeviceCard) Verify(sig, data []byte) bool { return P256Verify(c.signing, sig, data) }

func (c *DeviceCard) Equal(o *DeviceCard) bool {
	return o != nil && SameAs(c.Encoded(), o.Encoded())
}

// Fingerprint is 32 bytes that identify a device card: SHA-256 of the card. Comparable, so it keys maps.
type Fingerprint [32]byte

func NewFingerprint(b []byte) Fingerprint {
	var f Fingerprint
	copy(f[:], b)
	return f
}

func (f Fingerprint) Bytes() []byte { return append([]byte(nil), f[:]...) }

// SafetyCode is 12 groups of 5 digits, compared side by side or read aloud.
func (f Fingerprint) SafetyCode() string {
	groups := make([]string, 12)
	for i := 0; i < 12; i++ {
		chunk := ((int(f[i*2])<<8 | int(f[i*2+1])) << 8) | int(f[24+i%8])
		groups[i] = fmt.Sprintf("%05d", chunk%100000)
	}
	return strings.Join(groups, " ")
}

// ShortCode is the first 4 groups (U66).
func (f Fingerprint) ShortCode() string {
	return strings.Join(strings.Split(f.SafetyCode(), " ")[:4], " ")
}

const FingerprintQRPrefix = "noo-device:v1:"

func (f Fingerprint) QRPayload() string { return FingerprintQRPrefix + B64Url(f[:]) }

func FingerprintFromQR(payload string) (Fingerprint, bool) {
	if !strings.HasPrefix(payload, FingerprintQRPrefix) {
		return Fingerprint{}, false
	}
	b, err := UnB64Url(strings.TrimPrefix(payload, FingerprintQRPrefix))
	if err != nil || len(b) != 32 {
		return Fingerprint{}, false
	}
	return NewFingerprint(b), true
}
