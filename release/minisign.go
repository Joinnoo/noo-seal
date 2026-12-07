// Package release checks noo-seal's own releases: minisign signatures (https://jedisct1.github.io/minisign/) under
// the release key built into the binary, and the signed update (update.go). The signing half (key generation and
// Sign) is used only by cmd/noo-seal-sign at release time; the shipped binary only verifies.
//
// Formats, as minisign writes them, so either tool can check the other's files:
//
//	public key:  untrusted comment: …\n base64("Ed" | key id (8) | Ed25519 public key (32))
//	secret key:  untrusted comment: …\n base64("Ed" | kdf "\0\0" (none) | "B2" | salt (32) | ops (8) | mem (8) |
//	             key id (8) | Ed25519 secret key (64) | BLAKE2b-256("Ed" | key id | secret key))
//	signature:   untrusted comment: …\n base64("ED" | key id | Ed25519(BLAKE2b-512(file)))\n
//	             trusted comment: <text>\n base64(Ed25519(signature (64) | text))
//
// The trusted comment is signed too: a release names the version and the file in it, so an older signed file, or
// another platform's, can't be passed off as the one asked for.
package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// PublicKeyFile is noo-seal's release key, as minisign prints it (also in the server's install_sealer, on
// joinnoo.com/agents and in the apps' About). build.sh refuses to sign with a key that isn't this one.
//
//go:embed minisign.pub
var PublicKeyFile string

// PublicKey is the release key's one-line form (the base64 line of PublicKeyFile): what `minisign -P` takes.
func PublicKey() string { return keyLine(PublicKeyFile) }

type Key struct {
	ID  [8]byte
	Pub ed25519.PublicKey
}

// KeyID is the id minisign prints: the 8 bytes as one little-endian number, in hex.
func (k Key) KeyID() string { return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(k.ID[:])) }

func (k Key) String() string {
	return base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), k.ID[:]...), k.Pub...))
}

// File is the key as minisign writes a .pub file.
func (k Key) File() string {
	return "untrusted comment: minisign public key " + k.KeyID() + "\n" + k.String() + "\n"
}

func keyLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// ParseKey reads a public key: the .pub file, or only its base64 line.
func ParseKey(s string) (Key, error) {
	b, err := base64.StdEncoding.DecodeString(keyLine(s))
	if err != nil || len(b) != 42 || string(b[:2]) != "Ed" {
		return Key{}, errors.New("not a minisign public key")
	}
	var k Key
	copy(k.ID[:], b[2:10])
	k.Pub = ed25519.PublicKey(bytes.Clone(b[10:]))
	return k, nil
}

// Verify checks a .minisig against msg and returns its trusted comment.
func (k Key) Verify(msg []byte, sig string) (string, error) {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(sig, "\r\n", "\n"), "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "untrusted comment:") || !strings.HasPrefix(lines[2], "trusted comment: ") {
		return "", errors.New("not a minisign signature")
	}
	s, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(s) != 74 {
		return "", errors.New("not a minisign signature")
	}
	if !bytes.Equal(s[2:10], k.ID[:]) {
		return "", fmt.Errorf("signed by another key, not noo-seal's release key %s", k.KeyID())
	}
	signed := msg
	switch string(s[:2]) {
	case "ED":
		h := blake2b.Sum512(msg)
		signed = h[:]
	case "Ed":
	default:
		return "", errors.New("unknown signature algorithm")
	}
	if !ed25519.Verify(k.Pub, signed, s[10:]) {
		return "", errors.New("bad signature: this file isn't the one noo-seal's release key signed")
	}
	trusted := strings.TrimPrefix(lines[2], "trusted comment: ")
	global, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil || !ed25519.Verify(k.Pub, append(bytes.Clone(s[10:]), trusted...), global) {
		return "", errors.New("bad signature on the trusted comment")
	}
	return trusted, nil
}

// SecretKey is a release signing key. It lives only in ~/.noo/secrets/noo-seal/minisign.key (mode 600).
type SecretKey struct {
	Key
	priv ed25519.PrivateKey
}

// GenerateKey makes a new release key pair.
func GenerateKey() (SecretKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SecretKey{}, err
	}
	sk := SecretKey{Key: Key{Pub: pub}, priv: priv}
	if _, err := rand.Read(sk.ID[:]); err != nil {
		return SecretKey{}, err
	}
	return sk, nil
}

func (sk SecretKey) checksum() []byte {
	h, _ := blake2b.New256(nil)
	h.Write([]byte("Ed"))
	h.Write(sk.ID[:])
	h.Write(sk.priv)
	return h.Sum(nil)
}

// File is the secret key as `minisign -G -W` writes it (no password: the file's mode guards it).
func (sk SecretKey) File() string {
	b := []byte("Ed\x00\x00B2")
	b = append(b, make([]byte, 32+8+8)...)
	b = append(b, sk.ID[:]...)
	b = append(b, sk.priv...)
	b = append(b, sk.checksum()...)
	return "untrusted comment: noo-seal release secret key " + sk.KeyID() + " (unencrypted)\n" +
		base64.StdEncoding.EncodeToString(b) + "\n"
}

// ParseSecretKey reads an unencrypted minisign secret key file.
func ParseSecretKey(s string) (SecretKey, error) {
	b, err := base64.StdEncoding.DecodeString(keyLine(s))
	if err != nil || len(b) != 158 || string(b[:2]) != "Ed" || string(b[4:6]) != "B2" {
		return SecretKey{}, errors.New("not a minisign secret key")
	}
	if b[2] != 0 || b[3] != 0 {
		return SecretKey{}, errors.New("this secret key has a password: noo-seal-sign takes unencrypted keys only")
	}
	var sk SecretKey
	copy(sk.ID[:], b[54:62])
	sk.priv = ed25519.PrivateKey(bytes.Clone(b[62:126]))
	sk.Pub = sk.priv.Public().(ed25519.PublicKey)
	if !bytes.Equal(sk.checksum(), b[126:158]) {
		return SecretKey{}, errors.New("the secret key's checksum doesn't match: damaged file")
	}
	return sk, nil
}

// Sign signs msg (prehashed, as minisign does by default) with trusted as the trusted comment.
func (sk SecretKey) Sign(msg []byte, trusted string) (string, error) {
	if strings.ContainsAny(trusted, "\r\n") {
		return "", errors.New("the trusted comment must be one line")
	}
	h := blake2b.Sum512(msg)
	sig := ed25519.Sign(sk.priv, h[:])
	global := ed25519.Sign(sk.priv, append(bytes.Clone(sig), trusted...))
	line := append(append([]byte("ED"), sk.ID[:]...), sig...)
	return "untrusted comment: signature from noo-seal release key " + sk.KeyID() + "\n" +
		base64.StdEncoding.EncodeToString(line) + "\n" +
		"trusted comment: " + trusted + "\n" +
		base64.StdEncoding.EncodeToString(global) + "\n", nil
}

// Trusted is the trusted comment a release puts on each of its files.
func Trusted(version, file string) string { return "noo-seal " + version + " " + file }
