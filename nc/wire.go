// Package nc is Noo's protocol (docs/protocol/README.md) for noo-seal, in Go: a port of android/noo-core's
// crypto, checked against docs/protocol/vectors byte for byte. Names follow the Kotlin ones.
package nc

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"unicode/utf8"
)

// Byte helpers shared by the whole protocol ("Encoding"): big-endian integers, `lp` = u32 length + bytes,
// `string` = lp UTF-8. Same as NooCore's ByteWriter/ByteReader.

func RandomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func Sha256(parts ...[]byte) []byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func HmacSha256(key, data []byte) []byte {
	if len(key) == 0 {
		key = make([]byte, 32) // the same for HMAC (RFC 2104 pads it), as noo-core
	}
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// HkdfSha256 is RFC 5869.
func HkdfSha256(ikm, salt, info []byte, length int) []byte {
	prk := HmacSha256(salt, ikm)
	var out, t []byte
	for counter := byte(1); len(out) < length; counter++ {
		t = HmacSha256(prk, cat(t, info, []byte{counter}))
		out = append(out, t...)
	}
	return out[:length]
}

func Hex(b []byte) string { return hex.EncodeToString(b) }

func Unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func B64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func Unb64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func B64Url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// UnB64Url takes base64url with or without padding.
func UnB64Url(s string) ([]byte, error) {
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
}

// SameAs compares in constant time.
func SameAs(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

func BigEndian32(v uint64) []byte { return binary.BigEndian.AppendUint32(nil, uint32(v)) }
func BigEndian64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

type ByteWriter struct{ b []byte }

func NewWriter() *ByteWriter               { return &ByteWriter{} }
func (w *ByteWriter) U8(v int) *ByteWriter { w.b = append(w.b, byte(v)); return w }
func (w *ByteWriter) U32(v uint64) *ByteWriter {
	w.b = binary.BigEndian.AppendUint32(w.b, uint32(v))
	return w
}
func (w *ByteWriter) U64(v uint64) *ByteWriter    { w.b = binary.BigEndian.AppendUint64(w.b, v); return w }
func (w *ByteWriter) Bytes(d []byte) *ByteWriter  { w.b = append(w.b, d...); return w }
func (w *ByteWriter) LP(d []byte) *ByteWriter     { return w.U32(uint64(len(d))).Bytes(d) }
func (w *ByteWriter) String(s string) *ByteWriter { return w.LP([]byte(s)) }
func (w *ByteWriter) Data() []byte                { return append([]byte(nil), w.b...) }

// ByteReader returns ok=false on any short read, like NooCore's.
type ByteReader struct {
	data   []byte
	Offset int
}

func NewReader(b []byte) *ByteReader { return &ByteReader{data: b} }

func (r *ByteReader) AtEnd() bool { return r.Offset == len(r.data) }

func (r *ByteReader) Bytes(n int) ([]byte, bool) {
	if n < 0 || n > len(r.data)-r.Offset {
		return nil, false
	}
	out := append([]byte(nil), r.data[r.Offset:r.Offset+n]...)
	r.Offset += n
	return out, true
}

func (r *ByteReader) U8() (int, bool) {
	b, ok := r.Bytes(1)
	if !ok {
		return 0, false
	}
	return int(b[0]), true
}

func (r *ByteReader) U32() (uint64, bool) {
	b, ok := r.Bytes(4)
	if !ok {
		return 0, false
	}
	return uint64(binary.BigEndian.Uint32(b)), true
}

func (r *ByteReader) U64() (uint64, bool) {
	b, ok := r.Bytes(8)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint64(b), true
}

// LP reads at most 64 KiB, as NooCore.
func (r *ByteReader) LP() ([]byte, bool) {
	n, ok := r.U32()
	if !ok || n > 64*1024 {
		return nil, false
	}
	return r.Bytes(int(n))
}

func (r *ByteReader) String() (string, bool) {
	b, ok := r.LP()
	if !ok || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}
