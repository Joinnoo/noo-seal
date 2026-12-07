package nc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

// The vectors in docs/protocol/vectors, read as android/noo-core's tests read them (Vectors.kt).

var vectorsDir = filepath.Join("..", "vectors")

// J is a JSON object from a vector file, with the Kotlin tests' accessors.
type J map[string]any

func load(t testing.TB, name string) J {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	return J(v.(map[string]any))
}

func (o J) Has(k string) bool { v, ok := o[k]; return ok && v != nil }
func (o J) S(k string) string { return o[k].(string) }
func (o J) SOr(k string) (string, bool) {
	v, ok := o[k].(string)
	return v, ok
}
func (o J) H(k string) []byte { return Unhex(o.S(k)) }
func (o J) L(k string) int64 {
	switch v := o[k].(type) {
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			panic(err)
		}
		return n
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			panic(err)
		}
		return n
	}
	panic("not a number: " + k)
}
func (o J) U(k string) uint64 { return uint64(o.L(k)) }
func (o J) B(k string) bool {
	switch v := o[k].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	panic("not a bool: " + k)
}
func (o J) O(k string) J     { return J(o[k].(map[string]any)) }
func (o J) A(k string) []any { return o[k].([]any) }
func (o J) Objs(k string) []J {
	var out []J
	for _, e := range o.A(k) {
		out = append(out, J(e.(map[string]any)))
	}
	return out
}
func (o J) Strs(k string) []string {
	var out []string
	for _, e := range o.A(k) {
		out = append(out, e.(string))
	}
	return out
}

// VectorDevice is a device with the vectors' fixed keys. CryptoKit's ECDSA is randomised, so its signatures are read
// from signatures.json (keyed by SHA-256(public key x9.63 | message)) instead of recomputed.
type VectorDevice struct {
	Name                       string
	X25519Private, P256Private []byte
	JSON                       J
	Software                   *SoftwareSigner
	Identity                   *DeviceIdentity // signs like the iPhone did when the vectors were made
	KotlinIdentity             *DeviceIdentity // signs with RFC 6979: what an Android phone with these keys sends
}

type bookSigner struct {
	name string
	soft *SoftwareSigner
	book map[string][]byte
}

func (b bookSigner) PublicKeyX963() []byte { return b.soft.PublicKeyX963() }
func (b bookSigner) Sign(data []byte) []byte {
	s, ok := b.book[Hex(Sha256(b.soft.PublicKeyX963(), data))]
	if !ok {
		panic(b.name + ": no recorded signature for this message")
	}
	return s
}

var (
	vecOnce    sync.Once
	vecDevices map[string]*VectorDevice
	vecSigs    map[string][]byte
)

func devices(t testing.TB) map[string]*VectorDevice {
	vecOnce.Do(func() {
		vecSigs = map[string][]byte{}
		for k, v := range load(t, "signatures.json").O("signatures") {
			vecSigs[k] = Unhex(v.(string))
		}
		vecDevices = map[string]*VectorDevice{}
		for _, o := range load(t, "device-cards.json").Objs("devices") {
			soft, err := NewSoftwareSigner(o.H("p256_private"))
			if err != nil {
				t.Fatal(err)
			}
			id, err := NewDeviceIdentity(o.H("x25519_private"), bookSigner{o.S("name"), soft, vecSigs})
			if err != nil {
				t.Fatal(err)
			}
			kid, _ := NewDeviceIdentity(o.H("x25519_private"), soft)
			vecDevices[o.S("name")] = &VectorDevice{o.S("name"), o.H("x25519_private"), o.H("p256_private"), o, soft, id, kid}
		}
	})
	return vecDevices
}

func device(t testing.TB, name string) *VectorDevice {
	d, ok := devices(t)[name]
	if !ok {
		t.Fatalf("no device %s", name)
	}
	return d
}

func eqHex(t testing.TB, want string, got []byte, what string) {
	t.Helper()
	if Hex(got) != want {
		t.Errorf("%s:\n want %s\n got  %s", what, want, Hex(got))
	}
}

func eq[T comparable](t testing.TB, want, got T, what string) {
	t.Helper()
	if want != got {
		t.Errorf("%s: want %v, got %v", what, want, got)
	}
}

// fails checks err names the vectors' error.
func fails(t testing.TB, want string, err error, what string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: want %s, got no error", what, want)
	} else if want != "" && ErrorName(err) != want {
		t.Errorf("%s: want %s, got %v", what, want, err)
	}
}
