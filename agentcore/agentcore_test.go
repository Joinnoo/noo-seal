//go:build nooagent

package agentcore

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"sync"
	"testing"

	"noo/seal/nc"
)

// fake answers 204 to everything and records what the core sent.
type fake struct {
	me   *nc.DeviceIdentity
	dh   *ecdh.PrivateKey
	mu   sync.Mutex
	sent []Request
}

func newFake(t *testing.T) *fake {
	s, err := nc.NewSoftwareSigner(nc.NewP256PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	dh, _ := ecdh.X25519().GenerateKey(rand.Reader)
	me, err := nc.NewDeviceIdentity(dh.Bytes(), s)
	if err != nil {
		t.Fatal(err)
	}
	return &fake{me: me, dh: dh}
}

func (f *fake) Send(r Request) (Response, error) {
	f.mu.Lock()
	f.sent = append(f.sent, r)
	f.mu.Unlock()
	return Response{Status: 204}, nil
}
func (f *fake) Sign(m []byte) ([]byte, error) { return f.me.Sign(m), nil }
func (f *fake) DH(their []byte) ([]byte, error) {
	p, err := ecdh.X25519().NewPublicKey(their)
	if err != nil {
		return nil, err
	}
	return f.dh.ECDH(p)
}
func (f *fake) StoreKey() ([]byte, error) { return make([]byte, 32), nil }

func TestTheCoreOpensAndAnswers(t *testing.T) {
	f := newFake(t)
	session := "s_1"
	a, err := Open(Config{Dir: t.TempDir(), Account: "a_bot", DeviceCard: f.me.Card.Encoded(), Session: &session}, f)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	out, err := a.Call(map[string]any{"cmd": "circles"})
	if err != nil || !strings.HasPrefix(string(out), "[") {
		t.Fatalf("circles: %s %v", out, err)
	}
	if _, err := a.Call(map[string]any{"cmd": "fly"}); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown command: %v", err)
	}
}

// The mailbox access key goes up only as its check, through this side's Send, with the session and the protocol.
func TestSetupSendsTheAccessCheckThroughGo(t *testing.T) {
	f := newFake(t)
	session := "s_1"
	a, err := Open(Config{Dir: t.TempDir(), Account: "a_bot", DeviceCard: f.me.Card.Encoded(), Session: &session}, f)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_, _ = a.Call(map[string]any{"cmd": "setup", "device_id": "5f0c1a2e-8b7d-4c3e-9a1f-2b3c4d5e6f70", "mailbox_access": make([]byte, 32)})
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.sent {
		if r.Path == "/v1/mailbox/access" {
			if r.Method != "PUT" || r.Connection != nil || !strings.Contains(string(r.Body), `"check"`) {
				t.Fatalf("access: %+v", r)
			}
			return
		}
	}
	t.Fatalf("no PUT /v1/mailbox/access in %d requests", len(f.sent))
}

func TestABadCardSaysWhy(t *testing.T) {
	if _, err := Open(Config{Dir: t.TempDir(), Account: "a_bot", DeviceCard: []byte{1, 2}}, newFake(t)); err == nil {
		t.Fatal("opened with a bad card")
	}
}
