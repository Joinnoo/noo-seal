package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"noo/seal/api"
	"noo/seal/nc"
	"noo/seal/pairing"
	"noo/seal/store"
)

// pairingNoo is the server's pairing, as D33 found it: the owner's yes leaves the agent's first session for its pairing
// secret, kept in memory, handed out once (claimAgent); 404 until then. down: that many claims fail as a gateway does.
type pairingNoo struct {
	mu      sync.Mutex
	owner   *nc.DeviceIdentity
	yes     map[string]api.Claim // tag → the session the owner's yes made
	down    int
	claims  int
	refused bool
}

func (f *pairingNoo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/agent-codes":
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/v1/agents/claim":
		f.claims++
		if f.down > 0 {
			f.down--
			w.WriteHeader(502)
			return
		}
		var in struct {
			Secret string `json:"pairing_secret"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		secret, _ := nc.UnB64Url(in.Secret)
		got, ok := f.yes[pairing.Tag(secret)]
		if !ok {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not_paired_yet"}`))
			return
		}
		delete(f.yes, pairing.Tag(secret)) // once
		_ = json.NewEncoder(w).Encode(got)
	case strings.HasPrefix(r.URL.Path, "/v1/agent-invites/"):
		if f.refused {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`{"waiting":true}`))
	default:
		w.WriteHeader(404)
	}
}

// accept is the owner's « Accepter » (or a typed code): their card under the pairing secret's MAC, as the QR's way.
func (f *pairingNoo) accept(t *testing.T, a *store.Agent, account string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	secret := a.Secrets.PairingSecret
	if secret == nil {
		t.Fatal("no pairing secret in the keychain")
	}
	card := f.owner.Card.Encoded()
	f.yes[pairing.Tag(secret)] = api.Claim{AccountID: account, DeviceID: "d_" + account, SessionToken: "tok-" + account,
		OwnerCard: card, OwnerCardMAC: nc.HmacSha256(secret, append([]byte("noo-agent-owner:v1"), card...)), OwnerName: "Max"}
}

func newPairingNoo(t *testing.T) (*pairingNoo, string) {
	f := &pairingNoo{owner: identityOf(t), yes: map[string]api.Claim{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv.URL
}

// stoppedPair is what noo-seal pair left in the keychain when its command was stopped before the owner's yes (an AI
// app's turn ended): the keys and the pairing secret, and from 0.8.10 the wait's end. until 0: a noo-seal before 0.8.10.
func stoppedPair(t *testing.T, kc *memKeychain, name, base string, until time.Time) *store.Agent {
	t.Helper()
	a, err := store.Open(kc, name, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &store.Secrets{API: base, X25519: nc.RandomBytes(32), P256: nc.NewP256PrivateKey(), PairingSecret: nc.RandomBytes(32)}
	if !until.IsZero() {
		s.PairingUntil = until.Unix()
	}
	if err := a.NewSecrets(s); err != nil {
		t.Fatal(err)
	}
	return a
}

// D33, the coordinator's pairing on 24 Dec: pair ran in a chat's turn, which ended before the owner tapped « Accepter ».
// The yes waits on the server; pair --resume takes it, then says paired as often as it's asked.
func TestPairResumeKeepsTheYesAfterTheWaitStopped(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	f, base := newPairingNoo(t)
	a := stoppedPair(t, &memKeychain{m: map[string][]byte{}}, "coordinator", base, time.Now().Add(10*time.Minute))
	f.accept(t, a, "a_coordinator")
	var out, errs bytes.Buffer
	if err := pairResume(a, &out, &errs); err != nil {
		t.Fatalf("pair --resume: %v (%s)", err, errs.String())
	}
	if !a.Paired() || a.Secrets.AccountID != "a_coordinator" || a.Secrets.PairingSecret != nil || a.Secrets.PairingUntil != 0 {
		t.Fatalf("not kept: %+v", a.Secrets)
	}
	if a.Secrets.OwnerUnconfirmed {
		t.Fatal("the owner's card came under the MAC: pinned confirmed")
	}
	if !strings.Contains(errs.String(), "Paired with Max's Noo") || !strings.Contains(out.String(), `"paired":"a_coordinator"`) {
		t.Fatalf("said: %s / %s", errs.String(), out.String())
	}
	out.Reset()
	if err := pairResume(a, &out, io.Discard); err != nil || !strings.Contains(out.String(), `"already":true`) {
		t.Fatalf("again: %v %s", err, out.String())
	}
}

// The yes came while no noo-seal was asking, and before it the owner hadn't answered: pair --resume waits for it, as
// pair did.
func TestPairResumeWaitsForTheYes(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	f, base := newPairingNoo(t)
	a := stoppedPair(t, &memKeychain{m: map[string][]byte{}}, "coordinator", base, time.Now().Add(10*time.Minute))
	go func() {
		time.Sleep(100 * time.Millisecond)
		f.accept(t, a, "a_coordinator")
	}()
	if err := pairResume(a, io.Discard, io.Discard); err != nil || !a.Paired() {
		t.Fatalf("pair --resume: %v", err)
	}
}

// A noo-seal before 0.8.10 kept only the pairing secret (0.8.9, the one installed): its yes is still taken, the owner's
// card pinned unconfirmed, since how it paired (QR, code or link) isn't known.
func TestPairResumeFinishesWhatAnOlderNooSealStarted(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	f, base := newPairingNoo(t)
	a := stoppedPair(t, &memKeychain{m: map[string][]byte{}}, "coordinator", base, time.Time{})
	f.accept(t, a, "a_coordinator")
	if err := pairResume(a, io.Discard, io.Discard); err != nil || !a.Paired() {
		t.Fatalf("pair --resume: %v", err)
	}
	if !a.Secrets.OwnerUnconfirmed {
		t.Fatal("an older noo-seal's pairing: the owner's card must be pinned unconfirmed")
	}
}

// Too late: the wait ended with no yes kept. pair --resume says what to do, plainly; nothing waits forever.
func TestPairResumeAfterTheEndSaysWhatToDo(t *testing.T) {
	_, base := newPairingNoo(t)
	a := stoppedPair(t, &memKeychain{m: map[string][]byte{}}, "coordinator", base, time.Now().Add(-time.Minute))
	err := pairResume(a, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "revoke it there; then run noo-seal forget, and pair again") {
		t.Fatalf("after the end: %v", err)
	}
	b, _ := store.Open(&memKeychain{m: map[string][]byte{}}, "nobody", t.TempDir())
	if err := pairResume(b, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "no pairing is waiting") {
		t.Fatalf("nothing to resume: %v", err)
	}
}

// D33's other way to lose a yes: Noo out of reach for a moment while pair waits (Wi-Fi, the Mac asleep) ended pair at
// the first error. It goes on waiting now, and keeps the yes.
func TestPairOutlivesNooOutOfReach(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	t.Setenv("NOO_SEAL_NO_OPEN", "1")
	f, base := newPairingNoo(t)
	f.down = 3
	a, err := store.Open(&memKeychain{m: map[string][]byte{}}, "director", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			time.Sleep(20 * time.Millisecond)
			f.mu.Lock()
			n := f.claims
			f.mu.Unlock()
			if n > 5 {
				f.accept(t, a, "a_director")
				return
			}
		}
	}()
	var errs bytes.Buffer
	if err := pair(a, base, io.Discard, &errs); err != nil || !a.Paired() {
		t.Fatalf("pair through an outage: %v (%s)", err, errs.String())
	}
	if !strings.Contains(errs.String(), "Noo can't be reached right now") {
		t.Fatalf("the outage wasn't said: %s", errs.String())
	}
}

// Two agents of one owner pairing at once on one computer (the Director and the coordinator): each keeps its own yes.
// One noo-seal (the background wait, listen --wait) finished one; the other's pair sees it in the keychain.
func TestTwoAgentsPairingAtOnceEachKeepTheirs(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	f, base := newPairingNoo(t)
	kc := &memKeychain{m: map[string][]byte{}}
	until := time.Now().Add(10 * time.Minute)
	director, coordinator := stoppedPair(t, kc, "director", base, until), stoppedPair(t, kc, "coordinator", base, until)
	f.accept(t, coordinator, "a_coordinator")
	f.accept(t, director, "a_director")
	if !claimOnce(coordinator, io.Discard) { // listen --wait's catch-up
		t.Fatal("listen --wait didn't take the coordinator's yes")
	}
	other, _ := store.Open(kc, "coordinator", t.TempDir())
	if !other.Paired() || other.Secrets.AccountID != "a_coordinator" {
		t.Fatalf("the coordinator's keychain item: %+v", other.Secrets)
	}
	if err := pairResume(director, io.Discard, io.Discard); err != nil || director.Secrets.AccountID != "a_director" {
		t.Fatalf("the director: %v %+v", err, director.Secrets)
	}
	// A wait that another noo-seal finished: the keychain says paired, and this one ends with it.
	late := stoppedPair(t, kc, "third", base, until)
	f.accept(t, late, "a_third")
	twin, _ := store.Open(kc, "third", t.TempDir())
	if !claimOnce(twin, io.Discard) {
		t.Fatal("no claim")
	}
	w, err := waitFrom(late)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := w.wait(late, &out, io.Discard); err != nil || !strings.Contains(out.String(), `"paired":"a_third"`) {
		t.Fatalf("the other wait: %v %s", err, out.String())
	}
}

// pair <the same link> after its command was stopped: no second redemption (which the server refuses), the same wait.
// Here as the keychain says it: an invitation waits for this computer's secret.
func TestPairResumeOfAnInvitationEndsWhenTheOwnerRefuses(t *testing.T) {
	t.Setenv("NOO_SEAL_POLL", "0.01")
	f, base := newPairingNoo(t)
	a := stoppedPair(t, &memKeychain{m: map[string][]byte{}}, "coordinator", base, time.Now().Add(10*time.Minute))
	a.Secrets.PairingInvite, a.Secrets.PairingLink = strings.Repeat("ab", 32), nc.RandomBytes(32)
	if err := a.SaveSecrets(); err != nil {
		t.Fatal(err)
	}
	f.refused = true
	err := pairResume(a, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "your owner refused") || a.Paired() {
		t.Fatalf("refused: %v", err)
	}
}
