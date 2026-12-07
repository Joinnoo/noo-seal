package pairing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"noo/seal/nc"
)

func TestWordListIsTheProtocols(t *testing.T) {
	b, err := os.ReadFile("../vectors/agent-words.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != wordList || len(Words) != 256 {
		t.Fatalf("pairing/words.txt differs from docs/protocol/vectors/agent-words.txt (%d words)", len(Words))
	}
}

func TestFourWordsVectors(t *testing.T) {
	b, err := os.ReadFile("../vectors/agent-pairing.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Secret string `json:"secret_b64url"`
			Card   string `json:"card_b64"`
			Words  string `json:"words"`
			Code   string `json:"code"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) == 0 {
		t.Fatal("no cases", err)
	}
	for _, c := range f.Cases {
		s, _ := nc.UnB64Url(c.Secret)
		card, _ := base64.StdEncoding.DecodeString(c.Card)
		if got := FourWords(s, card); got != c.Words {
			t.Errorf("words: want %q, got %q", c.Words, got)
		}
		if got := PairCode(card); got != c.Code {
			t.Errorf("code: want %q, got %q", c.Code, got)
		}
	}
}

func TestOwnerCardMAC(t *testing.T) {
	secret := nc.RandomBytes(32)
	signer, _ := nc.NewSoftwareSigner(nc.NewP256PrivateKey())
	id, _ := nc.NewDeviceIdentity(nc.RandomBytes(32), signer)
	card := id.Card.Encoded()
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("noo-agent-owner:v1"))
	m.Write(card)
	mac := m.Sum(nil)
	if got, err := CheckOwnerCard(secret, card, mac); err != nil || !got.Equal(id.Card) {
		t.Fatal("a good MAC is refused", err)
	}
	mac[0] ^= 1
	if _, err := CheckOwnerCard(secret, card, mac); err == nil {
		t.Fatal("a swapped card goes through")
	}
}
