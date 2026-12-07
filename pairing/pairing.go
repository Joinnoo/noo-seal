// Package pairing is the agent's side of pairing with its owner's phone (docs/protocol/agents.md#pairing): the text
// the phone scans, the one code it types (D10), and the check of the owner's card the claim brings back. The four
// words (D7) are kept for the vectors; nothing shows them any more.
package pairing

import (
	"crypto/hmac"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"net/url"
	"strings"

	"noo/seal/nc"
)

//go:embed words.txt
var wordList string

// Words is docs/protocol/vectors/agent-words.txt: 256 words, line i is word i.
var Words = strings.Fields(wordList)

// Code is the text the owner's phone scans or pastes:
//
//	noo-agent:v1?s=<secret, base64url>&k=<device card, base64url>&a=<API base URL, percent-encoded>
func Code(api string, secret, card []byte) string {
	return "noo-agent:v1?s=" + nc.B64Url(secret) + "&k=" + nc.B64Url(card) + "&a=" + url.QueryEscape(api)
}

// PairCode is the one code the owner types (D10, docs/protocol/agents.md § One code): the first 50 bits of
// SHA-256("noo-pair:v1:" | device card) in Crockford base32, « ABCDE-FGHJK ». It comes from the card, so the phone,
// which recomputes it from the card the server hands it, refuses a card the server swapped.
func PairCode(card []byte) string {
	const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	h := nc.Sha256([]byte("noo-pair:v1:"), card)
	var v uint64
	for _, b := range h[:7] {
		v = v<<8 | uint64(b)
	}
	v >>= 6
	out := make([]byte, 0, 11)
	for i := 9; i >= 0; i-- {
		if len(out) == 5 {
			out = append(out, '-')
		}
		out = append(out, crockford[(v>>(5*uint(i)))&31])
	}
	return string(out)
}

// FourWords is WORDS[h[0..3]] with h = SHA-256("noo.agent-pair.v1" | secret | device card).
func FourWords(secret, card []byte) string {
	h := nc.Sha256([]byte("noo.agent-pair.v1"), secret, card)
	return strings.Join([]string{Words[h[0]], Words[h[1]], Words[h[2]], Words[h[3]]}, " ")
}

// Tag is what the phone sends as pairing_tag: lowercase hex of SHA-256(secret).
func Tag(secret []byte) string { return nc.Hex(nc.Sha256(secret)) }

// CheckOwnerCard: the claim's owner card is the one the owner's phone sent, under the secret only it and this
// computer hold, so the server can't swap it. Returns the decoded card.
func CheckOwnerCard(secret, card, mac []byte) (*nc.DeviceCard, error) {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("noo-agent-owner:v1"))
	m.Write(card)
	if len(mac) != 32 || !hmac.Equal(m.Sum(nil), mac) {
		return nil, fmt.Errorf("the owner's card doesn't match the pairing: refused (pair again)")
	}
	return nc.DecodeDeviceCard(card)
}
