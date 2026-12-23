package nc

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// docs/protocol/vectors/noma-trailer.json (I22 forum 128): membership-log.json's entries 0 to 4 with a NOMA trailer
// (the plaintext a sealed log entry carries), how a phone splits it, and the keys it learns from the five.
// NOO_WRITE_VECTORS=1 writes the file; otherwise the test checks it is what this code makes.

type nomaCase struct {
	Name       string `json:"name"`
	Plaintext  string `json:"plaintext"`
	V2         string `json:"v2_entry"`
	SubjectKey string `json:"subject_key,omitempty"`
	SignerKey  string `json:"signer_key,omitempty"`
}

func TestNomaTrailerVectors(t *testing.T) {
	ml := load(t, "membership-log.json")
	keys := map[string][]byte{
		"a_claire": bytes.Repeat([]byte{0xc1}, 32),
		"a_mamie":  bytes.Repeat([]byte{0xa1}, 32),
		"a_papa":   bytes.Repeat([]byte{0xb1}, 32),
	}
	mamieLater := bytes.Repeat([]byte{0xa2}, 32)
	out := struct {
		About    string            `json:"about"`
		Spec     string            `json:"spec"`
		MadeBy   string            `json:"made_by"`
		Encoding string            `json:"encoding"`
		Keys     map[string]string `json:"access_keys"`
		Entries  []nomaCase        `json:"entries"`
		Learnt   map[string]string `json:"learnt_by_a_phone_of_a_papa"`
		Split    []nomaCase        `json:"split"`
	}{
		About: "Mailbox access keys in a sealed log entry (v3): the plaintext sealed under the log key is the v2 entry, then " +
			"subject key (32) | signer key (32) | u8 1 | \"NOMA\". Zeros: not known or not carried. The subject key counts only on a " +
			"full genesis or add, as the key of the entry's account; the signer key is the key of the signing device's account. " +
			"A phone splits the plaintext (a trailer only if it ends with NOMA and what comes before parses as a v2 entry), checks " +
			"the v2 entry as today, then learns the keys in log order, the last winning, never for its own account. " +
			"entries: membership-log.json's entries 0 to 4 with a trailer (entry 4, Mamie's own remove, carries a later key of hers). " +
			"split: plaintexts and what a phone takes from them.",
		Spec:     "I22 forum 128 (NOMA)",
		MadeBy:   "tools/noo-seal/nc/logtrailer_vectors_test.go (NOO_WRITE_VECTORS=1)",
		Encoding: "bytes are lowercase hex; text is UTF-8",
		Keys:     map[string]string{},
	}
	for a, k := range keys {
		out.Keys[a] = Hex(k)
	}

	all := ml.A("entries")
	var entries []*MembershipEntry
	var trailers [][2][]byte
	accountOf := map[Fingerprint]string{}
	for i := 0; i < 5; i++ {
		o := J(all[i].(map[string]any))
		v2 := o.H("encoded")
		e, err := DecodeMembershipEntry(v2)
		if err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		if e.Action == ActionGenesis || e.Action == ActionAdd {
			accountOf[e.SubjectFingerprint] = e.Account
		}
		var subject []byte
		if e.Action == ActionGenesis || e.Action == ActionAdd {
			subject = keys[e.Account]
		}
		signer := keys[accountOf[e.Signer]]
		if i == 4 {
			signer = mamieLater
		}
		pt := append(append([]byte(nil), v2...), NomaTrailer(subject, signer)...)
		gotV2, gotSubject, gotSigner := SplitLogPlaintext(pt)
		if !bytes.Equal(gotV2, v2) || !bytes.Equal(gotSubject, subject) || !bytes.Equal(gotSigner, signer) {
			t.Fatalf("entry %d doesn't split back", i)
		}
		entries = append(entries, e)
		trailers = append(trailers, [2][]byte{gotSubject, gotSigner})
		out.Entries = append(out.Entries, nomaCase{Name: o.S("action") + " " + o.S("account") + " by " + o.S("signer_device"),
			Plaintext: Hex(pt), V2: Hex(v2), SubjectKey: Hex(subject), SignerKey: Hex(signer)})
	}
	learnt := LearnAccessKeys(entries, trailers, func(e *MembershipEntry) string { return accountOf[e.Signer] }, "a_papa")
	want := map[string][]byte{"a_claire": keys["a_claire"], "a_mamie": mamieLater}
	if len(learnt) != len(want) {
		t.Fatalf("learnt %v", learnt)
	}
	out.Learnt = map[string]string{}
	for a, k := range learnt {
		if !bytes.Equal(want[a], k) {
			t.Fatalf("%s: learnt %x", a, k)
		}
		out.Learnt[a] = Hex(k)
	}

	add := J(all[1].(map[string]any)).H("encoded")
	split := func(name string, pt, v2, subject, signer []byte) {
		a, b, c := SplitLogPlaintext(pt)
		if !bytes.Equal(a, v2) || !bytes.Equal(b, subject) || !bytes.Equal(c, signer) {
			t.Fatalf("%s: split differs", name)
		}
		out.Split = append(out.Split, nomaCase{Name: name, Plaintext: Hex(pt), V2: Hex(v2), SubjectKey: Hex(subject), SignerKey: Hex(signer)})
	}
	split("no trailer (written before): the whole is the v2 entry", add, add, nil, nil)
	zeros := append(append([]byte(nil), add...), NomaTrailer(nil, nil)...)
	split("a trailer of zeros: no key", zeros, add, nil, nil)
	only := append(append([]byte(nil), add...), NomaTrailer(nil, keys["a_claire"])...)
	split("the signer key only", only, add, nil, keys["a_claire"])
	v2t := append(append([]byte(nil), add...), NomaTrailer(keys["a_mamie"], keys["a_claire"])...)
	v2t[len(v2t)-5] = 2
	split("an unknown trailer version: the v2 entry, no key", v2t, add, nil, nil)
	short := append(append([]byte(nil), add...), NomaTrailer(keys["a_mamie"], keys["a_claire"])[1:]...)
	split("a cut trailer: not a trailer, so the whole fails as a v2 entry", short, short, nil, nil)
	if _, err := DecodeMembershipEntry(short); err == nil {
		t.Fatal("a cut trailer parses as a v2 entry")
	}

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join(vectorsDir, "noma-trailer.json")
	if os.Getenv("NOO_WRITE_VECTORS") == "1" {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	had, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(had, b) {
		t.Fatalf("%s is not what this code makes: run with NOO_WRITE_VECTORS=1 (%v)", path, err)
	}
}
