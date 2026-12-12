package nc

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// docs/protocol/vectors/sealed-delete-notices.json (I22 forum 119): delete-notices.json's post notices, sealed
// under the circle's key (NODN) for a sealed delete. NOO_WRITE_VECTORS=1 writes the file; otherwise the test checks
// it is what this code makes.

type dnSeal struct {
	Name        string `json:"name"`
	Post        string `json:"post_id"`
	Circle      string `json:"circle_id"`
	Epoch       uint64 `json:"epoch"`
	Key         string `json:"epoch_key"`
	Salt        string `json:"salt"`
	Nonce       string `json:"gcm_nonce"`
	AAD         string `json:"aad"`
	Notice      string `json:"inner_notice"`
	NoticeValid bool   `json:"inner_notice_valid"`
	Sealed      string `json:"sealed"`
}

type dnRefused struct {
	Name  string `json:"name"`
	Seal  string `json:"seal"`
	Under string `json:"opened_with_circle"`
	Error string `json:"error"`
}

func TestSealedDeleteNoticeVectors(t *testing.T) {
	salt := bytes.Repeat([]byte{0x6b}, 32)
	nonce := bytes.Repeat([]byte{0xb6}, 12)
	out := struct {
		About    string      `json:"about"`
		Spec     string      `json:"spec"`
		MadeBy   string      `json:"made_by"`
		Encoding string      `json:"encoding"`
		Seals    []dnSeal    `json:"seals"`
		Refused  []dnRefused `json:"refused"`
	}{
		About: "Sealed delete notices: a v1 post notice (delete-notices.json) sealed for a sealed delete, one per route circle. " +
			"EpochSeal version 2 \"NODN\", info \"noo.delete-notice.v1\", no binding: AAD = header | string circle. The server relays " +
			"the bytes alone, so a reader tries the key of each circle it holds at the header's epoch; once one opens it, the inner must " +
			"be a v1 notice of kind 1 (post) naming that circle (bad_format otherwise), then checks the inner notice as delete-notices.json does: inner_notice_valid is that check's " +
			"answer, against membership-log.json after entry 4. The server takes at most 1200 bytes.",
		Spec:     "I22 forum 119, 120, 121, 122 (sealed delete with a notice)",
		MadeBy:   "tools/noo-seal/nc/deletenotice_vectors_test.go (NOO_WRITE_VECTORS=1)",
		Encoding: "bytes are lowercase hex; text is UTF-8",
	}
	refuse := func(name string, seal []byte, post, want string, err error) {
		if err == nil || ErrorName(err) != want {
			t.Errorf("%s: want %s, got %v", name, want, err)
		}
		out.Refused = append(out.Refused, dnRefused{name, Hex(seal), post, want})
	}

	f := load(t, "discussions.json")
	circle := f.O("circle").S("id")
	ring := discussionRing(f, 2)
	k2, _ := ring.Key(2)
	otherRing := NewCircleKeyringWith("c_00000000000000000000000000000abc", map[uint64][]byte{2: bytes.Repeat([]byte{0x77}, 32)}, 2, nil)
	n := load(t, "delete-notices.json")
	if n.S("circle_id") != circle {
		t.Fatal("delete-notices.json and discussions.json name other circles")
	}
	var roses, famille []byte
	for _, c := range n.Objs("cases") {
		notice := c.H("encoded")
		if c.S("kind") != "post" {
			famille = notice
			continue
		}
		post := c.S("target")
		sealed, err := DeleteNoticeSeal(notice, ring, salt, nonce)
		if err != nil {
			t.Fatal(c.S("name"), err)
		}
		inner, cid, p, err := DeleteNoticeOpenAny(sealed, []*CircleKeyring{otherRing, ring})
		if err != nil || !bytes.Equal(inner, notice) || cid != circle || p != post {
			t.Fatal(c.S("name"), "opens to the same notice:", err)
		}
		if len(sealed) > DeleteNoticeSealMax {
			t.Fatal(c.S("name"), "too large")
		}
		if c.S("name") == "claire-deletes-her-post" {
			roses = sealed
		}
		valid := c.B("valid")
		out.Seals = append(out.Seals, dnSeal{Name: c.S("name"), Post: post, Circle: circle, Epoch: 2, Key: Hex(k2), Salt: Hex(salt),
			Nonce: Hex(nonce), AAD: Hex(EpochSealAAD(sealed[:EpochSealHeaderSize], circle, nil)), Notice: Hex(notice),
			NoticeValid: valid, Sealed: Hex(sealed)})
	}

	_, _, err := DeleteNoticeOpen(roses, otherRing)
	refuse("tried under a circle that isn't the seal's", roses, otherRing.CircleID, "decryption_failed", err)

	// Sealed under another circle's key, naming Famille inside: the inner circle isn't the seal's.
	inner := n.Objs("cases")[0].H("encoded")
	moved, err := EpochSealV2(inner, SealDeleteNotice, otherRing, nil, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = DeleteNoticeOpen(moved, otherRing)
	refuse("notice for another circle, sealed under this one", moved, otherRing.CircleID, "bad_format", err)

	// A circle notice (kind 2) sealed as a post's: never valid here.
	circleNotice, err := EpochSealV2(famille, SealDeleteNotice, ring, nil, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = DeleteNoticeOpen(circleNotice, ring)
	refuse("a circle notice (kind 2)", circleNotice, circle, "bad_format", err)

	v1, err := EpochSeal(inner, SealDeleteNotice, ring, nil, salt, nonce)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = DeleteNoticeOpen(v1, ring)
	refuse("version-1 header", v1, circle, "bad_format", err)

	if _, err := DeleteNoticeSeal(inner, otherRing, salt, nonce); err == nil {
		t.Fatal("seals a notice under a circle it doesn't name")
	}

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	path := filepath.Join(vectorsDir, "sealed-delete-notices.json")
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
