package main

import (
	"strings"
	"testing"
)

// The core's own vector (`split::tests::part_ids_match_noo_seals`): noo-seal must find the parts the phones make.
func TestPartIDIsTheCores(t *testing.T) {
	first := "m_0123456789abcdef0123456789abcdef"
	if got := partID(first, 1); got != "m_186c9ee6c4b5fa78db7560b8bda530fe" {
		t.Fatalf("part 1: %s", got)
	}
	if got := partID(first, 2); got != "m_6f57960e35b08b0e4e662abcc736e8ff" {
		t.Fatalf("part 2: %s", got)
	}
}

func part(id, author, at, text string) map[string]any {
	return map[string]any{"id": id, "circle_id": "c_1", "author": author, "at": at, "text": text, "private": true}
}

// T17: a 3,000-character paste came as two messages; the agent gets one, its words whole, both ids kept.
func TestALongTextsPartsComeAsOneMessage(t *testing.T) {
	first := "m_0123456789abcdef0123456789abcdef"
	a := strings.Repeat("Une phrase. ", 160)[:1919] + "fin."
	b := strings.Repeat("mot ", 300) + "dernier"
	c := strings.Repeat("x", 500)
	in := []map[string]any{
		part("m_before", "a_max", "2026-12-23T13:33:00Z", "Bonjour"),
		part(first, "a_max", "2026-12-23T13:34:05Z", a),
		part(partID(first, 1), "a_max", "2026-12-23T13:34:05Z", b),
		part(partID(first, 2), "a_max", "2026-12-23T13:34:06Z", c),
		part("m_after", "a_max", "2026-12-23T13:34:06Z", "Et voilà"),
	}
	in[1]["mentions"] = []string{"a_agent"}
	out := joinParts(in, nil)
	if len(out) != 3 {
		t.Fatalf("%d messages, want 3: %v", len(out), out)
	}
	j := out[1]
	if j["id"] != first || j["parts"] != 3 || j["text"] != a+"\n"+b+" "+c {
		t.Fatalf("joined: id %v parts %v text %d chars", j["id"], j["parts"], len(str(j["text"])))
	}
	if ids := j["ids"].([]string); len(ids) != 3 || ids[0] != first || ids[2] != partID(first, 2) {
		t.Fatalf("ids: %v", ids)
	}
	if j["private"] != true || j["mentions"] == nil || j["author"] != "a_max" {
		t.Fatalf("the first part's fields are kept: %v", j)
	}
	if _, ok := in[1]["parts"]; ok {
		t.Fatal("the input message is not changed")
	}
	if out[0]["text"] != "Bonjour" || out[2]["text"] != "Et voilà" {
		t.Fatal("the messages around it stay as they are")
	}
}

// Only a real part joins: same id chain, same author, circle and thread, within 2 s, and words (no file).
func TestOnlyRealPartsJoin(t *testing.T) {
	first := "m_0123456789abcdef0123456789abcdef"
	cases := map[string]map[string]any{
		"another id":     part("m_ffffffffffffffffffffffffffffffff", "a_max", "2026-12-23T13:34:05Z", "suite"),
		"another author": part(partID(first, 1), "a_eve", "2026-12-23T13:34:05Z", "suite"),
		"a minute later": part(partID(first, 1), "a_max", "2026-12-23T13:35:05Z", "suite"),
		"part 2 first":   part(partID(first, 2), "a_max", "2026-12-23T13:34:05Z", "suite"),
	}
	other := part(partID(first, 1), "a_max", "2026-12-23T13:34:05Z", "suite")
	other["circle_id"] = "c_2"
	cases["another circle"] = other
	photo := part(partID(first, 1), "a_max", "2026-12-23T13:34:05Z", "[photo]")
	photo["media"] = 1
	cases["a photo"] = photo
	for name, next := range cases {
		out := joinParts([]map[string]any{part(first, "a_max", "2026-12-23T13:34:05Z", "début"), next}, nil)
		if len(out) != 2 {
			t.Errorf("%s: joined", name)
		}
	}
}

// Parts that come in the batch after their first part's are joined together and say which text they go on.
func TestPartsInTheNextBatchSayWhatTheyContinue(t *testing.T) {
	first := "m_0123456789abcdef0123456789abcdef"
	out := joinParts([]map[string]any{
		part(partID(first, 1), "a_max", "2026-12-23T13:34:05Z", "deux"),
		part(partID(first, 2), "a_max", "2026-12-23T13:34:05Z", "trois"),
	}, []string{"m_x", first})
	if len(out) != 1 || out[0]["part_of"] != first || out[0]["parts"] != 2 || out[0]["text"] != "deux trois" {
		t.Fatalf("%v", out)
	}
	one := joinParts([]map[string]any{part(partID(first, 1), "a_max", "2026-12-23T13:34:05Z", "deux")}, []string{first})
	if len(one) != 1 || one[0]["part_of"] != first || one[0]["parts"] != nil {
		t.Fatalf("%v", one)
	}
}

func TestJoinWords(t *testing.T) {
	if got := joinWords([]string{"Fin de phrase.", "Suite", "encore »", "là"}); got != "Fin de phrase.\nSuite encore »\nlà" {
		t.Fatalf("%q", got)
	}
}
