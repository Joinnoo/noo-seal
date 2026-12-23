package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"
	"unicode/utf8"
)

// T17: a long text goes as several messages (U210, the core's `chat::split`: at most 2000 characters each, cut after a
// blank line, a line, a sentence or a space), and a woken agent read only the first (23 Dec: a 3,000-character paste
// came as two messages, and the agent answered the first). listen and open join them back into one message.
// A part is known by its id, never guessed: part i of a text whose first part is `first` is `partID(first, i)`, as the
// core makes it, so two messages that only look alike stay apart.

// partsMost: the most parts a text goes as (`split::MAX_PARTS`: 20,000 characters at most, each part at least half full).
const partsMost = 21

// partsWithin: the parts of one text are written a millisecond apart; one sent again later (D29) keeps its time.
const partsWithin = 2 * time.Second

// partID is `split::part_id`: « m_ » and the first 16 bytes of SHA-256("noo.chat.part.v1" | first | u32 i), in hex.
func partID(first string, i int) string {
	h := sha256.New()
	h.Write([]byte("noo.chat.part.v1"))
	h.Write([]byte(first))
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(i))
	h.Write(n[:])
	return "m_" + hex.EncodeToString(h.Sum(nil)[:16])
}

// joinParts: the opened messages with each long text's parts, in a row, as one message: the first part's fields (its
// id, which a reply quotes, its mentions and its link), the words of every part, "ids" (each part's, in order) and
// "parts" (how many). Parts whose first part came in an earlier batch (`earlier`: ids delivered before, newest last)
// are joined the same way and marked "part_of" with the first part's id.
func joinParts(msgs []map[string]any, earlier []string) []map[string]any {
	out := make([]map[string]any, 0, len(msgs))
	for i := 0; i < len(msgs); i++ {
		m := msgs[i]
		id, _ := m["id"].(string)
		text, ok := m["text"].(string)
		if !ok || id == "" || hasFile(m) {
			out = append(out, m)
			continue
		}
		// The run's first part: this message, or one delivered before whose later part it is.
		root, at := id, 0
		if f, k := partOf(id, earlier); f != "" {
			root, at = f, k
		}
		ids, words := []string{id}, []string{text}
		for j := i + 1; j < len(msgs) && at+len(ids) < partsMost; j++ {
			next := msgs[j]
			t, ok := next["text"].(string)
			if !ok || next["id"] != partID(root, at+len(ids)) || !samePlace(m, next) || hasFile(next) {
				break
			}
			ids, words = append(ids, next["id"].(string)), append(words, t)
		}
		if root == id && len(ids) == 1 {
			out = append(out, m)
			continue
		}
		joined := make(map[string]any, len(m)+3)
		for k, v := range m {
			joined[k] = v
		}
		if root != id {
			joined["part_of"] = root
		}
		if len(ids) > 1 {
			joined["text"] = joinWords(words)
			joined["ids"] = ids
			joined["parts"] = len(ids)
		}
		out = append(out, joined)
		i += len(ids) - 1
	}
	return out
}

// samePlace: two messages by the same author, in the same circle and thread, written within partsWithin.
func samePlace(a, b map[string]any) bool {
	if a["author"] != b["author"] || a["circle_id"] != b["circle_id"] || a["thread"] != b["thread"] || a["author"] == nil {
		return false
	}
	ta, errA := time.Parse(time.RFC3339, str(a["at"]))
	tb, errB := time.Parse(time.RFC3339, str(b["at"]))
	if errA != nil || errB != nil {
		return errA != nil && errB != nil // no times to compare: the ids decide
	}
	d := tb.Sub(ta)
	return d >= -partsWithin && d <= partsWithin
}

// hasFile: a photo, video, voice clip, document or secret, whose line is not words a text was cut into.
func hasFile(m map[string]any) bool {
	for _, k := range []string{"media", "document", "secret", "kind"} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// joinWords: the cut took the blanks around it; a part that ended a sentence or a line goes on on a new line, one
// cut at a space with a space.
func joinWords(words []string) string {
	var b strings.Builder
	for i, w := range words {
		if i > 0 {
			if r, _ := utf8.DecodeLastRuneInString(words[i-1]); strings.ContainsRune(".!?:;)\"»…", r) {
				b.WriteString("\n")
			} else {
				b.WriteString(" ")
			}
		}
		b.WriteString(w)
	}
	return b.String()
}

// partOf: the first part, among `earlier`, that `id` is part k (≥ 1) of; "" if none.
func partOf(id string, earlier []string) (string, int) {
	for e := len(earlier) - 1; e >= 0; e-- {
		for k := 1; k < partsMost; k++ {
			if partID(earlier[e], k) == id {
				return earlier[e], k
			}
		}
	}
	return "", 0
}
