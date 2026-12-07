package nc

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// U148, documents in a chat. documents.json (docs/protocol/vectors) is written by this test with
// NOO_WRITE_DOCUMENT_VECTORS=1, and checked byte for byte otherwise; NooCore and noo-core read the same file.

func docVectorBytes(label string, n int) []byte {
	return Sha256([]byte("noo-vectors/" + label + "/0"))[:n]
}

// The Android parity body (noo-core DocumentTest): fixed key 32×0x01, sha256 "ab"×32.
func parityKey() MediaKey {
	return MediaKey{Sha256: strings.Repeat("ab", 32), FileKey: bytes.Repeat([]byte{1}, 32), ContentType: "application/pdf", PlaintextSize: 123456}
}

const parityBody = `{"file":{"media":{"contentType":"application\/pdf","fileKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","plaintextSize":123456,"sha256":"` +
	"abababababababababababababababababababababababababababababababab" + `"},"name":"rapport.pdf"},"text":"File “rapport.pdf” (120 KB) — update Noo to open it."}`

func TestDocumentBodyMatchesAndroid(t *testing.T) {
	f := ChatFile{Media: parityKey(), Name: "rapport.pdf"}
	got := ChatBody{Text: "File “rapport.pdf” (120 KB) — update Noo to open it.", File: &f}.Encoded()
	eq(t, parityBody, string(got), "parity body")
	b := DecodeChatBody(got)
	if b == nil || b.File == nil || !b.File.Media.Equal(f.Media) || b.File.Name != "rapport.pdf" || !b.IsValid(false) {
		t.Fatalf("parity body doesn't read back: %+v", b)
	}
}

func TestChatBodyWithoutFileUnchanged(t *testing.T) {
	yes := true
	for want, b := range map[string]ChatBody{
		`{"text":"Bonjour à tous !"}`:                                  {Text: "Bonjour à tous !"},
		`{"also":true,"mentions":["a_claire","a_papa"],"text":"x\/y"}`: {Text: "x/y", Mentions: []string{"a_claire", "a_papa"}, Also: &yes},
	} {
		eq(t, want, string(b.Encoded()), "body without file")
	}
	// The discussions vectors' bodies read and write back to the same bytes.
	for _, o := range load(t, "discussions.json").Objs("messages") {
		if o.L("kind") != ChatKindMessage {
			continue
		}
		b := DecodeChatBody(o.H("body"))
		if b == nil || b.File != nil {
			t.Fatalf("%s: %+v", o.S("name"), b)
		}
		eqHex(t, o.S("body"), b.Encoded(), o.S("name")+" re-encoded")
	}
}

func TestDocumentSealOpenRoundTrip(t *testing.T) {
	f := load(t, "discussions.json")
	log := familyState(t)
	ring := discussionRing(f, 2)
	claire := device(t, "claire-phone")
	plain := bytes.Repeat([]byte("%PDF-1.4 un rapport\n"), 200_000) // 4 MB: several chunks
	blob, key := MediaSeal(plain, "application/pdf", 0, nil, nil)
	if bytes.Contains(blob, []byte("rapport")) {
		t.Fatal("the blob carries the plaintext")
	}
	in, err := SealChatDocument(key, "Rapport 2026.pdf", "fr", "", "a_claire", ring, claire.KotlinIdentity, 1793125900000)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.Media) != 1 || in.Media[0] != key.Sha256 || in.Previews != nil || !in.Loud {
		t.Fatalf("request: %+v", in)
	}
	sealed, _ := Unb64(in.Ciphertext)
	if bytes.Contains(sealed, []byte("Rapport")) || bytes.Contains(sealed, []byte("application/pdf")) {
		t.Fatal("the name or type is in clear")
	}
	m, err := ChatOpen(sealed, ring, in.ID, "a_claire", log)
	if err != nil {
		t.Fatal(err)
	}
	doc := DocumentOf(m)
	if doc == nil || doc.Name != "Rapport 2026.pdf" || doc.Media.ContentType != "application/pdf" || doc.Media.PlaintextSize != int64(len(plain)) {
		t.Fatalf("document: %+v", doc)
	}
	eq(t, "Fichier « Rapport 2026.pdf » (4 Mo) — mets à jour Noo pour l’ouvrir.", m.Content().Text, "fallback fr")
	back, err := MediaOpen(blob, doc.Media)
	if err != nil || !bytes.Equal(back, plain) {
		t.Fatalf("the file didn't open: %v", err)
	}
	// A reply: quotes the message, as a text reply does.
	r, err := SealChatDocument(key, "a.txt", "", in.ID, "a_claire", ring, claire.KotlinIdentity, 1793125900001)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := Unb64(r.Ciphertext)
	if rm, err := ChatOpen(rs, ring, r.ID, "a_claire", log); err != nil || rm.Ref != in.ID {
		t.Fatalf("reply: %v", err)
	}
}

func TestDocumentCapAndFallback(t *testing.T) {
	k := parityKey()
	k.PlaintextSize = DocumentMaxBytes
	if _, err := ChatDocumentBody(k, "big.bin", ""); err != nil {
		t.Fatalf("100 MiB refused: %v", err)
	}
	k.PlaintextSize = DocumentMaxBytes + 1
	if _, err := ChatDocumentBody(k, "big.bin", ""); err == nil {
		t.Fatal("over 100 MiB sealed")
	}
	k.PlaintextSize = 0
	if _, err := ChatDocumentBody(k, "empty.txt", ""); err != nil {
		t.Fatalf("an empty file refused: %v", err)
	}
	for _, c := range []struct {
		n          int64
		lang, want string
	}{
		{0, "", "File “r.pdf” (0 bytes) — update Noo to open it."},
		{1, "fr", "Fichier « r.pdf » (1 octet) — mets à jour Noo pour l’ouvrir."},
		{999, "", "File “r.pdf” (999 bytes) — update Noo to open it."},
		{123456, "", "File “r.pdf” (123 KB) — update Noo to open it."},
		{123456, "fr", "Fichier « r.pdf » (123 Ko) — mets à jour Noo pour l’ouvrir."},
		{4_200_000, "fr", "Fichier « r.pdf » (4,2 Mo) — mets à jour Noo pour l’ouvrir."},
		{999_999, "", "File “r.pdf” (1 MB) — update Noo to open it."},
		{DocumentMaxBytes, "", "File “r.pdf” (105 MB) — update Noo to open it."},
	} {
		eq(t, c.want, DocumentFallback("r.pdf", c.n, c.lang), "fallback")
	}
}

// docNameCases: what a sender makes of a path (noo-seal's cleaning; the phones' pickers give names, not paths).
var docNameCases = []struct{ in, want string }{
	{"rapport.pdf", "rapport.pdf"},
	{"/home/u/Documents/Compte rendu.pdf", "Compte rendu.pdf"},
	{`C:\Users\u\notes.txt`, "notes.txt"},
	{"  espaces.html \n", "espaces.html"},
	{"tab\tbell\a.txt", "tabbell.txt"},
	{"evil\u202Efdp.exe", "evilfdp.exe"},
	{"\u200Fa\u2067b\u2069\u202A.pdf", "ab.pdf"},
	{"", "document"},
	{"..", "document"},
	{"/tmp/dir/", "document"},
	{strings.Repeat("é", 300) + ".pdf", strings.Repeat("é", 251) + ".pdf"},
	{strings.Repeat("😀", 200) + ".txt", strings.Repeat("😀", 125) + ".txt"},
}

func TestCleanDocumentName(t *testing.T) {
	for _, c := range docNameCases {
		got := CleanDocumentName(c.in)
		eq(t, c.want, got, "clean "+c.in)
		if !DocumentNameValid(got) || utf16Len(got) > DocumentMaxName {
			t.Errorf("clean %q gave an invalid name %q", c.in, got)
		}
	}
}

// docBodyCases: bodies a reader gets; document: whether it shows a document, else its text.
func docBodyCases() []map[string]any {
	k := parityKey()
	file := func(mut func(m map[string]any), name any) map[string]any {
		m := k.JSON()
		if mut != nil {
			mut(m)
		}
		f := map[string]any{"media": m}
		if name != nil {
			f["name"] = name
		}
		return f
	}
	text := "File “rapport.pdf” (120 KB) — update Noo to open it."
	cs := []struct {
		name     string
		file     any
		document bool
	}{
		{"valid", file(nil, "rapport.pdf"), true},
		{"zero-bytes", file(func(m map[string]any) { m["plaintextSize"] = 0 }, "vide.txt"), true},
		{"cap", file(func(m map[string]any) { m["plaintextSize"] = DocumentMaxBytes }, "big.bin"), true},
		{"octet-stream", file(func(m map[string]any) { m["contentType"] = "application/octet-stream" }, "x"), true},
		{"name-255", file(nil, strings.Repeat("a", 251)+".pdf"), true},
		{"over-cap", file(func(m map[string]any) { m["plaintextSize"] = DocumentMaxBytes + 1 }, "big.bin"), false},
		{"negative-size", file(func(m map[string]any) { m["plaintextSize"] = -1 }, "r.pdf"), false},
		{"name-256", file(nil, strings.Repeat("a", 252)+".pdf"), false},
		{"name-empty", file(nil, ""), false},
		{"name-untrimmed", file(nil, " r.pdf"), false},
		{"name-slash", file(nil, "a/b.pdf"), false},
		{"name-backslash", file(nil, `a\b.pdf`), false},
		{"name-nul", file(nil, "a\x00.pdf"), false},
		{"name-control", file(nil, "a\x1b.pdf"), false},
		{"name-bidi", file(nil, "evil\u202Efdp.exe"), false},
		{"name-missing", file(nil, nil), false},
		{"name-not-string", file(nil, 7), false},
		{"type-uppercase", file(func(m map[string]any) { m["contentType"] = "Application/PDF" }, "r.pdf"), false},
		{"type-parameters", file(func(m map[string]any) { m["contentType"] = "text/html; charset=utf-8" }, "r.html"), false},
		{"type-no-slash", file(func(m map[string]any) { m["contentType"] = "pdf" }, "r.pdf"), false},
		{"type-128", file(func(m map[string]any) { m["contentType"] = "application/" + strings.Repeat("x", 116) }, "r.pdf"), false},
		{"key-31-bytes", file(func(m map[string]any) { m["fileKey"] = B64(bytes.Repeat([]byte{1}, 31)) }, "r.pdf"), false},
		{"sha-uppercase", file(func(m map[string]any) { m["sha256"] = strings.Repeat("AB", 32) }, "r.pdf"), false},
		{"sha-short", file(func(m map[string]any) { m["sha256"] = "abab" }, "r.pdf"), false},
		{"duration", file(func(m map[string]any) { m["durationMs"] = 1000 }, "r.pdf"), false},
		{"media-missing", map[string]any{"name": "r.pdf"}, false},
		{"file-not-object", "rapport.pdf", false},
		{"file-null", nil, false},
	}
	var out []map[string]any
	for _, c := range cs {
		body := SwiftJSON(map[string]any{"file": c.file, "text": text})
		out = append(out, map[string]any{"name": c.name, "body": Hex(body), "body_text": string(body), "document": c.document, "text": text})
	}
	return out
}

func TestDocumentBodies(t *testing.T) {
	for _, c := range docBodyCases() {
		b := DecodeChatBody(Unhex(c["body"].(string)))
		if b == nil || b.Text != c["text"] || (b.File != nil) != c["document"].(bool) || !b.IsValid(false) {
			t.Errorf("%s: %+v", c["name"], b)
		}
	}
}

// documentVectors builds documents.json: the parity body, a small file sealed with fixed inputs (16-byte chunks, so
// three of them), its message body (fr) and that message sealed in the discussions vectors' circle by claire-phone
// with RFC 6979 (fully fixed), then the bodies a reader must take or leave as text.
func documentVectors(t *testing.T) []byte {
	f := load(t, "discussions.json")
	ring := discussionRing(f, 2)
	claire := device(t, "claire-phone")
	plain := []byte("%PDF-1.4\nNoo U148 vector\n%%EOF\n")
	blob, key := MediaSeal(plain, "application/pdf", 16, docVectorBytes("u148-file-key", 32), nil)
	body, err := ChatDocumentBody(key, "Compte rendu.pdf", "fr")
	if err != nil {
		t.Fatal(err)
	}
	id := "m_" + Hex(docVectorBytes("u148-message-id", 16))
	sealed, err := ChatSeal(ChatKindMessage, id, "a_claire", "", "", "", body, ring, claire.KotlinIdentity, 1796000000000,
		docVectorBytes("u148-salt", 32), docVectorBytes("u148-nonce", 12))
	if err != nil {
		t.Fatal(err)
	}
	names := []any{}
	for _, c := range docNameCases {
		names = append(names, map[string]any{"path": c.in, "name": c.want})
	}
	bodies := []any{}
	for _, c := range docBodyCases() {
		bodies = append(bodies, c)
	}
	doc := map[string]any{
		"about": "U148 documents in a chat (artifacts/u148/spec.md): a MESSAGE (kind 1) whose ChatBody has an optional file " +
			"{media: MediaKey, name}; text is the fallback apps 39 and 40 show. parity: noo-core DocumentTest's body, exact bytes. " +
			"sealed: a file sealed with a fixed key (MediaEnvelope, 16-byte chunks), its body (fr fallback) and the chat message " +
			"carrying it, sealed by claire-phone in discussions.json's circle at epoch 2 with an RFC 6979 signature: open it with " +
			"that circle's keys and membership-log.json's state, check the body, open the blob with file.media and get plaintext back. " +
			"bodies: what a reader does with each body: document true shows the document row, false shows text (never drop the message). " +
			"clean_names: noo-seal's cleaning of a path into file.name (UTF-16 length at most 255), for reference.",
		"spec":     "artifacts/u148/spec.md",
		"made_by":  "tools/noo-seal/nc/document_test.go (NOO_WRITE_DOCUMENT_VECTORS=1 go test ./nc -run TestDocumentVectors)",
		"encoding": "bytes are lowercase hex; text is UTF-8",
		"parity":   map[string]any{"body": Hex([]byte(parityBody)), "body_text": parityBody},
		"sealed": map[string]any{
			"plaintext": Hex(plain), "plaintext_text": string(plain), "chunk_size": 16, "file_key": Hex(key.FileKey),
			"blob": Hex(blob), "sha256": key.Sha256, "content_type": key.ContentType, "plaintext_size": key.PlaintextSize,
			"name": "Compte rendu.pdf", "body": Hex(body), "body_text": string(body),
			"message": map[string]any{"kind": 1, "id": id, "circle_id": f.O("circle").S("id"), "author": "a_claire",
				"signer": "claire-phone", "epoch": 2, "created_at_ms": 1796000000000, "salt": Hex(docVectorBytes("u148-salt", 32)),
				"gcm_nonce": Hex(docVectorBytes("u148-nonce", 12)), "sealed": Hex(sealed), "server_media": []any{key.Sha256}},
		},
		"bodies":      bodies,
		"clean_names": names,
	}
	return append(SwiftJSONKeepingSlashes(doc), '\n')
}

func TestDocumentVectors(t *testing.T) {
	path := filepath.Join(vectorsDir, "documents.json")
	made := documentVectors(t)
	if os.Getenv("NOO_WRITE_DOCUMENT_VECTORS") == "1" {
		if err := os.WriteFile(path, made, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	v := load(t, "documents.json")
	if string(made) != string(must(os.ReadFile(path))) {
		t.Fatal("documents.json differs from what this test makes: run with NOO_WRITE_DOCUMENT_VECTORS=1 and review the diff")
	}
	// What a phone does with it: open the message, read the file, open the blob.
	s := v.O("sealed")
	m := s.O("message")
	cm, err := ChatOpen(m.H("sealed"), discussionRing(load(t, "discussions.json"), 2), m.S("id"), m.S("author"), familyState(t))
	if err != nil {
		t.Fatal(err)
	}
	doc := DocumentOf(cm)
	if doc == nil || doc.Name != s.S("name") || doc.Media.Sha256 != s.S("sha256") {
		t.Fatalf("vector document: %+v", doc)
	}
	plain, err := MediaOpen(s.H("blob"), doc.Media)
	if err != nil || Hex(plain) != s.S("plaintext") {
		t.Fatalf("vector blob: %v", err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
