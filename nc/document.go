package nc

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// U148, documents in a chat (artifacts/u148/spec.md): a MESSAGE (kind 1) whose ChatBody carries an optional `file`
// {media: MediaKey, name}. The file is sealed like a photo (MediaSeal, NOOM) and the message's server-side `media`
// list names its one blob. `text` is the fallback apps 39 and 40 show (they ignore `file`); a new reader shows the
// document instead.

// DocumentMaxBytes is the cap on a document's plaintext: 100 MiB.
const DocumentMaxBytes = 100 << 20

// DocumentMaxName is a document name's longest, in characters (UTF-16 units when a sender cleans one, so that every
// reader's count, Swift's or Kotlin's, agrees it fits).
const DocumentMaxName = 255

// ChatFile is a document's `file`: how to open its blob, and its original name.
type ChatFile struct {
	Media MediaKey
	Name  string
}

func (f ChatFile) JSON() map[string]any {
	return map[string]any{"media": f.Media.JSON(), "name": f.Name}
}

var contentTypeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$`)

// DocumentContentTypeValid: `type/subtype`, lowercase, at most 127 characters, no parameters.
func DocumentContentTypeValid(s string) bool { return len(s) <= 127 && contentTypeRe.MatchString(s) }

// DocumentNameValid: 1–255 characters, already trimmed, no `/`, `\`, NUL or control character (nor a bidi override,
// which would let "gpj.exe" pass for something else).
func DocumentNameValid(s string) bool {
	if s == "" || !utf8.ValidString(s) || trimFunc(s, isKotlinWhitespace) != s || utf8.RuneCountInString(s) > DocumentMaxName {
		return false
	}
	for _, r := range s {
		if r == '/' || r == '\\' || nameDropped(r) {
			return false
		}
	}
	return true
}

func nameDropped(r rune) bool {
	return unicode.IsControl(r) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F ||
		r == utf8.RuneError
}

// IsValid, as noo-core's and NooCore's: a NOOM blob of 0 B to 100 MiB, a 32-byte file key, a lowercase hex SHA-256, no
// durationMs, a sound content type, and a valid name.
func (f ChatFile) IsValid() bool {
	k := f.Media
	return k.PlaintextSize >= 0 && k.PlaintextSize <= DocumentMaxBytes && len(k.FileKey) == 32 && hex64.MatchString(k.Sha256) &&
		k.DurationMs == nil && DocumentContentTypeValid(k.ContentType) && DocumentNameValid(f.Name)
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// chatFileFrom reads `file` as a reader does: nil when it is absent or has a bad shape (the message is then plain text).
func chatFileFrom(v any) *ChatFile {
	o, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	k, err := MediaKeyFromJSON(o["media"])
	if err != nil {
		return nil
	}
	name, ok := o["name"].(string)
	if !ok {
		return nil
	}
	if _, has := o["media"].(map[string]any)["durationMs"]; has {
		return nil
	}
	f := &ChatFile{Media: k, Name: name}
	if !f.IsValid() {
		return nil
	}
	return f
}

// CleanDocumentName is what a sender does to a file's name: the last path element, control and bidi characters
// dropped, `/` and `\` made `_`, trimmed, then shortened to 255 UTF-16 units keeping the extension. "" (nothing left):
// "document".
func CleanDocumentName(path string) string {
	base := path
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(base, "") {
		if nameDropped(r) {
			continue
		}
		b.WriteRune(r)
	}
	name := trimFunc(b.String(), isKotlinWhitespace)
	if name == "" || name == "." || name == ".." {
		return "document"
	}
	if utf16Len(name) > DocumentMaxName {
		ext := filepath.Ext(name)
		if utf16Len(ext) > 16 {
			ext = ""
		}
		stem := []rune(strings.TrimSuffix(name, ext))
		for utf16Len(string(stem))+utf16Len(ext) > DocumentMaxName {
			stem = stem[:len(stem)-1]
		}
		name = trimFunc(string(stem), isKotlinWhitespace) + ext
	}
	return name
}

func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

// DocumentSize is a size as people read it, in decimal units as the phones' formatters write them: "820 bytes",
// "120 KB", "4.2 MB" (fr: "820 octets", "120 Ko", "4,2 Mo").
func DocumentSize(n int64, lang string) string {
	fr := lang == "fr"
	units := []string{"KB", "MB", "GB"}
	if fr {
		units = []string{"Ko", "Mo", "Go"}
	}
	if n < 1000 {
		if fr {
			if n < 2 {
				return fmt.Sprintf("%d octet", n)
			}
			return fmt.Sprintf("%d octets", n)
		}
		if n == 1 {
			return "1 byte"
		}
		return fmt.Sprintf("%d bytes", n)
	}
	v, u := float64(n)/1000, 0
	for v >= 999.95 && u < len(units)-1 {
		v, u = v/1000, u+1
	}
	var s string
	if u == 0 || v >= 100 {
		s = fmt.Sprintf("%.0f", v)
	} else {
		s = strings.TrimSuffix(fmt.Sprintf("%.1f", v), ".0")
	}
	if fr {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s + " " + units[u]
}

// DocumentFallback is the text apps 39 and 40 show for a document (catalog key DOC_FALLBACK), in English unless
// lang is "fr".
func DocumentFallback(name string, size int64, lang string) string {
	if lang == "fr" {
		return "Fichier « " + name + " » (" + DocumentSize(size, lang) + ") — mets à jour Noo pour l’ouvrir."
	}
	return "File “" + name + "” (" + DocumentSize(size, lang) + ") — update Noo to open it."
}

// ChatDocumentBody is a document message's body: the fallback text and the file, nothing else.
func ChatDocumentBody(key MediaKey, name, lang string) ([]byte, error) {
	f := ChatFile{Media: key, Name: name}
	if !f.IsValid() {
		return nil, ChatBadEntry
	}
	text, ok := CleanedReply(DocumentFallback(name, key.PlaintextSize, lang))
	if !ok {
		return nil, ChatBadEntry
	}
	return ChatBody{Text: text, File: &f}.Encoded(), nil
}

// SealChatDocument seals a document MESSAGE (U148): its file already sealed (MediaSeal) and uploaded, optionally
// quoting a message. The request names the one blob, so the server keeps it with the message and lets members read it.
func SealChatDocument(key MediaKey, name, lang, replyTo, author string, circle *CircleKeyring, device *DeviceIdentity, nowMillis int64) (ChatMessageIn, error) {
	body, err := ChatDocumentBody(key, name, lang)
	if err != nil {
		return ChatMessageIn{}, err
	}
	id := NewMessageID()
	sealed, err := ChatSeal(ChatKindMessage, id, author, "", "", replyTo, body, circle, device, nowMillis, nil, nil)
	if err != nil {
		return ChatMessageIn{}, err
	}
	return ChatMessageIn{ID: id, Ciphertext: B64(sealed), Loud: true, Media: []string{key.Sha256}}, nil
}

// DocumentOf is a MESSAGE's document, nil when it carries none (or a bad one: then it is plain text).
func DocumentOf(m *ChatMessage) *ChatFile {
	if b := m.Content(); b != nil {
		return b.File
	}
	return nil
}
