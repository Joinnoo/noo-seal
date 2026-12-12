package nc

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// A post's thread (docs/protocol/post-once.md): replies, hearts, reactions, tools, audience changes and edits, each
// sealed under the post's key. noo-core's ThreadEnvelope and the folds noo-seal needs.

// Thread entry kinds: the wire byte. Unknown kinds are kept, not refused.
const (
	EntryReply      = 1
	EntryHeart      = 2
	EntryTool       = 3
	EntryToolUpdate = 4
	EntryAudience   = 5
	EntryEdit       = 6
	EntryReaction   = 7
	EntryVoice      = 8
	EntryPhotos     = 9
	EntryReplyEdit  = 10
)

// EntrySigner says whether a known log vouches for the entry's device.
type EntrySigner string

const (
	KnownDevice   EntrySigner = "known_device"
	UnknownDevice EntrySigner = "unknown_device"
)

// ThreadEntry is one item in a post's thread, opened and checked.
type ThreadEntry struct {
	Kind            int
	ID              string
	PostID          string
	Author          string
	Via             string
	Ref             string
	CreatedAtMillis int64
	Body            []byte
	Generation      uint64
	Card            *DeviceCard
	Signer          EntrySigner
}

// Text is a reply's words, ok false for other kinds.
func (e *ThreadEntry) Text() (string, bool) {
	if e.Kind != EntryReply {
		return "", false
	}
	return string(e.Body), true
}

// HeartOn is a heart's state, ok false for other kinds.
func (e *ThreadEntry) HeartOn() (bool, bool) {
	if e.Kind != EntryHeart {
		return false, false
	}
	return len(e.Body) == 1 && e.Body[0] == 1, true
}

// Reaction is a reaction's emoji, "" when taken back; ok false for other kinds.
func (e *ThreadEntry) Reaction() (string, bool) {
	if e.Kind != EntryReaction {
		return "", false
	}
	return string(e.Body), true
}

const (
	ThreadMaxBody = 16 * 1024
	MaxReply      = 2000 // code points, after trimming
)

var threadSigDomain = []byte("noo.thread-sig.v1")

// CleanedReply is a reply as it is sent: trimmed at both ends; ok false if empty or too long.
func CleanedReply(text string) (string, bool) {
	t := trimFunc(text, isKotlinWhitespace)
	if t == "" || codePoints(t) > MaxReply {
		return "", false
	}
	return t, true
}

// ThreadSignedBytes is "noo.thread-sig.v1" | generation u32 | body.
func ThreadSignedBytes(body []byte, generation uint64) []byte {
	return cat(threadSigDomain, BigEndian32(generation), body)
}

// ThreadEntrySeal seals a thread entry (THREAD_ENTRY; the post id; the current generation; binding string(entry id) |
// string(author)):
//
//	u8 1 | u8 kind | string entry id | string post id | string author | string via | string ref
//	     | created at ms u64 | lp(body) | lp(zeros) | lp(card) | lp(signature)
//	signature over "noo.thread-sig.v1" | generation u32 | everything before lp(signature)
//
// nowMillis < 0: now. salt, nonce nil: fresh ones.
func ThreadEntrySeal(kind int, id, author, via, ref string, body []byte, postKeys *CircleKeyring, device *DeviceIdentity,
	nowMillis int64, salt, nonce []byte) ([]byte, error) {
	return threadEntrySeal(false, kind, id, author, via, ref, body, postKeys, device, nowMillis, salt, nonce)
}

// ThreadEntrySealV2 seals an entry for a sealed write (sealed-sender.md §2.3): EpochSeal version 2, binding
// string(entry id) | "". The inner bytes are ThreadEntrySeal's, which already name and sign the author.
func ThreadEntrySealV2(kind int, id, author, via, ref string, body []byte, postKeys *CircleKeyring, device *DeviceIdentity,
	nowMillis int64, salt, nonce []byte) ([]byte, error) {
	return threadEntrySeal(true, kind, id, author, via, ref, body, postKeys, device, nowMillis, salt, nonce)
}

func threadEntrySeal(v2 bool, kind int, id, author, via, ref string, body []byte, postKeys *CircleKeyring, device *DeviceIdentity,
	nowMillis int64, salt, nonce []byte) ([]byte, error) {
	if err := checkEntry(kind, body); err != nil {
		return nil, err
	}
	if nowMillis < 0 {
		nowMillis = time.Now().UnixMilli()
	}
	w := NewWriter().U8(1).U8(kind).String(id).String(postKeys.CircleID).String(author).String(via).String(ref).
		U64(uint64(nowMillis)).LP(body)
	w.LP(paddingZeros(len(w.Data()))).LP(device.Card.Encoded())
	signed := w.Data()
	inner := NewWriter().Bytes(signed).LP(device.Sign(ThreadSignedBytes(signed, postKeys.CurrentEpoch))).Data()
	if v2 {
		return EpochSealV2(inner, SealThreadEntry, postKeys, IDAuthorBinding(id, ""), salt, nonce)
	}
	return EpochSeal(inner, SealThreadEntry, postKeys, IDAuthorBinding(id, author), salt, nonce)
}

// ThreadEntryOpen opens an entry; it is KnownDevice when one of the known logs ever added its device for author.
// A version-2 seal (a sealed write) must be served as by SealedAuthorID: its author is the one signed inside, and only
// a KnownDevice vouches for it (any member could sign a name not theirs with a card of their own), else BadSignature.
func ThreadEntryOpen(data []byte, postKeys *CircleKeyring, id, author string, known []*MembershipState) (*ThreadEntry, error) {
	version, generation, _, _, err := EpochSealHeaderAny(data, SealThreadEntry)
	if err != nil {
		return nil, err
	}
	sealed := version == EpochSealVersion2
	if sealed != (author == SealedAuthorID) {
		return nil, cryptoErr(BadFormat)
	}
	var pt []byte
	if sealed {
		pt, err = EpochOpenV2(data, SealThreadEntry, postKeys, IDAuthorBinding(id, ""))
	} else {
		pt, err = EpochOpen(data, SealThreadEntry, postKeys, IDAuthorBinding(id, author))
	}
	if err != nil {
		return nil, err
	}
	bad := cryptoErr(BadFormat)
	r := NewReader(pt)
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	kind, ok0 := r.U8()
	signedID, ok1 := r.String()
	postID, ok2 := r.String()
	signedAuthor, ok3 := r.String()
	via, ok4 := r.String()
	ref, ok5 := r.String()
	ms, ok6 := r.U64()
	body, ok7 := r.LP()
	pad, ok8 := r.LP()
	cardBytes, ok9 := r.LP()
	if !(ok0 && ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9) {
		return nil, bad
	}
	if sealed {
		if !IsAccountID(signedAuthor) || signedAuthor == SealedAuthorID {
			return nil, cryptoErr(BadSignature)
		}
		author = signedAuthor
	}
	signed := ThreadSignedBytes(pt[:r.Offset], generation)
	sig, ok := r.LP()
	if !ok || !r.AtEnd() {
		return nil, bad
	}
	card, err := DecodeDeviceCard(cardBytes)
	if err != nil {
		return nil, bad
	}
	if !allZero(pad) {
		return nil, BadPadding
	}
	if signedID != id || postID != postKeys.CircleID || signedAuthor != author || !card.Verify(sig, signed) {
		return nil, cryptoErr(BadSignature)
	}
	if err := checkEntry(kind, body); err != nil {
		return nil, err
	}
	signer := UnknownDevice
	for _, s := range known {
		if m, ok := s.EverAdded[card.Fingerprint()]; ok && m.Card.Equal(card) && m.Account == author {
			signer = KnownDevice
			break
		}
	}
	if sealed && signer != KnownDevice {
		return nil, cryptoErr(BadSignature)
	}
	return &ThreadEntry{Kind: kind, ID: id, PostID: postID, Author: author, Via: via, Ref: ref, CreatedAtMillis: int64(ms),
		Body: body, Generation: generation, Card: card, Signer: signer}, nil
}

func checkEntry(kind int, body []byte) error {
	if len(body) > ThreadMaxBody {
		return BadEntry
	}
	ok := true
	switch kind {
	case EntryReply, EntryReplyEdit:
		c, cleaned := CleanedReply(string(body))
		ok = utf8.Valid(body) && cleaned && c == string(body)
	case EntryHeart:
		ok = len(body) == 1 && (body[0] == 0 || body[0] == 1)
	case EntryTool:
		ok = validToolRecord(body)
	case EntryToolUpdate:
		ok = validToolUpdate(body)
	case EntryAudience:
		_, err := DecodeAudienceChange(body)
		ok = err == nil
	case EntryEdit:
		e, err := DecodePostEdit(body)
		if err != nil {
			return BadEntry
		}
		if e.Title != "" && !IsValidTitle(e.Title) {
			return BadTitle
		}
	case EntryReaction:
		ok = ReactionValid(body)
	case EntryVoice:
		ok = validVoiceNote(body)
	case EntryPhotos:
		ok = validChatPhotos(body)
	}
	if !ok {
		return BadEntry
	}
	return nil
}

// ReplyBody is a reply's body: its cleaned words.
func ReplyBody(text string) ([]byte, error) {
	c, ok := CleanedReply(text)
	if !ok {
		return nil, BadEntry
	}
	return []byte(c), nil
}

func HeartBody(on bool) []byte {
	if on {
		return []byte{1}
	}
	return []byte{0}
}

// ReactionBody is an emoji, or "" to take a reaction back.
func ReactionBody(emoji string) ([]byte, error) {
	if !ReactionValid([]byte(emoji)) {
		return nil, BadEntry
	}
	return []byte(emoji), nil
}

// Tool JSON: objects, arrays, strings, booleans, null and integers; no fractions.

var toolInteger = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

func parseToolJSON(body []byte) (any, error) {
	if !utf8.Valid(body) {
		return nil, fmt.Errorf("tool json: not UTF-8")
	}
	v, err := ParseJSON(body)
	if err != nil {
		return nil, err
	}
	if !toolValue(v) {
		return nil, fmt.Errorf("tool json: a number that isn't an integer")
	}
	return v, nil
}

func toolValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			if !toolValue(e) {
				return false
			}
		}
	case []any:
		for _, e := range x {
			if !toolValue(e) {
				return false
			}
		}
	case fmt.Stringer: // json.Number
		return toolInteger.MatchString(x.String())
	}
	return true
}

func validToolRecord(body []byte) bool {
	v, err := parseToolJSON(body)
	if err != nil {
		return false
	}
	o, ok := v.(map[string]any)
	if !ok {
		return false
	}
	_, okTool := o["tool"].(string)
	_, okVersion := jsonInt(o["version"])
	_, okCells := o["cells"].(map[string]any)
	return okTool && okVersion && okCells
}

func validToolUpdate(body []byte) bool {
	v, err := parseToolJSON(body)
	if err != nil {
		return false
	}
	o, ok := v.(map[string]any)
	if !ok {
		return false
	}
	_, ok = o["set"].(map[string]any)
	return ok
}

// validVoiceNote: {"media": MediaKey of an audio/mp4, "ms": 1…5 min, "wave": at most 64 bars of 0…31}.
func validVoiceNote(body []byte) bool {
	v, err := parseToolJSON(body)
	if err != nil {
		return false
	}
	o, ok := v.(map[string]any)
	if !ok {
		return false
	}
	ms, ok1 := jsonInt(o["ms"])
	wave, ok2 := o["wave"].([]any)
	media, err := postMediaKeyFrom(o["media"])
	if !ok1 || !ok2 || err != nil {
		return false
	}
	if media.ContentType != "audio/mp4" || media.PlaintextSize < 1 || media.PlaintextSize > 8<<20 || ms < 1 || ms > 5*60*1000 ||
		len(wave) > 64 || len(media.FileKey) != 32 || len(media.Sha256) != 64 {
		return false
	}
	for _, b := range wave {
		n, ok := jsonInt(b)
		if !ok || n < 0 || n > 31 {
			return false
		}
	}
	return true
}

// validChatPhotos: {"media": [1…10 MediaKey], "previews": [JPEG MediaKey…]?, "text": "…"?}.
func validChatPhotos(body []byte) bool {
	v, err := parseToolJSON(body)
	if err != nil {
		return false
	}
	o, ok := v.(map[string]any)
	if !ok {
		return false
	}
	media, err := mediaFrom(o["media"])
	if err != nil {
		return false
	}
	var previews []PostMediaKey
	if p, present := o["previews"].([]any); present {
		if previews, err = mediaFrom(p); err != nil {
			return false
		}
	}
	if t, present := o["text"]; present {
		s, ok := t.(string)
		if !ok {
			return false
		}
		if c, ok := CleanedReply(s); !ok || c != s {
			return false
		}
	}
	if len(media) < 1 || len(media) > 10 || len(previews) > len(media) {
		return false
	}
	sized := func(k PostMediaKey) bool {
		return k.PlaintextSize >= 1 && k.PlaintextSize <= 20<<20 && len(k.FileKey) == 32 && len(k.Sha256) == 64
	}
	for _, k := range media {
		var d int64
		if k.DurationMs != nil {
			d = *k.DurationMs
		}
		video := k.ContentType == "video/mp4" && d >= 0 && d <= 60000
		if !(strings.HasPrefix(k.ContentType, "image/") || video) || !sized(k) {
			return false
		}
	}
	for _, k := range previews {
		if k.ContentType != "image/jpeg" || !sized(k) {
			return false
		}
	}
	return true
}

// OrderedEntries is thread order: created at (ms), then id by its bytes.
func OrderedEntries(entries []*ThreadEntry) []*ThreadEntry {
	out := append([]*ThreadEntry(nil), entries...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAtMillis != out[j].CreatedAtMillis {
			return out[i].CreatedAtMillis < out[j].CreatedAtMillis
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Reactions (docs/protocol/post-once.md#reactions): one per person and target, the last wins across hearts (❤️ when
// on) and reactions.

const HeartEmoji = "❤️"

var reactionWhiteSpace = map[rune]bool{0x1680: true, 0x2000: true, 0x2001: true, 0x2002: true, 0x2003: true, 0x2004: true,
	0x2005: true, 0x2006: true, 0x2007: true, 0x2008: true, 0x2009: true, 0x200A: true, 0x2028: true, 0x2029: true,
	0x202F: true, 0x205F: true, 0x3000: true}

// ReactionValid: empty, or 1 to 32 bytes of UTF-8 with no White_Space scalar and no control.
func ReactionValid(body []byte) bool {
	if len(body) > 32 || !utf8.Valid(body) {
		return false
	}
	for _, u := range string(body) {
		if u <= 0x20 || (u >= 0x7F && u <= 0xA0) || reactionWhiteSpace[u] {
			return false
		}
	}
	return true
}

// ReactionsFold is each target ("" is the post) → each person → their emoji.
func ReactionsFold(entries []*ThreadEntry) map[string]map[string]string {
	last := map[string]map[string]string{}
	for _, e := range OrderedEntries(entries) {
		var emoji string
		switch e.Kind {
		case EntryHeart:
			if on, _ := e.HeartOn(); on {
				emoji = HeartEmoji
			}
		case EntryReaction:
			emoji, _ = e.Reaction()
		default:
			continue
		}
		if last[e.Ref] == nil {
			last[e.Ref] = map[string]string{}
		}
		last[e.Ref][e.Author] = emoji
	}
	out := map[string]map[string]string{}
	for ref, people := range last {
		for p, em := range people {
			if em == "" {
				continue
			}
			if out[ref] == nil {
				out[ref] = map[string]string{}
			}
			out[ref][p] = em
		}
	}
	return out
}

// ReactionChange is one entry to send: its kind and body.
type ReactionChange struct {
	Kind int
	Body []byte
}

// ReactionChanges is the entries that change one person's reaction from current to next ("" for none).
func ReactionChanges(current, next string) []ReactionChange {
	if current == next {
		return nil
	}
	if next == HeartEmoji {
		return []ReactionChange{{EntryHeart, HeartBody(true)}}
	}
	var out []ReactionChange
	if current == HeartEmoji {
		out = append(out, ReactionChange{EntryHeart, HeartBody(false)})
	}
	if next != "" {
		out = append(out, ReactionChange{EntryReaction, []byte(next)})
	} else if current != "" && current != HeartEmoji {
		out = append(out, ReactionChange{EntryReaction, []byte{}})
	}
	return out
}

// Pill is an emoji under a bubble and its people, sorted by account.
type Pill struct {
	Emoji  string
	People []string
}

// ReactionPills: most people first, ties in UTF-8 byte order.
func ReactionPills(people map[string]string) []Pill {
	by := map[string][]string{}
	for p, e := range people {
		by[e] = append(by[e], p)
	}
	var out []Pill
	for e, ps := range by {
		sort.Strings(ps)
		out = append(out, Pill{e, ps})
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].People) != len(out[j].People) {
			return len(out[i].People) > len(out[j].People)
		}
		return out[i].Emoji < out[j].Emoji
	})
	return out
}

// HeartsFold is who hearts each target ("" is the post): the last heart per person and target wins.
func HeartsFold(entries []*ThreadEntry) map[string][]string {
	last := map[string]map[string]bool{}
	for _, e := range OrderedEntries(entries) {
		if e.Kind != EntryHeart {
			continue
		}
		on, _ := e.HeartOn()
		if last[e.Ref] == nil {
			last[e.Ref] = map[string]bool{}
		}
		last[e.Ref][e.Author] = on
	}
	out := map[string][]string{}
	for ref, people := range last {
		var on []string
		for p, v := range people {
			if v {
				on = append(on, p)
			}
		}
		if len(on) > 0 {
			sort.Strings(on)
			out[ref] = on
		}
	}
	return out
}

// Quote is what a reply's ref quotes (docs/protocol/post-once.md#quotes): Kind "nothing", "post", "reply" or
// "unavailable".
type Quote struct {
	Kind    string
	PostID  string
	EntryID string
}

// ResolveQuote resolves a ref from what this phone holds: holds(post, entry) with entry "" for the post itself.
func ResolveQuote(whole, postID string, direct bool, holds func(post, entry string) bool) Quote {
	if whole == "" {
		return Quote{Kind: "nothing"}
	}
	ref, _ := QuotePhoto(whole)
	if ref == postID {
		return Quote{Kind: "post", PostID: postID}
	}
	unavailable := Quote{Kind: "unavailable"}
	if strings.HasPrefix(ref, "r_") {
		if holds(postID, ref) {
			return Quote{Kind: "reply", PostID: postID, EntryID: ref}
		}
		return unavailable
	}
	if !direct || !strings.HasPrefix(ref, "p_") {
		return unavailable
	}
	parts := strings.Split(ref, "/")
	switch {
	case len(parts) == 1:
		if holds(parts[0], "") {
			return Quote{Kind: "post", PostID: parts[0]}
		}
	case len(parts) == 2 && strings.HasPrefix(parts[1], "r_"):
		if holds(parts[0], parts[1]) {
			return Quote{Kind: "reply", PostID: parts[0], EntryID: parts[1]}
		}
	}
	return unavailable
}

// QuotePhoto splits a quote of one photo of a post (`p_…#n`, n 0…9) into the post's ref and n; any other ref comes
// back whole, with -1.
func QuotePhoto(ref string) (string, int) {
	hash := strings.LastIndex(ref, "#")
	if !strings.HasPrefix(ref, "p") || hash < 0 || strings.Contains(ref, "/") {
		return ref, -1
	}
	digits := ref[hash+1:]
	if len(digits) != 1 || digits[0] < '0' || digits[0] > '9' {
		return ref, -1
	}
	return ref[:hash], int(digits[0] - '0')
}

// QuoteRef is the ref that quotes photo n of post; the post itself when n is out of 0…9.
func QuoteRef(post string, n int) string {
	if n < 0 || n > 9 {
		return post
	}
	return fmt.Sprintf("%s#%d", post, n)
}

// QuoteFirstLine is a quote's first line: up to the first newline, trimmed; past 80 characters, the first 80,
// trimmed again, then "…".
func QuoteFirstLine(text string) string {
	line := text
	if i := strings.IndexFunc(text, isSwiftNewline); i >= 0 {
		line = text[:i]
	}
	line = trimFunc(line, isSwiftSpace)
	if Characters(line) <= 80 {
		return line
	}
	return trimFunc(graphemePrefix(line, 80), isSwiftSpace) + "…"
}
