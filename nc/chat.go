package nc

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Discussions apart from posts (T442, docs/protocol/discussions.md), noo-core's Chat.kt: a circle's chat is a stream of
// messages sealed with the circle's epoch key ("NOOH"). Threads, quotes, mentions and reactions are inside each seal.

// Chat message kinds.
const (
	ChatKindMessage    = 1
	ChatKindReaction   = 2
	ChatKindTool       = 3
	ChatKindToolUpdate = 4
	ChatKindPin        = 5
	ChatKindAsk        = 6
	ChatKindPhotos     = 7
	ChatKindVoice      = 8
	ChatKindEdit       = 9
)

// ChatEntryError is post-once's entry errors as chat uses them: "bad_entry", "bad_padding".
type ChatEntryError string

const (
	ChatBadEntry   ChatEntryError = "bad_entry"
	ChatBadPadding ChatEntryError = "bad_padding"
)

func (e ChatEntryError) Error() string { return string(e) }
func (e ChatEntryError) Name() string  { return string(e) }

// ChatMessage is one chat message as a reader gets it.
type ChatMessage struct {
	Kind            int
	ID              string
	CircleID        string
	Author          string
	Channel         string // "" is the circle's main channel
	Thread          string // "" in the chat, else the root of the thread it answers
	Ref             string // a message's quote, or the message a reaction is on
	CreatedAtMillis int64
	Body            []byte
	Epoch           uint64
	Card            *DeviceCard
}

// ChatIsLoud: messages, photos, voice, polls, lists and requests wake phones; reactions, votes, ticks and pins don't.
func ChatIsLoud(kind int) bool {
	return kind == ChatKindMessage || kind == ChatKindTool || kind == ChatKindAsk || kind == ChatKindPhotos || kind == ChatKindVoice
}

func (m *ChatMessage) Loud() bool { return ChatIsLoud(m.Kind) }

// Content is a message's words, mentions and "also" flag; nil for other kinds.
func (m *ChatMessage) Content() *ChatBody {
	if m.Kind != ChatKindMessage {
		return nil
	}
	return DecodeChatBody(m.Body)
}

// Reaction is a reaction's emoji, "" when taken back; nil for other kinds.
func (m *ChatMessage) Reaction() *string {
	if m.Kind != ChatKindReaction {
		return nil
	}
	s := string(m.Body)
	return &s
}

// EditedText is an edit's new words (U71); nil for other kinds or bad UTF-8.
func (m *ChatMessage) EditedText() *string {
	if m.Kind != ChatKindEdit || !utf8.Valid(m.Body) {
		return nil
	}
	s := string(m.Body)
	return &s
}

// ChatBody is a message's sealed JSON (sorted keys): `{"also"?: true, "file"?: {...}, "mentions"?: [...], "text": "..."}`.
type ChatBody struct {
	Text     string
	Mentions []string // nil when none
	Also     *bool
	File     *ChatFile // U148: a document; nil when none, or when the body's `file` had a bad shape (then plain text)
}

const ChatMaxMentions = 20

func (b ChatBody) IsValid(inThread bool) bool {
	if c, ok := CleanedReply(b.Text); !ok || c != b.Text {
		return false
	}
	if b.Mentions != nil {
		m := b.Mentions
		if len(m) == 0 || len(m) > ChatMaxMentions || !sortedUnique(m) {
			return false
		}
		for _, a := range m {
			if !IsAccountID(a) {
				return false
			}
		}
	}
	if b.Also != nil && (!*b.Also || !inThread) {
		return false
	}
	return b.File == nil || b.File.IsValid()
}

func sortedUnique(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] >= s[i] {
			return false
		}
	}
	return true
}

func (b ChatBody) Encoded() []byte {
	o := map[string]any{"text": b.Text}
	if b.Mentions != nil {
		o["mentions"] = b.Mentions
	}
	if b.Also != nil {
		o["also"] = *b.Also
	}
	if b.File != nil {
		o["file"] = b.File.JSON()
	}
	return SwiftJSON(o)
}

// DecodeChatBody is Swift's JSONDecoder: strict UTF-8, `text` a string, `mentions` strings, `also` a boolean; nil if not.
// `file` (U148) is kept only when valid: a bad one leaves File nil, and the message is its text.
func DecodeChatBody(body []byte) *ChatBody {
	o, ok := strictObject(body)
	if !ok {
		return nil
	}
	text, ok := o["text"].(string)
	if !ok {
		return nil
	}
	b := &ChatBody{Text: text}
	if m, present := o["mentions"]; present && m != nil {
		list, ok := m.([]any)
		if !ok {
			return nil
		}
		b.Mentions = []string{}
		for _, e := range list {
			s, ok := e.(string)
			if !ok {
				return nil
			}
			b.Mentions = append(b.Mentions, s)
		}
	}
	if a, present := o["also"]; present && a != nil {
		v, ok := a.(bool)
		if !ok {
			return nil
		}
		b.Also = &v
	}
	if f, present := o["file"]; present && f != nil {
		b.File = chatFileFrom(f) // a bad `file` leaves the message as its text (U148), never drops it
	}
	return b
}

func strictObject(body []byte) (map[string]any, bool) {
	if !utf8.Valid(body) {
		return nil, false
	}
	v, err := ParseJSON(body)
	if err != nil {
		return nil, false
	}
	o, ok := v.(map[string]any)
	return o, ok
}

// ChatAsk is G2's request for photos: `{"text": "...", "to"?: "a_..."}`, text 1–200 scalars.
type ChatAsk struct {
	Text string
	To   *string
}

const ChatAskMaxText = 200

func (a ChatAsk) IsValid() bool {
	c, ok := CleanedReply(a.Text)
	return ok && c == a.Text && utf8.RuneCountInString(a.Text) <= ChatAskMaxText && (a.To == nil || IsAccountID(*a.To))
}

func (a ChatAsk) Encoded() []byte {
	o := map[string]any{"text": a.Text}
	if a.To != nil {
		o["to"] = *a.To
	}
	return SwiftJSON(o)
}

func DecodeChatAsk(body []byte) *ChatAsk {
	o, ok := strictObject(body)
	if !ok {
		return nil
	}
	text, ok := o["text"].(string)
	if !ok {
		return nil
	}
	a := &ChatAsk{Text: text}
	if t, present := o["to"]; present && t != nil {
		s, ok := t.(string)
		if !ok {
			return nil
		}
		a.To = &s
	}
	return a
}

// Ids.

func NewMessageID() string { return "m_" + Hex(RandomBytes(16)) }
func NewChannelID() string { return "ch_" + Hex(RandomBytes(16)) }

var accountRe = regexp.MustCompile(`^a_[a-z0-9_]{1,64}$`)

// IsAccountID: an account id as mentions carry it: `a_` and 1–64 of `a–z 0–9 _`.
func IsAccountID(s string) bool { return accountRe.MatchString(s) }

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

func IsMessageID(s string) bool { return strings.HasPrefix(s, "m_") && hex32.MatchString(s[2:]) }
func IsChannelID(s string) bool { return strings.HasPrefix(s, "ch_") && hex32.MatchString(s[3:]) }

// MaxReply is post-once's reply limit, in Unicode scalars.

// kotlinIsWhitespace is Kotlin's Char.isWhitespace: Java's isWhitespace or isSpaceChar.
func kotlinIsWhitespace(r rune) bool {
	return (r >= 0x09 && r <= 0x0D) || (r >= 0x1C && r <= 0x1F) || unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
}

// chatPadding is post-once's: plaintexts padded to a multiple of 256 bytes; after the padding come lp(card 98) and
// lp(signature 64).
func chatPadding(before int) []byte {
	const block, after = 256, 4 + 98 + 4 + 64
	return make([]byte, (block-(before+4+after)%block)%block)
}

// toolJSON is post-once's ToolJson: any JSON whose numbers are all integers.
func toolJSON(body []byte) (any, bool) {
	v, err := ParseJSON(body)
	if err != nil {
		return nil, false
	}
	var check func(any) bool
	check = func(e any) bool {
		switch x := e.(type) {
		case map[string]any:
			for _, c := range x {
				if !check(c) {
					return false
				}
			}
		case []any:
			for _, c := range x {
				if !check(c) {
					return false
				}
			}
		case json.Number:
			return toolInteger.MatchString(x.String())
		}
		return true
	}
	return v, check(v)
}

func toolRecordValid(body []byte) bool {
	v, ok := toolJSON(body)
	o, isObj := v.(map[string]any)
	if !ok || !isObj {
		return false
	}
	if _, ok := o["tool"].(string); !ok {
		return false
	}
	if _, ok := o["version"].(json.Number); !ok {
		return false
	}
	_, ok = o["cells"].(map[string]any)
	return ok
}

func toolUpdateValid(body []byte) bool {
	v, ok := toolJSON(body)
	o, isObj := v.(map[string]any)
	if !ok || !isObj {
		return false
	}
	_, ok = o["set"].(map[string]any)
	return ok
}

func mediaKeyOK(k MediaKey, maxBytes int64) bool {
	return k.PlaintextSize >= 1 && k.PlaintextSize <= maxBytes && len(k.FileKey) == 32 && len(k.Sha256) == 64
}

// chatPhotosValid is post-once's ChatPhotos: 1–10 photos or videos, previews JPEG, optional cleaned words.
func chatPhotosValid(body []byte) bool {
	v, ok := toolJSON(body)
	o, isObj := v.(map[string]any)
	if !ok || !isObj {
		return false
	}
	list, ok := o["media"].([]any)
	if !ok || len(list) < 1 || len(list) > 10 {
		return false
	}
	const maxBytes = 20 << 20
	for _, e := range list {
		k, err := MediaKeyFromJSON(e)
		video := k.ContentType == MediaVideoType && (k.DurationMs == nil || (*k.DurationMs >= 0 && *k.DurationMs <= MediaMaxVideoMs))
		if err != nil || !(strings.HasPrefix(k.ContentType, "image/") || video) || !mediaKeyOK(k, maxBytes) {
			return false
		}
	}
	if pv, present := o["previews"]; present {
		pl, ok := pv.([]any)
		if !ok || len(pl) > len(list) {
			return false
		}
		for _, e := range pl {
			k, err := MediaKeyFromJSON(e)
			if err != nil || k.ContentType != "image/jpeg" || !mediaKeyOK(k, maxBytes) {
				return false
			}
		}
	}
	if t, present := o["text"]; present {
		s, ok := t.(string)
		if c, ok2 := CleanedReply(s); !ok || !ok2 || c != s {
			return false
		}
	}
	return true
}

// voiceValid is post-once's VoiceNote: an m4a up to 8 MiB and 5 minutes, at most 64 bars of 0…31.
func voiceValid(body []byte) bool {
	v, ok := toolJSON(body)
	o, isObj := v.(map[string]any)
	if !ok || !isObj {
		return false
	}
	ms, err := jInt(o["ms"])
	if err != nil || ms < 1 || ms > 5*60*1000 {
		return false
	}
	wave, ok := o["wave"].([]any)
	if !ok || len(wave) > 64 {
		return false
	}
	for _, w := range wave {
		n, err := jInt(w)
		if err != nil || n < 0 || n > 31 {
			return false
		}
	}
	k, err := MediaKeyFromJSON(o["media"])
	return err == nil && k.ContentType == "audio/mp4" && mediaKeyOK(k, 8<<20)
}

// ChatEnvelope: a chat message (EpochSeal "NOOH", info "noo.chat.v1", the circle id, its current epoch, binding
// string(message id) | string(author)):
//
//	u8 1 | u8 kind | string message id | string circle id | string author | string channel
//	     | string thread | string ref | created at (ms, u64) | lp(body) | lp(zeros) | lp(device card) | lp(signature)
//	signature over "noo.chat-sig.v1" | epoch u32 | everything before lp(signature)
var chatSignatureDomain = []byte("noo.chat-sig.v1")

const ChatMaxBody = 16 * 1024

// SealedAuthorID is the account the server names as the author of every sealed write (protocol 12): a reader finds the
// real author inside the seal, signed.
const SealedAuthorID = "a_5ea1ed00000000000000000000000000"

// ChatSeal seals one message under the circle's current epoch; salt and nonce nil: fresh ones.
func ChatSeal(kind int, id, author, channel, thread, ref string, body []byte, circle *CircleKeyring, device *DeviceIdentity,
	nowMillis int64, salt, nonce []byte) ([]byte, error) {
	return chatSeal(false, kind, id, author, channel, thread, ref, body, circle, device, nowMillis, salt, nonce)
}

// ChatSealV2 seals a message for a sealed write (sealed-sender.md §2.3): EpochSeal version 2, binding string(id) | "".
// The inner bytes are ChatSeal's, which already name and sign the author.
func ChatSealV2(kind int, id, author, channel, thread, ref string, body []byte, circle *CircleKeyring, device *DeviceIdentity,
	nowMillis int64, salt, nonce []byte) ([]byte, error) {
	return chatSeal(true, kind, id, author, channel, thread, ref, body, circle, device, nowMillis, salt, nonce)
}

func chatSeal(v2 bool, kind int, id, author, channel, thread, ref string, body []byte, circle *CircleKeyring, device *DeviceIdentity,
	nowMillis int64, salt, nonce []byte) ([]byte, error) {
	if err := chatCheck(kind, body, thread); err != nil {
		return nil, err
	}
	if nowMillis < 0 {
		nowMillis = 0
	}
	w := NewWriter().U8(1).U8(kind).String(id).String(circle.CircleID).String(author).String(channel).String(thread).
		String(ref).U64(uint64(nowMillis)).LP(body)
	w.LP(chatPadding(len(w.Data()))).LP(device.Card.Encoded())
	signed := w.Data()
	inner := NewWriter().Bytes(signed).LP(device.Sign(ChatSignedBytes(signed, circle.CurrentEpoch))).Data()
	if v2 {
		return EpochSealV2(inner, SealChatMessage, circle, IDAuthorBinding(id, ""), salt, nonce)
	}
	return EpochSeal(inner, SealChatMessage, circle, IDAuthorBinding(id, author), salt, nonce)
}

// ChatOpen opens a message the server served as id by author in circle's circle. log: the circle's verified log, which
// must have ever added the signing card for that author. A version-2 seal (a sealed write) must be served as by
// SealedAuthorID: its author is the one signed inside, and the message comes back with that author.
func ChatOpen(data []byte, circle *CircleKeyring, id, author string, log *MembershipState) (*ChatMessage, error) {
	version, epoch, _, _, err := EpochSealHeaderAny(data, SealChatMessage)
	if err != nil {
		return nil, err
	}
	sealed := version == EpochSealVersion2
	if sealed != (author == SealedAuthorID) {
		return nil, cryptoErr(BadFormat) // a named row is never v2, a sealed row never v1
	}
	var plaintext []byte
	if sealed {
		plaintext, err = EpochOpenV2(data, SealChatMessage, circle, IDAuthorBinding(id, ""))
	} else {
		plaintext, err = EpochOpen(data, SealChatMessage, circle, IDAuthorBinding(id, author))
	}
	if err != nil {
		return nil, err
	}
	bad := cryptoErr(BadFormat)
	r := NewReader(plaintext)
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	kind, ok := r.U8()
	if !ok {
		return nil, bad
	}
	var strs [6]string
	for i := range strs {
		if strs[i], ok = r.String(); !ok {
			return nil, bad
		}
	}
	signedID, circleID, signedAuthor, channel, thread, ref := strs[0], strs[1], strs[2], strs[3], strs[4], strs[5]
	if sealed {
		if !IsAccountID(signedAuthor) || signedAuthor == SealedAuthorID {
			return nil, cryptoErr(BadSignature)
		}
		author = signedAuthor
	}
	ms, ok := r.U64()
	if !ok {
		return nil, bad
	}
	body, ok := r.LP()
	if !ok {
		return nil, bad
	}
	pad, ok := r.LP()
	if !ok {
		return nil, bad
	}
	cardBytes, ok := r.LP()
	if !ok {
		return nil, bad
	}
	signed := ChatSignedBytes(plaintext[:r.Offset], epoch)
	sig, ok := r.LP()
	if !ok || !r.AtEnd() {
		return nil, bad
	}
	card, err := DecodeDeviceCard(cardBytes)
	if err != nil {
		return nil, bad
	}
	for _, b := range pad {
		if b != 0 {
			return nil, ChatBadPadding
		}
	}
	if signedID != id || circleID != circle.CircleID || signedAuthor != author || !card.Verify(sig, signed) {
		return nil, cryptoErr(BadSignature)
	}
	m, found := log.EverAdded[card.Fingerprint()]
	if !found || !m.Card.Equal(card) || m.Account != author {
		return nil, cryptoErr(BadSignature)
	}
	if err := chatCheck(kind, body, thread); err != nil {
		return nil, err
	}
	return &ChatMessage{kind, id, circleID, author, channel, thread, ref, int64(ms), body, epoch, card}, nil
}

func chatCheck(kind int, body []byte, thread string) error {
	bad := ChatBadEntry
	if len(body) > ChatMaxBody {
		return bad
	}
	inThread := thread != ""
	ok := true
	switch kind {
	case ChatKindMessage:
		b := DecodeChatBody(body)
		ok = b != nil && b.IsValid(inThread)
	case ChatKindReaction:
		ok = ReactionValid(body)
	case ChatKindTool:
		ok = !inThread && toolRecordValid(body)
	case ChatKindToolUpdate:
		ok = !inThread && toolUpdateValid(body)
	case ChatKindPin:
		ok = !inThread && len(body) == 1 && (body[0] == 0 || body[0] == 1)
	case ChatKindAsk:
		a := DecodeChatAsk(body)
		ok = !inThread && a != nil && a.IsValid()
	case ChatKindPhotos:
		ok = !inThread && chatPhotosValid(body)
	case ChatKindVoice:
		ok = !inThread && voiceValid(body)
	case ChatKindEdit:
		t := string(body)
		c, cok := CleanedReply(t)
		ok = !inThread && utf8.Valid(body) && cok && c == t
	}
	if !ok {
		return bad
	}
	return nil
}

func ChatSignedBytes(body []byte, epoch uint64) []byte {
	return cat(chatSignatureDomain, BigEndian32(epoch), body)
}

// ChatMessageBody is a message's body: the text trimmed, the mentions sorted without repeats.
func ChatMessageBody(text string, mentions []string, also bool) ([]byte, error) {
	t, ok := CleanedReply(text)
	if !ok {
		return nil, ChatBadEntry
	}
	b := ChatBody{Text: t}
	if len(mentions) > 0 {
		set := map[string]bool{}
		for _, m := range mentions {
			set[m] = true
		}
		for m := range set {
			b.Mentions = append(b.Mentions, m)
		}
		sort.Strings(b.Mentions)
		if len(b.Mentions) > ChatMaxMentions {
			return nil, ChatBadEntry
		}
		for _, m := range b.Mentions {
			if !IsAccountID(m) {
				return nil, ChatBadEntry
			}
		}
	}
	if also {
		b.Also = &also
	}
	return b.Encoded(), nil
}

// ChatMessageIn is the JSON body POST /v1/circles/{c}/chat takes (noo-core's api ChatMessageIn).
type ChatMessageIn struct {
	ID         string `json:"id"`
	Ciphertext string `json:"ciphertext"` // standard base64 of the seal
	Loud       bool   `json:"loud"`
	Pinned     *bool  `json:"pinned,omitempty"`
	// D15, photos (kind 7): the sealed files the message names, uploaded first (PUT /v1/blobs), as the apps send them.
	Media    []string `json:"media,omitempty"`
	Previews []string `json:"previews,omitempty"`
}

// SealChatText seals a MESSAGE (text, optionally replying to a message) as noo-phone's chat-seal does: a fresh id, the
// body, the seal, and the request body. A reply quotes the message (ref), the way a person's reply does, never a thread
// (U125, D14: noo-seal 0.2.0 put it in thread, which folded the agent's answer into « 1 réponse »).
func SealChatText(text, replyTo string, author string, circle *CircleKeyring, device *DeviceIdentity, nowMillis int64) (ChatMessageIn, error) {
	body, err := ChatMessageBody(text, nil, false)
	if err != nil {
		return ChatMessageIn{}, err
	}
	id := NewMessageID()
	sealed, err := ChatSeal(ChatKindMessage, id, author, "", "", replyTo, body, circle, device, nowMillis, nil, nil)
	if err != nil {
		return ChatMessageIn{}, err
	}
	return ChatMessageIn{ID: id, Ciphertext: B64(sealed), Loud: true}, nil
}

// ChatPhotosBody is a kind-7 body as noo-core's ChatPhotos.encoded() writes it: media, previews (always, even empty)
// and the words if any.
func ChatPhotosBody(media, previews []MediaKey, text string) []byte {
	ms, ps := make([]any, 0, len(media)), make([]any, 0, len(previews))
	for _, k := range media {
		ms = append(ms, k.JSON())
	}
	for _, k := range previews {
		ps = append(ps, k.JSON())
	}
	o := map[string]any{"media": ms, "previews": ps}
	if text != "" {
		o["text"] = text
	}
	return SwiftJSON(o)
}

// SealChatPhotos seals a PHOTOS message (D15): 1–10 photos already sealed and uploaded, their previews (in the same
// order; fewer when one couldn't be made), optional words. The request names the files, so the server ties them to it.
func SealChatPhotos(media, previews []MediaKey, text, author string, circle *CircleKeyring, device *DeviceIdentity, nowMillis int64) (ChatMessageIn, error) {
	if text != "" {
		t, ok := CleanedReply(text)
		if !ok {
			return ChatMessageIn{}, ChatBadEntry
		}
		text = t
	}
	id := NewMessageID()
	sealed, err := ChatSeal(ChatKindPhotos, id, author, "", "", "", ChatPhotosBody(media, previews, text), circle, device, nowMillis, nil, nil)
	if err != nil {
		return ChatMessageIn{}, err
	}
	in := ChatMessageIn{ID: id, Ciphertext: B64(sealed), Loud: true, Previews: []string{}}
	for _, k := range media {
		in.Media = append(in.Media, k.Sha256)
	}
	for _, k := range previews {
		in.Previews = append(in.Previews, k.Sha256)
	}
	if len(in.Previews) == 0 {
		in.Previews = nil
	}
	return in, nil
}

// ChatPhotosOf reads a PHOTOS body (kind 7) noo-seal opened: its files' keys, previews and words. nil if it isn't one.
func ChatPhotosOf(m *ChatMessage) (media, previews []MediaKey, text string, ok bool) {
	if m == nil || m.Kind != ChatKindPhotos || !chatPhotosValid(m.Body) {
		return nil, nil, "", false
	}
	v, _ := toolJSON(m.Body)
	o := v.(map[string]any)
	for _, e := range o["media"].([]any) {
		k, _ := MediaKeyFromJSON(e)
		media = append(media, k)
	}
	if pl, present := o["previews"].([]any); present {
		for _, e := range pl {
			k, _ := MediaKeyFromJSON(e)
			previews = append(previews, k)
		}
	}
	text, _ = o["text"].(string)
	return media, previews, text, true
}
