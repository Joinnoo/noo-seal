package nc

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// One sealed post, many circles (T401, docs/protocol/post-once.md): noo-core's PostOnce.kt, same bytes. Every seal is
// the epoch seal; for the body and the thread the "circle" is the post id and the "epoch" is the post key's generation.

// PostOnceError is NooCore's `PostOnceError`, same cases; its Name() is the vectors' error.
type PostOnceError string

const (
	NotRoutedByAuthor PostOnceError = "not_routed_by_author"
	NotTheAuthor      PostOnceError = "not_the_author"
	BadEntry          PostOnceError = "bad_entry"
	BadPadding        PostOnceError = "bad_padding"
	BadTitle          PostOnceError = "bad_title"
)

func (e PostOnceError) Error() string { return string(e) }
func (e PostOnceError) Name() string  { return string(e) }

// PostMediaKey is how to open one media blob (noo-core's MediaKey). Kept here for the post payload; envelopes.go's
// MediaKey, when it lands, is the same JSON.
type PostMediaKey struct {
	Sha256        string
	FileKey       []byte
	ContentType   string
	PlaintextSize int64
	DurationMs    *int64 // a video's length; absent for photos, and then left out of the JSON
}

func (k PostMediaKey) JSON() map[string]any {
	m := map[string]any{"sha256": k.Sha256, "fileKey": B64(k.FileKey), "contentType": k.ContentType, "plaintextSize": k.PlaintextSize}
	if k.DurationMs != nil {
		m["durationMs"] = *k.DurationMs
	}
	return m
}

func postMediaKeyFrom(v any) (PostMediaKey, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return PostMediaKey{}, fmt.Errorf("media key: not an object")
	}
	sha, ok1 := o["sha256"].(string)
	fk, ok2 := o["fileKey"].(string)
	ct, ok3 := o["contentType"].(string)
	size, ok4 := jsonInt(o["plaintextSize"])
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return PostMediaKey{}, fmt.Errorf("media key: missing field")
	}
	key, err := Unb64(fk)
	if err != nil {
		return PostMediaKey{}, err
	}
	k := PostMediaKey{Sha256: sha, FileKey: key, ContentType: ct, PlaintextSize: size}
	if d, ok := jsonInt(o["durationMs"]); ok {
		k.DurationMs = &d
	}
	return k, nil
}

func mediaJSON(ks []PostMediaKey) []any {
	out := make([]any, len(ks))
	for i, k := range ks {
		out[i] = k.JSON()
	}
	return out
}

func mediaFrom(v any) ([]PostMediaKey, error) {
	a, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("media: not an array")
	}
	out := make([]PostMediaKey, 0, len(a))
	for _, e := range a {
		k, err := postMediaKeyFrom(e)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

// jsonInt reads a JSON integer (json.Number from ParseJSON).
func jsonInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := strconv.ParseInt(n.String(), 10, 64)
		return i, err == nil
	case int64:
		return n, true
	case int:
		return int64(n), true
	}
	return 0, false
}

// RoutedCircle is a circle the author picked, as every reader of the post sees it. Kind is "family", "friends" or "".
type RoutedCircle struct {
	ID, Name, Emoji, Kind, Colour string
}

func (c RoutedCircle) JSON() map[string]any {
	m := map[string]any{"id": c.ID, "name": c.Name}
	if c.Emoji != "" {
		m["emoji"] = c.Emoji
	}
	if c.Kind != "" {
		m["kind"] = c.Kind
	}
	if c.Colour != "" {
		m["colour"] = c.Colour
	}
	return m
}

func routedCircleFrom(v any) (RoutedCircle, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return RoutedCircle{}, fmt.Errorf("circle: not an object")
	}
	str := func(k string) string { s, _ := o[k].(string); return s }
	id, ok1 := o["id"].(string)
	name, ok2 := o["name"].(string)
	if !ok1 || !ok2 {
		return RoutedCircle{}, fmt.Errorf("circle: no id or name")
	}
	kind := str("kind")
	if kind != "" && kind != "family" && kind != "friends" {
		return RoutedCircle{}, fmt.Errorf("circle: unknown kind")
	}
	return RoutedCircle{ID: id, Name: name, Emoji: str("emoji"), Kind: kind, Colour: str("colour")}, nil
}

func circlesJSON(cs []RoutedCircle) []any {
	sorted := append([]RoutedCircle(nil), cs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	out := make([]any, len(sorted))
	for i, c := range sorted {
		out[i] = c.JSON()
	}
	return out
}

func circlesFrom(v any) ([]RoutedCircle, error) {
	a, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("circles: not an array")
	}
	out := make([]RoutedCircle, 0, len(a))
	for _, e := range a {
		c, err := routedCircleFrom(e)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// PostOncePayload is what a post says. Title: optional, one line, 1–80 characters, "" when there is none. Previews
// nil: left out of the JSON (posts made before previews).
type PostOncePayload struct {
	Caption  string
	Title    string
	Circles  []RoutedCircle
	Media    []PostMediaKey
	Previews []PostMediaKey
	Tags     []string
	ViewOnce bool
	Story    bool
}

const MaxTitle = 80

func (p PostOncePayload) JSON() map[string]any {
	tags := []any{}
	for i, t := range p.Tags {
		if i == 3 {
			break
		}
		tags = append(tags, map[string]any{"rawValue": t})
	}
	m := map[string]any{"caption": p.Caption, "circles": circlesJSON(p.Circles), "media": mediaJSON(p.Media), "tags": tags}
	if p.Previews != nil {
		m["previews"] = mediaJSON(p.Previews)
	}
	if p.Title != "" {
		m["title"] = p.Title
	}
	if p.ViewOnce {
		m["viewOnce"] = true
	}
	if p.Story {
		m["story"] = true
	}
	return m
}

func (p PostOncePayload) Encoded() []byte { return SwiftJSON(p.JSON()) }

// DecodePostOncePayload reads a payload; anything malformed is bad_format.
func DecodePostOncePayload(data []byte) (PostOncePayload, error) {
	bad := cryptoErr(BadFormat)
	v, err := ParseJSON(data)
	if err != nil {
		return PostOncePayload{}, bad
	}
	o, ok := v.(map[string]any)
	if !ok {
		return PostOncePayload{}, bad
	}
	var p PostOncePayload
	if p.Caption, ok = o["caption"].(string); !ok {
		return p, bad
	}
	if t, present := o["title"]; present && t != nil {
		if p.Title, ok = t.(string); !ok {
			return p, bad
		}
	}
	if p.Circles, err = circlesFrom(o["circles"]); err != nil {
		return p, bad
	}
	if p.Media, err = mediaFrom(o["media"]); err != nil {
		return p, bad
	}
	if pv, present := o["previews"].([]any); present {
		if p.Previews, err = mediaFrom(pv); err != nil {
			return p, bad
		}
	}
	tags, ok := o["tags"].([]any)
	if !ok {
		return p, bad
	}
	for _, t := range tags {
		to, ok := t.(map[string]any)
		raw, ok2 := to["rawValue"].(string)
		if !ok || !ok2 {
			return p, bad
		}
		p.Tags = append(p.Tags, raw)
	}
	p.ViewOnce, _ = o["viewOnce"].(bool)
	p.Story, _ = o["story"].(bool)
	return p, nil
}

// PostTitle is what the composer sends: trimmed, and "" when nothing is left.
func PostTitle(typed string) string { return trimFunc(typed, isSwiftWhitespace) }

// IsValidTitle: 1–80 characters (as a person counts them), one line, no edge spaces.
func IsValidTitle(t string) bool {
	if t == "" || Characters(t) > MaxTitle || t != trimFunc(t, isSwiftWhitespace) {
		return false
	}
	for _, r := range t {
		if isSwiftNewline(r) {
			return false
		}
	}
	return true
}

// NewPostKeys is a post's key generations, in a keyring whose id is the post id, at generation 1.
func NewPostKeys(postID string) *CircleKeyring {
	return NewCircleKeyringWith(postID, map[uint64][]byte{1: RandomBytes(32)}, 1, nil)
}

func NewPostID() string  { return "p_" + Hex(RandomBytes(16)) }
func NewEntryID() string { return "r_" + Hex(RandomBytes(16)) }

// PostKeySlipPlaintext is the post key for one circle: u8 1 | u32 first generation | u32 count | count × key (32).
func PostKeySlipPlaintext(postKeys *CircleKeyring, first uint64) ([]byte, error) {
	if first < 1 || first > postKeys.CurrentEpoch {
		return nil, cryptoErr(BadFormat)
	}
	w := NewWriter().U8(1).U32(first).U32(postKeys.CurrentEpoch - first + 1)
	for g := first; g <= postKeys.CurrentEpoch; g++ {
		k, err := postKeys.Key(g)
		if err != nil {
			return nil, err
		}
		w.Bytes(k)
	}
	return w.Data(), nil
}

// PostKeySlipSeal seals the post key for one circle (POST_KEY_SLIP; the circle id; binding string(post id) |
// string(author)). salt, nonce nil: fresh ones.
func PostKeySlipSeal(postKeys *CircleKeyring, first uint64, postID, author string, circle *CircleKeyring, salt, nonce []byte) ([]byte, error) {
	pt, err := PostKeySlipPlaintext(postKeys, first)
	if err != nil {
		return nil, err
	}
	return EpochSeal(pt, SealPostKeySlip, circle, IDAuthorBinding(postID, author), salt, nonce)
}

// PostKeySlipSealV2 seals the slip of a sealed post (sealed-sender.md §2.3): EpochSeal version 2, binding string(post
// id) | "". The slip names no author; the body, signed inside, does.
func PostKeySlipSealV2(postKeys *CircleKeyring, first uint64, postID string, circle *CircleKeyring, salt, nonce []byte) ([]byte, error) {
	pt, err := PostKeySlipPlaintext(postKeys, first)
	if err != nil {
		return nil, err
	}
	return EpochSealV2(pt, SealPostKeySlip, circle, IDAuthorBinding(postID, ""), salt, nonce)
}

// PostKeySlipOpen opens a slip with the circle's keys: the post's keys, as a keyring whose id is the post id. A
// version-2 slip must be served as by SealedAuthorID, and a version-1 one never is.
func PostKeySlipOpen(data []byte, postID, author string, circle *CircleKeyring) (*CircleKeyring, error) {
	version, _, _, _, err := EpochSealHeaderAny(data, SealPostKeySlip)
	if err != nil {
		return nil, err
	}
	if (version == EpochSealVersion2) != (author == SealedAuthorID) {
		return nil, cryptoErr(BadFormat)
	}
	var pt []byte
	if version == EpochSealVersion2 {
		pt, err = EpochOpenV2(data, SealPostKeySlip, circle, IDAuthorBinding(postID, ""))
	} else {
		pt, err = EpochOpen(data, SealPostKeySlip, circle, IDAuthorBinding(postID, author))
	}
	if err != nil {
		return nil, err
	}
	bad := cryptoErr(BadFormat)
	r := NewReader(pt)
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	first, ok1 := r.U32()
	count, ok2 := r.U32()
	if !ok1 || !ok2 || first < 1 || count < 1 || count > 1024 {
		return nil, bad
	}
	keys := map[uint64][]byte{}
	for i := uint64(0); i < count; i++ {
		k, ok := r.Bytes(32)
		if !ok {
			return nil, bad
		}
		keys[first+i] = k
	}
	if !r.AtEnd() {
		return nil, bad
	}
	return NewCircleKeyringWith(postID, keys, first+count-1, nil), nil
}

// PostKeySlipEpoch is the circle epoch a slip was sealed under.
func PostKeySlipEpoch(data []byte) (uint64, error) {
	_, e, _, _, err := EpochSealHeaderAny(data, SealPostKeySlip)
	return e, err
}

// PostNeedsRekey is the B-001 rule on a slip's epoch: the log removed a device (lastRemoveIndex, -1 for none) at or
// after what that epoch's key covers.
func PostNeedsRekey(slipEpoch uint64, circle *CircleKeyring, lastRemoveIndex int) bool {
	return lastRemoveIndex >= 0 && uint64(lastRemoveIndex) >= circle.CoveredLog(slipEpoch)
}

// Plaintexts are padded to a multiple of 256 bytes; after the padding come lp(card 98) and lp(signature 64).
const (
	paddingBlock = 256
	paddingAfter = 4 + 98 + 4 + 64
)

func paddingZeros(before int) []byte {
	return make([]byte, (paddingBlock-(before+4+paddingAfter)%paddingBlock)%paddingBlock)
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// OpenedPost is a post body opened and checked.
type OpenedPost struct {
	PostID          string
	Author          string
	CreatedAtMillis int64
	Payload         PostOncePayload
	Card            *DeviceCard
}

var postBodySigDomain = []byte("noo.post-body-sig.v1")

// PostBodyBinding is string(author).
func PostBodyBinding(author string) []byte { return NewWriter().String(author).Data() }

// PostBodySeal seals the post (POST_BODY; the post id; generation 1; binding string(author)):
//
//	u8 1 | string post id | string author | created at ms u64 | lp(payload JSON) | lp(zeros) | lp(card) | lp(signature)
//	signature over "noo.post-body-sig.v1" | everything before lp(signature)
//
// nowMillis < 0: now. salt, nonce nil: fresh ones.
func PostBodySeal(p PostOncePayload, postKeys *CircleKeyring, author string, device *DeviceIdentity, nowMillis int64, salt, nonce []byte) ([]byte, error) {
	return postBodySeal(false, p, postKeys, author, device, nowMillis, salt, nonce)
}

// PostBodySealV2 seals a sealed post's body (sealed-sender.md §2.3): EpochSeal version 2, binding string(""). The inner
// bytes are PostBodySeal's, which already name and sign the author.
func PostBodySealV2(p PostOncePayload, postKeys *CircleKeyring, author string, device *DeviceIdentity, nowMillis int64, salt, nonce []byte) ([]byte, error) {
	return postBodySeal(true, p, postKeys, author, device, nowMillis, salt, nonce)
}

func postBodySeal(v2 bool, p PostOncePayload, postKeys *CircleKeyring, author string, device *DeviceIdentity, nowMillis int64, salt, nonce []byte) ([]byte, error) {
	if p.Title != "" && !IsValidTitle(p.Title) {
		return nil, BadTitle
	}
	if nowMillis < 0 {
		nowMillis = time.Now().UnixMilli()
	}
	k1, err := postKeys.Key(1)
	if err != nil {
		return nil, err
	}
	first := NewCircleKeyringWith(postKeys.CircleID, map[uint64][]byte{1: k1}, 1, nil)
	w := NewWriter().U8(1).String(postKeys.CircleID).String(author).U64(uint64(nowMillis)).LP(p.Encoded())
	w.LP(paddingZeros(len(w.Data()))).LP(device.Card.Encoded())
	body := w.Data()
	inner := NewWriter().Bytes(body).LP(device.Sign(cat(postBodySigDomain, body))).Data()
	if v2 {
		return EpochSealV2(inner, SealPostBody, first, PostBodyBinding(""), salt, nonce)
	}
	return EpochSeal(inner, SealPostBody, first, PostBodyBinding(author), salt, nonce)
}

// PostBodyOpen opens a post with its keys; the signer must be a device the circle's log ever added for author. A
// version-2 body (a sealed post) must be served as by SealedAuthorID: its author is the one signed inside, and the post
// comes back with that author.
func PostBodyOpen(data []byte, postKeys *CircleKeyring, author string, circleLog *MembershipState) (*OpenedPost, error) {
	bad := cryptoErr(BadFormat)
	version, gen, _, _, err := EpochSealHeaderAny(data, SealPostBody)
	if err != nil {
		return nil, err
	}
	sealed := version == EpochSealVersion2
	if gen != 1 || sealed != (author == SealedAuthorID) {
		return nil, bad
	}
	var pt []byte
	if sealed {
		pt, err = EpochOpenV2(data, SealPostBody, postKeys, PostBodyBinding(""))
	} else {
		pt, err = EpochOpen(data, SealPostBody, postKeys, PostBodyBinding(author))
	}
	if err != nil {
		return nil, err
	}
	r := NewReader(pt)
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	postID, ok1 := r.String()
	signedAuthor, ok2 := r.String()
	ms, ok3 := r.U64()
	js, ok4 := r.LP()
	pad, ok5 := r.LP()
	cardBytes, ok6 := r.LP()
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6) {
		return nil, bad
	}
	signed := cat(postBodySigDomain, pt[:r.Offset])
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
	if sealed {
		if !IsAccountID(signedAuthor) || signedAuthor == SealedAuthorID {
			return nil, bad
		}
		author = signedAuthor
	}
	m, known := circleLog.EverAdded[card.Fingerprint()]
	if postID != postKeys.CircleID || signedAuthor != author || !card.Verify(sig, signed) || !known || !m.Card.Equal(card) || m.Account != author {
		return nil, cryptoErr(BadSignature)
	}
	p, err := DecodePostOncePayload(js)
	if err != nil {
		return nil, err
	}
	if p.Title != "" && !IsValidTitle(p.Title) {
		return nil, BadTitle
	}
	return &OpenedPost{PostID: postID, Author: author, CreatedAtMillis: int64(ms), Payload: p, Card: card}, nil
}

// PostCheckRoute fails with not_routed_by_author unless circleID is in the body or in an audience entry the author
// signed on a known device.
func PostCheckRoute(post *OpenedPost, circleID string, audience []*ThreadEntry) error {
	for _, c := range post.Payload.Circles {
		if c.ID == circleID {
			return nil
		}
	}
	for _, e := range audience {
		if e.Kind != EntryAudience || e.Author != post.Author || e.Signer != KnownDevice {
			continue
		}
		circles, err := DecodeAudienceChange(e.Body)
		if err != nil {
			continue
		}
		for _, c := range circles {
			if c.ID == circleID {
				return nil
			}
		}
	}
	return NotRoutedByAuthor
}

// AudienceChangeBody is the author's full new list of circles for a post.
func AudienceChangeBody(circles []RoutedCircle) []byte {
	return SwiftJSON(map[string]any{"circles": circlesJSON(circles)})
}

func DecodeAudienceChange(body []byte) ([]RoutedCircle, error) {
	v, err := parseToolJSON(body)
	if err != nil {
		return nil, err
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("audience: not an object")
	}
	return circlesFrom(o["circles"])
}

// PostEdit is the author's new words for a post (0.3.2): the full new caption, and the title ("" removes it).
type PostEdit struct{ Caption, Title string }

func (e PostEdit) Encoded() []byte {
	m := map[string]any{"caption": e.Caption}
	if e.Title != "" {
		m["title"] = e.Title
	}
	return SwiftJSON(m)
}

func DecodePostEdit(body []byte) (PostEdit, error) {
	v, err := parseToolJSON(body)
	if err != nil {
		return PostEdit{}, err
	}
	o, ok := v.(map[string]any)
	if !ok {
		return PostEdit{}, fmt.Errorf("edit: not an object")
	}
	c, ok := o["caption"].(string)
	if !ok {
		return PostEdit{}, fmt.Errorf("edit: no caption")
	}
	e := PostEdit{Caption: c}
	if t, present := o["title"]; present && t != nil {
		if e.Title, ok = t.(string); !ok {
			return PostEdit{}, fmt.Errorf("edit: title not a string")
		}
	}
	return e, nil
}

// PostText is a post's words as readers see them; EditedAtMillis nil if never edited.
type PostText struct {
	Caption, Title string
	EditedAtMillis *int64
}

// PostEditCheck fails unless entry is an edit of post by its author on a known device.
func PostEditCheck(entry *ThreadEntry, post *OpenedPost) error {
	if entry.Kind != EntryEdit || entry.PostID != post.PostID {
		return BadEntry
	}
	if entry.Author != post.Author || entry.Signer != KnownDevice {
		return NotTheAuthor
	}
	return nil
}

// PostEditsText is the post's words after every edit in entries: the author's last valid edit wins, in thread order.
func PostEditsText(post *OpenedPost, entries []*ThreadEntry) PostText {
	t := PostText{Caption: post.Payload.Caption, Title: post.Payload.Title}
	for _, e := range OrderedEntries(entries) {
		if e.Kind != EntryEdit || PostEditCheck(e, post) != nil {
			continue
		}
		ed, err := DecodePostEdit(e.Body)
		if err != nil {
			continue
		}
		at := e.CreatedAtMillis
		t = PostText{Caption: ed.Caption, Title: ed.Title, EditedAtMillis: &at}
	}
	return t
}
