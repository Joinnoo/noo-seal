package nc

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// What a circle post holds, sealed under the circle's epoch key (docs/protocol/README.md, "Sealing with an epoch key",
// "Posts", "Media"): noo-core's Envelopes.kt.

// MediaKey is how to open one media blob.
type MediaKey struct {
	Sha256        string
	FileKey       []byte
	ContentType   string
	PlaintextSize int64
	// A video's length in milliseconds (U35); nil for photos, and then left out of the JSON.
	DurationMs *int64
}

func (k MediaKey) JSON() map[string]any {
	m := map[string]any{"sha256": k.Sha256, "fileKey": B64(k.FileKey), "contentType": k.ContentType, "plaintextSize": k.PlaintextSize}
	if k.DurationMs != nil {
		m["durationMs"] = *k.DurationMs
	}
	return m
}

func (k MediaKey) Equal(o MediaKey) bool {
	return string(SwiftJSON(k.JSON())) == string(SwiftJSON(o.JSON()))
}

// Strict accessors for JSON parsed with ParseJSON, as kotlinx's: a wrong type is an error.

func jStr(o map[string]any, k string) (string, error) {
	s, ok := o[k].(string)
	if !ok {
		return "", fmt.Errorf("%s: not a string", k)
	}
	return s, nil
}

// jOptStr: absent or null is nil; a string is itself; anything else is dropped (nil), as `takeIf { it.isString }`.
func jOptStr(o map[string]any, k string) *string {
	if s, ok := o[k].(string); ok {
		return &s
	}
	return nil
}

func jInt(v any) (int64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("not a number")
	}
	return strconv.ParseInt(n.String(), 10, 64)
}

func jFloat(v any) (float64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("not a number")
	}
	return n.Float64()
}

func MediaKeyFromJSON(v any) (MediaKey, error) {
	o, ok := v.(map[string]any)
	if !ok {
		return MediaKey{}, fmt.Errorf("media key: not an object")
	}
	sha, err := jStr(o, "sha256")
	if err != nil {
		return MediaKey{}, err
	}
	fk, err := jStr(o, "fileKey")
	if err != nil {
		return MediaKey{}, err
	}
	key, err := Unb64(fk)
	if err != nil {
		return MediaKey{}, err
	}
	ct, err := jStr(o, "contentType")
	if err != nil {
		return MediaKey{}, err
	}
	size, err := jInt(o["plaintextSize"])
	if err != nil {
		return MediaKey{}, err
	}
	k := MediaKey{Sha256: sha, FileKey: key, ContentType: ct, PlaintextSize: size}
	if d, err := jInt(o["durationMs"]); err == nil {
		k.DurationMs = &d
	}
	return k, nil
}

func (k MediaKey) IsVideo() bool { return len(k.ContentType) >= 6 && k.ContentType[:6] == "video/" }

const (
	MediaVideoType     = "video/mp4"
	MediaMaxVideoBytes = 20 << 20
	MediaMaxVideoMs    = 60_000
)

// Coordinate is a post's place (old posts).
type Coordinate struct{ Latitude, Longitude float64 }

// PostPayload is what a (legacy, "NOOP") circle post says, before encryption.
type PostPayload struct {
	Caption      string
	Tags         []string // raw values, at most 3
	Media        []MediaKey
	Place        *Coordinate
	Previews     []MediaKey // nil: left out of the JSON
	ViewOnce     []string   // nil: left out
	ScreenshotOf *string
}

func (p PostPayload) JSON() map[string]any {
	tags := []any{}
	for i, t := range p.Tags {
		if i == 3 {
			break
		}
		tags = append(tags, map[string]any{"rawValue": t})
	}
	media := []any{}
	for _, k := range p.Media {
		media = append(media, k.JSON())
	}
	m := map[string]any{"caption": p.Caption, "tags": tags, "media": media}
	if p.Place != nil {
		m["place"] = map[string]any{"latitude": p.Place.Latitude, "longitude": p.Place.Longitude}
	}
	if p.Previews != nil {
		pv := []any{}
		for _, k := range p.Previews {
			pv = append(pv, k.JSON())
		}
		m["previews"] = pv
	}
	if p.ViewOnce != nil {
		vo := []any{}
		for _, s := range p.ViewOnce {
			vo = append(vo, s)
		}
		m["viewOnce"] = vo
	}
	if p.ScreenshotOf != nil {
		m["screenshotOf"] = *p.ScreenshotOf
	}
	return m
}

func (p PostPayload) Encoded() []byte { return SwiftJSON(p.JSON()) }

func DecodePostPayload(data []byte) (PostPayload, error) {
	bad := cryptoErr(BadFormat)
	v, err := ParseJSON(data)
	if err != nil {
		return PostPayload{}, bad
	}
	o, ok := v.(map[string]any)
	if !ok {
		return PostPayload{}, bad
	}
	var p PostPayload
	if p.Caption, err = jStr(o, "caption"); err != nil {
		return p, bad
	}
	tags, ok := o["tags"].([]any)
	if !ok {
		return p, bad
	}
	for _, t := range tags {
		to, ok := t.(map[string]any)
		if !ok {
			return p, bad
		}
		raw, err := jStr(to, "rawValue")
		if err != nil {
			return p, bad
		}
		if len(p.Tags) < 3 {
			p.Tags = append(p.Tags, raw)
		}
	}
	media, ok := o["media"].([]any)
	if !ok {
		return p, bad
	}
	p.Media = []MediaKey{}
	for _, e := range media {
		k, err := MediaKeyFromJSON(e)
		if err != nil {
			return p, bad
		}
		p.Media = append(p.Media, k)
	}
	if pl, ok := o["place"].(map[string]any); ok {
		lat, err1 := jFloat(pl["latitude"])
		lon, err2 := jFloat(pl["longitude"])
		if err1 != nil || err2 != nil {
			return p, bad
		}
		p.Place = &Coordinate{lat, lon}
	}
	if pv, ok := o["previews"].([]any); ok {
		p.Previews = []MediaKey{}
		for _, e := range pv {
			k, err := MediaKeyFromJSON(e)
			if err != nil {
				return p, bad
			}
			p.Previews = append(p.Previews, k)
		}
	}
	if vo, ok := o["viewOnce"].([]any); ok {
		p.ViewOnce = []string{}
		for _, e := range vo {
			s, ok := e.(string)
			if !ok {
				return p, bad
			}
			p.ViewOnce = append(p.ViewOnce, s)
		}
	}
	p.ScreenshotOf = jOptStr(o, "screenshotOf")
	return p, nil
}

// SignedPost is a circle post as a reader gets it.
type SignedPost struct {
	Payload         PostPayload
	Author          string
	Signer          Membership
	Nonce           []byte
	CreatedAtMillis int64
}

// PostEnvelope: a circle post's payload, signed by the author's device, then sealed (posts kind). Inside:
//
//	u8 1 | string author | nonce (16) | created at ms u64 | lp payload JSON | signer fingerprint (32) | lp signature
//
// The signature covers "noo.post-sig.v1" | string circle id | epoch u32 BE | everything before it.
var postSignatureDomain = []byte("noo.post-sig.v1")

// PostEnvelopeSeal seals a post; postNonce, salt and gcmNonce nil: fresh ones.
func PostEnvelopeSeal(payload PostPayload, keyring *CircleKeyring, author string, device *DeviceIdentity, nowMillis int64,
	postNonce, salt, gcmNonce []byte) ([]byte, error) {
	if postNonce == nil {
		postNonce = RandomBytes(16)
	}
	if nowMillis < 0 {
		nowMillis = 0
	}
	fp := device.Card.Fingerprint()
	body := NewWriter().U8(1).String(author).Bytes(postNonce).U64(uint64(nowMillis)).LP(payload.Encoded()).Bytes(fp[:]).Data()
	sig := device.Sign(PostSignedBytes(body, keyring.CircleID, keyring.CurrentEpoch))
	inner := NewWriter().Bytes(body).LP(sig).Data()
	return EpochSeal(inner, SealPost, keyring, []byte(author), salt, gcmNonce)
}

// PostEnvelopeOpen opens a post and checks its signature against the circle's log.
func PostEnvelopeOpen(data []byte, keyring *CircleKeyring, author string, members *MembershipState) (*SignedPost, error) {
	epoch, _, _, err := EpochSealHeader(data, SealPost)
	if err != nil {
		return nil, err
	}
	plaintext, err := EpochOpen(data, SealPost, keyring, []byte(author))
	if err != nil {
		return nil, err
	}
	bad := cryptoErr(BadFormat)
	r := NewReader(plaintext)
	if v, ok := r.U8(); !ok || v != 1 {
		return nil, bad
	}
	signedAuthor, ok := r.String()
	if !ok {
		return nil, bad
	}
	nonce, ok := r.Bytes(16)
	if !ok {
		return nil, bad
	}
	ms, ok := r.U64()
	if !ok {
		return nil, bad
	}
	js, ok := r.LP()
	if !ok {
		return nil, bad
	}
	fp, ok := r.Bytes(32)
	if !ok {
		return nil, bad
	}
	signedPart := plaintext[:r.Offset]
	sig, ok := r.LP()
	if !ok || !r.AtEnd() {
		return nil, bad
	}
	signer, found := members.EverAdded[NewFingerprint(fp)]
	if signedAuthor != author || !found || signer.Account != author ||
		!signer.Card.Verify(sig, PostSignedBytes(signedPart, keyring.CircleID, epoch)) {
		return nil, cryptoErr(BadSignature)
	}
	payload, err := DecodePostPayload(js)
	if err != nil {
		return nil, err
	}
	return &SignedPost{payload, author, signer, nonce, int64(ms)}, nil
}

func PostSignedBytes(body []byte, circleID string, epoch uint64) []byte {
	return NewWriter().Bytes(postSignatureDomain).String(circleID).Bytes(BigEndian32(epoch)).Bytes(body).Data()
}

// MediaEnvelope: one photo or video, encrypted for upload as a blob:
//
//	"NOOM" | 0x01 | chunk size u32 BE | chunk 0 | chunk 1 | … (each: ciphertext | tag (16))
//
// AES-256-GCM under a random file key used for this blob only; nonce = 4 zero bytes | index u64 BE;
// AAD = "noo.media.v1" | index u64 BE | last (1 byte).
const (
	MediaDefaultChunkSize = 1 << 20
	mediaHeaderSize       = 9
	mediaTagSize          = 16
	MediaMaxChunkSize     = 4 << 20
	MediaMaxPlaintextSize = 200 << 20
)

// MediaSeal seals a blob; chunkSize 0: the default; fileKey nil: a fresh one.
func MediaSeal(plaintext []byte, contentType string, chunkSize int, fileKey []byte, durationMs *int64) ([]byte, MediaKey) {
	if chunkSize <= 0 {
		chunkSize = MediaDefaultChunkSize
	}
	if fileKey == nil {
		fileKey = RandomBytes(32)
	}
	blob := cat([]byte("NOOM"), []byte{1}, BigEndian32(uint64(chunkSize)))
	count := (len(plaintext) + chunkSize - 1) / chunkSize
	if count < 1 {
		count = 1
	}
	for i := 0; i < count; i++ {
		start := i * chunkSize
		end := min(start+chunkSize, len(plaintext))
		blob = append(blob, GcmSeal(fileKey, mediaNonce(uint64(i)), plaintext[start:end], mediaAAD(uint64(i), i == count-1))...)
	}
	return blob, MediaKey{Sha256: Hex(Sha256(blob)), FileKey: fileKey, ContentType: contentType, PlaintextSize: int64(len(plaintext)), DurationMs: durationMs}
}

func MediaOpen(blob []byte, key MediaKey) ([]byte, error) {
	if len(blob) < mediaHeaderSize+mediaTagSize || string(blob[:4]) != "NOOM" || blob[4] != 1 {
		return nil, cryptoErr(BadFormat)
	}
	if Hex(Sha256(blob)) != key.Sha256 {
		return nil, cryptoErr(DecryptionFailed)
	}
	chunk := int64(blob[5])<<24 | int64(blob[6])<<16 | int64(blob[7])<<8 | int64(blob[8])
	if chunk <= 0 || chunk > MediaMaxChunkSize {
		return nil, cryptoErr(BadFormat)
	}
	if key.PlaintextSize < 0 || key.PlaintextSize > MediaMaxPlaintextSize {
		return nil, cryptoErr(TooLarge)
	}
	if len(key.FileKey) != 32 {
		return nil, cryptoErr(BadFormat)
	}
	sealedChunk := chunk + mediaTagSize
	bodySize := int64(len(blob) - mediaHeaderSize)
	count := max(1, (bodySize+sealedChunk-1)/sealedChunk)
	expected := key.PlaintextSize + max(1, (key.PlaintextSize+chunk-1)/chunk)*mediaTagSize
	if bodySize != expected {
		return nil, cryptoErr(BadFormat)
	}
	out := make([]byte, 0, key.PlaintextSize)
	for i := int64(0); i < count; i++ {
		start := mediaHeaderSize + i*sealedChunk
		end := min(start+sealedChunk, int64(len(blob)))
		piece := blob[start:end]
		if len(piece) < mediaTagSize {
			return nil, cryptoErr(BadFormat)
		}
		p, err := GcmOpen(key.FileKey, mediaNonce(uint64(i)), piece, mediaAAD(uint64(i), i == count-1))
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
	}
	return out, nil
}

func mediaNonce(i uint64) []byte { return cat(make([]byte, 4), BigEndian64(i)) }

func mediaAAD(i uint64, last bool) []byte {
	l := byte(0)
	if last {
		l = 1
	}
	return cat([]byte("noo.media.v1"), BigEndian64(i), []byte{l})
}
