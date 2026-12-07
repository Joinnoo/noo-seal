package nc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
)

// InviteLink is an invite as a link: `https://<invite host>/i#v2.<token>.<secret>.<inviter fingerprint>.<log head>`
// (the last three base64url without padding). Only links on the home server's own address open. Since protocol 2
// (T323) `v1` links and `/join` are refused.
type InviteLink struct {
	Token   string
	Secret  []byte
	Inviter Fingerprint
	LogHead []byte
}

const (
	InvitePath           = "/i"
	InviteVersion        = "v2"
	InvitePreviewPadding = 512
)

var invitePreviewAAD = []byte("noo invite preview v1")

// InvitePrefix is what every link on server starts with: scheme and host lowercased, port kept, path `/i`.
func InvitePrefix(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", fmt.Errorf("not a server address: %q", server)
	}
	port := ""
	if p := u.Port(); p != "" {
		port = ":" + p
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Hostname()) + port + InvitePath, nil
}

func (l *InviteLink) URL(server string) (string, error) {
	p, err := InvitePrefix(server)
	if err != nil {
		return "", err
	}
	return p + "#" + InviteVersion + "." + l.Token + "." + B64Url(l.Secret) + "." + B64Url(l.Inviter[:]) + "." + B64Url(l.LogHead), nil
}

// ParseInviteLink reads a link, or nil: anything not on server's own address, not `/i`, with a query or a user, or
// not a v2 fragment of five parts is refused.
func ParseInviteLink(link, server string) *InviteLink {
	u, err := url.Parse(link)
	if err != nil {
		return nil
	}
	s, err := url.Parse(server)
	if err != nil {
		return nil
	}
	if !strings.EqualFold(u.Scheme, s.Scheme) || u.Hostname() == "" || !strings.EqualFold(u.Hostname(), s.Hostname()) ||
		u.Port() != s.Port() || u.User != nil || u.Opaque != "" || u.EscapedPath() != InvitePath || u.RawQuery != "" || u.ForceQuery {
		return nil
	}
	i := strings.IndexByte(link, '#')
	if i < 0 {
		return nil
	}
	parts := strings.Split(link[i+1:], ".")
	if len(parts) != 5 || parts[0] != InviteVersion || !isSafeSegment(parts[1]) {
		return nil
	}
	secret, err1 := UnB64Url(parts[2])
	fp, err2 := UnB64Url(parts[3])
	head, err3 := UnB64Url(parts[4])
	if err1 != nil || err2 != nil || err3 != nil || len(secret) != 32 || len(fp) != 32 || len(head) != 32 {
		return nil
	}
	return &InviteLink{parts[1], secret, NewFingerprint(fp), head}
}

// isSafeSegment is NooApiClient.isSafeSegment: 1 to 128 of [A-Za-z0-9_-].
func isSafeSegment(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func invitePreviewKey(secret []byte) []byte {
	return HkdfSha256(secret, []byte("noo-invite-preview-v1"), invitePreviewAAD, 32)
}

// SealInvitePreview seals what the public invite preview shows with the link's secret: ChaCha20-Poly1305,
// key = HKDF-SHA256(secret, salt "noo-invite-preview-v1", info "noo invite preview v1"), AAD "noo invite preview v1",
// the JSON padded with spaces to 512 bytes; output nonce | ciphertext | tag. nonce nil: a fresh one.
func SealInvitePreview(content *InvitePreviewContent, secret, nonce []byte) ([]byte, error) {
	plaintext, err := content.Fitted(InvitePreviewPadding)
	if err != nil {
		return nil, err
	}
	plaintext = append(plaintext, bytes.Repeat([]byte{' '}, InvitePreviewPadding-len(plaintext))...)
	if nonce == nil {
		nonce = RandomBytes(12)
	}
	a, err := chacha20poly1305.New(invitePreviewKey(secret))
	if err != nil {
		return nil, err
	}
	return a.Seal(append([]byte(nil), nonce...), nonce, plaintext, invitePreviewAAD), nil
}

// OpenPreview is nil if the preview was made for another link or changed on the way.
func (l *InviteLink) OpenPreview(sealed []byte) *InvitePreviewContent {
	if len(sealed) < 12+16 {
		return nil
	}
	a, err := chacha20poly1305.New(invitePreviewKey(l.Secret))
	if err != nil {
		return nil
	}
	plain, err := a.Open(nil, sealed[:12], sealed[12:], invitePreviewAAD)
	if err != nil {
		return nil
	}
	c, err := DecodeInvitePreviewContent(plain)
	if err != nil {
		return nil
	}
	return c
}

// InvitePreviewContent is what a sealed invite preview holds: CircleMeta's name, emoji and kind, and since T371 up to
// five first names, how many members, the invitee's first name, and By invitation. Empty strings and nil mean absent.
type InvitePreviewContent struct {
	Name         string
	Emoji        string // "" absent
	Kind         string // "family", "friends", or "" absent
	People       []string
	HasPeople    bool
	Count        *int
	Invitee      string // "" absent
	ByInvitation bool   // false absent
}

const (
	InvitePreviewMaxPeople     = 5
	InvitePreviewMaxNameLength = 20
)

func (c *InvitePreviewContent) Encoded() []byte {
	m := map[string]any{"name": c.Name}
	if c.Emoji != "" {
		m["emoji"] = c.Emoji
	}
	if c.Kind != "" {
		m["kind"] = c.Kind
	}
	if c.HasPeople {
		p := make([]any, len(c.People))
		for i, s := range c.People {
			p[i] = s
		}
		m["people"] = p
	}
	if c.Count != nil {
		m["count"] = *c.Count
	}
	if c.Invitee != "" {
		m["invitee"] = c.Invitee
	}
	if c.ByInvitation {
		m["byInvitation"] = true
	}
	return SwiftJSON(m)
}

// Fitted is the JSON cut to fit limit: the name to 80 characters, names to 20, 5 people at most; then the last person
// goes, then the invitee.
func (c *InvitePreviewContent) Fitted(limit int) ([]byte, error) {
	cut := func(s string) string {
		s = strings.TrimSpace(s)
		if s == "" {
			return ""
		}
		return GraphemePrefix(s, InvitePreviewMaxNameLength)
	}
	f := *c
	f.Name = GraphemePrefix(c.Name, 80)
	if c.HasPeople {
		f.People = nil
		for _, p := range c.People {
			if q := cut(p); q != "" {
				f.People = append(f.People, q)
			}
		}
		if len(f.People) > InvitePreviewMaxPeople {
			f.People = f.People[:InvitePreviewMaxPeople]
		}
	}
	f.Invitee = cut(c.Invitee)
	for {
		data := f.Encoded()
		if len(data) <= limit {
			return data, nil
		}
		switch {
		case len(f.People) > 0:
			f.People = f.People[:len(f.People)-1]
		case f.Invitee != "":
			f.Invitee = ""
		default:
			return nil, fmt.Errorf("preview too long")
		}
	}
}

// DecodeInvitePreviewContent reads the JSON as CircleMeta.decode does, then the newer fields.
func DecodeInvitePreviewContent(data []byte) (*InvitePreviewContent, error) {
	bad := cryptoErr(BadFormat)
	v, err := ParseJSON(data)
	if err != nil {
		return nil, bad
	}
	o, ok := v.(map[string]any)
	if !ok {
		return nil, bad
	}
	c := &InvitePreviewContent{}
	if c.Name, ok = o["name"].(string); !ok {
		return nil, bad
	}
	if e, ok := o["emoji"]; ok && e != nil {
		if _, isObj := e.(map[string]any); isObj {
			return nil, bad
		}
		if _, isArr := e.([]any); isArr {
			return nil, bad
		}
		c.Emoji, _ = e.(string)
	}
	if k, ok := o["kind"]; ok && k != nil {
		if _, isObj := k.(map[string]any); isObj {
			return nil, bad
		}
		if _, isArr := k.([]any); isArr {
			return nil, bad
		}
		if s, ok := k.(string); ok {
			if s != "family" && s != "friends" {
				return nil, bad
			}
			c.Kind = s
		}
	}
	if p, ok := o["people"].([]any); ok {
		c.HasPeople = true
		for _, e := range p {
			if s, ok := e.(string); ok {
				c.People = append(c.People, s)
			}
		}
	}
	if n, ok := o["count"].(json.Number); ok {
		if i, err := n.Int64(); err == nil && i == int64(int32(i)) {
			k := int(i)
			c.Count = &k
		}
	}
	c.Invitee, _ = o["invitee"].(string)
	c.ByInvitation, _ = o["byInvitation"].(bool)
	return c, nil
}

// GraphemePrefix is the first count user-perceived characters of s, as noo-core's graphemePrefix (ICU's break
// iterator): an approximation that keeps combining marks, variation selectors, skin tones, ZWJ sequences and flag
// pairs with their base.
func GraphemePrefix(s string, count int) string {
	n, i := 0, 0
	prevZWJ, regional := false, 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		extends := i > 0 && (prevZWJ || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Mc, r) ||
			r == 0x200D || (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0x1F3FB && r <= 0x1F3FF) || (r >= 0xE0020 && r <= 0xE007F) ||
			(r >= 0x1F1E6 && r <= 0x1F1FF && regional%2 == 1))
		if r >= 0x1F1E6 && r <= 0x1F1FF {
			regional++
		} else {
			regional = 0
		}
		if !extends {
			if n == count {
				return s[:i]
			}
			n++
		}
		prevZWJ = r == 0x200D
		i += size
	}
	return s
}
