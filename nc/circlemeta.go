package nc

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// CircleMeta is the circle's name, emoji, kind, colour and chat channels, sealed like a post (`encrypted_meta`).
// Channels are read leniently: an entry that doesn't parse is dropped, so a reader never refuses metadata over them
// (ChatChannelsValid filters the rest).
type CircleMeta struct {
	Name     string
	Emoji    *string
	Kind     *string // "family" or "friends"
	Colour   *string
	Channels []ChatChannel // nil when none
}

var circleKinds = map[string]bool{"family": true, "friends": true}

func (m CircleMeta) JSON() map[string]any {
	o := map[string]any{"name": m.Name}
	if m.Emoji != nil {
		o["emoji"] = *m.Emoji
	}
	if m.Kind != nil {
		o["kind"] = *m.Kind
	}
	if m.Colour != nil {
		o["colour"] = *m.Colour
	}
	if len(m.Channels) > 0 {
		list := []any{}
		for _, c := range m.Channels {
			list = append(list, c.JSON())
		}
		o["channels"] = list
	}
	return o
}

func (m CircleMeta) Encoded() []byte { return SwiftJSON(m.JSON()) }

func (m CircleMeta) Equal(o CircleMeta) bool { return string(m.Encoded()) == string(o.Encoded()) }

// Seal under the keyring's current epoch; salt and nonce nil: fresh ones.
func (m CircleMeta) Seal(keyring *CircleKeyring, salt, nonce []byte) ([]byte, error) {
	return EpochSeal(m.Encoded(), SealCircleMeta, keyring, nil, salt, nonce)
}

func DecodeCircleMeta(data []byte) (CircleMeta, error) {
	bad := cryptoErr(BadFormat)
	v, err := ParseJSON(data)
	if err != nil {
		return CircleMeta{}, bad
	}
	o, ok := v.(map[string]any)
	if !ok {
		return CircleMeta{}, bad
	}
	name, err := jStr(o, "name")
	if err != nil {
		return CircleMeta{}, bad
	}
	m := CircleMeta{Name: name, Emoji: jOptStr(o, "emoji"), Colour: jOptStr(o, "colour")}
	if k := jOptStr(o, "kind"); k != nil {
		if !circleKinds[*k] {
			return CircleMeta{}, bad
		}
		m.Kind = k
	}
	if list, ok := o["channels"].([]any); ok {
		for _, e := range list {
			if c, ok := ChatChannelFromJSON(e); ok {
				m.Channels = append(m.Channels, c)
			}
		}
	}
	return m, nil
}

// OpenCircleMeta opens `encrypted_meta`.
func OpenCircleMeta(data []byte, keyring *CircleKeyring) (CircleMeta, error) {
	plain, err := EpochOpen(data, SealCircleMeta, keyring, nil)
	if err != nil {
		return CircleMeta{}, err
	}
	return DecodeCircleMeta(plain)
}

// CircleColourOrder is Orbits' eight, in the default order (noo-core's CircleColour).
var CircleColourOrder = []string{"coral", "blue", "raspberry", "leaf", "plum", "rose", "hazel", "lagoon"}

// CircleColourValid: only a known name, or none, goes into a seal.
func CircleColourValid(c *string) bool {
	if c == nil {
		return true
	}
	for _, k := range CircleColourOrder {
		if k == *c {
			return true
		}
	}
	return false
}

// CircleColourResolve is the sealed colour if known; else coral for a family circle, else ORDER[sha256(id)[0] % 8].
func CircleColourResolve(colour, kind *string, circleID string) string {
	if colour != nil && CircleColourValid(colour) {
		return *colour
	}
	if kind != nil && *kind == "family" {
		return CircleColourOrder[0]
	}
	return CircleColourOrder[int(Sha256([]byte(circleID))[0])%len(CircleColourOrder)]
}

// ChatChannel is a channel in the circle's sealed metadata: "# noël". Colour: one of the eight; nil shows the circle's.
type ChatChannel struct {
	ID     string
	Name   string
	Colour *string
}

func NewChatChannel(name string) ChatChannel { return ChatChannel{ID: NewChannelID(), Name: name} }

func (c ChatChannel) JSON() map[string]any {
	o := map[string]any{"id": c.ID, "name": c.Name}
	if c.Colour != nil {
		o["colour"] = *c.Colour
	}
	return o
}

func (c ChatChannel) Equal(o ChatChannel) bool {
	return c.ID == o.ID && c.Name == o.Name && (c.Colour == nil) == (o.Colour == nil) && (c.Colour == nil || *c.Colour == *o.Colour)
}

// ChatChannelFromJSON is Swift's decoder: `id` and `name` strings, `colour` absent, null or a string; false if not.
func ChatChannelFromJSON(v any) (ChatChannel, bool) {
	o, ok := v.(map[string]any)
	if !ok {
		return ChatChannel{}, false
	}
	id, ok1 := o["id"].(string)
	name, ok2 := o["name"].(string)
	if !ok1 || !ok2 {
		return ChatChannel{}, false
	}
	c := ChatChannel{ID: id, Name: name}
	if col, present := o["colour"]; present && col != nil {
		s, ok := col.(string)
		if !ok {
			return ChatChannel{}, false
		}
		c.Colour = &s
	}
	return c, true
}

const ChatChannelMaxName = 40

// ChatChannelNameValid: 1–40 characters (as a person counts them), one line, no edge spaces.
func ChatChannelNameValid(name string) bool {
	if name == "" || graphemeCount(name) > ChatChannelMaxName {
		return false
	}
	for _, r := range name {
		if isSwiftNewline(r) {
			return false
		}
	}
	return name == strings.TrimFunc(name, isSwiftWhitespace)
}

// ChatChannelsValid is the channels a reader shows from a metadata list: valid ones only, first of each id and of each
// name (ignoring case).
func ChatChannelsValid(list []ChatChannel) []ChatChannel {
	ids, names := map[string]bool{}, map[string]bool{}
	var out []ChatChannel
	for _, c := range list {
		lower := strings.ToLower(c.Name)
		if IsChannelID(c.ID) && ChatChannelNameValid(c.Name) && CircleColourValid(c.Colour) && !ids[c.ID] && !names[lower] {
			ids[c.ID], names[lower] = true, true
			out = append(out, c)
		}
	}
	return out
}

// ChatChannelsMerge is what to show: the metadata's channels, then those this phone remembers that it lacks.
func ChatChannelsMerge(meta, remembered []ChatChannel) []ChatChannel {
	all := append([]ChatChannel(nil), ChatChannelsValid(meta)...)
	for _, r := range remembered {
		found := false
		for _, m := range meta {
			if m.ID == r.ID {
				found = true
			}
		}
		if !found {
			all = append(all, r)
		}
	}
	return ChatChannelsValid(all)
}

// ChatChannelNamesMain: whether name is what phones call the main channel ("général", "General"…, ignoring case and
// accents). Accents are folded for the letters of "general" only, which is all the comparison needs.
func ChatChannelNamesMain(name string) bool {
	var b strings.Builder
	for _, r := range strings.TrimFunc(name, unicode.IsSpace) {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		b.WriteRune(foldAccent(r))
	}
	return strings.ToLower(b.String()) == "general"
}

func foldAccent(r rune) rune {
	for base, set := range map[rune]string{
		'e': "èéêëēĕėęěÈÉÊËĒĔĖĘĚ", 'a': "àáâãäåāăąÀÁÂÃÄÅĀĂĄ", 'n': "ñńņňÑŃŅŇ", 'g': "ĝğġģĜĞĠĢ", 'r': "ŕŗřŔŖŘ", 'l': "ĺļľŀłĹĻĽĿŁ",
	} {
		if strings.ContainsRune(set, r) {
			return base
		}
	}
	return r
}

// ChatChannelsAdding is the metadata with a new channel at the end; false if the name is bad, taken, or the main
// channel's. id "": a fresh one.
func ChatChannelsAdding(name string, colour *string, to CircleMeta, remembered []ChatChannel, id string) (CircleMeta, bool) {
	current := ChatChannelsMerge(to.Channels, remembered)
	if !ChatChannelNameValid(name) || ChatChannelNamesMain(name) || !CircleColourValid(colour) {
		return to, false
	}
	for _, c := range current {
		if strings.ToLower(c.Name) == strings.ToLower(name) {
			return to, false
		}
	}
	if id == "" {
		id = NewChannelID()
	}
	out := to
	out.Channels = append(append([]ChatChannel(nil), current...), ChatChannel{ID: id, Name: name, Colour: colour})
	return out, true
}

// Swift's Character.isNewline and CharacterSet.whitespacesAndNewlines.
// graphemeCount counts user-perceived characters, close to Java's BreakIterator: a base and its marks, variation
// selectors and skin tones, ZWJ sequences, and regional-indicator pairs each count once.
func graphemeCount(s string) int {
	n := 0
	prevZWJ, riOpen := false, false
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		extend := unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc) || (r >= 0xFE00 && r <= 0xFE0F) ||
			(r >= 0x1F3FB && r <= 0x1F3FF) || r == 0x200D || (r >= 0xE0020 && r <= 0xE007F)
		ri := r >= 0x1F1E6 && r <= 0x1F1FF
		switch {
		case n > 0 && (extend || prevZWJ):
		case ri && riOpen:
			riOpen = false
			prevZWJ = false
			continue
		default:
			n++
		}
		prevZWJ = r == 0x200D
		riOpen = ri && !riOpen
	}
	return n
}
