package nc

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text rules the post-once code shares with NooCore: Swift's whitespace sets, Kotlin's trim(), and Swift's
// user-perceived characters.

// isSwiftNewline is Swift's Character.isNewline.
func isSwiftNewline(r rune) bool {
	return (r >= '\n' && r <= '\r') || r == 0x85 || r == 0x2028 || r == 0x2029
}

// isSwiftWhitespace is CharacterSet.whitespacesAndNewlines.
func isSwiftWhitespace(r rune) bool {
	return r == '\t' || isSwiftNewline(r) || unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
}

// isSwiftSpace is CharacterSet.whitespaces: tab and the space separators.
func isSwiftSpace(r rune) bool { return r == '\t' || unicode.Is(unicode.Zs, r) }

// isKotlinWhitespace is Kotlin's Char.isWhitespace (Java's isWhitespace or isSpaceChar), which String.trim() uses.
func isKotlinWhitespace(r rune) bool {
	return (r >= '\t' && r <= '\r') || (r >= 0x1C && r <= 0x1F) || unicode.In(r, unicode.Zs, unicode.Zl, unicode.Zp)
}

// graphemeBreaks returns the byte offsets where each user-perceived character ends. It is an approximation of
// UAX #29 that covers what people type: combining marks, variation selectors, emoji modifiers and tags, ZWJ
// sequences, flag pairs (regional indicators), CR LF and Hangul jamo.
func graphemeBreaks(s string) []int {
	var ends []int
	var prev rune = -1
	ri := 0 // regional indicators in the current run
	for i, r := range s {
		extend := false
		switch {
		case prev < 0:
		case prev == '\r' && r == '\n':
			extend = true
		case unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc):
			extend = true
		case r == 0x200D || prev == 0x200D:
			extend = true
		case (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF):
			extend = true
		case r >= 0x1F3FB && r <= 0x1F3FF:
			extend = true
		case r >= 0xE0020 && r <= 0xE007F:
			extend = true
		case isRegional(r) && isRegional(prev) && ri%2 == 1:
			extend = true
		case isHangulV(r) || isHangulT(r):
			extend = isHangulL(prev) || isHangulV(prev) || isHangulT(prev) || isHangulSyllable(prev)
		}
		if isRegional(r) {
			ri++
		} else {
			ri = 0
		}
		if !extend && prev >= 0 {
			ends = append(ends, i)
		}
		prev = r
	}
	if len(s) > 0 {
		ends = append(ends, len(s))
	}
	return ends
}

func isRegional(r rune) bool       { return r >= 0x1F1E6 && r <= 0x1F1FF }
func isHangulL(r rune) bool        { return r >= 0x1100 && r <= 0x115F }
func isHangulV(r rune) bool        { return r >= 0x1160 && r <= 0x11A7 }
func isHangulT(r rune) bool        { return r >= 0x11A8 && r <= 0x11FF }
func isHangulSyllable(r rune) bool { return r >= 0xAC00 && r <= 0xD7A3 }

// Characters counts user-perceived characters: "é" and "👨‍👩‍👧" count one each, as Swift's `count`.
func Characters(s string) int { return len(graphemeBreaks(s)) }

// graphemePrefix is the first n user-perceived characters.
func graphemePrefix(s string, n int) string {
	ends := graphemeBreaks(s)
	if n >= len(ends) {
		return s
	}
	if n <= 0 {
		return ""
	}
	return s[:ends[n-1]]
}

func codePoints(s string) int { return utf8.RuneCountInString(s) }

func trimFunc(s string, f func(rune) bool) string { return strings.TrimFunc(s, f) }
