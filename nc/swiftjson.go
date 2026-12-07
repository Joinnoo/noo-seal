package nc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// SwiftJSON writes the JSON that goes *inside* the encryption (post payloads, circle names, media keys) as NooCore's
// `JSONEncoder` with `.sortedKeys` does (noo-core's SwiftJson):
//
//   - keys sorted by UTF-8 bytes, no whitespace, absent optionals omitted (leave them out of the map);
//   - strings: raw UTF-8, with `"` `\` `/` escaped as `\"` `\\` `\/`, `\n` `\r` `\t` `\b` `\f`, other control
//     characters as `\u00xx`;
//   - integers plain; doubles in their shortest round-trip form, without `.0` when whole;
//   - bytes as standard base64 with padding (pass them as strings, B64).
//
// Values: map[string]any, []any, string, bool, nil, int, int64, uint64, float64, json.Number.
func SwiftJSON(v any) []byte {
	var b bytes.Buffer
	writeJSON(&b, v, true)
	return b.Bytes()
}

// SwiftJSONKeepingSlashes is NooCore's encoder with `.withoutEscapingSlashes`.
func SwiftJSONKeepingSlashes(v any) []byte {
	var b bytes.Buffer
	writeJSON(&b, v, false)
	return b.Bytes()
}

func writeJSON(b *bytes.Buffer, v any, slashes bool) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		writeJSONString(b, x, slashes)
	case int:
		b.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		b.WriteString(strconv.FormatUint(x, 10))
	case float64:
		b.WriteString(SwiftNumber(x))
	case json.Number:
		b.WriteString(x.String())
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys) // Go compares strings by their UTF-8 bytes
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSONString(b, k, slashes)
			b.WriteByte(':')
			writeJSON(b, x[k], slashes)
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSON(b, e, slashes)
		}
		b.WriteByte(']')
	case []string:
		a := make([]any, len(x))
		for i, s := range x {
			a[i] = s
		}
		writeJSON(b, a, slashes)
	default:
		panic(fmt.Sprintf("SwiftJSON: %T", v))
	}
}

func writeJSONString(b *bytes.Buffer, s string, slashes bool) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '/':
			if slashes {
				b.WriteString(`\/`)
			} else {
				b.WriteByte('/')
			}
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < ' ' {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// SwiftNumber is a double as Swift's JSONEncoder writes it.
func SwiftNumber(d float64) string {
	if math.IsInf(d, 0) || math.IsNaN(d) {
		panic("SwiftNumber: not finite")
	}
	if d == math.Trunc(d) && math.Abs(d) < 1e15 {
		return strconv.FormatInt(int64(d), 10)
	}
	s := strconv.FormatFloat(d, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		return s
	}
	return s
}

// ParseJSON reads JSON with numbers kept as json.Number (so integers round-trip exactly).
func ParseJSON(data []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, fmt.Errorf("trailing data")
	}
	return v, nil
}
