// Package pytext holds the few Python string rules the bridge's answers depend on: what str.split() and \s count
// as whitespace, what \w counts as a word character, str() of a JSON value and urllib's unquoting.
package pytext

import (
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Gooder24/matrix-gmail/internal/pyjson"
)

// WS is Python's \s (and str.isspace) as a regexp character class body.
const WS = `\t\n\v\f\r\x1c-\x20\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

// IsSpace is Python's str.isspace for one character.
func IsSpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r >= 0x1c && r <= 0x20, r == 0x85, r == 0xa0, r == 0x1680, r >= 0x2000 && r <= 0x200a,
		r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}

// IsWord is Python's \w for one character: letters, numbers of every kind and _.
func IsWord(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r) }

// Split is str.split() without arguments.
func Split(s string) []string { return strings.FieldsFunc(s, IsSpace) }

// Strip is str.strip() without arguments.
func Strip(s string) string { return strings.TrimFunc(s, IsSpace) }

// Truthy is Python's bool() of a decoded JSON value.
func Truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int64:
		return x != 0
	case float64:
		return x != 0
	case pyjson.Obj:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	return true
}

// Str is Python's str() of a decoded JSON value.
func Str(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if math.IsInf(x, 1) {
			return "inf"
		} else if math.IsInf(x, -1) {
			return "-inf"
		} else if math.IsNaN(x) {
			return "nan"
		}
		return pyjson.Float(x)
	}
	return string(pyjson.Marshal(v)) // a list or object: never a value the bridge reads
}

// Or is str(v or ""): an empty, zero or missing value is "".
func Or(v any) string {
	if !Truthy(v) {
		return ""
	}
	return Str(v)
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// Unquote is urllib.parse.unquote: %XX escapes become bytes, a broken escape stays as it is, and bytes that are
// not UTF-8 become U+FFFD.
func Unquote(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				out = append(out, hi<<4|lo)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return strings.ToValidUTF8(string(out), "�")
}

// ParseQSL is dict(urllib.parse.parse_qsl(qs)): pairs split on &, those without "=" or with an empty value left
// out, + as a space, the last of a name winning.
func ParseQSL(qs string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(qs, "&") {
		if pair == "" {
			continue
		}
		name, value, ok := strings.Cut(pair, "=")
		if !ok || value == "" {
			continue
		}
		out[Unquote(strings.ReplaceAll(name, "+", " "))] = Unquote(strings.ReplaceAll(value, "+", " "))
	}
	return out
}

// ParseQS is urllib.parse.parse_qs: every value of each name, in order.
func ParseQS(qs string) map[string][]string {
	out := map[string][]string{}
	for _, pair := range strings.Split(qs, "&") {
		if pair == "" {
			continue
		}
		name, value, ok := strings.Cut(pair, "=")
		if !ok || value == "" {
			continue
		}
		k := Unquote(strings.ReplaceAll(name, "+", " "))
		out[k] = append(out[k], Unquote(strings.ReplaceAll(value, "+", " ")))
	}
	return out
}

// Runes cuts s to its first n characters (Python's s[:n]).
func Runes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}
