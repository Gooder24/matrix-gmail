package pytext

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
)

// html.json is from Python 3.13 itself: html.entities.html5 and html's invalid character references and code points.
//
//go:embed html.json
var htmlJSON []byte

var (
	html5         = map[string]string{}
	invalidRefs   = map[int64]string{}
	invalidPoints = map[int64]bool{}
)

func init() {
	var t struct {
		HTML5           [][2]string `json:"html5"`
		InvalidCharrefs [][]any     `json:"invalid_charrefs"`
		InvalidPoints   []int64     `json:"invalid_codepoints"`
	}
	if err := json.Unmarshal(htmlJSON, &t); err != nil {
		panic(err)
	}
	for _, e := range t.HTML5 {
		html5[e[0]] = e[1]
	}
	for _, e := range t.InvalidCharrefs {
		invalidRefs[int64(e[0].(float64))] = e[1].(string)
	}
	for _, n := range t.InvalidPoints {
		invalidPoints[n] = true
	}
}

var charref = regexp.MustCompile(`&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)`)

// Unescape is html.unescape: HTML 5's named and numeric character references as Python reads them (a control
// character or noncharacter by number is dropped, a surrogate or a number past Unicode is U+FFFD).
func Unescape(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	return charref.ReplaceAllStringFunc(s, func(m string) string {
		ref := m[1:]
		if ref[0] == '#' {
			digits, base := strings.TrimRight(ref[1:], ";"), int64(10)
			if ref[1] == 'x' || ref[1] == 'X' {
				digits, base = strings.TrimRight(ref[2:], ";"), 16
			}
			num, big := int64(0), false
			for _, c := range digits {
				num = num*base + int64(strings.IndexRune("0123456789abcdef", c|0x20))
				if num > 0x10FFFF {
					big = true
					break
				}
			}
			if !big {
				if r, ok := invalidRefs[num]; ok {
					return r
				}
			}
			if big || 0xD800 <= num && num <= 0xDFFF {
				return "�"
			}
			if invalidPoints[num] {
				return ""
			}
			return string(rune(num))
		}
		if v, ok := html5[ref]; ok {
			return v
		}
		rs := []rune(ref) // the longest name that is one, as the standard reads it
		for x := len(rs) - 1; x > 1; x-- {
			if v, ok := html5[string(rs[:x])]; ok {
				return v + string(rs[x:])
			}
		}
		return "&" + ref
	})
}
