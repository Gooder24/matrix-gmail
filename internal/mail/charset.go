package mail

import (
	_ "embed"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/korean"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	xunicode "golang.org/x/text/encoding/unicode"
	"golang.org/x/text/encoding/unicode/utf32"
	"golang.org/x/text/transform"
)

// charsets.json is Python 3.13's codec registry as the Python bridge saw it (dumped by overenie's codecs_dump.py):
// encodings.aliases, each encodings module's codec name and the 256 characters of every single-byte codec, U+FFFD
// where Python's errors="replace" put one.
//
//go:embed charsets.json
var charsetsJSON []byte

var registry struct {
	Aliases map[string]string `json:"aliases"`
	Modules map[string]string `json:"modules"`
	Single  map[string]string `json:"single"`
}

// multi are Python's multi-byte text codecs by codec name, decoded by the nearest x/text decoder. nil ones decode as
// UTF-8 (Python knows them, so they are no unknown charset). "undefined" always fails in Python, so it is unknown.
var multi = map[string]encoding.Encoding{
	"utf-8": xunicode.UTF8, "utf-8-sig": xunicode.UTF8BOM,
	"utf-16":    xunicode.UTF16(xunicode.LittleEndian, xunicode.UseBOM),
	"utf-16-le": xunicode.UTF16(xunicode.LittleEndian, xunicode.IgnoreBOM),
	"utf-16-be": xunicode.UTF16(xunicode.BigEndian, xunicode.IgnoreBOM),
	"utf-32":    utf32.UTF32(utf32.LittleEndian, utf32.UseBOM),
	"utf-32-le": utf32.UTF32(utf32.LittleEndian, utf32.IgnoreBOM),
	"utf-32-be": utf32.UTF32(utf32.BigEndian, utf32.IgnoreBOM),
	"big5":      dbcs("big5"), "big5hkscs": traditionalchinese.Big5, "cp950": dbcs("cp950"),
	"cp932": japanese.ShiftJIS, "shift_jis": japanese.ShiftJIS, "shift_jis_2004": japanese.ShiftJIS,
	"shift_jisx0213": japanese.ShiftJIS, "euc_jp": japanese.EUCJP, "euc_jis_2004": japanese.EUCJP,
	"euc_jisx0213": japanese.EUCJP, "iso2022_jp": japanese.ISO2022JP, "iso2022_jp_1": japanese.ISO2022JP,
	"iso2022_jp_2": japanese.ISO2022JP, "iso2022_jp_2004": japanese.ISO2022JP, "iso2022_jp_3": japanese.ISO2022JP,
	"iso2022_jp_ext": japanese.ISO2022JP, "cp949": dbcs("cp949"), "euc_kr": dbcs("euc_kr"), "johab": korean.EUCKR,
	"gb2312": dbcs("gb2312"), "gbk": dbcs("gbk"), "gb18030": simplifiedchinese.GB18030,
	"hz":         simplifiedchinese.HZGB2312,
	"iso2022_kr": nil, "utf-7": nil, "idna": nil, "punycode": nil, "unicode-escape": nil,
}

var tables = map[string]*table{}

func init() {
	if err := json.Unmarshal(charsetsJSON, &registry); err != nil {
		panic(err)
	}
	for name, chars := range registry.Single {
		var t table
		i := 0
		for _, r := range chars {
			t[i] = r
			i++
		}
		if i != 256 {
			panic("charsets.json: " + name + " is not 256 characters")
		}
		tables[name] = &t
	}
}

// ErrCharset is a charset Python's codecs would not know (LookupError).
var ErrCharset = errors.New("mail: unknown charset")

// normalize is encodings.normalize_encoding after CPython's lower-casing: runs of characters that are no letter,
// digit or dot become one "_", none at either end, non-ASCII letters dropped.
func normalize(label string) string {
	var b strings.Builder
	punct := false
	for _, c := range label {
		if c == '.' || unicode.IsLetter(c) || unicode.IsDigit(c) || unicode.IsNumber(c) {
			if punct && b.Len() > 0 {
				b.WriteByte('_')
			}
			if c < utf8.RuneSelf {
				b.WriteRune(unicode.ToLower(c))
			}
			punct = false
		} else {
			punct = true
		}
	}
	return b.String()
}

// Charset finds the decoder Python's codecs.lookup would find for a charset name, or ErrCharset.
func Charset(label string) (encoding.Encoding, error) {
	norm := normalize(label)
	names := []string{norm}
	if a, ok := registry.Aliases[norm]; ok {
		names = []string{a, norm}
	} else if a, ok := registry.Aliases[strings.ReplaceAll(norm, ".", "_")]; ok {
		names = []string{a, norm}
	}
	for _, mod := range names {
		if mod == "" || strings.Contains(mod, ".") {
			continue
		}
		codec, ok := registry.Modules[mod]
		if !ok {
			continue
		}
		if t, ok := tables[codec]; ok {
			return t, nil
		}
		if e, ok := multi[codec]; ok {
			if e == nil {
				return xunicode.UTF8, nil
			}
			return e, nil
		}
		return nil, ErrCharset // a bytes-to-bytes codec (base64, zlib) or "undefined"
	}
	return nil, ErrCharset
}

// table is a single-byte codec: one character per byte.
type table [256]rune

func (t *table) NewDecoder() *encoding.Decoder { return &encoding.Decoder{Transformer: tableDec{t}} }
func (t *table) NewEncoder() *encoding.Encoder { return encoding.Nop.NewEncoder() }

type tableDec struct{ t *table }

func (tableDec) Reset() {}

func (d tableDec) Transform(dst, src []byte, atEOF bool) (int, int, error) {
	nDst, nSrc := 0, 0
	for nSrc < len(src) {
		r := d.t[src[nSrc]]
		if nDst+utf8.RuneLen(r) > len(dst) {
			return nDst, nSrc, transform.ErrShortDst
		}
		nDst += utf8.EncodeRune(dst[nDst:], r)
		nSrc++
	}
	return nDst, nSrc, nil
}
