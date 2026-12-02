package mail

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	xunicode "golang.org/x/text/encoding/unicode"
)

// This file reads address headers the way Python's email package (policy.default) did for the Python bridge: str()
// of a From header comes from email._header_value_parser's address list (its recovery from broken headers included),
// and parseaddr() from email._parseaddr's older parser in its strict mode. Names and order follow the Python.

// tok is a node of the parse tree: a terminal (its text) or a list of tokens.
type tok struct {
	typ   string // Python's token_type; a mailbox with trailing junk changes it, not its class
	class string // the Python class where it matters: Mailbox, InvalidMailbox, Group
	term  bool
	ws    bool // WhiteSpaceTerminal and WhiteSpaceTokenList: value " "
	ewws  bool // EWWhiteSpaceTerminal: value "" and str ""
	s     string
	kids  []*tok
}

var (
	errParse     = errors.New("header parse error")
	errInvalidEW = errors.New("encoded word format invalid") // Python's _InvalidEwError, a kind of parse error
)

func terminal(s, typ string) *tok { return &tok{typ: typ, term: true, s: s} }
func list(typ string, kids ...*tok) *tok {
	return &tok{typ: typ, kids: kids}
}

func (t *tok) add(k ...*tok) { t.kids = append(t.kids, k...) }

// prepend is Python's token[:0] = [leader].
func (t *tok) prepend(k *tok) { t.kids = append([]*tok{k}, t.kids...) }

func (t *tok) value() string {
	switch {
	case t.term && t.ewws:
		return ""
	case t.term && t.ws:
		return " "
	case t.term:
		return t.s
	case t.ws:
		return " "
	}
	switch t.typ {
	case "bare-quoted-string":
		return t.str(true)
	case "local-part":
		if t.kids[0].typ == "quoted-string" {
			return t.kids[0].quotedValue()
		}
		return t.kids[0].value()
	case "addr-spec":
		if len(t.kids) < 3 {
			return t.kids[0].value()
		}
		return strings.TrimRightFunc(t.kids[0].value(), isPySpace) + t.kids[1].value() +
			strings.TrimLeftFunc(t.kids[2].value(), isPySpace)
	}
	var b strings.Builder
	for _, k := range t.kids {
		b.WriteString(k.value())
	}
	return b.String()
}

func (t *tok) quotedValue() string {
	var b strings.Builder
	for _, k := range t.kids {
		if k.typ == "bare-quoted-string" {
			b.WriteString(k.str(false))
		} else {
			b.WriteString(k.value())
		}
	}
	return b.String()
}

// str is Python's str(token); inner leaves a bare quoted string unquoted (its value).
func (t *tok) str(inner bool) string {
	if t.term {
		if t.ewws {
			return ""
		}
		return t.s
	}
	var b strings.Builder
	switch t.typ {
	case "comment":
		b.WriteString("(")
		for _, k := range t.kids {
			if k.typ == "comment" {
				b.WriteString(k.str(false))
			} else {
				b.WriteString(strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`).Replace(k.str(false)))
			}
		}
		b.WriteString(")")
		return b.String()
	}
	for _, k := range t.kids {
		b.WriteString(k.str(false))
	}
	if t.typ == "bare-quoted-string" && !inner {
		return quoteString(b.String())
	}
	return b.String()
}

func quoteString(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

const (
	wsp         = " \t"
	cfwsLeader  = " \t("
	specials    = `()<>@,:;."[]` + `\`
	atomEnds    = specials + wsp
	dotAtomEnds = `()<>@,:;"[]\` + wsp
	phraseEnds  = `)<>@,:;[]\`
)

func in(set string, s string) bool { return s != "" && strings.IndexByte(set, s[0]) >= 0 }

// getFWS: the whitespace at the start (Python's lstrip, every kind of whitespace).
func getFWS(v string) (*tok, string) {
	rest := strings.TrimLeftFunc(v, isPySpace)
	t := terminal(v[:len(v)-len(rest)], "fws")
	t.ws = true
	return t, rest
}

// wspSplit is _wsp_splitter(v, 1) joined back: the text before the first run of spaces and tabs, and the rest.
func wspSplit(v string) (string, string) {
	if i := strings.IndexAny(v, wsp); i >= 0 {
		return v[:i], v[i:]
	}
	return v, ""
}

var qByte = regexp.MustCompile(`=([a-fA-F0-9]{2})`)

func decodeQ(s string) []byte {
	s = strings.ReplaceAll(s, "_", " ")
	return []byte(qByte.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.ParseUint(m[1:], 16, 8)
		return string([]byte{byte(n)})
	}))
}

// decodeB is _encoded_words.decode_b: strict with the padding fixed, then non-alphabet characters skipped, then
// with "==" added; failing all three, the text as it is.
func decodeB(s []byte) []byte {
	padded := s
	if pad := len(s) % 4; pad != 0 {
		padded = append(append([]byte(nil), s...), "==="[:4-pad]...)
	}
	if out, ok := a2bBase64(padded, true); ok {
		return out
	}
	if out, ok := a2bBase64(s, false); ok {
		return out
	}
	if out, ok := a2bBase64(append(append([]byte(nil), s...), "=="...), false); ok {
		return out
	}
	return s
}

var b64 = func() (t [256]byte) {
	for i := range t {
		t[i] = 0xff
	}
	for i, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" {
		t[c] = byte(i)
	}
	return
}()

// a2bBase64 is CPython's binascii.a2b_base64 (strict_mode as b64decode's validate): false where it raised.
func b64After(s []byte) bool {
	for _, c := range s {
		if b64[c] < 64 {
			return true
		}
	}
	return false
}

func a2bBase64(s []byte, strict bool) ([]byte, bool) {
	if strict && len(s) > 0 && s[0] == '=' {
		return nil, false
	}
	out := make([]byte, 0, len(s)*3/4)
	quad, pads := 0, 0
	var left byte
	padding := false
	for i, c := range s {
		if c == '=' {
			padding = true
			if strict && quad == 0 {
				return nil, false
			}
			if quad >= 2 {
				pads++
				if quad+pads >= 4 {
					if strict && i+1 < len(s) {
						return nil, false
					}
					if strict || !b64After(s[i+1:]) {
						return out, true
					}
					// Debian's Python 3.13.5 reads on past a padding that more base64 follows, as if it were not
					// there: "Zg==Zg==" is f\x06`.
					continue
				}
			}
			continue
		}
		v := b64[c]
		if v >= 64 {
			if strict {
				return nil, false
			}
			continue
		}
		if strict && padding {
			return nil, false
		}
		pads = 0
		switch quad {
		case 0:
			quad, left = 1, v
		case 1:
			quad = 2
			out = append(out, left<<2|v>>4)
			left = v & 0x0f
		case 2:
			quad = 3
			out = append(out, left<<4|v>>2)
			left = v & 0x03
		case 3:
			quad = 0
			out = append(out, left<<6|v)
			left = 0
		}
	}
	return out, quad == 0
}

// decodeWord is _encoded_words.decode of "=?charset?q|b?text?=": false where Python raised ValueError or KeyError.
func decodeWord(word string) (string, bool) {
	f := strings.Split(word, "?")
	if len(f) != 5 {
		return "", false
	}
	cs, _, _ := strings.Cut(f[1], "*")
	for i := 0; i < len(f[3]); i++ {
		if f[3][i] >= 0x80 {
			return "", false // encode('ascii') fails: a UnicodeEncodeError, which is a ValueError
		}
	}
	var raw []byte
	switch strings.ToLower(f[2]) {
	case "q":
		raw = decodeQ(f[3])
	case "b":
		raw = decodeB([]byte(f[3]))
	default:
		return "", false
	}
	return decodeEscaped(cs, raw), true
}

// decodeEscaped is a header word's bytes.decode(charset), or with errors="surrogateescape" where that fails: bytes
// it cannot read stay as they are (Python's lone surrogates), and the header's text, once whole, reads them as UTF-8
// with replacement (_sanitize). An unknown charset reads as ASCII the same way.
func decodeEscaped(cs string, raw []byte) string {
	enc, err := Charset(cs)
	if err != nil {
		return string(raw)
	}
	if t, ok := enc.(*table); ok {
		var b strings.Builder
		for _, c := range raw {
			if r := t[c]; r != utf8.RuneError {
				b.WriteRune(r)
			} else {
				b.WriteByte(c)
			}
		}
		return b.String()
	}
	if enc == xunicode.UTF8 {
		return string(raw)
	}
	return DecodeBytes(enc, raw)
}

// sanitize is utils._sanitize: kept bytes read as UTF-8, U+FFFD where they are not.
func sanitize(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return UTF8Replace([]byte(s))
}

func isHex(c byte) bool { return strings.IndexByte("0123456789abcdefABCDEF", c) >= 0 }

func getEncodedWord(v string) (*tok, string, error) {
	if !strings.HasPrefix(v, "=?") {
		return nil, v, errParse
	}
	inner := v[2:]
	i := strings.Index(inner, "?=")
	if i < 0 {
		return nil, v, errParse
	}
	word, rest := inner[:i], inner[i+2:]
	if len(rest) > 1 && isHex(rest[0]) && isHex(rest[1]) && strings.Count(word, "?") < 2 {
		if j := strings.Index(rest, "?="); j >= 0 {
			word, rest = word+"?="+rest[:j], rest[j+2:]
		} else {
			word, rest = word+"?="+rest, ""
		}
	}
	text, ok := decodeWord("=?" + word + "?=")
	if !ok {
		return nil, v, errInvalidEW
	}
	ew := list("encoded-word")
	for text != "" {
		if in(wsp, text) {
			var t *tok
			t, text = getFWS(text)
			ew.add(t)
			continue
		}
		chars, more := wspSplit(text)
		ew.add(terminal(chars, "vtext"))
		text = more
	}
	return ew, rest, nil
}

// ptextToEnd is _get_ptext_to_endchars: text up to an end character, quoted pairs unquoted.
func ptextToEnd(v, ends string) (string, string, bool) {
	if v == "" {
		return "", "", false
	}
	frag, rest := wspSplit(v)
	var b strings.Builder
	escape, hadQP := false, false
	pos := len(frag)
	for i, c := range frag {
		if c == '\\' {
			if escape {
				escape, hadQP = false, true
			} else {
				escape = true
				continue
			}
		}
		if escape {
			escape = false
		} else if c < utf8.RuneSelf && strings.ContainsRune(ends, c) {
			pos = i
			break
		}
		b.WriteRune(c)
	}
	return b.String(), frag[pos:] + rest, hadQP
}

func getQContent(v string) (*tok, string) {
	s, rest, _ := ptextToEnd(v, `"`)
	return terminal(s, "ptext"), rest
}

func getAtext(v string) (*tok, string, error) {
	n := 0
	for n < len(v) && strings.IndexByte(atomEnds, v[n]) < 0 {
		n++
	}
	if n == 0 {
		return nil, v, errParse
	}
	return terminal(v[:n], "atext"), v[n:], nil
}

func getBareQuotedString(v string) (*tok, string, error) {
	if v == "" || v[0] != '"' {
		return nil, v, errParse
	}
	q := list("bare-quoted-string")
	v = v[1:]
	if v != "" && v[0] == '"' {
		var t *tok
		t, v = getQContent(v)
		q.add(t)
	}
	for v != "" && v[0] != '"' {
		var t *tok
		switch {
		case in(wsp, v):
			t, v = getFWS(v)
		case strings.HasPrefix(v, "=?"):
			ew, rest, err := getEncodedWord(v)
			if err != nil {
				t, v = getQContent(v)
			} else {
				t, v = ew, rest
				if n := len(q.kids); n > 1 && q.kids[n-1].typ == "fws" && q.kids[n-2].typ == "encoded-word" {
					q.kids[n-1].ewws = true
				}
			}
		default:
			t, v = getQContent(v)
		}
		q.add(t)
	}
	if v == "" {
		return q, v, nil
	}
	return q, v[1:], nil
}

func getComment(v string) (*tok, string, error) {
	if v != "" && v[0] != '(' {
		return nil, v, errParse
	}
	c := list("comment")
	c.ws = true
	v = v[1:]
	for v != "" && v[0] != ')' {
		var t *tok
		switch {
		case in(wsp, v):
			t, v = getFWS(v)
		case v[0] == '(':
			t, v, _ = getComment(v)
		default:
			var s string
			s, v, _ = ptextToEnd(v, "()")
			t = terminal(s, "ptext")
			t.ws = true
		}
		c.add(t)
	}
	if v == "" {
		return c, v, nil
	}
	return c, v[1:], nil
}

func getCFWS(v string) (*tok, string) {
	c := list("cfws")
	c.ws = true
	for in(cfwsLeader, v) {
		var t *tok
		if in(wsp, v) {
			t, v = getFWS(v)
		} else {
			t, v, _ = getComment(v)
		}
		c.add(t)
	}
	return c, v
}

func getQuotedString(v string) (*tok, string, error) {
	q := list("quoted-string")
	if in(cfwsLeader, v) {
		var t *tok
		t, v = getCFWS(v)
		q.add(t)
	}
	t, v, err := getBareQuotedString(v)
	if err != nil {
		return nil, v, err
	}
	q.add(t)
	if in(cfwsLeader, v) {
		t, v = getCFWS(v)
		q.add(t)
	}
	return q, v, nil
}

func getAtom(v string) (*tok, string, error) {
	a := list("atom")
	if in(cfwsLeader, v) {
		var t *tok
		t, v = getCFWS(v)
		a.add(t)
	}
	if in(atomEnds, v) {
		return nil, v, errParse
	}
	var t *tok
	var err error
	if strings.HasPrefix(v, "=?") {
		var rest string
		if t, rest, err = getEncodedWord(v); err == nil {
			v = rest
		} else {
			t, v, err = getAtext(v)
		}
	} else {
		t, v, err = getAtext(v)
	}
	if err != nil {
		return nil, v, err
	}
	a.add(t)
	if in(cfwsLeader, v) {
		t, v = getCFWS(v)
		a.add(t)
	}
	return a, v, nil
}

var dot = terminal(".", "dot")

func getDotAtomText(v string) (*tok, string, error) {
	d := list("dot-atom-text")
	if v == "" || in(atomEnds, v) {
		return nil, v, errParse
	}
	for v != "" && !in(atomEnds, v) {
		t, rest, err := getAtext(v)
		if err != nil {
			return nil, v, err
		}
		d.add(t)
		v = rest
		if v != "" && v[0] == '.' {
			d.add(dot)
			v = v[1:]
		}
	}
	if d.kids[len(d.kids)-1] == dot {
		return nil, v, errParse
	}
	return d, v, nil
}

func getDotAtom(v string) (*tok, string, error) {
	d := list("dot-atom")
	if in(cfwsLeader, v) {
		var t *tok
		t, v = getCFWS(v)
		d.add(t)
	}
	var t *tok
	var err error
	if strings.HasPrefix(v, "=?") {
		var rest string
		if t, rest, err = getEncodedWord(v); err == nil {
			v = rest
		} else {
			t, v, err = getDotAtomText(v)
		}
	} else {
		t, v, err = getDotAtomText(v)
	}
	if err != nil {
		return nil, v, err
	}
	d.add(t)
	if in(cfwsLeader, v) {
		t, v = getCFWS(v)
		d.add(t)
	}
	return d, v, nil
}

func getWord(v string) (*tok, string, error) {
	var leader *tok
	if in(cfwsLeader, v) {
		leader, v = getCFWS(v)
	}
	if v == "" {
		return nil, v, errParse
	}
	var t *tok
	var err error
	switch {
	case v[0] == '"':
		t, v, err = getQuotedString(v)
	case in(specials, v):
		return nil, v, errParse
	default:
		t, v, err = getAtom(v)
	}
	if err != nil {
		return nil, v, err
	}
	if leader != nil {
		t.prepend(leader)
	}
	return t, v, nil
}

func getPhrase(v string) (*tok, string, error) {
	p := list("phrase")
	if t, rest, err := getWord(v); err == nil {
		p.add(t)
		v = rest
	}
	for v != "" && !in(phraseEnds, v) {
		if v[0] == '.' {
			p.add(dot)
			v = v[1:]
			continue
		}
		t, rest, err := getWord(v)
		if err != nil {
			if !in(cfwsLeader, v) {
				return nil, v, err
			}
			t, rest = getCFWS(v)
		}
		p.add(t)
		v = rest
	}
	return p, v, nil
}

func getLocalPart(v string) (*tok, string, error) {
	lp := list("local-part")
	var leader *tok
	if in(cfwsLeader, v) {
		leader, v = getCFWS(v)
	}
	if v == "" {
		return nil, v, errParse
	}
	t, rest, err := getDotAtom(v)
	if err != nil {
		t, rest, err = getWord(v)
		if err != nil {
			if v[0] != '\\' && in(phraseEnds, v) {
				return nil, v, err
			}
			t, rest = list(""), v
		}
	}
	v = rest
	if leader != nil {
		t.prepend(leader)
	}
	lp.add(t)
	if v != "" && (v[0] == '\\' || !in(phraseEnds, v)) {
		obs, rest, err := getObsLocalPart(lp.str(false) + v)
		if err != nil {
			return nil, v, err
		}
		v = rest
		lp.kids[0] = obs
	}
	return lp, v, nil
}

func getObsLocalPart(v string) (*tok, string, error) {
	o := list("obs-local-part")
	for v != "" && (v[0] == '\\' || !in(phraseEnds, v)) {
		if v[0] == '.' {
			o.add(dot)
			v = v[1:]
			continue
		}
		if v[0] == '\\' {
			o.add(terminal(`\`, "misplaced-special"))
			v = v[1:]
			continue
		}
		t, rest, err := getWord(v)
		if err != nil {
			if !in(cfwsLeader, v) {
				return nil, v, err
			}
			t, rest = getCFWS(v)
		}
		o.add(t)
		v = rest
	}
	if len(o.kids) == 0 {
		return nil, v, errParse
	}
	return o, v, nil
}

func getDomainLiteral(v string) (*tok, string, error) {
	d := list("domain-literal")
	if in(cfwsLeader, v) {
		var t *tok
		t, v = getCFWS(v)
		d.add(t)
	}
	if v == "" || v[0] != '[' {
		return nil, v, errParse
	}
	v = v[1:]
	d.add(terminal("[", "domain-literal-start"))
	early := func() bool {
		if v != "" {
			return false
		}
		d.add(terminal("]", "domain-literal-end"))
		return true
	}
	if early() {
		return d, v, nil
	}
	if in(wsp, v) {
		var t *tok
		t, v = getFWS(v)
		d.add(t)
	}
	var s string
	s, v, _ = ptextToEnd(v, "[]")
	d.add(terminal(s, "ptext"))
	if early() {
		return d, v, nil
	}
	if in(wsp, v) {
		var t *tok
		t, v = getFWS(v)
		d.add(t)
	}
	if early() {
		return d, v, nil
	}
	if v[0] != ']' {
		return nil, v, errParse
	}
	d.add(terminal("]", "domain-literal-end"))
	v = v[1:]
	if in(cfwsLeader, v) {
		var t *tok
		t, v = getCFWS(v)
		d.add(t)
	}
	return d, v, nil
}

func getDomain(v string) (*tok, string, error) {
	d := list("domain")
	var leader *tok
	if in(cfwsLeader, v) {
		leader, v = getCFWS(v)
	}
	if v == "" {
		return nil, v, errParse
	}
	if v[0] == '[' {
		t, rest, err := getDomainLiteral(v)
		if err != nil {
			return nil, v, err
		}
		if leader != nil {
			t.prepend(leader)
		}
		d.add(t)
		return d, rest, nil
	}
	t, rest, err := getDotAtom(v)
	if err != nil {
		if t, rest, err = getAtom(v); err != nil {
			return nil, v, err
		}
	}
	v = rest
	if v != "" && v[0] == '@' {
		return nil, v, errParse
	}
	if leader != nil {
		t.prepend(leader)
	}
	d.add(t)
	if v != "" && v[0] == '.' {
		if d.kids[0].typ == "dot-atom" {
			d.kids = append([]*tok(nil), d.kids[0].kids...)
		}
		for v != "" && v[0] == '.' {
			d.add(dot)
			a, rest, err := getAtom(v[1:])
			if err != nil {
				return nil, v, err
			}
			d.add(a)
			v = rest
		}
	}
	return d, v, nil
}

func getAddrSpec(v string) (*tok, string, error) {
	a := list("addr-spec")
	t, v, err := getLocalPart(v)
	if err != nil {
		return nil, v, err
	}
	a.add(t)
	if v == "" || v[0] != '@' {
		return a, v, nil
	}
	a.add(terminal("@", "address-at-symbol"))
	t, v, err = getDomain(v[1:])
	if err != nil {
		return nil, v, err
	}
	a.add(t)
	return a, v, nil
}

func getObsRoute(v string) (*tok, string, error) {
	r := list("obs-route")
	for v != "" && (v[0] == ',' || in(cfwsLeader, v)) {
		if in(cfwsLeader, v) {
			var t *tok
			t, v = getCFWS(v)
			r.add(t)
		} else {
			r.add(terminal(",", "list-separator"))
			v = v[1:]
		}
	}
	if v == "" || v[0] != '@' {
		return nil, v, errParse
	}
	r.add(terminal("@", "route-component-marker"))
	t, v, err := getDomain(v[1:])
	if err != nil {
		return nil, v, err
	}
	r.add(t)
	for v != "" && v[0] == ',' {
		r.add(terminal(",", "list-separator"))
		v = v[1:]
		if v == "" {
			break
		}
		if in(cfwsLeader, v) {
			t, v = getCFWS(v)
			r.add(t)
		}
		if v == "" {
			break
		}
		if v[0] == '@' {
			r.add(terminal("@", "route-component-marker"))
			if t, v, err = getDomain(v[1:]); err != nil {
				return nil, v, err
			}
			r.add(t)
		}
	}
	if v == "" || v[0] != ':' {
		return nil, v, errParse
	}
	r.add(terminal(":", "end-of-obs-route-marker"))
	return r, v[1:], nil
}

func getAngleAddr(v string) (*tok, string, error) {
	a := list("angle-addr")
	if in(cfwsLeader, v) {
		var t *tok
		t, v = getCFWS(v)
		a.add(t)
	}
	if v == "" || v[0] != '<' {
		return nil, v, errParse
	}
	a.add(terminal("<", "angle-addr-start"))
	v = v[1:]
	if v != "" && v[0] == '>' {
		a.add(terminal(">", "angle-addr-end"))
		return a, v[1:], nil
	}
	t, rest, err := getAddrSpec(v)
	if err != nil {
		route, rest2, err := getObsRoute(v)
		if err != nil {
			return nil, v, errParse
		}
		a.add(route)
		if t, rest, err = getAddrSpec(rest2); err != nil {
			return nil, v, err
		}
	}
	a.add(t)
	v = rest
	if v != "" && v[0] == '>' {
		v = v[1:]
	}
	a.add(terminal(">", "angle-addr-end"))
	if in(cfwsLeader, v) {
		t, v = getCFWS(v)
		a.add(t)
	}
	return a, v, nil
}

func getDisplayName(v string) (*tok, string, error) {
	p, v, err := getPhrase(v)
	if err != nil {
		return nil, v, err
	}
	return &tok{typ: "display-name", kids: p.kids}, v, nil
}

func getNameAddr(v string) (*tok, string, error) {
	n := list("name-addr")
	var leader *tok
	if v == "" {
		return nil, v, errParse
	}
	if in(cfwsLeader, v) {
		leader, v = getCFWS(v)
		if v == "" {
			return nil, v, errParse
		}
	}
	if v[0] != '<' {
		if in(phraseEnds, v) {
			return nil, v, errParse
		}
		t, rest, err := getDisplayName(v)
		if err != nil {
			return nil, v, err
		}
		v = rest
		if v == "" {
			return nil, v, errParse
		}
		if leader != nil {
			if len(t.kids) > 0 && !t.kids[0].term {
				t.kids[0].prepend(leader)
			} else {
				t.prepend(leader)
			}
			leader = nil
		}
		n.add(t)
	}
	t, v, err := getAngleAddr(v)
	if err != nil {
		return nil, v, err
	}
	if leader != nil {
		t.prepend(leader)
	}
	n.add(t)
	return n, v, nil
}

func getMailbox(v string) (*tok, string, error) {
	m := &tok{typ: "mailbox", class: "Mailbox"}
	t, rest, err := getNameAddr(v)
	if err != nil {
		if t, rest, err = getAddrSpec(v); err != nil {
			return nil, v, errParse
		}
	}
	m.add(t)
	return m, rest, nil
}

func getInvalidMailbox(v, ends string) (*tok, string) {
	m := &tok{typ: "invalid-mailbox", class: "InvalidMailbox"}
	for v != "" && !in(ends, v) {
		if in(phraseEnds, v) {
			m.add(terminal(v[:1], "misplaced-special"))
			v = v[1:]
			continue
		}
		p, rest, err := getPhrase(v)
		if err != nil {
			// Python's get_phrase raises only for a special get_word refuses; that one becomes a misplaced special
			m.add(terminal(v[:1], "misplaced-special"))
			v = v[1:]
			continue
		}
		m.add(p)
		v = rest
	}
	return m, v
}

func getMailboxList(v string) (*tok, string) {
	ml := list("mailbox-list")
	for v != "" && v[0] != ';' {
		if t, rest, err := getMailbox(v); err == nil {
			ml.add(t)
			v = rest
		} else if in(cfwsLeader, v) {
			var leader *tok
			leader, v = getCFWS(v)
			if v == "" || in(",;", v) {
				ml.add(leader)
			} else {
				t, rest := getInvalidMailbox(v, ",;")
				t.prepend(leader)
				ml.add(t)
				v = rest
			}
		} else if v[0] != ',' {
			t, rest := getInvalidMailbox(v, ",;")
			ml.add(t)
			v = rest
		}
		if v != "" && !in(",;", v) {
			last := ml.kids[len(ml.kids)-1]
			last.typ = "invalid-mailbox"
			t, rest := getInvalidMailbox(v, ",;")
			last.add(t.kids...)
			v = rest
		}
		if v != "" && v[0] == ',' {
			ml.add(terminal(",", "list-separator"))
			v = v[1:]
		}
	}
	return ml, v
}

func (t *tok) allMailboxes() []*tok {
	var out []*tok
	switch t.typ {
	case "mailbox-list":
		for _, k := range t.kids {
			if k.typ == "mailbox" || k.typ == "invalid-mailbox" {
				out = append(out, k)
			}
		}
	case "group-list":
		if len(t.kids) > 0 && t.kids[0].typ == "mailbox-list" {
			return t.kids[0].allMailboxes()
		}
	case "group":
		if len(t.kids) > 2 && t.kids[2].typ == "group-list" {
			return t.kids[2].allMailboxes()
		}
	case "address":
		k := t.kids[0]
		if k.class == "Group" {
			return k.allMailboxes()
		}
		return []*tok{k}
	}
	return out
}

func getGroupList(v string) (*tok, string) {
	g := list("group-list")
	if v == "" {
		return g, v
	}
	var leader *tok
	if in(cfwsLeader, v) {
		leader, v = getCFWS(v)
		if v == "" || v[0] == ';' {
			g.add(leader)
			return g, v
		}
	}
	ml, v := getMailboxList(v)
	if len(ml.allMailboxes()) == 0 {
		if leader != nil {
			g.add(leader)
		}
		g.add(ml.kids...)
		return g, v
	}
	if leader != nil {
		ml.prepend(leader)
	}
	g.add(ml)
	return g, v
}

func getGroup(v string) (*tok, string, error) {
	g := &tok{typ: "group", class: "Group"}
	t, v, err := getDisplayName(v)
	if err != nil {
		return nil, v, err
	}
	if v == "" || v[0] != ':' {
		return nil, v, errParse
	}
	g.add(t, terminal(":", "group-display-name-terminator"))
	v = v[1:]
	if v != "" && v[0] == ';' {
		g.add(terminal(";", "group-terminator"))
		return g, v[1:], nil
	}
	gl, v := getGroupList(v)
	g.add(gl)
	if v != "" && v[0] != ';' {
		return nil, v, errParse
	}
	g.add(terminal(";", "group-terminator"))
	if v != "" {
		v = v[1:]
	}
	if in(cfwsLeader, v) {
		var c *tok
		c, v = getCFWS(v)
		g.add(c)
	}
	return g, v, nil
}

func getAddress(v string) (*tok, string, error) {
	t, rest, err := getGroup(v)
	if err != nil {
		if t, rest, err = getMailbox(v); err != nil {
			return nil, v, errParse
		}
	}
	return list("address", t), rest, nil
}

func getAddressList(v string) *tok {
	al := list("address-list")
	for v != "" {
		if t, rest, err := getAddress(v); err == nil {
			al.add(t)
			v = rest
		} else if in(cfwsLeader, v) {
			var leader *tok
			leader, v = getCFWS(v)
			if v == "" || v[0] == ',' {
				al.add(leader)
			} else {
				t, rest := getInvalidMailbox(v, ",")
				t.prepend(leader)
				al.add(list("address", t))
				v = rest
			}
		} else if v[0] != ',' {
			t, rest := getInvalidMailbox(v, ",")
			al.add(list("address", t))
			v = rest
		}
		if v != "" && v[0] != ',' {
			if last := al.kids[len(al.kids)-1]; last.typ == "address" {
				box := last.kids[0]
				box.typ = "invalid-mailbox"
				t, rest := getInvalidMailbox(v, ",")
				box.add(t.kids...)
				v = rest
			} else {
				_, v = getInvalidMailbox(v, ",")
			}
		}
		if v != "" {
			al.add(terminal(",", "list-separator"))
			v = v[1:]
		}
	}
	return al
}

// displayName is DisplayName.display_name: its value without the whitespace or comments at either end.
func (t *tok) displayName() string {
	res := append([]*tok(nil), t.kids...)
	if len(res) == 0 {
		return ""
	}
	if res[0].typ == "cfws" {
		res = res[1:]
	} else if !res[0].term && len(res[0].kids) > 0 && res[0].kids[0].typ == "cfws" {
		res[0] = list("", res[0].kids[1:]...)
	}
	if len(res) == 0 {
		return ""
	}
	last := res[len(res)-1]
	if last.typ == "cfws" {
		res = res[:len(res)-1]
	} else if !last.term && len(last.kids) > 0 && last.kids[len(last.kids)-1].typ == "cfws" {
		res[len(res)-1] = list("", last.kids[:len(last.kids)-1]...)
	}
	return list("", res...).value()
}

// localPart is LocalPart.local_part: the words and dots without whitespace or comments around the dots.
func (t *tok) localPart() string {
	res := []*tok{dot}
	last := dot
	lastTL := false
	for _, k := range append(append([]*tok(nil), t.kids[0].kids...), dot) {
		if k.typ == "cfws" {
			continue
		}
		if lastTL && k.typ == "dot" && len(last.kids) > 0 && last.kids[len(last.kids)-1].typ == "cfws" {
			res[len(res)-1] = list("", last.kids[:len(last.kids)-1]...)
		}
		isTL := !k.term
		if isTL && last.typ == "dot" && len(k.kids) > 0 && k.kids[0].typ == "cfws" {
			res = append(res, list("", k.kids[1:]...))
		} else {
			res = append(res, k)
		}
		last = res[len(res)-1]
		lastTL = isTL
	}
	return list("", res[1:len(res)-1]...).value()
}

// box is a mailbox's (display name, local part, domain), each "" where Python had None.
func (t *tok) box() (string, string, string) {
	if t.class != "Mailbox" || len(t.kids) == 0 {
		return "", "", ""
	}
	k := t.kids[0]
	name := ""
	spec := k
	if k.typ == "name-addr" {
		if len(k.kids) > 1 {
			name = k.kids[0].displayName()
		}
		spec = nil
		for _, x := range k.kids[len(k.kids)-1].kids {
			if x.typ == "addr-spec" {
				spec = x
				break
			}
		}
		if spec == nil {
			return name, "", ""
		}
	}
	local := spec.kids[0].localPart()
	domain := ""
	if len(spec.kids) >= 3 {
		domain = strings.Join(strings.FieldsFunc(spec.kids[2].value(), isPySpace), "")
	}
	return name, local, domain
}

// pyAddress is headerregistry.Address.__str__.
func pyAddress(name, user, domain string) string {
	spec := user
	if strings.ContainsAny(spec, dotAtomEnds) {
		spec = quoteString(spec)
	}
	if domain != "" {
		spec += "@" + domain
	} else if spec == "" {
		spec = "<>"
	}
	if strings.ContainsAny(name, specials) {
		name = quoteString(name)
	}
	if name != "" {
		if spec == "<>" {
			spec = ""
		}
		return name + " <" + spec + ">"
	}
	return spec
}

// AddressText is str() of an address header's value under policy.default: each address or group as
// headerregistry prints it, joined by ", ", bytes that are no UTF-8 replaced.
func AddressText(v string) string {
	var out []string
	for _, a := range getAddressList(v).kids {
		if a.typ != "address" {
			continue
		}
		var addrs []string
		for _, m := range a.allMailboxes() {
			addrs = append(addrs, pyAddress(m.box()))
		}
		k := a.kids[0]
		if k.class != "Group" {
			if len(addrs) == 1 {
				out = append(out, addrs[0])
			} else {
				out = append(out, "None:"+strings.TrimSuffix(" "+strings.Join(addrs, ", "), " ")+";")
			}
			continue
		}
		disp := k.kids[0].displayName()
		if strings.ContainsAny(disp, specials) {
			disp = quoteString(disp)
		}
		joined := strings.Join(addrs, ", ")
		if joined != "" {
			joined = " " + joined
		}
		out = append(out, disp+":"+joined+";")
	}
	return sanitize(strings.Join(out, ", "))
}

var rfc2047 = regexp.MustCompile(`=\?[^?]*\?[qQbB]\?.*?\?=`)

// UnstructuredText is str() of an unstructured header (Subject) under policy.default: get_unstructured's encoded
// words decoded, whitespace between two of them dropped, the rest as written.
func UnstructuredText(v string) string {
	var toks []*tok
	for v != "" {
		if in(wsp, v) {
			var t *tok
			t, v = getFWS(v)
			toks = append(toks, t)
			continue
		}
		validEW := true
		if strings.HasPrefix(v, "=?") {
			ew, rest, err := getEncodedWord(v)
			if err == errInvalidEW {
				validEW = false
			} else if err == nil {
				haveWS := !(len(toks) > 0 && toks[len(toks)-1].typ != "fws")
				if haveWS && len(toks) > 1 && toks[len(toks)-2].typ == "encoded-word" {
					toks[len(toks)-1].ewws = true
				}
				toks = append(toks, ew)
				v = rest
				continue
			}
		}
		word, rest := wspSplit(v)
		if validEW && rfc2047.MatchString(word) {
			if before, after, _ := strings.Cut(v, "=?"); before != "" {
				word, rest = before, "=?"+after
			}
		}
		toks = append(toks, terminal(word, "utext"))
		v = rest
	}
	return sanitize(list("", toks...).str(false))
}

// addrlist is email._parseaddr.AddrlistClass, which parseaddr() uses.
type addrlist struct {
	f        []rune
	pos      int
	comments []string
}

const (
	alSpecials   = `()<>@,:;."[]`
	alLWS        = " \t"
	alAtomEnds   = alSpecials + " \t\r\n"
	alPhraseEnds = `()<>@,:;"[]` + " \t\r\n"
)

func (a *addrlist) at() rune   { return a.f[a.pos] }
func (a *addrlist) more() bool { return a.pos < len(a.f) }

func (a *addrlist) gotonext() string {
	var ws []rune
	for a.more() {
		c := a.at()
		if strings.ContainsRune(alLWS+"\n\r", c) {
			if c != '\n' && c != '\r' {
				ws = append(ws, c)
			}
			a.pos++
		} else if c == '(' {
			a.comments = append(a.comments, a.getcomment())
		} else {
			break
		}
	}
	return string(ws)
}

func (a *addrlist) getaddrlist() [][2]string {
	var out [][2]string
	for a.more() {
		if ad := a.getaddress(); len(ad) > 0 {
			out = append(out, ad...)
		} else {
			out = append(out, [2]string{"", ""})
		}
	}
	return out
}

func (a *addrlist) getaddress() [][2]string {
	a.comments = nil
	a.gotonext()
	oldpos := a.pos // Python restores its comment list too, but it is the same list object, so nothing changes
	plist := a.getphraselist()
	a.gotonext()
	var ret [][2]string
	switch {
	case !a.more():
		if len(plist) > 0 {
			ret = [][2]string{{strings.Join(a.comments, " "), plist[0]}}
		}
	case strings.ContainsRune(".@", a.at()):
		a.pos = oldpos
		spec := a.getaddrspec()
		ret = [][2]string{{strings.Join(a.comments, " "), spec}}
	case a.at() == ':':
		a.pos++
		for a.more() {
			a.gotonext()
			if a.more() && a.at() == ';' {
				a.pos++
				break
			}
			ret = append(ret, a.getaddress()...)
		}
	case a.at() == '<':
		route := a.getrouteaddr()
		if len(a.comments) > 0 {
			ret = [][2]string{{strings.Join(plist, " ") + " (" + strings.Join(a.comments, " ") + ")", route}}
		} else {
			ret = [][2]string{{strings.Join(plist, " "), route}}
		}
	default:
		if len(plist) > 0 {
			ret = [][2]string{{strings.Join(a.comments, " "), plist[0]}}
		} else if strings.ContainsRune(alSpecials, a.at()) {
			a.pos++
		}
	}
	a.gotonext()
	if a.more() && a.at() == ',' {
		a.pos++
	}
	return ret
}

func (a *addrlist) getrouteaddr() string {
	if a.at() != '<' {
		return ""
	}
	expectRoute := false
	a.pos++
	a.gotonext()
	adlist := ""
	for a.more() {
		switch {
		case expectRoute:
			a.getdomain()
			expectRoute = false
		case a.at() == '>':
			a.pos++
			return adlist
		case a.at() == '@':
			a.pos++
			expectRoute = true
		case a.at() == ':':
			a.pos++
		default:
			adlist = a.getaddrspec()
			a.pos++
			return adlist
		}
		a.gotonext()
	}
	return adlist
}

func strip(s string) string { return strings.TrimFunc(s, isPySpace) }

func (a *addrlist) getaddrspec() string {
	var as []string
	a.gotonext()
	for a.more() {
		preserve := true
		c := a.at()
		switch {
		case c == '.':
			if len(as) > 0 && strip(as[len(as)-1]) == "" {
				as = as[:len(as)-1]
			}
			as = append(as, ".")
			a.pos++
			preserve = false
		case c == '"':
			as = append(as, `"`+strings.ReplaceAll(strings.ReplaceAll(a.getquote(), `\`, `\\`), `"`, `\"`)+`"`)
		case strings.ContainsRune(alAtomEnds, c):
			if len(as) > 0 && strip(as[len(as)-1]) == "" {
				as = as[:len(as)-1]
			}
			goto done
		default:
			as = append(as, a.getatom(alAtomEnds))
		}
		if ws := a.gotonext(); preserve && ws != "" {
			as = append(as, ws)
		}
	}
done:
	if !a.more() || a.at() != '@' {
		return strings.Join(as, "")
	}
	as = append(as, "@")
	a.pos++
	a.gotonext()
	domain := a.getdomain()
	if domain == "" {
		return ""
	}
	return strings.Join(as, "") + domain
}

func (a *addrlist) getdomain() string {
	var sd []string
	for a.more() {
		c := a.at()
		switch {
		case strings.ContainsRune(alLWS, c):
			a.pos++
		case c == '(':
			a.comments = append(a.comments, a.getcomment())
		case c == '[':
			sd = append(sd, "["+a.getdelimited('[', "]\r", false)+"]")
		case c == '.':
			a.pos++
			sd = append(sd, ".")
		case c == '@':
			return ""
		case strings.ContainsRune(alAtomEnds, c):
			return strings.Join(sd, "")
		default:
			sd = append(sd, a.getatom(alAtomEnds))
		}
	}
	return strings.Join(sd, "")
}

func (a *addrlist) getdelimited(begin rune, ends string, comments bool) string {
	if a.at() != begin {
		return ""
	}
	var s []string
	quote := false
	a.pos++
	for a.more() {
		c := a.at()
		switch {
		case quote:
			s = append(s, string(c))
			quote = false
		case strings.ContainsRune(ends, c):
			a.pos++
			return strings.Join(s, "")
		case comments && c == '(':
			s = append(s, a.getcomment())
			continue
		case c == '\\':
			quote = true
		default:
			s = append(s, string(c))
		}
		a.pos++
	}
	return strings.Join(s, "")
}

func (a *addrlist) getquote() string   { return a.getdelimited('"', "\"\r", false) }
func (a *addrlist) getcomment() string { return a.getdelimited('(', ")\r", true) }

func (a *addrlist) getatom(ends string) string {
	start := a.pos
	for a.more() && !strings.ContainsRune(ends, a.at()) {
		a.pos++
	}
	return string(a.f[start:a.pos])
}

func (a *addrlist) getphraselist() []string {
	var p []string
	for a.more() {
		c := a.at()
		switch {
		case strings.ContainsRune(" \t\r\n", c):
			a.pos++
		case c == '"':
			p = append(p, a.getquote())
		case c == '(':
			a.comments = append(a.comments, a.getcomment())
		case strings.ContainsRune(alPhraseEnds, c):
			return p
		default:
			p = append(p, a.getatom(alPhraseEnds))
		}
	}
	return p
}

// stripQuotedNames is email.utils._strip_quoted_realnames.
func stripQuotedNames(s string) string {
	if !strings.Contains(s, `"`) {
		return s
	}
	r := []rune(s)
	var out strings.Builder
	start, open := 0, -1
	escape := false
	for i, c := range r {
		if escape {
			escape = false
			continue
		}
		if c == '\\' {
			escape = true
			continue
		}
		if c == '"' {
			if open < 0 {
				open = i
			} else {
				if start != open {
					out.WriteString(string(r[start:open]))
				}
				start, open = i+1, -1
			}
		}
	}
	if start < len(r) {
		out.WriteString(string(r[start:]))
	}
	return out.String()
}

// parensBalanced is email.utils._check_parenthesis.
func parensBalanced(s string) bool {
	opens := 0
	escape := false
	for _, c := range stripQuotedNames(s) {
		if escape {
			escape = false
			continue
		}
		switch c {
		case '\\':
			escape = true
		case '(':
			opens++
		case ')':
			opens--
			if opens < 0 {
				return false
			}
		}
	}
	return opens == 0
}

// ParseAddr is email.utils.parseaddr (strict): the one address's name and address, or two empty strings.
func ParseAddr(v string) (string, string) {
	if !parensBalanced(v) {
		v = "('', '')"
	}
	got := (&addrlist{f: []rune(v)}).getaddrlist()
	if len(got) != 1 {
		return "", ""
	}
	if strings.Contains(got[0][1], "[") {
		return "", ""
	}
	return got[0][0], got[0][1]
}
