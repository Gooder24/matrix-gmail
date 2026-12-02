// Package mail reads a mail the way Python's email package (policy.default) read it for the Python bridge: the
// same tree of parts, the same choice of body (get_body), the same attachments (iter_attachments, walk), headers
// decoded the same way and text decoded with the same replacement of bad bytes. The importer, the code watcher
// and replies all read mail through it.
package mail

import (
	"bytes"
	"io"
	"mime"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// Field is one header line: its name as written and its value with line breaks removed.
type Field struct {
	Name, Value string
}

// Part is a message or one part of it.
type Part struct {
	Fields []Field
	body   []byte
	Parts  []*Part // a multipart's parts, or a message/rfc822's one message
	multi  bool
	raw    []byte // a message/* part's message as it came
	// deftype is the type without a Content-Type header: message/rfc822 in a multipart/digest, else text/plain
	deftype string
}

// Get returns the first header of that name with its line breaks removed, or "".
func (p *Part) Get(name string) string {
	v, _ := p.Lookup(name)
	return v
}

// Lookup is Get that also says whether the header is there.
func (p *Part) Lookup(name string) (string, bool) {
	for _, f := range p.Fields {
		if strings.EqualFold(f.Name, name) {
			return f.Value, true
		}
	}
	return "", false
}

var words = &mime.WordDecoder{CharsetReader: func(label string, in io.Reader) (io.Reader, error) {
	label, _, _ = strings.Cut(label, "*") // RFC 2231's language
	enc, err := Charset(label)
	if err != nil {
		enc, _ = Charset("ascii") // Python decodes a word of an unknown charset as ASCII
	}
	return transform.NewReader(in, enc.NewDecoder()), nil
}}

// Decode decodes RFC 2047 encoded words in a header value.
func Decode(v string) string {
	out, err := words.DecodeHeader(v)
	if err != nil {
		return v
	}
	return out
}

// Text is str(msg.get(name, fallback)) of an unstructured header (Subject): encoded words decoded.
func (p *Part) Text(name, fallback string) string {
	v, ok := p.Lookup(name)
	if !ok {
		return fallback
	}
	return UnstructuredText(v)
}

// Address is str() of an address header (policy.default), fallback when there is none.
func (p *Part) Address(name, fallback string) string {
	v, ok := p.Lookup(name)
	if !ok {
		return fallback
	}
	return AddressText(v)
}

// FormatAddress is Python's Address.__str__.
func FormatAddress(name, addr string) string {
	if name == "" {
		return addr
	}
	if strings.ContainsAny(name, specials) {
		name = `"` + strings.ReplaceAll(strings.ReplaceAll(name, `\`, `\\`), `"`, `\"`) + `"`
	}
	return name + " <" + addr + ">"
}

// Date is the mail's Date header as an instant; ok is false when there is none or it does not read as Python read it.
func (p *Part) Date() (time.Time, bool) {
	v, has := p.Lookup("date")
	if !has {
		return time.Time{}, false
	}
	return ParseDate(v)
}

func (p *Part) mainSub() (string, string) {
	t := p.ContentType()
	main, sub, _ := strings.Cut(t, "/")
	return main, sub
}

// ContentType is get_content_type(): lower case, text/plain when missing or not a type.
func (p *Part) ContentType() string {
	v, ok := p.Lookup("content-type")
	if !ok {
		if p.deftype != "" {
			return p.deftype
		}
		return "text/plain"
	}
	t, _, _ := strings.Cut(v, ";")
	t = strings.ToLower(strings.TrimSpace(t))
	if strings.Count(t, "/") != 1 {
		return "text/plain"
	}
	return t
}

// Param is get_param(name, header): RFC 2231 joined and decoded, quotes removed.
func (p *Part) Param(name, header string) (string, bool) {
	v, ok := p.Lookup(header)
	if !ok {
		return "", false
	}
	_, params, err := mime.ParseMediaType(v)
	if err != nil {
		_, params, err = mime.ParseMediaType("x/x" + v[strings.Index(v+";", ";"):])
		if err != nil {
			params = looseParams(v)
		}
	}
	val, ok := params[strings.ToLower(name)]
	return val, ok
}

var paramRe = regexp.MustCompile(`(?i);\s*([^\s=;]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)`)

func looseParams(v string) map[string]string {
	out := map[string]string{}
	for _, m := range paramRe.FindAllStringSubmatch(v, -1) {
		val := strings.TrimSpace(m[2])
		if strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) && len(val) >= 2 {
			val = strings.ReplaceAll(strings.ReplaceAll(val[1:len(val)-1], `\"`, `"`), `\\`, `\`)
		}
		key := strings.ToLower(m[1])
		if _, seen := out[key]; !seen {
			out[key] = val
		}
	}
	return out
}

// Filename is get_filename(): Content-Disposition's filename, else Content-Type's name; encoded words decoded.
func (p *Part) Filename() string {
	name, ok := p.Param("filename", "content-disposition")
	if !ok {
		name, ok = p.Param("name", "content-type")
	}
	if !ok {
		return ""
	}
	return strings.TrimSpace(Decode(name))
}

// Disposition is get_content_disposition(): lower case, "" when missing.
func (p *Part) Disposition() string {
	v, ok := p.Lookup("content-disposition")
	if !ok {
		return ""
	}
	d, _, _ := strings.Cut(v, ";")
	return strings.ToLower(strings.TrimSpace(d))
}

// IsAttachment is is_attachment(): only Content-Disposition: attachment.
func (p *Part) IsAttachment() bool { return p.Disposition() == "attachment" }

// IsMultipart is is_multipart(): multipart and message/rfc822 parts.
func (p *Part) IsMultipart() bool { return p.multi }

// Raw is the part's body as it came; for a message/* part its message (headers and body) as it came, which is not
// what Python's as_bytes() writes (that refolds long headers and ends lines with \n).
func (p *Part) Raw() []byte {
	if p.raw != nil {
		return p.raw
	}
	return p.body
}

// Payload is get_payload(decode=True): the body without its transfer encoding; nil for a multipart.
func (p *Part) Payload() []byte {
	if p.multi {
		return nil
	}
	switch p.CTE() {
	case "quoted-printable":
		return a2bQP(p.body)
	case "base64":
		return decodeB(bytes.Join(splitLines(p.body), nil))
	case "x-uuencode", "uuencode", "uue", "x-uue":
		if out, ok := decodeUU(p.body); ok {
			return out
		}
	}
	return p.body
}

const tokenEnds = `()<>@,:;"[]\/?=` + " \t"

// CTE is the Content-Transfer-Encoding as Python's header parser takes it: the token after any whitespace or comment,
// in lower case; "7bit" when the header is empty or starts with no token.
func (p *Part) CTE() string {
	v, ok := p.Lookup("content-transfer-encoding")
	if !ok {
		return ""
	}
	if v == "" {
		return "7bit"
	}
	_, rest := getCFWS(v)
	n := 0
	for n < len(rest) && strings.IndexByte(tokenEnds, rest[n]) < 0 {
		n++
	}
	if n == 0 {
		return "7bit"
	}
	return strings.ToLower(sanitize(rest[:n]))
}

// splitLines is bytes.splitlines(): at \n, \r\n and \r.
func splitLines(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			out = append(out, b)
			break
		}
		out = append(out, b[:i])
		if b[i] == '\r' && i+1 < len(b) && b[i+1] == '\n' {
			i++
		}
		b = b[i+1:]
	}
	return out
}

func hexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// a2bQP is CPython's binascii.a2b_qp (quopri.decodestring): "=XX" decoded, "=" before a line break joins the lines,
// any other "=" kept, whitespace never removed.
func a2bQP(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		if in[i] != '=' {
			out = append(out, in[i])
			i++
			continue
		}
		i++
		if i >= len(in) {
			break
		}
		switch {
		case in[i] == '\n' || in[i] == '\r':
			if in[i] != '\n' {
				for i < len(in) && in[i] != '\n' {
					i++
				}
			}
			if i < len(in) {
				i++
			}
		case in[i] == '=':
			out = append(out, '=')
			i++
		case i+1 < len(in) && hexDigit(in[i]) && hexDigit(in[i+1]):
			n, _ := strconv.ParseUint(string(in[i:i+2]), 16, 8)
			out = append(out, byte(n))
			i += 2
		default:
			out = append(out, '=')
		}
	}
	return out
}

// decodeUU is email.message._decode_uu; false where it raised ValueError (the payload is then used as it is).
func decodeUU(in []byte) ([]byte, bool) {
	lines := splitLines(in)
	i := 0
	for ; i < len(lines); i++ {
		if rest, ok := bytes.CutPrefix(lines[i], []byte("begin ")); ok {
			mode, _, _ := bytes.Cut(rest, []byte(" "))
			if _, err := strconv.ParseInt(strings.ReplaceAll(strings.TrimFunc(string(mode), isPySpace), "_", ""), 8, 64); err == nil && len(mode) > 0 {
				break
			}
		}
	}
	if i == len(lines) {
		return nil, false
	}
	var out []byte
	for _, line := range lines[i+1:] {
		if len(line) == 0 {
			return nil, false
		}
		if string(bytes.Trim(line, " \t\r\n\f")) == "end" {
			break
		}
		got, ok := a2bUU(line)
		if !ok {
			n := (int((line[0]-32)&63)*4 + 5) / 3
			if got, ok = a2bUU(line[:min(n, len(line))]); !ok {
				return nil, false
			}
		}
		out = append(out, got...)
	}
	return out, true
}

// a2bUU is CPython's binascii.a2b_uu of one line.
func a2bUU(line []byte) ([]byte, bool) {
	n := int((line[0] - ' ') & 0o77)
	data := line[1:]
	var out []byte
	var left uint
	bits := 0
	for n > 0 {
		var c byte
		if len(data) > 0 {
			c = data[0]
		}
		if len(data) == 0 || c == '\n' || c == '\r' {
			c = 0
		} else {
			if c < ' ' || c > ' '+64 {
				return nil, false
			}
			c = (c - ' ') & 0o77
		}
		left = left<<6 | uint(c)
		bits += 6
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(left>>uint(bits)))
			left &= 1<<uint(bits) - 1
			n--
		}
		if len(data) > 0 {
			data = data[1:]
		}
	}
	for _, c := range data {
		if c != ' ' && c != ' '+64 && c != '\n' && c != '\r' {
			return nil, false
		}
	}
	return out, true
}

// Content is get_content() of a text part: the payload decoded from its charset (ASCII when none), bad bytes as
// U+FFFD. A charset Python does not know (also an empty one) is ErrCharset.
func (p *Part) Content() (string, error) {
	payload := p.Payload()
	if len(payload) == 0 {
		return "", nil // Python's raw_data_manager decodes nothing before it asks for the charset
	}
	cs, ok := p.Param("charset", "content-type")
	if !ok {
		cs = "ascii"
	}
	enc, err := Charset(cs)
	if err != nil {
		return "", err
	}
	return DecodeBytes(enc, payload), nil
}

// DecodeBytes decodes with replacement.
func DecodeBytes(enc encoding.Encoding, b []byte) string {
	out, _, err := transform.Bytes(enc.NewDecoder(), b)
	if err != nil {
		return strings.ToValidUTF8(string(b), "�")
	}
	if enc == unicode.UTF8 || enc == encoding.Encoding(unicode.UTF8) {
		return string(out)
	}
	return string(out)
}

// UTF8Replace is bytes.decode("utf-8", errors="replace").
func UTF8Replace(b []byte) string { return DecodeBytes(unicode.UTF8, b) }

// Body is get_body(preferencelist): the best text part by the preference's order, or nil.
func (p *Part) Body(prefs ...string) *Part {
	best := len(prefs)
	var body *Part
	p.findBody(p.multi, prefs, func(prio int, part *Part) bool {
		if prio < best {
			best, body = prio, part
		}
		return prio == 0
	})
	return body
}

// findBody walks as Python's _find_body; yield returns true to stop. top is whether the message get_body was asked
// of is a multipart: Python's _find_body tests that one (self), not the part it is looking at.
func (p *Part) findBody(top bool, prefs []string, yield func(int, *Part) bool) bool {
	if p.IsAttachment() {
		return false
	}
	main, sub := p.mainSub()
	if main == "text" {
		if i := index(prefs, sub); i >= 0 {
			return yield(i, p)
		}
		return false
	}
	if main != "multipart" || !top {
		return false
	}
	if sub != "related" {
		for _, c := range p.Parts {
			if c.findBody(top, prefs, yield) {
				return true
			}
		}
		return false
	}
	if i := index(prefs, "related"); i >= 0 && yield(i, p) {
		return true
	}
	var candidate *Part
	if start, ok := p.Param("start", "content-type"); ok && start != "" {
		for _, c := range p.Parts {
			if cid, ok := c.Lookup("content-id"); ok && cid == start {
				candidate = c
				break
			}
		}
	}
	if candidate == nil && len(p.Parts) > 0 {
		candidate = p.Parts[0]
	}
	if candidate != nil {
		return candidate.findBody(top, prefs, yield)
	}
	return false
}

// Attachments is iter_attachments(): the parts of this multipart that are not its body.
func (p *Part) Attachments() []*Part {
	main, sub := p.mainSub()
	if main != "multipart" || sub == "alternative" || !p.multi {
		return nil
	}
	parts := append([]*Part(nil), p.Parts...)
	if sub == "related" {
		if start, ok := p.Param("start", "content-type"); ok && start != "" {
			found := false
			var rest []*Part
			for _, c := range parts {
				if cid, ok := c.Lookup("content-id"); ok && cid == start {
					found = true
					continue
				}
				rest = append(rest, c)
			}
			if found {
				return rest
			}
		}
		if len(parts) > 0 {
			parts = parts[1:]
		}
		return parts
	}
	var out []*Part
	var seen []string
	for _, c := range parts {
		t := c.ContentType()
		_, csub, _ := strings.Cut(t, "/")
		body := t == "text/plain" || t == "text/html" || t == "multipart/related" || t == "multipart/alternative"
		if body && !c.IsAttachment() && index(seen, csub) < 0 {
			seen = append(seen, csub)
			continue
		}
		out = append(out, c)
	}
	return out
}

// Walk is walk(): this part and every part under it, depth first.
func (p *Part) Walk() []*Part {
	out := []*Part{p}
	for _, c := range p.Parts {
		out = append(out, c.Walk()...)
	}
	return out
}
