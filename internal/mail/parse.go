package mail

import (
	"bytes"
	"regexp"
	"strings"
)

// This file is Python's email.feedparser for a whole mail: lines end at \r\n, \r or \n; headers run until the first
// line that is no header; a multipart is split at its boundary lines (a part ends at any boundary line, its last
// line break belongs to the boundary); a multipart whose first boundary never comes is no multipart; every
// message/* part holds one message, message/delivery-status one per block of headers.

// Parse reads a whole mail (or one cut off: what is there is read).
func Parse(raw []byte) *Part {
	f := &feed{lines: crack(raw)}
	return f.parse(false)
}

// crack splits into lines, each with its line ending.
func crack(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		i := bytes.IndexAny(b, "\r\n")
		if i < 0 {
			out = append(out, b)
			break
		}
		end := i + 1
		if b[i] == '\r' && end < len(b) && b[end] == '\n' {
			end++
		}
		out = append(out, b[:end])
		b = b[end:]
	}
	return out
}

// feed is feedparser's BufferedSubFile: lines read in order, lines put back read first, and a stack of tests that
// make a line look like the end of the input without taking it.
type feed struct {
	lines [][]byte
	back  [][]byte // put back; the last put back is read first
	eofs  []func([]byte) bool
	// taken are the lines read while a message/* part's message is read (recording > 0), for its bytes
	taken     [][]byte
	recording int
}

// readline gives the next line, or nil at the end (also where an end test matches; that line stays).
func (f *feed) readline() []byte {
	var line []byte
	if n := len(f.back); n > 0 {
		line = f.back[n-1]
	} else if len(f.lines) > 0 {
		line = f.lines[0]
	} else {
		return nil
	}
	for i := len(f.eofs) - 1; i >= 0; i-- {
		if f.eofs[i](line) {
			return nil
		}
	}
	if n := len(f.back); n > 0 {
		f.back = f.back[:n-1]
	} else {
		f.lines = f.lines[1:]
	}
	if f.recording > 0 {
		f.taken = append(f.taken, line)
	}
	return line
}

func (f *feed) unread(line []byte) {
	if line != nil {
		f.back = append(f.back, line)
		if n := len(f.taken); f.recording > 0 && n > 0 {
			f.taken = f.taken[:n-1]
		}
	}
}

var (
	headerRE   = regexp.MustCompile(`^(From |[\x21-\x39\x3b-\x7e]*:|[\t ])`)
	boundEndRE = regexp.MustCompile(`^(--)?[ \t]*(\r\n|\r|\n)?$`)
)

func blank(line []byte) bool { return len(line) > 0 && (line[0] == '\r' || line[0] == '\n') }

func trimEOL(b []byte) []byte {
	switch {
	case bytes.HasSuffix(b, []byte("\r\n")):
		return b[:len(b)-2]
	case bytes.HasSuffix(b, []byte("\n")), bytes.HasSuffix(b, []byte("\r")):
		return b[:len(b)-1]
	}
	return b
}

// parse is _parsegen: one message from the lines left.
func (f *feed) parse(digest bool) *Part {
	p := &Part{}
	if digest {
		p.deftype = "message/rfc822" // a part of a multipart/digest
	}
	var headers [][]byte
	for {
		line := f.readline()
		if line == nil {
			break
		}
		if !headerRE.Match(line) {
			if !blank(line) {
				f.unread(line)
			}
			break
		}
		headers = append(headers, line)
	}
	p.headers(f, headers)
	ctype := p.ContentType()
	main, sub, _ := strings.Cut(ctype, "/")
	switch {
	case ctype == "message/delivery-status":
		p.multi = true
		for {
			f.eofs = append(f.eofs, blank)
			p.Parts = append(p.Parts, f.parse(false))
			f.eofs = f.eofs[:len(f.eofs)-1]
			f.readline()
			line := f.readline()
			if line == nil {
				break
			}
			f.unread(line)
		}
	case main == "message":
		p.multi = true
		f.recording++
		start := len(f.taken)
		p.Parts = []*Part{f.parse(false)}
		p.raw = bytes.Join(f.taken[start:], nil)
		if f.recording--; f.recording == 0 {
			f.taken = nil
		}
	case main == "multipart":
		p.multipart(f, sub == "digest")
	default:
		var body []byte
		for line := f.readline(); line != nil; line = f.readline() {
			body = append(body, line...)
		}
		p.body = body
	}
	return p
}

// headers is _parse_headers: a continuation joins the header before it, a "From " line first is the envelope.
func (p *Part) headers(f *feed, lines [][]byte) {
	var cur [][]byte
	flush := func() {
		if cur == nil {
			return
		}
		name, value, _ := strings.Cut(string(cur[0]), ":")
		var v strings.Builder
		v.WriteString(strings.TrimLeft(value, " \t"))
		for _, l := range cur[1:] {
			v.Write(l)
		}
		// header_source_parse rstrips line breaks, header_fetch_parse drops every \r and \n
		p.Fields = append(p.Fields, Field{name, strings.NewReplacer("\r", "", "\n", "").Replace(v.String())})
		cur = nil
	}
	for i, line := range lines {
		if line[0] == ' ' || line[0] == '\t' {
			if cur != nil {
				cur = append(cur, line)
			}
			continue
		}
		flush()
		if bytes.HasPrefix(line, []byte("From ")) {
			if i == len(lines)-1 && i != 0 {
				f.unread(line) // a "From " line at the end is the body's first
				return
			}
			continue // the envelope, or a misplaced one
		}
		if line[0] == ':' {
			continue // no name
		}
		cur = [][]byte{line}
	}
	flush()
}

// multipart reads the parts between boundary lines.
func (p *Part) multipart(f *feed, digest bool) {
	boundary, ok := p.Param("boundary", "content-type")
	if !ok {
		var body []byte
		for line := f.readline(); line != nil; line = f.readline() {
			body = append(body, line...)
		}
		p.body = body
		return
	}
	sep := []byte("--" + strings.TrimRightFunc(boundary, isPySpace))
	match := func(line []byte) (bool, bool) {
		if !bytes.HasPrefix(line, sep) {
			return false, false
		}
		m := boundEndRE.FindSubmatch(line[len(sep):])
		if m == nil {
			return false, false
		}
		return true, len(m[1]) > 0
	}
	isBoundary := func(line []byte) bool { ok, _ := match(line); return ok }
	preamble, capturing := []byte(nil), true
	for {
		line := f.readline()
		if line == nil {
			break
		}
		ok, end := match(line)
		if !ok {
			preamble = append(preamble, line...)
			continue
		}
		if end {
			break
		}
		if capturing {
			capturing = false
			f.unread(line)
			continue
		}
		for {
			next := f.readline()
			if ok, _ := match(next); !ok {
				f.unread(next)
				break
			}
		}
		f.eofs = append(f.eofs, isBoundary)
		part := f.parse(digest)
		if m, _ := part.mainSub(); m != "multipart" && !part.multi {
			part.body = trimEOL(part.body) // its last line break belongs to the boundary
		} else if m == "message" {
			part.raw = trimEOL(part.raw)
		}
		f.eofs = f.eofs[:len(f.eofs)-1]
		p.Parts = append(p.Parts, part)
	}
	if capturing {
		// no first boundary: the text is the payload, and the rest of the input is the epilogue
		p.body = preamble
		for f.readline() != nil {
		}
		return
	}
	p.multi = true
	for f.readline() != nil { // the epilogue
	}
}
