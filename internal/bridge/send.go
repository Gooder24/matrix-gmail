package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Gooder24/matrix-gmail/internal/codes"
	"github.com/Gooder24/matrix-gmail/internal/mail"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

const (
	// Gmail refuses a message over 25 MB; attachments grow by a third in base64, so files may total 18.75 MB (Weft's
	// Nový mail holds the same limit).
	maxMailBytes   = 25 * 1024 * 1024
	maxAttachBytes = maxMailBytes * 3 / 4
	tooLarge       = "Prílohy sú spolu väčšie ako 18 MB, Gmail ich neprijme."
	sendDown       = "Gmail neodpovedá, mail neodišiel. Skús to o chvíľu."
	maybeSent      = "SK.KARCHI.MAYBE_SENT"
	sendRefused    = "Gmail neprijal prihlásenie. Pripoj účet znova v Nastaveniach."
)

var addressRe = regexp.MustCompile(`^[^@` + pytext.WS + `<>,;]+@[^@` + pytext.WS + `<>,;]+\.[^@` + pytext.WS + `<>,;]+$`)

type address struct{ name, addr string }

// String is the address for a header: the name encoded when it is not ASCII and quoted when it must be.
func (a address) String() string {
	if a.name == "" {
		return a.addr
	}
	if !isASCII(a.name) {
		return mime.QEncoding.Encode("utf-8", a.name) + " <" + a.addr + ">"
	}
	return mail.FormatAddress(a.name, a.addr)
}

// addresses reads "Ema <ema@example.com>, jano@example.org"; an ApiError says which one is not an address.
func addresses(raw any) ([]address, error) {
	if !pytext.Truthy(raw) {
		return nil, nil
	}
	s, ok := raw.(string)
	if !ok {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Adresy napíš ako text.")
	}
	var out []address
	for _, a := range getaddresses(strings.ReplaceAll(s, ";", ",")) {
		if !addressRe.MatchString(a.addr) {
			who := a.name
			if who == "" {
				who = a.addr
			}
			return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "„"+pytext.Strip(who)+"“ nie je e-mailová adresa.")
		}
		out = append(out, a)
	}
	return out, nil
}

// getaddresses splits an address list the forgiving way email.utils does: commas outside quotes, <> and comments;
// in each, the part in <> is the address and the rest (or a comment) the name.
func getaddresses(s string) []address {
	var items []string
	depth, quoted, angle := 0, false, false
	start := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quoted && c == '\\':
			i++
		case c == '"' && depth == 0:
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case depth > 0:
		case c == '<':
			angle = true
		case c == '>':
			angle = false
		case c == ',' && !angle:
			items = append(items, s[start:i])
			start = i + 1
		}
	}
	items = append(items, s[start:])
	var out []address
	for _, it := range items {
		if pytext.Strip(it) == "" {
			continue
		}
		out = append(out, oneAddress(it))
	}
	if len(out) == 0 {
		out = append(out, address{})
	}
	return out
}

func oneAddress(s string) address {
	var name, comment strings.Builder
	var addr string
	inAngle := false
	var angle strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"'; j++ {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				name.WriteByte(s[j])
			}
			i = j
		case c == '(':
			depth, j := 1, i+1
			for ; j < len(s) && depth > 0; j++ {
				switch s[j] {
				case '(':
					depth++
				case ')':
					depth--
				}
				if depth > 0 {
					comment.WriteByte(s[j])
				}
			}
			i = j - 1
		case c == '<':
			inAngle = true
		case c == '>':
			inAngle = false
			addr = angle.String()
		case inAngle:
			angle.WriteByte(c)
		default:
			name.WriteByte(c)
		}
	}
	if addr == "" && !strings.Contains(s, "<") {
		return address{name: pytext.Strip(comment.String()), addr: strings.Join(pytext.Split(name.String()), "")}
	}
	if inAngle {
		addr = angle.String()
	}
	n := strings.Join(pytext.Split(name.String()), " ")
	if n == "" {
		n = pytext.Strip(comment.String())
	}
	return address{name: n, addr: pytext.Strip(addr)}
}

var mxcRe = regexp.MustCompile(`^mxc://([^/]+)/([A-Za-z0-9_-]+)$`)

// mediaFile is a file Karchi attached in Weft, read from the homeserver with his own token.
func (b *Bridge) mediaFile(token, mxc string) ([]byte, error) {
	m := mxcRe.FindStringSubmatch(mxc)
	if m == nil {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Príloha nemá platnú adresu.")
	}
	down := apiErr(502, "SK.KARCHI.UNREACHABLE", "Prílohu sa nepodarilo načítať. Skús to znova.")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.Homeserver+"/_matrix/client/v1/media/download/"+m[1]+"/"+m[2], nil)
	if err != nil {
		return nil, down
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := b.http.Do(req)
	if err != nil {
		return nil, down
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, down
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAttachBytes+1))
	if err != nil {
		return nil, down
	}
	if len(data) > maxAttachBytes {
		return nil, apiErr(413, "SK.KARCHI.TOO_LARGE", tooLarge)
	}
	return data, nil
}

var (
	threadRe = regexp.MustCompile(`^(?:archive:)?gmail:([0-9a-f]{20}):(\p{Nd}+)$`)
	listRe   = regexp.MustCompile(`(?s)^\(([^)]*)\) (?:"(?:[^"\\]|\\.)*"|NIL) (.+)$`)
	msgIDRe  = regexp.MustCompile(`<[^<>` + pytext.WS + `]+>`)
)

// replyHeaders are In-Reply-To and References for an answer in one of this account's threads, named by its archive
// id (archive:gmail:<account hash>:<X-GM-THRID>, as the importer makes it), from the thread's newest mail that is not
// a draft. Read-only: All Mail is examined (Trash when All Mail lacks the thread), headers peeked.
func (b *Bridge) replyHeaders(creds codes.Creds, thread string) ([][2]string, error) {
	m := threadRe.FindStringSubmatch(thread)
	if m == nil {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Vlákno, na ktoré mail odpovedá, nemá platné id.")
	}
	sum := sha256.Sum256([]byte(creds.Email))
	if m[1] != hex.EncodeToString(sum[:])[:20] {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Toto vlákno patrí inému Gmail účtu: odpovedz z toho, na ktorý prišlo.")
	}
	conn, err := b.WatchLogin(creds)
	if errors.Is(err, codes.ErrAuthFailed) {
		return nil, apiErr(401, "SK.KARCHI.BAD_CREDENTIALS", sendRefused)
	}
	if err != nil {
		var e *ApiError
		if errors.As(err, &e) {
			return nil, e
		}
		return nil, apiErr(504, "SK.KARCHI.UNREACHABLE", sendDown)
	}
	defer conn.Logout()
	down := apiErr(504, "SK.KARCHI.UNREACHABLE", sendDown)
	// a BAD answer is imaplib's error (no mail goes); a NO leaves its data empty
	list, err := conn.Run(`LIST "" *`)
	if err != nil || list.Status == "BAD" {
		return nil, down
	}
	box, trash := "", ""
	if list.Status == "OK" {
		for _, it := range list.Of("LIST") {
			if len(it.Lits) > 0 {
				continue
			}
			row := listRe.FindSubmatch(it.Text)
			if row != nil && hasFlag(string(row[1]), `\All`) && box == "" {
				box = string(row[2])
			}
			if row != nil && hasFlag(string(row[1]), `\Trash`) && trash == "" {
				trash = string(row[2])
			}
		}
	}
	noAll := apiErr(502, "SK.KARCHI.UNREACHABLE", "Gmail neukázal Všetky správy, mail neodišiel.")
	if box == "" || !isASCII(box) {
		return nil, noAll
	}
	sel, err := conn.Select(box, true)
	if err != nil || sel.Status == "BAD" {
		return nil, down
	}
	if sel.Status != "OK" {
		return nil, noAll
	}
	search := func() ([]string, error) {
		found, err := conn.Run("UID SEARCH X-GM-THRID " + m[2] + " NOT DRAFT")
		if err != nil || found.Status == "BAD" {
			return nil, down
		}
		if s := found.Of("SEARCH"); len(s) > 0 {
			return strings.Fields(string(s[0].Text)), nil
		}
		return nil, nil
	}
	uids, err := search()
	if err != nil {
		return nil, err
	}
	// A thread deleted in Gmail (or moved there by Weft's unsubscribe) is answered from Trash for the 30 days it keeps it.
	if len(uids) == 0 && trash != "" && isASCII(trash) {
		if sel, err := conn.Select(trash, true); err == nil && sel.Status == "OK" {
			if uids, err = search(); err != nil {
				return nil, err
			}
		}
	}
	if len(uids) == 0 {
		return nil, apiErr(404, "SK.KARCHI.NOT_FOUND", "Gmail toto vlákno už nemá (zmazané?). Napíš nový mail.")
	}
	rows, err := conn.Run("UID FETCH " + uids[len(uids)-1] + " (BODY.PEEK[HEADER.FIELDS (MESSAGE-ID REFERENCES)])")
	if err != nil || rows.Status == "BAD" {
		return nil, down
	}
	var raw []byte
	for _, it := range rows.Of("FETCH") {
		if len(it.Lits) > 0 {
			raw = it.Lits[0]
			break
		}
	}
	head := mail.Parse(raw)
	mid := strings.Join(pytext.Split(head.Text("Message-ID", "")), " ")
	if !msgIDRe.MatchString(mid) || msgIDRe.FindString(mid) != mid {
		return nil, apiErr(404, "SK.KARCHI.NOT_FOUND", "Posledný mail vlákna nemá Message-ID, odpoveď by do vlákna nepatrila. Napíš nový mail.")
	}
	var refs []string
	for _, x := range msgIDRe.FindAllString(head.Text("References", ""), -1) {
		if x != mid {
			refs = append(refs, x)
		}
	}
	return [][2]string{{"In-Reply-To", mid}, {"References", strings.Join(append(refs, mid), " ")}}, nil
}

func hasFlag(flags, flag string) bool {
	for _, f := range pytext.Split(flags) {
		if f == flag {
			return true
		}
	}
	return false
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// outMail is a mail ready for SMTP.
type outMail struct {
	from string
	rcpt []string
	data []byte
}

var tokenRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func (b *Bridge) buildMail(sender string, body pyjson.Obj, token string, reply [][2]string) (*outMail, error) {
	to, err := addresses(body.Get("to"))
	if err != nil {
		return nil, err
	}
	cc, err := addresses(body.Get("cc"))
	if err != nil {
		return nil, err
	}
	if len(to) == 0 {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Napíš, komu mail ide.")
	}
	subject, _ := body.Get("subject").(string)
	text, _ := body.Get("text").(string)
	files, _ := body.Get("files").([]any)
	if pytext.Strip(text) == "" && len(files) == 0 {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Mail je prázdny.")
	}
	type part struct {
		name, kind string
		data       []byte
	}
	var parts []part
	total := 0
	for _, f := range files {
		o, ok := f.(pyjson.Obj)
		if !ok {
			continue
		}
		name := pytext.Or(o.Get("name"))
		if name == "" {
			name = "subor"
		}
		data, err := b.mediaFile(token, pytext.Or(o.Get("url")))
		if err != nil {
			return nil, err
		}
		total += len(data)
		if total > maxAttachBytes {
			return nil, apiErr(413, "SK.KARCHI.TOO_LARGE", tooLarge)
		}
		kind := pytext.Or(o.Get("mimetype"))
		if kind == "" {
			kind = guessType(name)
		}
		main, sub, _ := strings.Cut(kind, "/")
		if main == "" {
			main = "application"
		}
		if sub == "" {
			sub = "octet-stream"
		}
		if !tokenRe.MatchString(main) || !tokenRe.MatchString(sub) { // never a header of its own
			main, sub = "application", "octet-stream"
		}
		parts = append(parts, part{name, main + "/" + sub, data})
	}

	var h bytes.Buffer
	header := func(name, value string) { h.WriteString(fold(name + ": " + value)) }
	join := func(list []address) string {
		var s []string
		for _, a := range list {
			s = append(s, a.String())
		}
		return strings.Join(s, ", ")
	}
	header("From", sender)
	header("To", join(to))
	if len(cc) > 0 {
		header("Cc", join(cc))
	}
	header("Subject", mime.QEncoding.Encode("utf-8", pytext.Strip(subject)))
	header("Date", time.Now().Format(time.RFC1123Z))
	_, domain, _ := cutLast(sender, "@")
	header("Message-ID", makeMsgID(domain))
	for _, kv := range reply {
		header(kv[0], kv[1])
	}
	header("MIME-Version", "1.0")
	textPart := textBody(text)
	if len(parts) == 0 {
		h.Write(textPart)
	} else {
		boundary := "===============" + randDigits(19) + "=="
		header("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
		h.WriteString("\r\n")
		h.WriteString("--" + boundary + "\r\n")
		h.Write(textPart)
		for _, p := range parts {
			h.WriteString("--" + boundary + "\r\n")
			h.WriteString("Content-Type: " + p.kind + "\r\n")
			h.WriteString("Content-Transfer-Encoding: base64\r\n")
			h.WriteString(fold("Content-Disposition: " + mime.FormatMediaType("attachment", map[string]string{"filename": p.name})))
			h.WriteString("\r\n")
			enc := base64.StdEncoding.EncodeToString(p.data)
			for len(enc) > 76 {
				h.WriteString(enc[:76] + "\r\n")
				enc = enc[76:]
			}
			if enc != "" {
				h.WriteString(enc + "\r\n")
			}
		}
		h.WriteString("--" + boundary + "--\r\n")
	}
	m := &outMail{from: sender, data: h.Bytes()}
	for _, a := range append(append([]address(nil), to...), cc...) {
		m.rcpt = append(m.rcpt, a.addr)
	}
	return m, nil
}

// textBody is the text part with its own headers: 7bit when it is short ASCII lines, quoted-printable otherwise.
func textBody(text string) []byte {
	lines := splitLines(text)
	long := false
	ascii := true
	for _, l := range lines {
		if len(l) > 78 {
			long = true
		}
		if !isASCII(l) {
			ascii = false
		}
	}
	var out bytes.Buffer
	if ascii && !long {
		out.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n")
		for _, l := range lines {
			out.WriteString(l + "\r\n")
		}
		if len(lines) == 0 {
			out.WriteString("\r\n")
		}
		return out.Bytes()
	}
	out.WriteString("Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(&out)
	_, _ = w.Write([]byte(strings.Join(lines, "\r\n") + "\r\n"))
	_ = w.Close()
	return out.Bytes()
}

// splitLines is bytes.splitlines(): \n, \r\n and \r end a line.
func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// fold breaks a header line at spaces so no line passes 78 characters where it can, and ends it with CRLF.
func fold(line string) string {
	if len(line) <= 78 {
		return line + "\r\n"
	}
	var out strings.Builder
	cur := 0
	for i, w := range strings.Split(line, " ") {
		if i > 0 {
			if cur+1+len(w) > 78 {
				out.WriteString("\r\n ")
				cur = 1
			} else {
				out.WriteByte(' ')
				cur++
			}
		}
		out.WriteString(w)
		cur += len(w)
	}
	return out.String() + "\r\n"
}

func cutLast(s, sep string) (string, string, bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

func randDigits(n int) string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	s := strconv.FormatUint(binary.BigEndian.Uint64(raw[:]), 10)
	for len(s) < n {
		s = "0" + s
	}
	return s[:n]
}

// makeMsgID is email.utils.make_msgid(domain).
func makeMsgID(domain string) string {
	var raw [8]byte
	_, _ = rand.Read(raw[:])
	return fmt.Sprintf("<%d.%d.%d@%s>", time.Now().UnixNano()/1e7, os.Getpid(), binary.BigEndian.Uint64(raw[:]), domain)
}

type xoauth2 struct{ user, token string }

func (a xoauth2) Start(*smtp.ServerInfo) (string, []byte, error) {
	return "XOAUTH2", []byte("user=" + a.user + "\x01auth=Bearer " + a.token + "\x01\x01"), nil
}

func (a xoauth2) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return []byte{}, nil // an empty answer to Gmail's error challenge, so it says what is wrong
	}
	return nil, nil
}

// sendMail sends over Gmail's SMTP with the stored login; Gmail files the mail under Sent by itself.
func (b *Bridge) sendMail(creds codes.Creds, m *outMail) error {
	down := apiErr(504, "SK.KARCHI.UNREACHABLE", sendDown)
	conf := b.tls.Clone()
	conf.ServerName = b.cfg.SMTPHost
	conn, err := tlsDial(b.cfg.SMTPHost, b.cfg.SMTPPort, conf)
	if err != nil {
		return down
	}
	c, err := smtp.NewClient(conn, b.cfg.SMTPHost)
	if err != nil {
		conn.Close()
		return down
	}
	defer c.Close()
	var auth smtp.Auth
	if creds.RefreshToken != "" {
		access, err := b.refresh(creds.RefreshToken)
		if err != nil {
			return err
		}
		auth = xoauth2{creds.Email, access}
	} else {
		auth = smtp.PlainAuth("", creds.Email, creds.Password, b.cfg.SMTPHost)
	}
	var te *textproto.Error
	if err := c.Auth(auth); err != nil {
		if errors.As(err, &te) && te.Code != 503 {
			return apiErr(401, "SK.KARCHI.BAD_CREDENTIALS", sendRefused)
		}
		if te == nil {
			return down
		}
	}
	if err := c.Mail(m.from); err != nil {
		return down
	}
	var refused []string
	for _, r := range m.rcpt {
		if err := c.Rcpt(r); err != nil {
			if !errors.As(err, &te) {
				return down
			}
			if te.Code == 421 {
				return apiErr(400, "SK.KARCHI.INVALID_INPUT", "Gmail odmietol adresy príjemcov.")
			}
			refused = append(refused, r)
		}
	}
	if len(refused) == len(m.rcpt) {
		_ = c.Reset()
		return apiErr(400, "SK.KARCHI.INVALID_INPUT", "Gmail odmietol adresy príjemcov.")
	}
	w, err := c.Data()
	if err != nil {
		if errors.As(err, &te) {
			return apiErr(400, "SK.KARCHI.REFUSED", "Gmail mail odmietol: "+pytext.Runes(te.Msg, 200))
		}
		return down
	}
	if _, err := w.Write(m.data); err != nil {
		return down
	}
	if err := w.Close(); err != nil {
		if errors.As(err, &te) {
			return apiErr(400, "SK.KARCHI.REFUSED", "Gmail mail odmietol: "+pytext.Runes(te.Msg, 200))
		}
		return apiErr(504, maybeSent, sendDown) // the whole mail was handed over: it may have gone
	}
	_ = c.Quit()
	if len(refused) > 0 {
		return apiErr(400, "SK.KARCHI.PARTLY", "Mail neodišiel na: "+strings.Join(refused, ", "))
	}
	return nil
}

func tlsDial(host string, port int, conf *tls.Config) (net.Conn, error) {
	return tls.DialWithDialer(&net.Dialer{Timeout: 60 * time.Second}, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), conf)
}

//go:embed types.json
var typesJSON []byte

var pyTypes struct {
	Types  map[string]string `json:"types"`
	Suffix map[string]string `json:"suffix"`
	Enc    map[string]string `json:"enc"`
}

func init() {
	if err := json.Unmarshal(typesJSON, &pyTypes); err != nil {
		panic(err)
	}
}

// splitext is posixpath.splitext.
func splitext(p string) (string, string) {
	sep := strings.LastIndex(p, "/")
	dot := strings.LastIndex(p, ".")
	if dot > sep {
		// a dot that only starts the name (".bashrc", "..x") is no extension
		for i := sep + 1; i < dot; i++ {
			if p[i] != '.' {
				return p[:dot], p[dot:]
			}
		}
	}
	return p, ""
}

// guessType is mimetypes.guess_type(name)[0] with Debian's /etc/mime.types, or application/octet-stream.
func guessType(name string) string {
	base, ext := splitext(name)
	for {
		s, ok := pyTypes.Suffix[strings.ToLower(ext)]
		if !ok {
			break
		}
		base, ext = splitext(base + s)
	}
	if _, ok := pyTypes.Enc[ext]; ok {
		_, ext = splitext(base)
	}
	if t, ok := pyTypes.Types[strings.ToLower(ext)]; ok {
		return t
	}
	return "application/octet-stream"
}
