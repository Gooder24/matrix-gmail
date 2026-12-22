package bridge

import (
	"bytes"
	"mime"
	"strings"
	"time"

	"github.com/Gooder24/matrix-gmail/internal/cleanup"
	"github.com/Gooder24/matrix-gmail/internal/mail"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

const forwardLarge = "Mail je väčší než 25 MB, Gmail ho neprepošle."

// forward sends one mail, named by its archive id, on to other addresses from the account it came to: Weft's automatic
// forwarding (its connector host) asks for it. The mailbox is only read; Gmail keeps the forward in Sent.
func (b *Bridge) forward(body pyjson.Obj) (pyjson.Obj, error) {
	id, _ := body.Get("id").(string)
	m := trashID.FindStringSubmatch(id)
	if m == nil {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "")
	}
	to, err := addresses(body.Get("to"))
	if err != nil {
		return nil, err
	}
	if len(to) == 0 {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Napíš, komu mail ide.")
	}
	_, creds, ok := b.accountOf(id)
	if !ok {
		return nil, apiErr(404, "SK.KARCHI.NO_LOGIN", "Tento účet tu už nie je.")
	}
	conn, err := b.WatchLogin(creds)
	if err != nil {
		return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", "Gmail teraz neodpovedá.")
	}
	raw, found, err := cleanup.RawIn(conn, []string{`\All`, `\Trash`}, m[1], maxMailBytes*9/10)
	conn.Logout()
	switch {
	case err != nil:
		b.log("forward:", cleanup.Kind(err))
		return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", "Gmail teraz neodpovedá.")
	case !found:
		return nil, apiErr(404, "SK.KARCHI.NOT_FOUND", "Gmail tento mail už nemá.")
	case raw == nil:
		return nil, apiErr(413, "SK.KARCHI.TOO_LARGE", forwardLarge)
	case len(raw) == 0:
		return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", "Gmail mail neposlal celý.")
	}
	if err := b.sendMail(creds, forwardMail(creds.Email, to, raw)); err != nil {
		return nil, err
	}
	return pyjson.Obj{}, nil
}

// forwardMail is a new mail from sender with a note of who wrote the original, when and to whom, then the original's
// content part by part as it came. Auto-Submitted (RFC 3834) keeps vacation replies and other robots from answering it.
func forwardMail(sender string, to []address, raw []byte) *outMail {
	head := mail.Parse(raw)
	line := func(name string) string { return strings.Join(pytext.Split(head.Text(name, "")), " ") }
	var note strings.Builder
	note.WriteString("---------- Preposlaný mail ----------\n")
	for _, f := range [][2]string{{"Od", "From"}, {"Dátum", "Date"}, {"Predmet", "Subject"}, {"Komu", "To"}} {
		if v := line(f[1]); v != "" {
			note.WriteString(f[0] + ": " + v + "\n")
		}
	}
	note.WriteString("\n")

	var h bytes.Buffer
	header := func(name, value string) { h.WriteString(fold(name + ": " + value)) }
	m := &outMail{from: sender}
	var list []string
	for _, a := range to {
		list = append(list, a.String())
		m.rcpt = append(m.rcpt, a.addr)
	}
	header("From", sender)
	header("To", strings.Join(list, ", "))
	header("Subject", mime.QEncoding.Encode("utf-8", strings.TrimSpace("Fwd: "+line("Subject"))))
	header("Date", time.Now().Format(time.RFC1123Z))
	_, domain, _ := cutLast(sender, "@")
	header("Message-ID", makeMsgID(domain))
	header("Auto-Submitted", "auto-generated")
	header("MIME-Version", "1.0")
	boundary := "===============" + randDigits(19) + "=="
	header("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
	h.WriteString("\r\n--" + boundary + "\r\n")
	h.Write(textBody(note.String()))
	h.WriteString("--" + boundary + "\r\n")
	h.Write(contentOf(raw))
	h.WriteString("\r\n--" + boundary + "--\r\n")
	m.data = h.Bytes()
	return m
}

// contentOf is a mail as a part of another one: its Content-* headers and its body, both untouched.
func contentOf(raw []byte) []byte {
	var out bytes.Buffer
	rest, keep := raw, false
	for len(rest) > 0 {
		n := bytes.IndexByte(rest, '\n') + 1
		if n == 0 {
			n = len(rest)
		}
		row := rest[:n]
		rest = rest[n:]
		if len(bytes.TrimRight(row, "\r\n")) == 0 {
			break
		}
		if row[0] != ' ' && row[0] != '\t' {
			keep = len(row) > 8 && strings.EqualFold(string(row[:8]), "content-")
		}
		if keep {
			out.Write(bytes.TrimRight(row, "\r\n"))
			out.WriteString("\r\n")
		}
	}
	out.WriteString("\r\n")
	out.Write(rest)
	return out.Bytes()
}
