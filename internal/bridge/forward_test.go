package bridge

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	netmail "net/mail"
	"strings"
	"testing"
)

// A forward says who wrote the mail and carries its content untouched: the HTML and the file stay what they were.
func TestForwardMail(t *testing.T) {
	inner := "--b1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Obedy</p>\r\n--b1\r\nContent-Type: application/pdf; name=\"f.pdf\"\r\n" +
		"Content-Disposition: attachment; filename=\"f.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--b1--\r\n"
	raw := "Received: from a.example\r\n by b.example\r\nFrom: =?utf-8?q?=C5=A0kola?= <info@skola.example>\r\nTo: ja@example.com\r\n" +
		"Subject: =?utf-8?q?Fakt=C3=BAra?=\r\nDate: Mon, 21 Dec 2026 08:00:00 +0100\r\nBcc: tajny@example.com\r\nContent-Type: multipart/mixed;\r\n boundary=\"b1\"\r\n\r\n" + inner
	m := forwardMail("ja@example.com", []address{{"Mama", "mama@example.com"}, {"", "otec@example.com"}}, []byte(raw))
	if m.from != "ja@example.com" || strings.Join(m.rcpt, " ") != "mama@example.com otec@example.com" {
		t.Fatalf("envelope %v %v", m.from, m.rcpt)
	}
	msg, err := netmail.ReadMessage(bytes.NewReader(m.data))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if subject != "Fwd: Faktúra" || msg.Header.Get("Auto-Submitted") != "auto-generated" || msg.Header.Get("Bcc") != "" || msg.Header.Get("Received") != "" {
		t.Fatalf("headers %v", msg.Header)
	}
	_, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	r := multipart.NewReader(msg.Body, params["boundary"])
	note, err := r.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(note)
	for _, want := range []string{"info@skola.example", "Predmet: Faktúra", "Dátum: Mon, 21 Dec 2026"} {
		if !strings.Contains(string(text), want) {
			t.Fatalf("the note lacks %q: %s", want, text)
		}
	}
	if strings.Contains(string(m.data), "tajny@") {
		t.Fatal("a blind copy's address went out")
	}
	orig, err := r.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(orig)
	if string(body) != inner || orig.Header.Get("Content-Type") != "multipart/mixed; boundary=\"b1\"" {
		t.Fatalf("the content changed: %v %q", orig.Header, body)
	}
	if _, err := r.NextPart(); err != io.EOF {
		t.Fatalf("more parts: %v", err)
	}
	// A bare mail without MIME headers is text.
	if got := string(contentOf([]byte("Subject: x\r\n\r\nahoj"))); got != "\r\nahoj" {
		t.Fatalf("bare %q", got)
	}
}
