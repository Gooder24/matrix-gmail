// Package imapc is the small IMAP client Gmail's bridge needs: tagged commands sent as text, answers kept as raw
// lines with their literals, the way Python's imaplib gives them, so the Gmail extensions (X-GM-RAW, X-GM-THRID,
// X-GM-MSGID, X-GM-LABELS) need nothing special. It speaks over TLS only.
package imapc

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Refused is a tagged NO or BAD answer; its Text is what the server said after the status.
type Refused struct {
	Status string
	Text   string
}

func (e *Refused) Error() string { return "imap: " + e.Status + " " + e.Text }

// ErrClosed is a connection the server closed (imaplib's abort).
var ErrClosed = errors.New("imap: connection closed")

// Item is one untagged answer: its text (literals left as their {n} markers) and its literals in order.
type Item struct {
	Text []byte
	Lits [][]byte
}

// Conn is one signed-in or signing-in connection.
type Conn struct {
	c       net.Conn
	r       *bufio.Reader
	timeout time.Duration
	tag     int
	exists  bool
	// Codes holds the last value of each response code a SELECT or EXAMINE gave (UIDVALIDITY, UIDNEXT).
	Codes map[string]string
}

// Dial opens a TLS connection and reads the greeting.
func Dial(host string, port int, conf *tls.Config, timeout time.Duration) (*Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	conf = conf.Clone()
	if conf.ServerName == "" {
		conf.ServerName = host
	}
	c, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), conf)
	if err != nil {
		return nil, err
	}
	conn := &Conn{c: c, r: bufio.NewReaderSize(c, 64<<10), timeout: timeout, Codes: map[string]string{}}
	line, err := conn.line(timeout)
	if err != nil {
		c.Close()
		return nil, err
	}
	if !bytes.HasPrefix(line, []byte("* OK")) && !bytes.HasPrefix(line, []byte("* PREAUTH")) {
		c.Close()
		return nil, ErrClosed
	}
	return conn, nil
}

// Close drops the connection without LOGOUT.
func (c *Conn) Close() error { return c.c.Close() }

// Logout says LOGOUT and closes.
func (c *Conn) Logout() {
	_, _ = c.Run("LOGOUT")
	c.c.Close()
}

func (c *Conn) line(wait time.Duration) ([]byte, error) {
	if wait > 0 {
		_ = c.c.SetReadDeadline(time.Now().Add(wait))
	} else {
		_ = c.c.SetReadDeadline(time.Time{})
	}
	line, err := c.r.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		var long []byte
		long = append(long, line...)
		for err == bufio.ErrBufferFull {
			line, err = c.r.ReadSlice('\n')
			long = append(long, line...)
		}
		line = long
	} else {
		line = append([]byte(nil), line...)
	}
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, ErrClosed
		}
		return nil, err
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

var literal = regexp.MustCompile(`\{(\d+)\+?\}$`)

// read reads one whole answer: a line, and each literal it announces with the text after it.
func (c *Conn) read(wait time.Duration) (Item, error) {
	var it Item
	for {
		line, err := c.line(wait)
		if err != nil {
			return it, err
		}
		it.Text = append(it.Text, line...)
		m := literal.FindSubmatch(line)
		if m == nil {
			return it, nil
		}
		n, _ := strconv.Atoi(string(m[1]))
		lit := make([]byte, n)
		_ = c.c.SetReadDeadline(time.Now().Add(c.timeout))
		if _, err := io.ReadFull(c.r, lit); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return it, ErrClosed
			}
			return it, err
		}
		it.Lits = append(it.Lits, lit)
	}
}

func (c *Conn) send(s string) error {
	_ = c.c.SetWriteDeadline(time.Now().Add(c.timeout))
	_, err := io.WriteString(c.c, s)
	return err
}

func (c *Conn) nextTag() string {
	c.tag++
	return fmt.Sprintf("W%04d", c.tag)
}

var codeRe = regexp.MustCompile(`^\* OK \[([A-Z-]+) ([^\]]*)\]`)
var existsRe = regexp.MustCompile(`(?i)^\* \d+ EXISTS$`)

// note keeps what every command may bring along: EXISTS, and response codes.
func (c *Conn) note(it Item) {
	if existsRe.Match(it.Text) {
		c.exists = true
	}
	if m := codeRe.FindSubmatch(it.Text); m != nil {
		c.Codes[string(m[1])] = string(m[2])
	}
}

// TakeExists says whether the server announced new mail since the last call, and forgets it.
func (c *Conn) TakeExists() bool {
	e := c.exists
	c.exists = false
	return e
}

// Result is a command's untagged answers and its tagged status.
type Result struct {
	Status string
	Text   string
	Items  []Item
}

// Of returns the untagged answers of one kind ("SEARCH", "LIST", "FETCH", "CAPABILITY"), each without its "* "
// and, for FETCH, with its message number.
func (r Result) Of(kind string) []Item {
	var out []Item
	for _, it := range r.Items {
		rest, ok := bytes.CutPrefix(it.Text, []byte("* "))
		if !ok {
			continue
		}
		word, after, _ := bytes.Cut(rest, []byte(" "))
		if _, err := strconv.Atoi(string(word)); err == nil {
			w2, after2, _ := bytes.Cut(after, []byte(" "))
			if strings.EqualFold(string(w2), kind) {
				out = append(out, Item{Text: append(append(append([]byte(nil), word...), ' '), after2...), Lits: it.Lits})
			}
			continue
		}
		if strings.EqualFold(string(word), kind) {
			out = append(out, Item{Text: after, Lits: it.Lits})
		}
	}
	return out
}

// Run sends one command and reads to its tagged answer. A NO or BAD comes back as the Result's Status, not as
// an error; errors are only for the connection.
func (c *Conn) Run(command string) (Result, error) {
	tag := c.nextTag()
	if err := c.send(tag + " " + command + "\r\n"); err != nil {
		return Result{}, err
	}
	return c.finish(tag)
}

func (c *Conn) finish(tag string) (Result, error) {
	var res Result
	for {
		it, err := c.read(c.timeout)
		if err != nil {
			return res, err
		}
		if rest, ok := bytes.CutPrefix(it.Text, []byte(tag+" ")); ok {
			status, text, _ := bytes.Cut(rest, []byte(" "))
			res.Status = strings.ToUpper(string(status))
			res.Text = string(text)
			return res, nil
		}
		if bytes.HasPrefix(it.Text, []byte("* BYE")) && tag != "" {
			c.note(it)
			res.Items = append(res.Items, it)
			continue
		}
		c.note(it)
		res.Items = append(res.Items, it)
	}
}

// Must is Run where anything but OK is an error.
func (c *Conn) Must(command string) (Result, error) {
	res, err := c.Run(command)
	if err != nil {
		return res, err
	}
	if res.Status != "OK" {
		return res, &Refused{Status: res.Status, Text: res.Text}
	}
	return res, nil
}

// Login signs in with a password; a refusal is a *Refused.
func (c *Conn) Login(user, password string) error {
	_, err := c.Must("LOGIN " + Atom(user) + " " + Quote(password))
	return err
}

// XOAuth2 signs in with an OAuth access token (Gmail's XOAUTH2): the token after the go-ahead, then an empty line
// after Gmail's error challenge.
func (c *Conn) XOAuth2(user, token string) error {
	tag := c.nextTag()
	if err := c.send(tag + " AUTHENTICATE XOAUTH2\r\n"); err != nil {
		return err
	}
	sent := false
	for {
		it, err := c.read(c.timeout)
		if err != nil {
			return err
		}
		if bytes.HasPrefix(it.Text, []byte("+")) {
			reply := ""
			if !sent {
				reply = base64.StdEncoding.EncodeToString([]byte("user=" + user + "\x01auth=Bearer " + token + "\x01\x01"))
				sent = true
			}
			if err := c.send(reply + "\r\n"); err != nil {
				return err
			}
			continue
		}
		if rest, ok := bytes.CutPrefix(it.Text, []byte(tag+" ")); ok {
			status, text, _ := bytes.Cut(rest, []byte(" "))
			if !strings.EqualFold(string(status), "OK") {
				return &Refused{Status: strings.ToUpper(string(status)), Text: string(text)}
			}
			return nil
		}
		c.note(it)
	}
}

// Select opens a mailbox (EXAMINE when readOnly) and keeps its response codes in Codes.
func (c *Conn) Select(box string, readOnly bool) (Result, error) {
	c.Codes = map[string]string{}
	cmd := "SELECT "
	if readOnly {
		cmd = "EXAMINE "
	}
	return c.Run(cmd + box)
}

// Idle waits in IMAP IDLE (RFC 2177) up to d: true once the server says the mailbox grew.
func (c *Conn) Idle(d time.Duration) (bool, error) {
	tag := c.nextTag()
	if err := c.send(tag + " IDLE\r\n"); err != nil {
		return false, err
	}
	grew := false
	for {
		it, err := c.read(c.timeout)
		if err != nil {
			return false, err
		}
		if bytes.HasPrefix(it.Text, []byte("+")) {
			break
		}
		if !bytes.HasPrefix(it.Text, []byte("*")) {
			return false, ErrClosed
		}
		grew = grew || existsRe.Match(it.Text)
	}
	end := time.Now().Add(d)
	for !grew {
		left := time.Until(end)
		if left <= 0 {
			break
		}
		it, err := c.read(left)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return false, err
		}
		if bytes.HasPrefix(it.Text, []byte("* BYE")) {
			return false, ErrClosed
		}
		grew = existsRe.Match(it.Text)
	}
	if err := c.send("DONE\r\n"); err != nil {
		return false, err
	}
	for {
		it, err := c.read(c.timeout)
		if err != nil {
			return false, err
		}
		if rest, ok := bytes.CutPrefix(it.Text, []byte(tag+" ")); ok {
			if !bytes.HasPrefix(bytes.ToUpper(rest), []byte("OK")) {
				return false, ErrClosed
			}
			return grew, nil
		}
		if bytes.HasPrefix(it.Text, []byte("* BYE")) {
			return false, ErrClosed
		}
		c.note(it)
	}
}

// Quote is imaplib's _quote: a quoted string with \ and " escaped.
func Quote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

var atomBad = regexp.MustCompile(`[\x00-\x20(){%*"\\\]\x7f-\x{10FFFF}]`)

// Atom sends s as it is when it is an IMAP atom, quoted otherwise (imaplib sends the user name as it is).
func Atom(s string) string {
	if s == "" || atomBad.MatchString(s) {
		return Quote(s)
	}
	return s
}
