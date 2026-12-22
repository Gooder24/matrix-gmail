// Package cleanup moves explicitly enabled Gmail accounts' Promotions and Social messages to Trash.
//
// It runs on the server, independently of any desktop. It is a dry run unless apply is set; cleanup-policy.json
// must also opt in each account ({"enabled_accounts": [<accounts.json key>, ...]}). It never expunges or empties
// Trash. Each move is written to cleanup-audit.jsonl (intent before the MOVE, moved after it), and an applied run
// leaves cleanup-status.json (its last success kept).
package cleanup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"crypto/x509"

	"github.com/Gooder24/matrix-gmail/internal/imapc"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
)

// Query is what goes to Trash.
const Query = "{category:promotions category:social} -in:trash -in:spam -in:sent -in:drafts"

const batch = 100

// Conn is the part of an IMAP connection the cleanup uses (a fake in the tests).
type Conn interface {
	Run(command string) (imapc.Result, error)
	Select(box string, readOnly bool) (imapc.Result, error)
}

// Error is a refusal the cleanup reports by its kind only (IMAP errors can carry account details).
type Error struct{ Kind, Text string }

func (e *Error) Error() string { return e.Text }

func refused() error { return &Error{"RuntimeError", "IMAP command refused"} }

// Must runs a command that has to answer OK.
func Must(conn Conn, cmd string) (imapc.Result, error) {
	res, err := conn.Run(cmd)
	return checked(res, err)
}

// checked: BAD is imaplib's error, any other answer but OK the cleanup's own refusal.
func checked(res imapc.Result, err error) (imapc.Result, error) {
	if err != nil {
		return res, err
	}
	if res.Status == "BAD" {
		return res, &imapc.Refused{Status: res.Status, Text: res.Text}
	}
	if res.Status != "OK" {
		return res, refused()
	}
	return res, nil
}

var listRe = regexp.MustCompile(`(?s)^\(([^)]*)\) (?:"(?:[^"\\]|\\.)*"|NIL) (.+)$`)

// Mailbox is the wire name of the special-use mailbox with flag (\All, \Trash). Gmail LIST uses quoted, modified
// UTF-7 names: the quoted name is returned unchanged, no English folder names and no lossy decode and re-encode.
func Mailbox(conn Conn, flag string) (string, error) {
	res, err := Must(conn, `LIST "" *`)
	if err != nil {
		return "", err
	}
	for _, it := range res.Of("LIST") {
		if len(it.Lits) > 0 {
			continue
		}
		m := listRe.FindSubmatch(it.Text)
		if m == nil {
			continue
		}
		for _, f := range bytes.Fields(m[1]) {
			if string(f) == flag {
				return string(m[2]), nil
			}
		}
	}
	return "", &Error{"RuntimeError", "Required special-use mailbox missing"}
}

// Search is UID SEARCH X-GM-RAW query, within uids when given.
func Search(conn Conn, query string, uids []string) ([]string, error) {
	cmd := "UID SEARCH "
	if len(uids) > 0 {
		cmd += "UID " + strings.Join(uids, ",") + " "
	}
	res, err := Must(conn, cmd+"X-GM-RAW "+imapc.Quote(query))
	if err != nil {
		return nil, err
	}
	if s := res.Of("SEARCH"); len(s) > 0 {
		return strings.Fields(string(s[0].Text)), nil
	}
	return nil, nil
}

// Now is datetime.now(timezone.utc).isoformat().
func Now() string {
	t := time.Now().UTC()
	if t.Nanosecond()/1000 == 0 {
		return t.Format("2006-01-02T15:04:05+00:00")
	}
	return t.Format("2006-01-02T15:04:05.000000+00:00")
}

// Clean moves (with apply) or counts what matches Query in All Mail.
func Clean(conn Conn, apply bool, audit func(pyjson.Obj) error) (pyjson.Obj, error) {
	caps, err := Must(conn, "CAPABILITY")
	if err != nil {
		return nil, err
	}
	var words []string
	for _, it := range caps.Of("CAPABILITY") {
		words = append(words, strings.Fields(strings.ToUpper(string(it.Text)))...)
	}
	has := func(w string) bool {
		for _, x := range words {
			if x == w {
				return true
			}
		}
		return false
	}
	if !has("X-GM-EXT-1") || !has("MOVE") {
		return nil, &Error{"RuntimeError", "Gmail search and atomic MOVE required"}
	}
	source, err := Mailbox(conn, `\All`)
	if err != nil {
		return nil, err
	}
	trash, err := Mailbox(conn, `\Trash`)
	if err != nil {
		return nil, err
	}
	if _, err := checked(conn.Select(source, !apply)); err != nil {
		return nil, err
	}
	candidates, err := Search(conn, Query, nil)
	if err != nil {
		return nil, err
	}
	matched, moved := len(candidates), 0
	result := func(remaining int) pyjson.Obj {
		return pyjson.Obj{{"matched", matched}, {"moved", moved}, {"remaining", remaining}}
	}
	if !apply {
		return result(matched), nil
	}
	for start := 0; start < len(candidates); start += batch {
		// Restrict the mutation to fresh matches in this batch, never an open UID range.
		current, err := Search(conn, Query, candidates[start:min(start+batch, len(candidates))])
		if err != nil {
			return nil, err
		}
		if len(current) == 0 {
			continue
		}
		set := strings.Join(current, ",")
		rows, err := Must(conn, "UID FETCH "+set+" (UID X-GM-MSGID FLAGS)")
		if err != nil {
			return nil, err
		}
		uids := make([]any, len(current))
		for i, u := range current {
			uids[i] = u
		}
		meta := []any{}
		for _, it := range rows.Of("FETCH") {
			if len(it.Lits) == 0 {
				meta = append(meta, string(it.Text))
			}
		}
		entry := pyjson.Obj{{"at", Now()}, {"uids", uids}, {"source", source}, {"trash", trash}, {"metadata", meta}}
		// Persist intent before MOVE so even a dropped response remains auditable.
		if err := audit(append(append(pyjson.Obj{}, entry...), pyjson.KV{K: "phase", V: "intent"})); err != nil {
			return nil, err
		}
		if _, err := Must(conn, "UID MOVE "+set+" "+trash); err != nil {
			return nil, err
		}
		if err := audit(append(append(pyjson.Obj{}, entry...), pyjson.KV{K: "phase", V: "moved"})); err != nil {
			return nil, err
		}
		moved += len(current)
	}
	rest, err := Search(conn, Query, nil)
	if err != nil {
		return nil, err
	}
	return result(len(rest)), nil
}

// Trash moves the mails of ids (archive ids, gmail:<account>:<X-GM-MSGID>) from All Mail to Trash, one by one, each
// move in the audit before and after it, never an expunge. An id All Mail no longer has (in Trash already, deleted)
// is gone.
func Trash(conn Conn, ids []string, audit func(pyjson.Obj) error) (moved, gone []string, err error) {
	source, err := Mailbox(conn, `\All`)
	if err != nil {
		return nil, nil, err
	}
	trash, err := Mailbox(conn, `\Trash`)
	if err != nil {
		return nil, nil, err
	}
	if _, err := checked(conn.Select(source, false)); err != nil {
		return nil, nil, err
	}
	for _, id := range ids {
		msgid := id[strings.LastIndex(id, ":")+1:]
		if msgid == "" || strings.Trim(msgid, "0123456789") != "" {
			return nil, nil, &Error{"ValueError", "not a Gmail archive id"}
		}
		found, err := Must(conn, "UID SEARCH X-GM-MSGID "+msgid)
		if err != nil {
			return nil, nil, err
		}
		var uids []string
		if s := found.Of("SEARCH"); len(s) > 0 {
			uids = strings.Fields(string(s[0].Text))
		}
		if len(uids) == 0 {
			gone = append(gone, id)
			continue
		}
		list := make([]any, len(uids))
		for i, u := range uids {
			list[i] = u
		}
		entry := pyjson.Obj{{"at", Now()}, {"uids", list}, {"source", source}, {"trash", trash},
			{"metadata", []any{"X-GM-MSGID " + msgid}}, {"why", "connector"}}
		if err := audit(append(append(pyjson.Obj{}, entry...), pyjson.KV{K: "phase", V: "intent"})); err != nil {
			return nil, nil, err
		}
		if _, err := Must(conn, "UID MOVE "+strings.Join(uids, ",")+" "+trash); err != nil {
			return nil, nil, err
		}
		if err := audit(append(append(pyjson.Obj{}, entry...), pyjson.KV{K: "phase", V: "moved"})); err != nil {
			return nil, nil, err
		}
		moved = append(moved, id)
	}
	return moved, gone, nil
}

// Kind names an error as the Python cleanup did (type(exc).__name__), never by its text.
func Kind(err error) string {
	var e *Error
	var r *imapc.Refused
	var ne net.Error
	var dns *net.DNSError
	var cert x509.UnknownAuthorityError
	var host x509.HostnameError
	var inv x509.CertificateInvalidError
	var se *json.SyntaxError
	switch {
	case errors.As(err, &e):
		return e.Kind
	case errors.As(err, &r):
		return "error"
	case errors.Is(err, imapc.ErrClosed):
		return "abort"
	case errors.As(err, &dns):
		return "gaierror"
	case errors.As(err, &cert), errors.As(err, &host), errors.As(err, &inv):
		return "SSLCertVerificationError"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "ConnectionRefusedError"
	case errors.As(err, &ne) && ne.Timeout():
		return "TimeoutError"
	case errors.Is(err, fs.ErrNotExist):
		return "FileNotFoundError"
	case errors.As(err, &se):
		return "JSONDecodeError"
	}
	return "OSError"
}

// Report is what the run printed and (applied) kept.
type Report = pyjson.Obj

func writePrivate(path string, data []byte) error {
	tmp := strings.TrimSuffix(path, filepath.Ext(path)) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, path)
}

// Publish prints the report and, when applied, keeps it as cleanup-status.json with the last success. A status it
// cannot write is an error and nothing is printed, as the Python cleanup's traceback was.
func Publish(state string, report Report, apply bool) (Report, error) {
	if apply {
		status := filepath.Join(state, "cleanup-status.json")
		var last any
		if raw, err := os.ReadFile(status); err == nil {
			if v, err := pyjson.Decode(raw); err == nil {
				if o, ok := v.(pyjson.Obj); ok {
					last = o.Get("last_success")
				}
			}
		}
		if report.Get("ok") == true {
			last = report.Get("checked_at")
		}
		report = append(report, pyjson.KV{K: "last_success", V: last})
		if err := writePrivate(status, pyjson.MarshalIndent(report)); err != nil {
			fmt.Fprintln(os.Stderr, "cleanup: status not written:", Kind(err))
			return report, err
		}
	}
	fmt.Println(string(pyjson.Marshal(report)))
	return report, nil
}

// Audit appends one line to cleanup-audit.jsonl and syncs it.
func Audit(state, account string) func(pyjson.Obj) error {
	return func(entry pyjson.Obj) error {
		f, err := os.OpenFile(filepath.Join(state, "cleanup-audit.jsonl"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		line := append(pyjson.Obj{{"account", account}}, entry...)
		if _, err := f.Write(append(pyjson.Marshal(line), '\n')); err != nil {
			return err
		}
		return f.Sync()
	}
}

// Policy reads cleanup-policy.json and accounts.json: the accounts to clean and every stored login.
func Policy(state string) (enabled []string, accounts pyjson.Obj, kind string) {
	read := func(name string) (any, string) {
		raw, err := os.ReadFile(filepath.Join(state, name))
		if err != nil {
			return nil, Kind(err)
		}
		v, err := pyjson.Decode(raw)
		if err != nil {
			return nil, "JSONDecodeError"
		}
		return v, ""
	}
	policy, k := read("cleanup-policy.json")
	if k != "" {
		return nil, nil, k
	}
	all, k := read("accounts.json")
	if k != "" {
		return nil, nil, k
	}
	p, ok := policy.(pyjson.Obj)
	if !ok {
		return nil, nil, "AttributeError"
	}
	acc, ok := all.(pyjson.Obj)
	list, isList := p.Get("enabled_accounts").([]any)
	if p.Get("enabled_accounts") == nil && !hasKey(p, "enabled_accounts") {
		list, isList = []any{}, true
	}
	if !ok || !isList {
		return nil, nil, "ValueError"
	}
	for _, x := range list {
		s, ok := x.(string)
		if !ok {
			return nil, nil, "ValueError"
		}
		enabled = append(enabled, s)
	}
	return enabled, acc, ""
}

func hasKey(o pyjson.Obj, k string) bool {
	for _, kv := range o {
		if kv.K == k {
			return true
		}
	}
	return false
}

// Lock takes cleanup.lock; false when another run holds it.
func Lock(state string) (func(), bool, error) {
	f, err := os.OpenFile(filepath.Join(state, "cleanup.lock"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, false, nil
	}
	return func() { f.Close() }, true, nil
}

// Headers reads, without changing anything, the header fields (e.g. LIST-UNSUBSCRIBE) of the mail with this
// X-GM-MSGID in All Mail (selected read-only). found is false when All Mail no longer has it.
func Headers(conn Conn, msgid string, fields ...string) (raw []byte, found bool, err error) {
	return HeadersIn(conn, []string{`\All`}, msgid, fields...)
}

// HeadersIn is Headers looking in each special-use mailbox of flags in turn, e.g. \All then \Trash: a mail deleted
// in Gmail still has its Reply-To for the 30 days Trash keeps it.
func HeadersIn(conn Conn, flags []string, msgid string, fields ...string) (raw []byte, found bool, err error) {
	for _, f := range fields {
		if f == "" || strings.Trim(strings.ToUpper(f), "ABCDEFGHIJKLMNOPQRSTUVWXYZ-") != "" {
			return nil, false, &Error{"ValueError", "not a header name"}
		}
	}
	uid, err := findIn(conn, flags, msgid)
	if uid == "" || err != nil {
		return nil, false, err
	}
	raw, err = peek(conn, uid, "BODY.PEEK[HEADER.FIELDS ("+strings.ToUpper(strings.Join(fields, " "))+")]")
	return raw, err == nil, err
}

// RawIn is one mail whole as it came, read only, looked for as in HeadersIn. One larger than max is not downloaded:
// found, with raw nil.
func RawIn(conn Conn, flags []string, msgid string, max int) (raw []byte, found bool, err error) {
	uid, err := findIn(conn, flags, msgid)
	if uid == "" || err != nil {
		return nil, false, err
	}
	res, err := Must(conn, "UID FETCH "+uid+" (RFC822.SIZE)")
	if err != nil {
		return nil, false, err
	}
	for _, it := range res.Of("FETCH") {
		if m := sizeRe.FindSubmatch(it.Text); m != nil {
			if n, err := strconv.Atoi(string(m[1])); err != nil || n > max {
				return nil, true, nil
			}
		}
	}
	raw, err = peek(conn, uid, "BODY.PEEK[]")
	return raw, err == nil, err
}

var sizeRe = regexp.MustCompile(`RFC822\.SIZE (\d+)`)

// findIn is the UID of a mail in the first of flags' mailboxes that has it, which stays selected (read only); "" in none.
func findIn(conn Conn, flags []string, msgid string) (string, error) {
	if msgid == "" || strings.Trim(msgid, "0123456789") != "" {
		return "", &Error{"ValueError", "not a Gmail message id"}
	}
	for _, flag := range flags {
		source, err := Mailbox(conn, flag)
		if err != nil {
			return "", err
		}
		if _, err := checked(conn.Select(source, true)); err != nil {
			return "", err
		}
		res, err := Must(conn, "UID SEARCH X-GM-MSGID "+msgid)
		if err != nil {
			return "", err
		}
		if s := res.Of("SEARCH"); len(s) > 0 {
			if uids := strings.Fields(string(s[0].Text)); len(uids) > 0 {
				return uids[0], nil
			}
		}
	}
	return "", nil
}

func peek(conn Conn, uid, what string) ([]byte, error) {
	rows, err := Must(conn, "UID FETCH "+uid+" ("+what+")")
	if err != nil {
		return nil, err
	}
	for _, it := range rows.Of("FETCH") {
		if len(it.Lits) > 0 {
			return it.Lits[0], nil
		}
	}
	return []byte{}, nil
}
