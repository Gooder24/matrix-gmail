// Package archive copies each Gmail account's All Mail into Weft's archive (archive.db), read-only and resumable:
// no mailbox flags, sends, moves or deletes. Newest first, a hundred mails per account per pass; then the mails
// with attachments that were read before attachments were kept. Attachments are content-addressed files in
// archive/media/gmail, written before their rows.
package archive

import (
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3" // archive.db, as the archive service opens it

	"github.com/Gooder24/matrix-gmail/internal/bridge"
	"github.com/Gooder24/matrix-gmail/internal/cleanup"
	"github.com/Gooder24/matrix-gmail/internal/codes"
	"github.com/Gooder24/matrix-gmail/internal/imapc"
	"github.com/Gooder24/matrix-gmail/internal/mail"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

//go:embed ext.json
var extJSON []byte

// extensions is mimetypes.guess_extension: the first extension Python (with Debian's /etc/mime.types) gives a type.
var extensions = map[string]string{}

func init() {
	var all map[string]string
	if err := json.Unmarshal(extJSON, &all); err != nil {
		panic(err)
	}
	for t, e := range all { // guess_extension looks a type up in lower case
		if l := strings.ToLower(t); l == t {
			extensions[l] = e
		}
	}
	for t, e := range all {
		if _, ok := extensions[strings.ToLower(t)]; !ok {
			extensions[strings.ToLower(t)] = e
		}
	}
}

// Root is the server's folder: ~/matrix-spike.
func Root() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "matrix-spike")
}

// Open opens archive.db and makes the importer's own tables.
func Open(root string) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(root, "archive", "archive.db")+"?_busy_timeout=60000")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, t := range []string{"gmail_import", "gmail_media_import"} {
		if _, err := db.Exec("CREATE TABLE IF NOT EXISTS " + t + " (account TEXT, validity TEXT, uid INTEGER, PRIMARY KEY(account,validity,uid))"); err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

var tags = regexp.MustCompile(`<[^>]+>`)

// Decode is a mail's subject, sender, time (fallback when its Date does not read) and archived text.
func Decode(raw []byte, fallback int64) (subject, sender string, ts int64, text string) {
	msg := mail.Parse(raw)
	body := msg.Body("plain", "html")
	if body != nil && len(body.Fields) == 0 {
		body = nil // Python's "if body": a part without headers counts as false (len() of a message is its headers)
	}
	if body != nil {
		t, err := body.Content()
		if err != nil {
			t = mail.UTF8Replace(body.Payload())
		}
		text = t
		if body.ContentType() == "text/html" {
			text = pytext.Unescape(tags.ReplaceAllString(text, " "))
		}
	}
	var files strings.Builder
	for _, p := range msg.Attachments() {
		if name := p.Filename(); name != "" {
			files.WriteString("\n[Príloha: " + name + "]")
		}
	}
	subject = msg.Text("Subject", "(bez predmetu)")
	sender = msg.Address("From", "Gmail")
	ts = fallback
	if d, ok := msg.Date(); ok {
		ts = d.UnixMilli()
	}
	return subject, sender, ts, subject + "\n\n" + text + files.String()
}

// quote is urllib.parse.quote(s, safe="").
func quote(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

// storeAttachments keeps a mail's files, content-addressed, each written before its row; a rerun never duplicates
// one.
func storeAttachments(root string, db execer, message string, raw []byte) error {
	folder := filepath.Join(root, "archive", "media", "gmail")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	for position, part := range mail.Parse(raw).Walk() {
		name := part.Filename()
		if name == "" && part.Disposition() != "attachment" {
			continue
		}
		mime := part.ContentType()
		payload := part.Payload()
		if payload == nil && mime == "message/rfc822" {
			payload = part.Raw() // the attached mail as it came
		}
		if payload == nil {
			continue
		}
		suffix := extensions[mime]
		if suffix == "" {
			suffix = ".bin"
		}
		sum := sha256.Sum256(payload)
		digest := hex.EncodeToString(sum[:])
		path := filepath.Join(folder, digest+suffix)
		if _, err := os.Stat(path); err != nil {
			tmp := filepath.Join(folder, digest+".tmp")
			if err := os.WriteFile(tmp, payload, 0o600); err != nil {
				return err
			}
			if err := os.Rename(tmp, path); err != nil {
				return err
			}
		}
		kind := "file"
		if m, _, _ := strings.Cut(mime, "/"); m == "image" || m == "video" || m == "audio" {
			kind = m
		}
		label := name
		if label == "" {
			label = "attachment" + suffix
		}
		if _, err := db.Exec(`INSERT INTO message_media (message,position,path,kind,mime,bytes,original_uri) VALUES (?,?,?,?,?,?,?) `+
			`ON CONFLICT(message,position) DO UPDATE SET path=excluded.path,kind=excluded.kind,mime=excluded.mime,bytes=excluded.bytes,original_uri=excluded.original_uri`,
			message, position, "gmail/"+digest+suffix, kind, mime, len(payload), "gmail-attachment/"+quote(label)); err != nil {
			return err
		}
	}
	return nil
}

var (
	labelsRe  = regexp.MustCompile(`X-GM-LABELS \(([^)]*)\)`)
	draftRe   = regexp.MustCompile(`(^|[ \t\n\r\f\v])"?\\\\?Draft"?([ \t\n\r\f\v]|$)`)
	flagRe    = regexp.MustCompile(`FLAGS \([^)]*\\Draft`)
	msgIDRe   = regexp.MustCompile(`X-GM-MSGID ([0-9]+)`)
	threadRe  = regexp.MustCompile(`X-GM-THRID ([0-9]+)`)
	errNoMeta = errors.New("gmail identity missing")
)

// IsDraft: a mail still being written (Gmail's Drafts, also every autosaved version in All Mail) is never history.
func IsDraft(meta []byte) bool {
	if l := labelsRe.FindSubmatch(meta); l != nil && draftRe.Match(l[1]) {
		return true
	}
	return flagRe.Match(meta)
}

// Prefix is the archive id of an account's chats and messages: gmail:<sha256 of the address, 20 hex>:.
func Prefix(account string) string {
	sum := sha256.Sum256([]byte(account))
	return "gmail:" + hex.EncodeToString(sum[:])[:20] + ":"
}

func remember(db execer, account, validity string, uid int64) error {
	for _, t := range []string{"gmail_media_import", "gmail_import"} {
		if _, err := db.Exec("INSERT OR IGNORE INTO "+t+" VALUES (?,?,?)", account, validity, uid); err != nil {
			return err
		}
	}
	return nil
}

// StoreMessage keeps one fetched mail; "" for a draft (read again once sent: Gmail gives the sent mail a new UID).
func StoreMessage(root string, db execer, account, validity string, uid int64, meta, raw []byte) (string, error) {
	if IsDraft(meta) {
		return "", remember(db, account, validity, uid)
	}
	ident, thread := msgIDRe.FindSubmatch(meta), threadRe.FindSubmatch(meta)
	if ident == nil || thread == nil {
		return "", errNoMeta
	}
	fallback := time.Now().UnixMilli()
	if t, ok := codes.InternalDate(meta); ok {
		fallback = t.Unix() * 1000
	}
	subject, sender, ts, body := Decode(raw, fallback)
	prefix := Prefix(account)
	chat, message := prefix+string(thread[1]), prefix+string(ident[1])
	if _, err := db.Exec("INSERT INTO chats VALUES (?, 'gmail', ?, ?, 'gmail') ON CONFLICT(id) DO NOTHING", chat, account+" · "+subject, "archive:"+chat); err != nil {
		return "", err
	}
	_, addr := mail.ParseAddr(sender)
	own := 0
	//lint:ignore SA6005 Python compares str.lower() of both, which is not Unicode case folding
	if strings.ToLower(addr) == strings.ToLower(account) {
		own = 1
	}
	if _, err := db.Exec("INSERT OR IGNORE INTO messages VALUES (?,?,?,?,?,?)", message, chat, ts, sender, own, body); err != nil {
		return "", err
	}
	if err := storeAttachments(root, db, message, raw); err != nil {
		return "", err
	}
	return message, remember(db, account, validity, uid)
}

// Importer runs the passes.
type Importer struct {
	Root   string
	DB     *sql.DB
	Gmail  *bridge.Bridge
	Logins string // accounts.json
	Pause  time.Duration
}

func say(o pyjson.Obj) { fmt.Println(string(pyjson.Marshal(o))) }

func fetched(res imapc.Result) [][2][]byte {
	var out [][2][]byte
	for _, it := range res.Of("FETCH") {
		if len(it.Lits) > 0 {
			out = append(out, [2][]byte{it.Text, it.Lits[0]})
		}
	}
	return out
}

func inTx(db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func done(db *sql.DB, table, account, validity string) (map[string]bool, error) {
	rows, err := db.Query("SELECT uid FROM "+table+" WHERE account=? AND validity=?", account, validity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var uid any
		if err := rows.Scan(&uid); err != nil {
			return nil, err
		}
		out[fmt.Sprint(uid)] = true
	}
	return out, rows.Err()
}

const fetchItems = "(UID X-GM-MSGID X-GM-THRID X-GM-LABELS FLAGS INTERNALDATE BODY.PEEK[])"

// attachments: old mails were read for text before files were kept. Gmail is asked only for mail with attachments.
func (im *Importer) attachments(conn *imapc.Conn, account, validity string, limit int) (bool, error) {
	uids, err := cleanup.Search(conn, "has:attachment", nil)
	if err != nil {
		return false, err
	}
	seen, err := done(im.DB, "gmail_media_import", account, validity)
	if err != nil {
		return false, err
	}
	var pending []string
	for i := len(uids) - 1; i >= 0; i-- {
		if !seen[uids[i]] {
			pending = append(pending, uids[i])
		}
	}
	say(pyjson.Obj{{"account_id", Prefix(account)[6:14]}, {"attachment_messages_pending", len(pending)}})
	for _, uid := range pending[:min(limit, len(pending))] {
		res, err := cleanup.Must(conn, "UID FETCH "+uid+" "+fetchItems)
		if err != nil {
			return false, err
		}
		rows := fetched(res)
		n, _ := strconv.ParseInt(uid, 10, 64)
		for _, row := range rows {
			ident := msgIDRe.FindSubmatch(row[0])
			if ident == nil {
				return false, errNoMeta
			}
			message := Prefix(account) + string(ident[1])
			err := inTx(im.DB, func(tx *sql.Tx) error {
				if !IsDraft(row[0]) {
					var one int
					switch err := tx.QueryRow("SELECT 1 FROM messages WHERE id=?", message).Scan(&one); {
					case errors.Is(err, sql.ErrNoRows):
						if _, err := StoreMessage(im.Root, tx, account, validity, n, row[0], row[1]); err != nil {
							return err
						}
					case err != nil:
						return err
					default:
						if err := storeAttachments(im.Root, tx, message, row[1]); err != nil {
							return err
						}
					}
				}
				_, err := tx.Exec("INSERT OR IGNORE INTO gmail_media_import VALUES (?,?,?)", account, validity, n)
				return err
			})
			if err != nil {
				return false, err
			}
		}
		if len(rows) == 0 {
			continue // vanished UIDs disappear from the next Gmail search
		}
		time.Sleep(im.Pause)
	}
	return len(pending) > limit, nil
}

// Collect imports up to a hundred new mails of one account; true when more wait.
func (im *Importer) Collect(creds codes.Creds) (bool, error) {
	account := creds.Email
	conn, err := im.Gmail.WatchLogin(creds)
	if err != nil {
		return false, err
	}
	defer conn.Logout()
	box, err := cleanup.Mailbox(conn, `\All`)
	if err != nil {
		return false, err
	}
	sel, err := conn.Select(box, true)
	if err != nil {
		return false, err
	}
	if sel.Status != "OK" {
		return false, &cleanup.Error{Kind: "RuntimeError", Text: "IMAP command refused"}
	}
	validity := conn.Codes["UIDVALIDITY"]
	res, err := cleanup.Must(conn, "UID SEARCH ALL")
	if err != nil {
		return false, err
	}
	var uids []string
	if s := res.Of("SEARCH"); len(s) > 0 {
		uids = strings.Fields(string(s[0].Text))
	}
	saved, err := done(im.DB, "gmail_import", account, validity)
	if err != nil {
		return false, err
	}
	var remaining []string
	for i := len(uids) - 1; i >= 0; i-- {
		if !saved[uids[i]] {
			remaining = append(remaining, uids[i])
		}
	}
	say(pyjson.Obj{{"account_id", Prefix(account)[6:14]}, {"total", len(uids)}, {"remaining", len(remaining)}})
	for _, uid := range remaining[:min(100, len(remaining))] {
		res, err := cleanup.Must(conn, "UID FETCH "+uid+" "+fetchItems)
		if err != nil {
			return false, err
		}
		n, _ := strconv.ParseInt(uid, 10, 64)
		for _, row := range fetched(res) {
			if err := inTx(im.DB, func(tx *sql.Tx) error {
				_, err := StoreMessage(im.Root, tx, account, validity, n, row[0], row[1])
				return err
			}); err != nil {
				return false, err
			}
		}
		time.Sleep(im.Pause)
	}
	more, err := im.attachments(conn, account, validity, 20)
	if err != nil {
		return false, err
	}
	if err := SweepGone(im.DB, account, validity, uids, func(u []string) (map[string]string, error) { return msgIDs(conn, u) }, time.Now().UnixMilli()); err != nil {
		return false, err
	}
	return len(remaining) > 100 || more, nil
}

func kind(err error) string {
	var api *bridge.ApiError
	switch {
	case errors.As(err, &api):
		return "ApiError"
	case errors.Is(err, errNoMeta):
		return "ValueError"
	case errors.Is(err, codes.ErrAuthFailed):
		return "error"
	}
	return cleanup.Kind(err)
}

// Run imports for as long as it runs: every five minutes, every five seconds while mail waits, a minute after a
// failure. Only the kind of an error is printed (IMAP errors can carry account details).
func (im *Importer) Run() error {
	for {
		raw, err := os.ReadFile(im.Logins)
		if err != nil {
			return err
		}
		v, err := pyjson.Decode(raw)
		if err != nil {
			return err
		}
		logins, ok := v.(pyjson.Obj)
		if !ok {
			return errors.New("accounts.json is not an object")
		}
		pending, failed := false, false
		for _, kv := range logins {
			o, _ := kv.V.(pyjson.Obj)
			creds := codes.Creds{Email: pytext.Str(o.Get("email"))}
			if t, ok := o.Get("refresh_token").(string); ok {
				creds.RefreshToken = t
			} else {
				creds.Password = pytext.Str(o.Get("password"))
			}
			more, err := im.Collect(creds)
			if err != nil {
				failed = true
				var errno any
				var e syscall.Errno
				if errors.As(err, &e) {
					errno = int(e)
				}
				say(pyjson.Obj{{"error", kind(err)}, {"errno", errno}, {"function", "collect"}})
				continue
			}
			pending = pending || more
		}
		fmt.Println("Gmail pass finished")
		switch {
		case failed:
			time.Sleep(60 * time.Second)
		case pending:
			time.Sleep(5 * time.Second)
		default:
			time.Sleep(300 * time.Second)
		}
	}
}
