package codes

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ArchiveWatch shows codes and sign-in links of mail another bridge writes into archive.db: Outlook's
// (github.com/Gooder24/matrix-microsoft brings new mail every 30 s). Each new row of a chat whose id starts with
// Prefix, received in the last fifteen minutes and not sent by the account, goes through Find and FindLink as Gmail's
// INBOX does. The archive is opened read-only. Its login is Prefix and the account's address ("outlook:a@b.sk"),
// so Weft sets its mode like a Gmail account's.
type ArchiveWatch struct {
	Path   string // archive.db
	Prefix string // "outlook:"
	Store  *Store
	Mode   func(login string) string
	Log    func(...any)
	Every  time.Duration
}

// Run looks every Every (3 s) until the process ends; an archive that is away is tried again later.
func (a *ArchiveWatch) Run() {
	var db *sql.DB
	last := int64(-1)
	for {
		if db == nil {
			var err error
			if db, err = sql.Open("sqlite3", "file:"+a.Path+"?mode=ro&_busy_timeout=5000"); err != nil {
				a.Log("codes: archive:", err)
				db = nil
			}
		}
		if db != nil {
			var err error
			if last, err = a.pass(db, last); err != nil {
				a.Log("codes: archive:", kindOfSQL(err))
				db.Close()
				db = nil
			}
		}
		time.Sleep(a.Every)
	}
}

// pass reads the rows after last (on the first pass, the last few hundred) and returns where it got to.
func (a *ArchiveWatch) pass(db *sql.DB, last int64) (int64, error) {
	if last < 0 {
		var top sql.NullInt64
		if err := db.QueryRow("SELECT MAX(rowid) FROM messages").Scan(&top); err != nil {
			return last, err
		}
		last = max(0, top.Int64-500) // mail of the last minutes before the bridge started still counts (fresh below)
	}
	rows, err := db.Query(`SELECT m.rowid, m.id, m.ts, m.sender, m.body, c.title FROM messages m JOIN chats c ON c.id = m.chat
		WHERE m.rowid > ? AND m.me = 0 AND m.chat >= ? AND m.chat < ? ORDER BY m.rowid LIMIT 500`, last, a.Prefix, a.Prefix+"\xff")
	if err != nil {
		return last, err
	}
	defer rows.Close()
	now := time.Now().UnixMilli()
	for rows.Next() {
		var rowid, ts int64
		var id, sender, body, title string
		if err := rows.Scan(&rowid, &id, &ts, &sender, &body, &title); err != nil {
			return last, err
		}
		last = rowid
		if now-ts > fresh*1000 {
			continue // history the bridge is still bringing in, or mail Microsoft delivered late
		}
		account, _, _ := strings.Cut(title, " · ") // the bridge's chat title: "<account> · <subject>"
		login := a.Prefix + strings.ToLower(account)
		if a.Mode(login) == "off" {
			continue
		}
		subject, text, _ := strings.Cut(body, "\n")
		code, link := Find(subject, text), ""
		if code == "" {
			if link = FindLink(subject, text); link == "" {
				continue
			}
		}
		name, address := splitSender(sender)
		if strings.EqualFold(address, account) {
			continue
		}
		from := name
		if from == "" {
			from = address
		}
		if a.Store.Add(Item{Login: login, Account: account, Mail: id, Code: code, Link: link, From: from, Address: address,
			Subject: string([]rune(subject)[:min(160, len([]rune(subject)))]), At: ts}) {
			a.Log("codes: a code arrived")
		}
	}
	return last, rows.Err()
}

// splitSender reads the archive's sender, "Name <a@b>" or "a@b".
func splitSender(s string) (name, address string) {
	if i := strings.LastIndex(s, "<"); i >= 0 && strings.HasSuffix(s, ">") {
		return strings.Trim(strings.TrimSpace(s[:i]), `"`), s[i+1 : len(s)-1]
	}
	return "", strings.TrimSpace(s)
}

// kindOfSQL names an error without its text (a path, a query).
func kindOfSQL(err error) string { return fmt.Sprintf("%T", err) }
