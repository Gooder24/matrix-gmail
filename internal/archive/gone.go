package archive

import (
	"database/sql"
	"regexp"
	"strconv"
	"strings"

	"github.com/Gooder24/matrix-gmail/internal/cleanup"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
)

// Mail Karchi deleted in Gmail itself (in Trash or Spam, or gone for good) is no longer in All Mail. The archive keeps
// it, but Weft's lists leave it out: each pass writes the account's archived mail that no UID of All Mail names into
// the archive's mail_gone, which its chat list skips (search keeps it), and takes back what is in All Mail again.
// gmail_uid remembers which mail each UID of All Mail is, so a pass asks Gmail only about new UIDs.

var uidRe = regexp.MustCompile(`\bUID ([0-9]+)`)

const (
	// wholeFetch: more UIDs than this to name, and the pass asks for every UID's X-GM-MSGID at once (1:*).
	wholeFetch = 500
	// goneShare: a pass that would mark more than this share of an account's archived mail gone (and more than
	// goneFloor mails) marks nothing; All Mail answering half empty is likelier than Karchi deleting half his mail.
	goneShare = 0.5
	goneFloor = 50
)

func gmailUIDTable(db *sql.DB) error {
	_, err := db.Exec("CREATE TABLE IF NOT EXISTS gmail_uid (account TEXT, validity TEXT, uid INTEGER, message TEXT NOT NULL, PRIMARY KEY(account,validity,uid));" +
		"CREATE TABLE IF NOT EXISTS mail_gone (id TEXT PRIMARY KEY, at INTEGER NOT NULL)")
	return err
}

// msgIDs asks All Mail (selected on conn) for the X-GM-MSGID of the UIDs named, or of every UID: uid → id.
func msgIDs(conn cleanup.Conn, uids []string) (map[string]string, error) {
	set := "1:*"
	if len(uids) <= wholeFetch {
		set = strings.Join(uids, ",")
	}
	res, err := cleanup.Must(conn, "UID FETCH "+set+" (UID X-GM-MSGID)")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, it := range res.Of("FETCH") {
		if u, m := uidRe.FindSubmatch(it.Text), msgIDRe.FindSubmatch(it.Text); u != nil && m != nil {
			out[string(u[1])] = string(m[1])
		}
	}
	return out, nil
}

// SweepGone marks the account's archived mail that none of All Mail's uids is as gone and takes back the rest. ids
// gives the X-GM-MSGID of UIDs not mapped yet; while some stay unknown (vanished meanwhile) nothing is marked.
func SweepGone(db *sql.DB, account, validity string, uids []string, ids func([]string) (map[string]string, error), now int64) error {
	if len(uids) == 0 {
		return nil
	}
	if err := gmailUIDTable(db); err != nil {
		return err
	}
	prefix := Prefix(account)
	mapped := map[string]string{}
	rows, err := db.Query("SELECT uid, message FROM gmail_uid WHERE account=? AND validity=?", account, validity)
	if err != nil {
		return err
	}
	for rows.Next() {
		var uid int64
		var message string
		if err := rows.Scan(&uid, &message); err != nil {
			rows.Close()
			return err
		}
		mapped[strconv.FormatInt(uid, 10)] = message
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var missing []string
	for _, u := range uids {
		if _, ok := mapped[u]; !ok {
			missing = append(missing, u)
		}
	}
	if len(missing) > 0 {
		got, err := ids(missing)
		if err != nil {
			return err
		}
		if err := inTx(db, func(tx *sql.Tx) error {
			for _, u := range missing {
				if id, ok := got[u]; ok {
					mapped[u] = prefix + id
					if _, err := tx.Exec("INSERT OR REPLACE INTO gmail_uid VALUES (?,?,?,?)", account, validity, u, prefix+id); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	present := map[string]bool{}
	for _, u := range uids {
		m, ok := mapped[u]
		if !ok {
			return nil // a UID gone between the search and the fetch: the next pass sees All Mail without it
		}
		present[m] = true
	}
	var archived, gone []string
	rows, err = db.Query("SELECT id FROM messages WHERE id > ? AND id < ?", prefix, prefix+"~")
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		archived = append(archived, id)
		if !present[id] {
			gone = append(gone, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(gone) > goneFloor && float64(len(gone)) > goneShare*float64(len(archived)) {
		say(pyjson.Obj{{"account_id", prefix[6:14]}, {"gone_refused", len(gone)}, {"archived", len(archived)}})
		return nil
	}
	return inTx(db, func(tx *sql.Tx) error {
		for _, id := range gone {
			if _, err := tx.Exec("INSERT OR IGNORE INTO mail_gone VALUES (?,?)", id, now); err != nil {
				return err
			}
		}
		back, err := tx.Query("SELECT id FROM mail_gone WHERE id > ? AND id < ?", prefix, prefix+"~")
		if err != nil {
			return err
		}
		var again []string
		for back.Next() {
			var id string
			if err := back.Scan(&id); err != nil {
				back.Close()
				return err
			}
			if present[id] {
				again = append(again, id)
			}
		}
		back.Close()
		for _, id := range again {
			if _, err := tx.Exec("DELETE FROM mail_gone WHERE id=?", id); err != nil {
				return err
			}
		}
		// UIDs All Mail no longer has are not asked about again
		keep := map[string]bool{}
		for _, u := range uids {
			keep[u] = true
		}
		for u := range mapped {
			if !keep[u] {
				if _, err := tx.Exec("DELETE FROM gmail_uid WHERE account=? AND validity=? AND uid=?", account, validity, u); err != nil {
					return err
				}
			}
		}
		_, err = tx.Exec("DELETE FROM gmail_uid WHERE account=? AND validity<>?", account, validity)
		return err
	})
}
