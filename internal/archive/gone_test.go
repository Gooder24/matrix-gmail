package archive

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Gooder24/matrix-gmail/internal/imapc"
)

func goneDB(t *testing.T, archived ...string) *sql.DB {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec("CREATE TABLE messages (id TEXT PRIMARY KEY, chat TEXT NOT NULL, ts INTEGER NOT NULL, sender TEXT NOT NULL, me INTEGER NOT NULL, body TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	for _, id := range archived {
		if _, err := db.Exec("INSERT INTO messages VALUES (?, 'c', 1, 's', 0, 'b')", id); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func goneIDs(t *testing.T, db *sql.DB) []string {
	rows, err := db.Query("SELECT id FROM mail_gone ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		out = append(out, id)
	}
	return out
}

// A mail All Mail no longer has (deleted in Gmail) is gone for Weft's lists; back in All Mail (a new UID) it is taken
// back; Gmail is asked only about UIDs it has not named before; a UID that vanished between the search and the fetch,
// or an All Mail that suddenly lacks most mail, marks nothing.
func TestSweepGone(t *testing.T) {
	acc := "me@x.example"
	p := Prefix(acc)
	db := goneDB(t, p+"101", p+"102", p+"103", "gmail:other:102")
	msg := map[string]string{"1": "101", "2": "102", "3": "103", "4": "102"}
	var asked [][]string
	ids := func(u []string) (map[string]string, error) {
		asked = append(asked, slices.Clone(u))
		out := map[string]string{}
		for _, x := range u {
			if m, ok := msg[x]; ok {
				out[x] = m
			}
		}
		return out, nil
	}
	pass := func(uids ...string) {
		t.Helper()
		if err := SweepGone(db, acc, "7", uids, ids, 1000); err != nil {
			t.Fatal(err)
		}
	}
	pass("1", "2", "3")
	if g := goneIDs(t, db); len(g) != 0 || fmt.Sprint(asked) != "[[1 2 3]]" {
		t.Fatalf("first pass: gone %v asked %v", g, asked)
	}
	pass("1", "3") // 102 deleted in Gmail
	if g := goneIDs(t, db); fmt.Sprint(g) != fmt.Sprint([]string{p + "102"}) || len(asked) != 1 {
		t.Fatalf("after deleting: gone %v asked %v", g, asked)
	}
	pass("1", "3", "4") // back from Trash under a new UID
	if g := goneIDs(t, db); len(g) != 0 || fmt.Sprint(asked[1]) != "[4]" {
		t.Fatalf("after restoring: gone %v asked %v", g, asked)
	}
	delete(msg, "5")
	pass("1", "3", "4", "5") // UID 5 vanished before its fetch: nothing decided
	pass("1", "4")           // 103 deleted, 5 gone from All Mail too
	if g := goneIDs(t, db); fmt.Sprint(g) != fmt.Sprint([]string{p + "103"}) {
		t.Fatalf("after another delete: gone %v", g)
	}
	pass() // an empty All Mail decides nothing
	if g := goneIDs(t, db); len(g) != 1 {
		t.Fatalf("an empty search changed %v", g)
	}
	// most of a big archive missing at once: refused
	big := []string{}
	for i := range 120 {
		big = append(big, fmt.Sprintf("%s%d", p, 1000+i))
	}
	db2 := goneDB(t, big...)
	msg["9"] = "1000"
	if err := SweepGone(db2, acc, "7", []string{"9"}, ids, 1000); err != nil {
		t.Fatal(err)
	}
	if g := goneIDs(t, db2); len(g) != 0 {
		t.Fatalf("half the archive marked gone: %d", len(g))
	}
}

type fetchConn struct{ cmds []string }

func (f *fetchConn) Select(string, bool) (imapc.Result, error) { return imapc.Result{Status: "OK"}, nil }
func (f *fetchConn) Run(cmd string) (imapc.Result, error) {
	f.cmds = append(f.cmds, cmd)
	return imapc.Result{Status: "OK", Items: []imapc.Item{
		{Text: []byte("* 1 FETCH (UID 7 X-GM-MSGID 1700)")}, {Text: []byte("* 2 FETCH (X-GM-MSGID 1800 UID 8)")}}}, nil
}

// Few UIDs are named, many are asked for at once; the answer's UID and X-GM-MSGID in either order.
func TestMsgIDs(t *testing.T) {
	c := &fetchConn{}
	got, err := msgIDs(c, []string{"7", "8"})
	if err != nil || got["7"] != "1700" || got["8"] != "1800" {
		t.Fatalf("%v %v", got, err)
	}
	many := make([]string, wholeFetch+1)
	for i := range many {
		many[i] = fmt.Sprint(i + 1)
	}
	if _, err := msgIDs(c, many); err != nil {
		t.Fatal(err)
	}
	if c.cmds[0] != "UID FETCH 7,8 (UID X-GM-MSGID)" || !strings.HasPrefix(c.cmds[1], "UID FETCH 1:* ") {
		t.Fatalf("%v", c.cmds)
	}
}
