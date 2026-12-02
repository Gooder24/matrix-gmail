package archive

import (
	"database/sql"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

// The Python import's own checks (overenie historia mail-test.py and draft-test.py).

func TestDecode(t *testing.T) {
	subject, _, ts, text := Decode([]byte("Subject: Old mail\r\nFrom: Alice <alice@example.org>\r\nDate: Mon, 1 Jan 2024 12:00:00 +0000\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHistorical text"), 1)
	if subject != "Old mail" || !strings.Contains(text, "Historical text") || ts != 1704110400000 {
		t.Fatal(subject, ts, text)
	}
	_, _, ts, text = Decode([]byte("Subject: HTML\r\nContent-Type: text/html\r\n\r\n<p>Hello &amp; world</p>"), 123)
	if !strings.Contains(text, "Hello & world") || ts != 123 {
		t.Fatal(ts, text)
	}
	for _, cs := range []string{"unknown-8bit", "x-user-defined", "utf8mb4", "default"} {
		if _, _, _, text := Decode([]byte("Subject: Legacy\r\nContent-Type: text/plain; charset="+cs+"\r\n\r\nLegacy text"), 123); !strings.Contains(text, "Legacy text") {
			t.Fatal(cs, text)
		}
	}
}

func TestDraftSkippedButRemembered(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	// no messages table: touching it would fail
	for _, s := range []string{
		"CREATE TABLE gmail_import (account TEXT, validity TEXT, uid INTEGER, PRIMARY KEY(account,validity,uid))",
		"CREATE TABLE gmail_media_import (account TEXT, validity TEXT, uid INTEGER, PRIMARY KEY(account,validity,uid))",
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	meta := []byte(`7926 (X-GM-MSGID 11 X-GM-THRID 22 X-GM-LABELS ("\\Draft") UID 19747 FLAGS () INTERNALDATE "28-Nov-2026 15:06:00 +0000" BODY[] {44}`)
	id, err := StoreMessage(t.TempDir(), db, "me@example.org", "1", 19747, meta, []byte("Subject: Re: x\r\nFrom: me@example.org\r\n\r\nnot sent yet"))
	if err != nil || id != "" {
		t.Fatal(id, err)
	}
	for _, table := range []string{"gmail_import", "gmail_media_import"} {
		var n int
		db.QueryRow("SELECT count(*) FROM " + table).Scan(&n)
		if n != 1 {
			t.Fatal(table, n)
		}
	}
}

func TestIsDraft(t *testing.T) {
	for meta, want := range map[string]bool{
		`1 (X-GM-LABELS ("\\Sent" "\\Important") UID 5 FLAGS (\Seen) BODY[] {3}`: false,
		`1 (X-GM-LABELS (Draft) UID 5 FLAGS () BODY[] {3}`:                       false,
		`1 (X-GM-LABELS () UID 5 FLAGS (\Seen \Draft) BODY[] {3}`:                true,
		`1 (UID 5 X-GM-MSGID 1 X-GM-THRID 2 INTERNALDATE "x" BODY[] {3}`:         false,
	} {
		if IsDraft([]byte(meta)) != want {
			t.Error(meta)
		}
	}
}
