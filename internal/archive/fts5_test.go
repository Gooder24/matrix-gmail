package archive

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// TestFullTextIndex stores a mail into an archive.db that has Weft's full-text index and its triggers
// (server/archive/db.ts): the insert reaches the index.
func TestFullTextIndex(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "archive"), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite3", filepath.Join(root, "archive", "archive.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`
		CREATE TABLE chats (id TEXT PRIMARY KEY, network TEXT, title TEXT, room TEXT, source TEXT NOT NULL);
		CREATE TABLE messages (id TEXT PRIMARY KEY, chat TEXT NOT NULL, ts INTEGER NOT NULL, sender TEXT NOT NULL,
			me INTEGER NOT NULL, body TEXT NOT NULL);
		CREATE TABLE message_media (message TEXT NOT NULL, position INTEGER NOT NULL, path TEXT, kind TEXT NOT NULL,
			mime TEXT NOT NULL, bytes INTEGER, original_uri TEXT, w INTEGER, h INTEGER, duration INTEGER, thumb TEXT,
			PRIMARY KEY (message, position));
		CREATE VIRTUAL TABLE messages_fts USING fts5(body, content='messages', content_rowid='rowid',
			tokenize='unicode61 remove_diacritics 2');
		CREATE TRIGGER messages_fts_ai AFTER INSERT ON messages BEGIN
			INSERT INTO messages_fts (rowid, body) VALUES (new.rowid, new.body); END;`); err != nil {
		t.Fatal(err)
	}
	raw.Close()
	db, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mail := []byte("From: Ema <ema@example.test>\r\nSubject: Pozvánka\r\nDate: Mon, 1 Dec 2026 10:00:00 +0000\r\n\r\nPríďte na skúšku zboru.\r\n")
	if _, err := StoreMessage(root, db, "karchi@example.test", "1", 1, []byte(`(X-GM-MSGID 111 X-GM-THRID 222 FLAGS (\Seen) X-GM-LABELS ("\\Inbox"))`), mail); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM messages_fts WHERE messages_fts MATCH 'zboru'").Scan(&n); err != nil || n != 1 {
		var body string
		_ = db.QueryRow("SELECT body FROM messages").Scan(&body)
		t.Fatalf("full-text search found %d (%v) in %q", n, err, body)
	}
}
