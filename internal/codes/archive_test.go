package codes

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func TestArchiveWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.db")
	db, err := sql.Open("sqlite3", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UnixMilli()
	for _, q := range []string{
		"CREATE TABLE chats (id TEXT PRIMARY KEY, network TEXT, title TEXT, room TEXT, source TEXT NOT NULL)",
		"CREATE TABLE messages (id TEXT PRIMARY KEY, chat TEXT NOT NULL, ts INTEGER NOT NULL, sender TEXT NOT NULL, me INTEGER NOT NULL, body TEXT NOT NULL)",
		"INSERT INTO chats VALUES ('outlook:aa:1', 'outlook', 'Me@Work.example · Your secure link', NULL, 'outlook')",
		"INSERT INTO chats VALUES ('outlook:aa:2', 'outlook', 'me@work.example · Old', NULL, 'outlook')",
		"INSERT INTO chats VALUES ('gmail:bb:3', 'gmail', 'x@gmail.example · Code', NULL, 'gmail')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	add := func(id, chat string, ts int64, sender, body string) {
		if _, err := db.Exec("INSERT INTO messages VALUES (?, ?, ?, ?, 0, ?)", id, chat, ts, sender, body); err != nil {
			t.Fatal(err)
		}
	}
	add("outlook:aa:m1", "outlook:aa:1", now-5000, "Anthropic <no-reply@mail.example>", "Your secure link to Claude is here\n\nSign in<https://claude.example/magic-link#t:YWJjZGVmZ2hpamts>")
	add("outlook:aa:m2", "outlook:aa:2", now-3600_000, "Bank <b@bank.example>", "Your code\n\nYour verification code: 825421")
	add("gmail:bb:m3", "gmail:bb:3", now, "G <g@example>", "Your code\n\nYour verification code: 825422") // Gmail's own watcher has it
	store := NewStore()
	modes := map[string]string{}
	a := &ArchiveWatch{Path: path, Prefix: "outlook:", Store: store, Mode: func(l string) string { return modes[l] }, Log: func(...any) {}}
	ro, _ := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	defer ro.Close()
	last, err := a.pass(ro, -1)
	if err != nil {
		t.Fatal(err)
	}
	_, items := store.Wait(0, 0)
	if len(items) != 1 || items[0].Link != "https://claude.example/magic-link#t:YWJjZGVmZ2hpamts" || items[0].Code != "" ||
		items[0].Login != "outlook:me@work.example" || items[0].From != "Anthropic" {
		t.Fatalf("items %+v", items)
	}
	// Switched off: a new mail of that account is not shown.
	modes["outlook:me@work.example"] = "off"
	add("outlook:aa:m4", "outlook:aa:1", now, "Anthropic <no-reply@mail.example>", "Your secure link to Claude is here\n\nSign in<https://claude.example/magic-link#u:YWJjZGVmZ2hpamts>")
	if _, err := a.pass(ro, last); err != nil {
		t.Fatal(err)
	}
	if _, items = store.Wait(0, 0); len(items) != 1 {
		t.Fatalf("an account switched off showed %d", len(items))
	}
}
