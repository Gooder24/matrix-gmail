package archive

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An attached mail (message/rfc822 with a name) is kept as a file at the position Python gave it, as it came. Python
// wrote its own serialization of it (line ends as \n, long headers refolded), so its file and size differ.
func TestAttachedMailStored(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("CREATE TABLE message_media (message TEXT, position INTEGER, path TEXT, kind TEXT, mime TEXT, bytes INTEGER, " +
		"original_uri TEXT, PRIMARY KEY(message, position))"); err != nil {
		t.Fatal(err)
	}
	inner := "From: a@example.org\r\nSubject: inner\r\n\r\nhello\r\n"
	raw := "From: b@example.org\r\nSubject: fwd\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n" +
		"--XX\r\nContent-Type: text/plain\r\n\r\nsee below\r\n" +
		"--XX\r\nContent-Type: message/rfc822; name=\"fwd.eml\"\r\nContent-Disposition: attachment; filename=\"fwd.eml\"\r\n\r\n" +
		inner + "--XX--\r\n"
	root := t.TempDir()
	if err := storeAttachments(root, db, "m1", []byte(raw)); err != nil {
		t.Fatal(err)
	}
	var position, size int
	var path, mime, uri string
	if err := db.QueryRow("SELECT position, path, mime, bytes, original_uri FROM message_media").Scan(&position, &path, &mime, &size, &uri); err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSuffix(inner, "\r\n") // the last line break belongs to the boundary
	if position != 2 || mime != "message/rfc822" || uri != "gmail-attachment/fwd.eml" || size != len(want) || !strings.HasSuffix(path, ".eml") {
		t.Fatal(position, path, mime, size, uri)
	}
	got, err := os.ReadFile(filepath.Join(root, "archive", "media", path))
	if err != nil || string(got) != want {
		t.Fatalf("%q %v", got, err)
	}
}
