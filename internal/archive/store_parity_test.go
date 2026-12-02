package archive

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// TestStoreParity is store_py.py in Go (overenie): STORE_CORPUS's mails through StoreMessage into STORE_DB, media
// under STORE_ROOT, with the same made-up Gmail metadata. Skipped without STORE_CORPUS.
func TestStoreParity(t *testing.T) {
	dir := os.Getenv("STORE_CORPUS")
	if dir == "" {
		t.Skip("STORE_CORPUS not set")
	}
	db, err := sql.Open("sqlite3", os.Getenv("STORE_DB"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for i, name := range names {
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		uid := i + 1
		labels := `("\\Inbox" Work)`
		if i%17 == 5 {
			labels = `("\\Draft")`
		}
		flags := `(\Seen)`
		if i%23 == 7 {
			flags = `(\Seen \Draft)`
		}
		meta := fmt.Sprintf(`%d (X-GM-MSGID %d X-GM-THRID %d X-GM-LABELS %s UID %d FLAGS %s INTERNALDATE "02-Dec-2026 10:00:00 +0100" BODY[] {%d}`,
			uid, 1000+i, 1000+i/3, labels, uid, flags, len(raw))
		account := "Ema.Test@gmail.com"
		if i%2 == 1 {
			account = "karchi.test@gmail.com"
		}
		if err := inTx(db, func(tx *sql.Tx) error {
			_, err := StoreMessage(os.Getenv("STORE_ROOT"), tx, account, "7", int64(uid), []byte(meta), raw)
			return err
		}); err != nil {
			fmt.Printf("{\"file\": %q, \"error\": %q}\n", name, kind(err))
		}
	}
}
