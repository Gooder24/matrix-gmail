package archive

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"database/sql"

	"github.com/Gooder24/matrix-gmail/internal/codes"
)

type rows struct{ got [][]any }

func (r *rows) Exec(_ string, args ...any) (sql.Result, error) {
	r.got = append(r.got, args)
	return nil, nil
}
func (r *rows) QueryRow(string, ...any) *sql.Row { return nil }

// TestParity writes what the importer and the code watcher make of each mail in $PARITY_DIR, one JSON line per file,
// for overenie's comparison with the Python bridge (gen.py, py_out.py, cmp.py). Without PARITY_DIR it does nothing.
func TestParity(t *testing.T) {
	dir := os.Getenv("PARITY_DIR")
	if dir == "" {
		t.Skip("PARITY_DIR not set")
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*.eml"))
	sort.Strings(names)
	out, err := os.Create(os.Getenv("PARITY_OUT"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	root := t.TempDir()
	for _, n := range names {
		raw, _ := os.ReadFile(n)
		subject, sender, ts, body := Decode(raw, 123)
		r := &rows{}
		var files any
		if err := storeAttachments(root, r, "m", raw); err != nil {
			files = "error " + err.Error()
		} else {
			list := [][]any{}
			for _, x := range r.got {
				list = append(list, []any{x[1], x[2], x[3], x[4], x[5], x[6]})
			}
			files = list
		}
		name, addr, subj, text := codes.ReadMail(raw)
		line, _ := json.Marshal(map[string]any{"file": filepath.Base(n), "decode": []any{subject, sender, ts, body}, "files": files,
			"codes": []any{name, addr, subj, text}})
		fmt.Fprintln(out, string(line))
	}
}
