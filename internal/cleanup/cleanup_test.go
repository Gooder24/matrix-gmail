package cleanup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gooder24/matrix-gmail/internal/imapc"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
)

// fake is Gmail as the cleanup sees it: two candidates in All Mail, a localized Trash, MOVE.
type fake struct {
	candidates                  []string
	moves, selected             []string
	lost, refuse, noTrash, noMv bool
	readOnly                    []bool
}

func newFake() *fake { return &fake{candidates: []string{"1", "2"}} }

func items(lines ...string) []imapc.Item {
	var out []imapc.Item
	for _, l := range lines {
		out = append(out, imapc.Item{Text: []byte("* " + l)})
	}
	return out
}

func (f *fake) Select(box string, readOnly bool) (imapc.Result, error) {
	f.selected = append(f.selected, box)
	f.readOnly = append(f.readOnly, readOnly)
	return imapc.Result{Status: "OK", Items: items("4 EXISTS")}, nil
}

func (f *fake) Run(cmd string) (imapc.Result, error) {
	ok := func(lines ...string) (imapc.Result, error) {
		return imapc.Result{Status: "OK", Items: items(lines...)}, nil
	}
	switch {
	case cmd == "CAPABILITY":
		caps := "CAPABILITY IMAP4rev1 X-GM-EXT-1"
		if !f.noMv {
			caps += " MOVE"
		}
		return ok(caps)
	case cmd == `LIST "" *`:
		lines := []string{`LIST (\All) "/" "[Gmail]/V&AWE-etky spr&AOE-vy"`}
		if !f.noTrash {
			lines = append(lines, `LIST (\Trash) "/" "[Gmail]/K&APQBYQ-"`)
		}
		return ok(lines...)
	case strings.HasPrefix(cmd, "UID SEARCH UID "):
		if f.lost {
			return ok("SEARCH")
		}
		set := strings.Fields(strings.TrimPrefix(cmd, "UID SEARCH UID "))[0]
		return ok("SEARCH " + strings.ReplaceAll(set, ",", " "))
	case strings.HasPrefix(cmd, "UID SEARCH "):
		return ok("SEARCH " + strings.Join(f.candidates, " "))
	case strings.HasPrefix(cmd, "UID FETCH "):
		return ok(`1 FETCH (UID 1 X-GM-MSGID 123 FLAGS ())`, `2 FETCH (UID 2 X-GM-MSGID 124 FLAGS (\Seen))`)
	case strings.HasPrefix(cmd, "UID MOVE "):
		if f.refuse {
			return imapc.Result{Status: "NO", Text: "temporary error"}, nil
		}
		f.moves = append(f.moves, strings.TrimPrefix(cmd, "UID MOVE "))
		f.candidates = nil
		return ok()
	}
	panic("unsafe command " + cmd)
}

func phases(audit []pyjson.Obj) []string {
	var out []string
	for _, a := range audit {
		out = append(out, a.Get("phase").(string))
	}
	return out
}

func collect(into *[]pyjson.Obj) func(pyjson.Obj) error {
	return func(o pyjson.Obj) error { *into = append(*into, o); return nil }
}

func TestDryRun(t *testing.T) {
	f := newFake()
	r, err := Clean(f, false, func(pyjson.Obj) error { t.Fatal("audit in a dry run"); return nil })
	if err != nil || r.Get("matched") != 2 || len(f.moves) != 0 || !f.readOnly[0] {
		t.Fatal(r, err, f.moves, f.readOnly)
	}
}

func TestLocalizedMoveAndRepeat(t *testing.T) {
	f := newFake()
	var audit []pyjson.Obj
	r, err := Clean(f, true, collect(&audit))
	if err != nil || len(f.moves) != 1 || f.moves[0] != `1,2 "[Gmail]/K&APQBYQ-"` || r.Get("remaining") != 0 {
		t.Fatal(r, err, f.moves)
	}
	if p := phases(audit); strings.Join(p, ",") != "intent,moved" {
		t.Fatal(p)
	}
	if r, _ := Clean(f, true, collect(&audit)); r.Get("moved") != 0 {
		t.Fatal(r)
	}
}

func TestReclassifiedMessage(t *testing.T) {
	f := newFake()
	f.lost = true
	if r, err := Clean(f, true, func(pyjson.Obj) error { return nil }); err != nil || r.Get("moved") != 0 || len(f.moves) != 0 {
		t.Fatal(r, err, f.moves)
	}
}

func TestMoveFailureNoFallback(t *testing.T) {
	f := newFake()
	f.refuse = true
	var audit []pyjson.Obj
	_, err := Clean(f, true, collect(&audit))
	if Kind(err) != "RuntimeError" || strings.Join(phases(audit), ",") != "intent" || len(f.moves) != 0 {
		t.Fatal(err, phases(audit), f.moves)
	}
}

func TestMissingTrashOrMove(t *testing.T) {
	for _, f := range []*fake{{candidates: []string{"1"}, noTrash: true}, {candidates: []string{"1"}, noMv: true}} {
		_, err := Clean(f, true, func(pyjson.Obj) error { return nil })
		if Kind(err) != "RuntimeError" || len(f.selected) != 0 {
			t.Fatal(err, f.selected)
		}
	}
}

func TestStatus(t *testing.T) {
	// A failed attempt keeps the last success; a broken status file does not block a real success.
	d := t.TempDir()
	path := filepath.Join(d, "cleanup-status.json")
	os.WriteFile(path, []byte(`{"last_success":"old-success"}`), 0o600)
	_, _ = Publish(d, pyjson.Obj{{"checked_at", Now()}, {"applied", true}, {"ok", false}}, true)
	st, _ := pyjson.Decode(mustRead(t, path))
	if o := st.(pyjson.Obj); o.Get("ok") != false || o.Get("last_success") != "old-success" || o.Get("checked_at") == "old-success" {
		t.Fatal(o)
	}
	os.WriteFile(path, []byte("broken"), 0o600)
	_, _ = Publish(d, pyjson.Obj{{"ok", true}, {"checked_at", "new-success"}}, true)
	st, _ = pyjson.Decode(mustRead(t, path))
	if st.(pyjson.Obj).Get("last_success") != "new-success" {
		t.Fatal(st)
	}
	// a status that cannot be written fails the run, as Python's traceback did
	os.Mkdir(filepath.Join(d, "cleanup-status.tmp"), 0o700)
	if _, err := Publish(d, pyjson.Obj{{"ok", true}, {"checked_at", "later"}}, true); err == nil {
		t.Fatal("an unwritten status must be an error")
	}
}

func TestPolicy(t *testing.T) {
	d := t.TempDir()
	if _, _, kind := Policy(d); kind == "" {
		t.Fatal("an absent policy must fail closed")
	}
	os.WriteFile(filepath.Join(d, "cleanup-policy.json"), []byte(`{"enabled_accounts": []}`), 0o600)
	os.WriteFile(filepath.Join(d, "accounts.json"), []byte(`{"test": {"password": "secret"}}`), 0o600)
	if enabled, _, kind := Policy(d); kind != "" || len(enabled) != 0 {
		t.Fatal(enabled, kind)
	}
}

func mustRead(t *testing.T, p string) []byte {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
