package cleanup

import (
	"strings"
	"testing"

	"github.com/Gooder24/matrix-gmail/internal/imapc"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
)

// mailbox is All Mail by X-GM-MSGID → UID; MOVE takes the UIDs out of it.
type mailbox struct {
	uids     map[string]string
	moves    []string
	readOnly []bool
}

func (m *mailbox) Select(box string, readOnly bool) (imapc.Result, error) {
	m.readOnly = append(m.readOnly, readOnly)
	return imapc.Result{Status: "OK"}, nil
}

func (m *mailbox) Run(cmd string) (imapc.Result, error) {
	ok := func(lines ...string) (imapc.Result, error) {
		return imapc.Result{Status: "OK", Items: items(lines...)}, nil
	}
	switch {
	case cmd == `LIST "" *`:
		return ok(`LIST (\All) "/" "[Gmail]/All Mail"`, `LIST (\Trash) "/" "[Gmail]/Trash"`)
	case strings.HasPrefix(cmd, "UID SEARCH X-GM-MSGID "):
		if u, ok2 := m.uids[strings.TrimPrefix(cmd, "UID SEARCH X-GM-MSGID ")]; ok2 {
			return ok("SEARCH " + u)
		}
		return ok("SEARCH")
	case strings.HasPrefix(cmd, "UID MOVE "):
		m.moves = append(m.moves, strings.TrimPrefix(cmd, "UID MOVE "))
		for k, u := range m.uids {
			if strings.HasPrefix(cmd, "UID MOVE "+u+" ") {
				delete(m.uids, k)
			}
		}
		return ok()
	}
	panic("unsafe command " + cmd)
}

func TestTrash(t *testing.T) {
	box := &mailbox{uids: map[string]string{"1800000000000000001": "41", "1800000000000000002": "42"}}
	var audit []pyjson.Obj
	moved, gone, err := Trash(box, []string{"gmail:0123456789abcdef0123:1800000000000000001", "gmail:0123456789abcdef0123:1700000000000000009"},
		func(o pyjson.Obj) error { audit = append(audit, o); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || !strings.HasSuffix(moved[0], ":1800000000000000001") || len(gone) != 1 {
		t.Fatalf("moved %v gone %v", moved, gone)
	}
	if len(box.moves) != 1 || box.moves[0] != `41 "[Gmail]/Trash"` || box.readOnly[0] {
		t.Fatalf("moves %v readOnly %v", box.moves, box.readOnly)
	}
	if got := phases(audit); strings.Join(got, ",") != "intent,moved" {
		t.Fatalf("audit %v", got)
	}
	if _, ok := box.uids["1800000000000000002"]; !ok {
		t.Fatal("a mail not asked for was moved")
	}
	// The same id again: already in Trash, so gone, and nothing moves.
	_, gone, _ = Trash(box, []string{"gmail:0123456789abcdef0123:1800000000000000001"}, func(pyjson.Obj) error { return nil })
	if len(gone) != 1 || len(box.moves) != 1 {
		t.Fatalf("second pass: gone %v moves %v", gone, box.moves)
	}
	if _, _, err := Trash(box, []string{"gmail:x:1 OR ALL"}, func(pyjson.Obj) error { return nil }); err == nil {
		t.Fatal("an id that is no number reached IMAP")
	}
}
