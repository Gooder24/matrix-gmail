package cleanup

import (
	"strings"
	"testing"

	"github.com/Gooder24/matrix-gmail/internal/imapc"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
)

// mailbox is All Mail by X-GM-MSGID → UID (trash: Trash's); MOVE takes the UIDs out of All Mail.
type mailbox struct {
	uids     map[string]string
	trash    map[string]string
	moves    []string
	readOnly []bool
	selected string
}

func (m *mailbox) Select(box string, readOnly bool) (imapc.Result, error) {
	m.readOnly = append(m.readOnly, readOnly)
	m.selected = box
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
		in := m.uids
		if strings.Contains(m.selected, "Trash") {
			in = m.trash
		}
		if u, ok2 := in[strings.TrimPrefix(cmd, "UID SEARCH X-GM-MSGID ")]; ok2 {
			return ok("SEARCH " + u)
		}
		return ok("SEARCH")
	case strings.HasPrefix(cmd, "UID FETCH ") && strings.HasSuffix(cmd, " (RFC822.SIZE)"):
		return ok("FETCH (UID " + strings.Fields(cmd)[2] + " RFC822.SIZE 100)")
	case strings.HasPrefix(cmd, "UID FETCH "):
		return imapc.Result{Status: "OK", Items: []imapc.Item{{Text: []byte("* 1 FETCH (UID " + strings.Fields(cmd)[2] + " BODY[HEADER.FIELDS (LIST-UNSUBSCRIBE LIST-UNSUBSCRIBE-POST)] {10}"),
			Lits: [][]byte{[]byte("List-Unsubscribe: <https://news.example/u?x=1>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\n")}}}}, nil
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

func TestHeaders(t *testing.T) {
	box := &mailbox{uids: map[string]string{"1800000000000000001": "41"}}
	raw, found, err := Headers(box, "1800000000000000001", "LIST-UNSUBSCRIBE", "LIST-UNSUBSCRIBE-POST")
	if err != nil || !found || !strings.Contains(string(raw), "One-Click") {
		t.Fatalf("raw %q found %v err %v", raw, found, err)
	}
	if len(box.readOnly) != 1 || !box.readOnly[0] {
		t.Fatalf("All Mail was not selected read-only: %v", box.readOnly)
	}
	if _, found, err := Headers(box, "1700000000000000009", "LIST-UNSUBSCRIBE"); found || err != nil {
		t.Fatalf("a mail All Mail lacks: found %v err %v", found, err)
	}
	// A mail in Trash only: Headers (unsubscribing) does not see it, HeadersIn with \Trash (an answer) does.
	box.trash = map[string]string{"1700000000000000009": "7"}
	if _, found, err := Headers(box, "1700000000000000009", "REPLY-TO"); found || err != nil {
		t.Fatalf("Headers looked in Trash: found %v err %v", found, err)
	}
	if _, found, err := HeadersIn(box, []string{`\All`, `\Trash`}, "1700000000000000009", "REPLY-TO"); !found || err != nil || box.selected != `"[Gmail]/Trash"` {
		t.Fatalf("a mail in Trash: found %v err %v selected %s", found, err, box.selected)
	}
	if raw, found, err := RawIn(box, []string{`\All`, `\Trash`}, "1700000000000000009", 1000); !found || err != nil || len(raw) == 0 {
		t.Fatalf("a mail whole: raw %q found %v err %v", raw, found, err)
	}
	if raw, found, err := RawIn(box, []string{`\All`}, "1800000000000000001", 10); !found || err != nil || raw != nil {
		t.Fatalf("a mail over the limit: raw %q found %v err %v", raw, found, err)
	}
	if _, found, _ := RawIn(box, []string{`\All`}, "1600000000000000009", 1000); found {
		t.Fatal("a mail nobody has was found")
	}
	if _, _, err := Headers(box, "1 OR ALL", "LIST-UNSUBSCRIBE"); err == nil {
		t.Fatal("an id that is no number reached IMAP")
	}
	if _, _, err := Headers(box, "1", "X)] BODY[]"); err == nil {
		t.Fatal("a field that is no header name reached IMAP")
	}
	if len(box.moves) != 0 {
		t.Fatal("reading headers moved a mail")
	}
}
