package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/Gooder24/matrix-gmail/internal/cleanup"
	"github.com/Gooder24/matrix-gmail/internal/codes"
	"github.com/Gooder24/matrix-gmail/internal/mail"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

var trashID = regexp.MustCompile(`^gmail:[0-9a-f]{20}:([0-9]{1,20})$`)

// trash moves mails, named by their archive ids (gmail:<account>:<X-GM-MSGID>), from All Mail to Trash, like the
// cleanup does with Promotions: UID MOVE, never an expunge, each move in cleanup-audit.jsonl before and after it.
// Weft's connectors ask for it once a mail is in one of their chats (an order, a parcel). An id of no stored
// account, or one Gmail no longer has in All Mail (already in Trash, deleted), comes back as missing.
func (b *Bridge) trash(body pyjson.Obj) (pyjson.Obj, error) {
	list, ok := body.Get("ids").([]any)
	if !ok || len(list) > 500 {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "")
	}
	byAccount := map[string][]string{} // login key → ids
	trashed, missing := []any{}, []any{}
	b.accounts.mu.Lock()
	prefixes := map[string]string{}
	for _, k := range b.accounts.keys {
		email := str(b.accounts.logins[k], "email")
		prefixes[archivePrefix(email)] = k
		prefixes[archivePrefix(strings.ToLower(email))] = k
	}
	b.accounts.mu.Unlock()
	for _, x := range list {
		id, _ := x.(string)
		if !trashID.MatchString(id) {
			return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "")
		}
		if k, ok := prefixes[id[:len("gmail:")+21]]; ok {
			byAccount[k] = append(byAccount[k], id)
		} else {
			missing = append(missing, id)
		}
	}
	for key, ids := range byAccount {
		creds, ok := b.accounts.creds(key)
		if !ok {
			for _, id := range ids {
				missing = append(missing, id)
			}
			continue
		}
		moved, gone, err := b.trashIn(key, creds, ids)
		if err != nil {
			b.log("trash:", cleanup.Kind(err))
			return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", "Gmail teraz neodpovedá.")
		}
		trashed = append(trashed, moved...)
		missing = append(missing, gone...)
	}
	return pyjson.Obj{{K: "trashed", V: trashed}, {K: "missing", V: missing}}, nil
}

// unsubscribeHeaders reads how the sender of one mail (its archive id) offers unsubscribing, and where an answer to it
// goes (Reply-To), without changing the mailbox: Weft's connector host does the unsubscribing itself (a one-click POST,
// or a mail through /send/<login>) and answers a platform's mail that takes replies (YC Co-Founder Matching).
func (b *Bridge) unsubscribeHeaders(body pyjson.Obj) (pyjson.Obj, error) {
	id, _ := body.Get("id").(string)
	m := trashID.FindStringSubmatch(id)
	if m == nil {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "")
	}
	key, creds, ok := b.accountOf(id)
	if !ok {
		return nil, apiErr(404, "SK.KARCHI.NO_LOGIN", "Tento účet tu už nie je.")
	}
	conn, err := b.WatchLogin(creds)
	if err != nil {
		return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", "Gmail teraz neodpovedá.")
	}
	defer conn.Logout()
	// Unsubscribing reads only mail still in the mailbox; an answer ("trash": true) may go to one deleted meanwhile.
	boxes := []string{`\All`}
	if pytext.Truthy(body.Get("trash")) {
		boxes = append(boxes, `\Trash`)
	}
	raw, found, err := cleanup.HeadersIn(conn, boxes, m[1], "LIST-UNSUBSCRIBE", "LIST-UNSUBSCRIBE-POST", "REPLY-TO")
	if err != nil {
		b.log("unsubscribe headers:", cleanup.Kind(err))
		return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", "Gmail teraz neodpovedá.")
	}
	if !found {
		return nil, apiErr(404, "SK.KARCHI.NOT_FOUND", "Gmail tento mail už nemá.")
	}
	head := mail.Parse(raw)
	return pyjson.Obj{{K: "login", V: key}, {K: "unsubscribe", V: head.Text("List-Unsubscribe", "")},
		{K: "post", V: head.Text("List-Unsubscribe-Post", "")}, {K: "reply_to", V: head.Text("Reply-To", "")}}, nil
}

// accountOf is the login whose archive ids start as id (gmail:<account>:…) does.
func (b *Bridge) accountOf(id string) (key string, creds codes.Creds, ok bool) {
	prefix := id[:len("gmail:")+21]
	b.accounts.mu.Lock()
	for _, k := range b.accounts.keys {
		email := str(b.accounts.logins[k], "email")
		if archivePrefix(email) == prefix || archivePrefix(strings.ToLower(email)) == prefix {
			key = k
			break
		}
	}
	b.accounts.mu.Unlock()
	if key == "" {
		return "", creds, false
	}
	creds, ok = b.accounts.creds(key)
	return key, creds, ok
}

func (b *Bridge) trashIn(key string, creds codes.Creds, ids []string) (moved, gone []any, err error) {
	conn, err := b.WatchLogin(creds)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Logout()
	m, g, err := cleanup.Trash(conn, ids, cleanup.Audit(b.cfg.StateDir, key))
	return anyList(m), anyList(g), err
}

func anyList(s []string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

// archivePrefix is archive.Prefix (which imports this package): gmail:<sha256 of the address, 20 hex>:.
func archivePrefix(account string) string {
	sum := sha256.Sum256([]byte(account))
	return "gmail:" + hex.EncodeToString(sum[:])[:20] + ":"
}
