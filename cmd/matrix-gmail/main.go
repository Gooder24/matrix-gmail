// matrix-gmail is Gmail for Weft, one binary for its three jobs:
//
//	matrix-gmail [serve]            the bridge: logins, sending, one-time codes (127.0.0.1:$PORT, 29323)
//	matrix-gmail import             All Mail of every login into ~/matrix-spike/archive/archive.db, read-only
//	matrix-gmail cleanup [--apply]  Promotions and Social of the accounts cleanup-policy.json enables to Trash
//
// The environment is the Python bridge's: ADMIN_MXID, HOMESERVER, STATE_DIR (~/matrix-spike/gmail/state), PORT,
// IMAP_HOST, IMAP_PORT, SMTP_HOST, SMTP_PORT, GOOGLE_AUTH_URL, GOOGLE_TOKEN_URL, CHECK_SECONDS, RETRY_SECONDS;
// IMAP_CAFILE and PUSH_CAFILE (only that CA) and PUSH_HOSTS are for tests.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Gooder24/matrix-gmail/internal/archive"
	"github.com/Gooder24/matrix-gmail/internal/bridge"
	"github.com/Gooder24/matrix-gmail/internal/cleanup"
	"github.com/Gooder24/matrix-gmail/internal/codes"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, "matrix-gmail:", err)
	os.Exit(1)
}

func main() {
	cfg, err := bridge.LoadConfig()
	if err != nil {
		fail(err)
	}
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		b, err := bridge.New(cfg)
		if err != nil {
			fail(err)
		}
		fail(b.Serve())
	case "import":
		client, err := bridge.Client(cfg)
		if err != nil {
			fail(err)
		}
		root := archive.Root()
		db, err := archive.Open(root)
		if err != nil {
			fail(err)
		}
		im := &archive.Importer{Root: root, DB: db, Gmail: client, Logins: filepath.Join(cfg.StateDir, "accounts.json"), Pause: 100 * time.Millisecond}
		fail(im.Run())
	case "cleanup":
		apply := len(os.Args) > 2 && os.Args[2] == "--apply"
		if len(os.Args) > 3 || (len(os.Args) == 3 && !apply) {
			fail(fmt.Errorf("usage: matrix-gmail cleanup [--apply]"))
		}
		os.Exit(clean(cfg, apply))
	default:
		fail(fmt.Errorf("unknown command %q (serve, import, cleanup)", cmd))
	}
}

func clean(cfg bridge.Config, apply bool) int {
	state := cfg.StateDir
	if err := os.MkdirAll(state, 0o700); err != nil {
		fail(err)
	}
	unlock, ok, err := cleanup.Lock(state)
	if err != nil {
		fail(err)
	}
	if !ok {
		return 0
	}
	defer unlock()
	enabled, accounts, kind := cleanup.Policy(state)
	if kind != "" {
		_, _ = cleanup.Publish(state, pyjson.Obj{{"checked_at", cleanup.Now()}, {"applied", apply}, {"ok", false},
			{"configuration_error_type", kind}, {"accounts", []any{}}}, apply)
		return 1
	}
	client, err := bridge.Client(cfg)
	if err != nil {
		fail(err)
	}
	results := []any{}
	failed := false
	for _, account := range enabled {
		res, err := cleanOne(client, state, account, accounts.Get(account), apply)
		if err != nil {
			k := cleanup.Kind(err)
			if _, missing := err.(missingAccount); missing {
				k = "KeyError"
			} else if _, api := err.(*bridge.ApiError); api {
				k = "ApiError"
			} else if err == codes.ErrAuthFailed {
				k = "error"
			}
			results = append(results, pyjson.Obj{{"account", account}, {"ok", false}, {"error_type", k}})
			failed = true
			continue
		}
		results = append(results, append(pyjson.Obj{{"account", account}, {"ok", true}}, res...))
	}
	if _, err := cleanup.Publish(state, pyjson.Obj{{"checked_at", cleanup.Now()}, {"applied", apply}, {"ok", !failed}, {"query", cleanup.Query}, {"accounts", results}}, apply); err != nil {
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

type missingAccount struct{}

func (missingAccount) Error() string { return "account not stored" }

func cleanOne(client *bridge.Bridge, state, account string, stored any, apply bool) (pyjson.Obj, error) {
	o, ok := stored.(pyjson.Obj)
	if !ok {
		return nil, missingAccount{}
	}
	creds := codes.Creds{Email: pytext.Str(o.Get("email"))}
	if t, ok := o.Get("refresh_token").(string); ok {
		creds.RefreshToken = t
	} else {
		creds.Password = pytext.Str(o.Get("password"))
	}
	conn, err := client.WatchLogin(creds)
	if err != nil {
		return nil, err
	}
	defer conn.Logout()
	return cleanup.Clean(conn, apply, cleanup.Audit(state, account))
}
