// Package bridge is Gmail for Weft: any number of Gmail addresses, each signed in over IMAP either through Google's
// own sign-in (OAuth, XOAUTH2) or with a Google app password (myaccount.google.com/apppasswords), never with the
// account's real password. The importer (internal/archive) and the cleanup (internal/cleanup) build on the stored
// logins. The bridge also watches each account's INBOX for one-time codes (internal/codes, IMAP IDLE, read-only) so
// Weft can show one the moment it arrives.
//
// Signing in through Google needs an OAuth client of type "Desktop app" from Karchi's own Google Cloud project,
// published "In production" (a client in Testing loses its logins after 7 days). Its id and secret live in
// STATE_DIR/google-client.json, mode 600: {"client_id": ..., "client_secret": ...}. Google sends the browser back to
// a loopback address nothing listens on; Karchi pastes that address into Weft, and the bridge trades the code in it
// for a refresh token.
//
// It speaks the subset of the mautrix bridgev2 provisioning API that Weft's Accounts page uses, so Gmail looks like
// any other bridge there:
//
//	GET  /_matrix/provision/v3/whoami
//	POST /_matrix/provision/v3/login/start/<password|google>
//	POST /_matrix/provision/v3/login/step/<process>/<step>/user_input
//	POST /_matrix/provision/v3/login/cancel/<process>
//	POST /_matrix/provision/v3/logout/<login>
//	POST /_matrix/provision/v3/send/<login>   a new mail: {"to", "cc", "subject", "text",
//	                                           "files": [{"url": mxc, "name", "mimetype"}], "reply"?}
//	                                           reply: a thread's archive id (archive:gmail:<account>:<X-GM-THRID>);
//	                                           the mail answers its newest mail (In-Reply-To, References)
//	GET  /_matrix/provision/v3/codes?since=<seq>&wait=<s>   long poll: {"seq", "ttl", "now", "codes": [...]}
//	POST /_matrix/provision/v3/codes/<id>/dismiss       copied or closed, on every device
//	POST /_matrix/provision/v3/codes/mode/<login>       {"mode": "popup" | "notify" | "off"}; an Outlook account's
//	                                                    login is "outlook:<address>" (its mail comes from the archive)
//	GET  /_matrix/provision/v3/codes/modes              {"modes": {"outlook:<address>": mode}}, the ones Karchi picked
//	POST /_matrix/provision/v3/trash                    {"ids": [archive ids]}: those mails to Trash (never expunged);
//	                                                    answers {"trashed": [...], "missing": [...]}
//	POST /_matrix/provision/v3/forward                  {"id": archive id, "to": addresses}: that mail sent on whole,
//	                                                    from the account it came to; 404 when Gmail has it no more,
//	                                                    413 over 25 MB, errcode SK.KARCHI.MAYBE_SENT when Gmail took it
//	                                                    but never answered (do not send it again)
//	POST /_matrix/provision/v3/unsubscribe/headers      {"id": archive id, "trash"?: true}: how its sender offers
//	                                                    unsubscribing and where an answer goes, read only: {"login",
//	                                                    "unsubscribe", "post", "reply_to"} (List-Unsubscribe,
//	                                                    List-Unsubscribe-Post and Reply-To as the mail has them); 404
//	                                                    when All Mail (with "trash", All Mail and Trash) lacks it
//	GET  /_matrix/provision/v3/push/key                 the Web Push (VAPID) public key
//	POST /_matrix/provision/v3/push/subscribe           {"endpoint", "key"}: this device hears of "notify" codes
//	POST /_matrix/provision/v3/push/unsubscribe         {"endpoint"}
//
// Only the admin Matrix user may call it. Sending goes through Gmail's SMTP with the same login, so Gmail itself
// keeps the mail in Sent; nothing else here writes to a mailbox.
package bridge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"crypto/rand"

	"github.com/Gooder24/matrix-gmail/internal/codes"
	"github.com/Gooder24/matrix-gmail/internal/push"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

// Config is what the environment sets (the same variables the Python bridge read).
type Config struct {
	Homeserver, Admin, ServerName, StateDir string
	IMAPHost                                string
	IMAPPort                                int
	SMTPHost                                string
	SMTPPort                                int
	CAFile, PushCAFile                      string
	Check, Retry                            time.Duration
	AuthURL, TokenURL                       string
	Port                                    string
	ArchiveDB                               string // where Outlook's mail is (ARCHIVE_DB, ~/matrix-spike/archive/archive.db)
}

func env(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

func envInt(name string, def int) (int, error) {
	v, ok := os.LookupEnv(name)
	if !ok {
		return def, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return n, nil
}

func home() string {
	h, _ := os.UserHomeDir()
	return h
}

// StateDir is STATE_DIR, else the folder of the old bridge's state on asus.
func StateDir() string {
	if v, ok := os.LookupEnv("STATE_DIR"); ok {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "matrix-spike", "gmail", "state")
}

// LoadConfig reads the environment.
func LoadConfig() (Config, error) {
	c := Config{
		Homeserver: env("HOMESERVER", "http://127.0.0.1:8008"),
		StateDir:   StateDir(),
		IMAPHost:   env("IMAP_HOST", "imap.gmail.com"),
		SMTPHost:   env("SMTP_HOST", "smtp.gmail.com"),
		CAFile:     os.Getenv("IMAP_CAFILE"),
		PushCAFile: os.Getenv("PUSH_CAFILE"),
		AuthURL:    env("GOOGLE_AUTH_URL", "https://accounts.google.com/o/oauth2/v2/auth"),
		TokenURL:   env("GOOGLE_TOKEN_URL", "https://oauth2.googleapis.com/token"),
		Port:       env("PORT", "29323"),
		ArchiveDB:  env("ARCHIVE_DB", filepath.Join(home(), "matrix-spike", "archive", "archive.db")),
	}
	// ADMIN_MXID: only the bridge's API needs it (Serve refuses to start without it)
	if admin, ok := os.LookupEnv("ADMIN_MXID"); ok {
		if _, server, colon := strings.Cut(admin, ":"); colon {
			c.Admin, c.ServerName = admin, server
		}
	}
	var err error
	if c.IMAPPort, err = envInt("IMAP_PORT", 993); err != nil {
		return c, err
	}
	if c.SMTPPort, err = envInt("SMTP_PORT", 465); err != nil {
		return c, err
	}
	check, err := envInt("CHECK_SECONDS", 30*60)
	if err != nil {
		return c, err
	}
	retry, err := envInt("RETRY_SECONDS", 2*60)
	if err != nil {
		return c, err
	}
	c.Check, c.Retry = time.Duration(check)*time.Second, time.Duration(retry)*time.Second
	return c, nil
}

// TLSConfig is the system's roots, or only the roots in cafile (IMAP_CAFILE, PUSH_CAFILE: tests only).
func TLSConfig(cafile string) (*tls.Config, error) {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if cafile == "" {
		return conf, nil
	}
	pem, err := os.ReadFile(cafile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificate", cafile)
	}
	conf.RootCAs = pool
	return conf, nil
}

const (
	// transientLimit: only this many network failures in a row show as disconnected.
	transientLimit = 3
	processTTL     = 15 * time.Minute
	maxSendBody    = 1024 * 1024
	prefix         = "/_matrix/provision/v3"
	stepID         = "sk.karchi.gmail.credentials"
)

// needsKarchi: refusals that wait for Karchi. The account goes to BAD_CREDENTIALS and the bridge stops signing in
// until he connects it again, so Google never sees a stream of failed logins.
func needsKarchi(errcode string) bool {
	switch errcode {
	case "SK.KARCHI.BAD_CREDENTIALS", "SK.KARCHI.GOOGLE_ALERT", "SK.KARCHI.NO_GOOGLE_CLIENT":
		return true
	}
	return false
}

var (
	flow       = pyjson.Obj{{"id", "password"}, {"name", "Heslo aplikácie"}, {"description", "Gmail cez IMAP s heslom aplikácie od Googlu"}}
	googleFlow = pyjson.Obj{{"id", "google"}, {"name", "Google"}, {"description", "Gmail cez prihlásenie Googlom"}}
)

func credentialsStep(processID string) pyjson.Obj {
	return pyjson.Obj{
		{"login_id", processID},
		{"type", "user_input"},
		{"step_id", stepID},
		{"instructions", "Gmail sa pripája heslom aplikácie, nie tvojím heslom. Na myaccount.google.com/apppasswords " +
			"si vytvor heslo s názvom Weft (účet musí mať zapnuté overenie v dvoch krokoch) a vlož ho sem."},
		{"user_input", pyjson.Obj{{"fields", []any{
			pyjson.Obj{{"type", "username"}, {"id", "email"}, {"name", "Gmail adresa"}},
			pyjson.Obj{{"type", "password"}, {"id", "password"}, {"name", "Heslo aplikácie"}, {"description", "16 písmen, ako ho Google ukáže, aj s medzerami."}},
		}}}},
	}
}

// ApiError is an answer other than 200, with the message the Accounts page shows.
type ApiError struct {
	Status           int
	Errcode, Message string
}

func (e *ApiError) Error() string { return e.Errcode + ": " + e.Message }

func apiErr(status int, errcode, message string) *ApiError {
	return &ApiError{status, errcode, message}
}

// Bridge is the running bridge.
type Bridge struct {
	cfg      Config
	tls      *tls.Config
	http     *http.Client
	accounts *Accounts
	procs    *processes
	codes    *codes.Store
	watchers *codes.Watchers
	push     *push.Push
}

func (b *Bridge) log(args ...any) { fmt.Fprintln(os.Stderr, args...) }

// Client signs in to Gmail with stored logins and nothing more: the importer's and the cleanup's way in.
func Client(cfg Config) (*Bridge, error) {
	conf, err := TLSConfig(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	b := &Bridge{cfg: cfg, tls: conf}
	b.http = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	return b, nil
}

// New makes the state folder and loads the logins.
func New(cfg Config) (*Bridge, error) {
	if cfg.Admin == "" {
		return nil, errors.New("ADMIN_MXID must be the admin's Matrix id, @name:server")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, err
	}
	conf, err := TLSConfig(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	pushConf, err := TLSConfig(cfg.PushCAFile)
	if err != nil {
		return nil, err
	}
	b := &Bridge{cfg: cfg, tls: conf, procs: &processes{m: map[string]*process{}}, codes: codes.NewStore()}
	b.http = &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
	b.accounts = newAccounts(b)
	if b.push, err = push.New(cfg.StateDir, pushConf, b.log); err != nil {
		return nil, err
	}
	// A code of an account set to "window and notification" also reaches devices where Weft is closed.
	b.codes.OnNew = func(item codes.Item) {
		if b.accounts.mode(item.Login) == "notify" {
			b.push.SendAll()
		}
	}
	b.watchers = codes.NewWatchers(b.accounts.watched, b.WatchLogin, b.codes, b.log)
	return b, nil
}

// Serve runs the checker and answers the API until the listener fails.
func (b *Bridge) Serve() error {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", b.cfg.Port))
	if err != nil {
		return err
	}
	go b.accounts.run()
	// Outlook's mail comes through the archive (matrix-microsoft writes it there): its codes and sign-in links too.
	go (&codes.ArchiveWatch{Path: b.cfg.ArchiveDB, Prefix: OtherPrefix, Store: b.codes, Mode: b.accounts.mode, Log: b.log, Every: 3 * time.Second}).Run()
	addr := ln.Addr().(*net.TCPAddr)
	b.log(fmt.Sprintf("gmail bridge on %s:%d", addr.IP, addr.Port))
	srv := &http.Server{Handler: http.HandlerFunc(b.handle), ReadHeaderTimeout: 30 * time.Second, ErrorLog: nil}
	return srv.Serve(ln)
}

// processes are sign-ins in progress, forgotten after processTTL.
type processes struct {
	mu sync.Mutex
	m  map[string]*process
}

type process struct {
	created  time.Time
	verifier string // a Google sign-in's PKCE verifier; empty for an app password
}

func (p *processes) put(id string, x *process) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[id] = x
}

func (p *processes) drop(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, id)
}

func (p *processes) get(id string) (*process, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.m {
		if time.Since(v.created) > processTTL {
			delete(p.m, k)
		}
	}
	found := p.m[id]
	if found == nil {
		return nil, apiErr(404, "SK.KARCHI.EXPIRED", "Prihlásenie vypršalo. Začni znova.")
	}
	return found, nil
}

func uuidHex() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	return hex.EncodeToString(raw)
}

func (b *Bridge) whoami(token string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.cfg.Homeserver+"/_matrix/client/v3/account/whoami", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := b.http.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ""
	}
	v, err := pyjson.Decode(raw)
	if err != nil {
		return ""
	}
	o, _ := v.(pyjson.Obj)
	s, _ := o.Get("user_id").(string)
	return s
}

func (b *Bridge) reply(w http.ResponseWriter, code int, body any) {
	data := pyjson.Marshal(body)
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store") // codes and logins never stay in a cache
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(code)
	_, _ = w.Write(data)
}

func errBody(errcode, message string) pyjson.Obj {
	return pyjson.Obj{{"errcode", errcode}, {"error", message}}
}

func (b *Bridge) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.WriteHeader(http.StatusNotImplemented)
		return
	}
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, prefix) {
		b.reply(w, 404, errBody("M_NOT_FOUND", ""))
		return
	}
	token := pytext.Strip(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if token == "" || b.whoami(token) != b.cfg.Admin {
		b.reply(w, 403, errBody("M_FORBIDDEN", "Only the server admin can use this bridge"))
		return
	}
	body := pyjson.Obj{}
	if r.Method == http.MethodGet {
		q := pytext.ParseQSL(r.URL.RawQuery)
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			body = append(body, pyjson.KV{K: k, V: q[k]})
		}
	} else {
		n := 0
		if cl := r.Header.Get("Content-Length"); cl != "" {
			v, err := strconv.Atoi(strings.TrimSpace(cl))
			if err != nil {
				b.reply(w, 400, errBody("M_BAD_JSON", ""))
				return
			}
			n = min(v, maxSendBody)
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, int64(max(n, 0))))
		if len(raw) > 0 {
			v, err := pyjson.Decode(raw)
			o, ok := v.(pyjson.Obj)
			if err != nil || !ok {
				b.reply(w, 400, errBody("M_BAD_JSON", ""))
				return
			}
			body = o
		}
	}
	var parts []string
	for _, p := range strings.Split(strings.Trim(path[len(prefix):], "/"), "/") {
		parts = append(parts, pytext.Unquote(p))
	}
	out, err := b.route(r.Method, parts, body, token)
	if err != nil {
		var e *ApiError
		if !errors.As(err, &e) {
			e = apiErr(500, "M_UNKNOWN", "")
			b.log("request failed:", fmt.Sprintf("%T", err))
		}
		b.reply(w, e.Status, errBody(e.Errcode, e.Message))
		return
	}
	b.reply(w, 200, out)
}

func is(parts []string, want ...string) bool {
	if len(parts) != len(want) {
		return false
	}
	for i, w := range want {
		if w != "*" && parts[i] != w {
			return false
		}
	}
	return true
}

func (b *Bridge) route(method string, parts []string, body pyjson.Obj, token string) (any, error) {
	get, post := method == http.MethodGet, method == http.MethodPost
	switch {
	case get && is(parts, "whoami"):
		return pyjson.Obj{
			{"network", pyjson.Obj{{"displayname", "Gmail"}}},
			{"login_flows", []any{googleFlow, flow}},
			{"homeserver", b.cfg.ServerName},
			{"logins", b.accounts.view()},
		}, nil
	case get && is(parts, "login", "flows"):
		return pyjson.Obj{{"flows", []any{googleFlow, flow}}}, nil
	case post && is(parts, "login", "start", "password"):
		id := uuidHex()
		b.procs.put(id, &process{created: time.Now()})
		return credentialsStep(id), nil
	case post && is(parts, "login", "start", "google"):
		return b.startGoogle(uuidHex())
	case post && is(parts, "login", "step", "*", stepID, "user_input"):
		if _, err := b.procs.get(parts[2]); err != nil {
			return nil, err
		}
		return b.submitCredentials(parts[2], body)
	case post && is(parts, "login", "step", "*", googleStepID, "user_input"):
		// Weft starts a fresh sign-in after any failure here (a Google code works once), so every message ends with
		// what to do next.
		out, err := b.googleStep(parts[2], body)
		var e *ApiError
		if errors.As(err, &e) && e.Errcode != "SK.KARCHI.INVALID_INPUT" && e.Message != badGoogleClient {
			e.Message = strings.TrimSuffix(e.Message, " Začni znova.") + " Klikni znova Otvoriť Google."
		}
		return out, err
	case post && is(parts, "login", "cancel", "*"):
		b.procs.drop(parts[2])
		return pyjson.Obj{}, nil
	case post && is(parts, "send", "*"):
		creds, ok := b.accounts.creds(parts[1])
		if !ok {
			return nil, apiErr(404, "SK.KARCHI.NO_LOGIN", "Tento účet tu už nie je.")
		}
		var headers [][2]string
		if pytext.Truthy(body.Get("reply")) {
			thread, _ := body.Get("reply").(string)
			h, err := b.replyHeaders(creds, thread)
			if err != nil {
				return nil, err
			}
			headers = h
		}
		msg, err := b.buildMail(creds.Email, body, token, headers)
		if err != nil {
			return nil, err
		}
		if err := b.sendMail(creds, msg); err != nil {
			return nil, err
		}
		return pyjson.Obj{}, nil
	case get && is(parts, "codes"):
		// Long poll: answers when a code comes or goes (seq differs from since), at the latest after wait s.
		since, err1 := pyInt(pytext.Or(body.Get("since")))
		wait, err2 := pyFloat(pytext.Or(body.Get("wait")))
		if err1 != nil || err2 != nil {
			return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "")
		}
		if math.IsInf(wait, 0) || math.IsNaN(wait) {
			wait = 0
		}
		wait = min(max(wait, 0), 30)
		seq, items := b.codes.Wait(since, time.Duration(wait*float64(time.Second)))
		// now: the bridge's clock, so a device whose clock is off still counts each code's ten minutes right
		return pyjson.Obj{{"seq", seq}, {"ttl", codes.TTL}, {"now", time.Now().UnixMilli()}, {"codes", b.accounts.shownCodes(items)}}, nil
	case post && is(parts, "trash"):
		return b.trash(body)
	case post && is(parts, "forward"):
		return b.forward(body)
	case post && is(parts, "unsubscribe", "headers"):
		return b.unsubscribeHeaders(body)
	case get && is(parts, "codes", "modes"):
		// Outlook accounts' modes (a Gmail account's is in its login, whoami)
		return pyjson.Obj{{"modes", b.accounts.OtherModes()}}, nil
	case post && is(parts, "codes", "*", "dismiss"):
		b.codes.Dismiss(parts[1])
		return pyjson.Obj{}, nil
	case post && is(parts, "codes", "mode", "*"):
		if err := b.accounts.setMode(parts[2], pytext.Or(body.Get("mode"))); err != nil {
			return nil, err
		}
		return pyjson.Obj{}, nil
	case get && is(parts, "push", "key"):
		return pyjson.Obj{{"key", b.push.Public}}, nil
	case post && is(parts, "push", "subscribe"):
		if !b.push.Subscribe(pytext.Or(body.Get("endpoint")), pytext.Or(body.Get("key"))) {
			return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "")
		}
		return pyjson.Obj{}, nil
	case post && is(parts, "push", "unsubscribe"):
		b.push.Unsubscribe(pytext.Or(body.Get("endpoint")))
		return pyjson.Obj{}, nil
	case post && is(parts, "logout", "*"):
		if !b.accounts.remove(parts[1]) {
			return nil, apiErr(404, "SK.KARCHI.NO_LOGIN", "Tento účet tu už nie je.")
		}
		return pyjson.Obj{}, nil
	}
	return nil, apiErr(404, "M_UNRECOGNIZED", "")
}

func (b *Bridge) googleStep(processID string, body pyjson.Obj) (any, error) {
	found, err := b.procs.get(processID)
	if err != nil {
		return nil, err
	}
	if found.verifier == "" {
		return nil, apiErr(404, "SK.KARCHI.EXPIRED", "Prihlásenie vypršalo.")
	}
	return b.submitGoogle(processID, found, body)
}

var (
	appPasswordRe = regexp.MustCompile(`^[A-Za-z]{16}$`)
	emailRe       = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$`)
	spaces        = regexp.MustCompile(`[` + pytext.WS + `]+`)
)

// appPassword: Google shows app passwords as four groups of four letters; anything else is not one.
func appPassword(raw string) (string, error) {
	password := spaces.ReplaceAllString(raw, "")
	if !appPasswordRe.MatchString(password) {
		return "", apiErr(400, "SK.KARCHI.NOT_APP_PASSWORD",
			"Toto nie je heslo aplikácie (16 písmen). Svoje heslo od Googlu sem nedávaj; vytvor si heslo "+
				"aplikácie na myaccount.google.com/apppasswords.")
	}
	return strings.ToLower(password), nil
}

func (b *Bridge) submitCredentials(processID string, body pyjson.Obj) (any, error) {
	email := pytext.Strip(pytext.Or(body.Get("email")))
	if !emailRe.MatchString(email) {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Napíš celú adresu, napríklad meno@gmail.com.")
	}
	password, err := appPassword(pytext.Or(body.Get("password")))
	if err != nil {
		return nil, err
	}
	if err := b.IMAPCheck(email, &password, ""); err != nil {
		return nil, err
	}
	key := b.accounts.put(email, password, "")
	b.procs.drop(processID)
	b.log("connected an account")
	return complete(processID, email, key), nil
}

// pyInt is int() of a query value: surrounding whitespace, a sign and _ between digits allowed.
func pyInt(s string) (int64, error) {
	if s == "" {
		return 0, nil
	}
	t := pytext.Strip(s)
	digits := strings.TrimLeft(t, "+-")
	if len(t)-len(digits) > 1 || digits == "" || strings.HasPrefix(digits, "_") || strings.HasSuffix(digits, "_") || strings.Contains(digits, "__") {
		return 0, errors.New("not an int")
	}
	return strconv.ParseInt(strings.ReplaceAll(t, "_", ""), 10, 64)
}

// pyFloat is float() of a query value.
func pyFloat(s string) (float64, error) {
	if s == "" {
		return 0, nil
	}
	t := strings.ToLower(pytext.Strip(s))
	switch strings.TrimLeft(t, "+-") {
	case "inf", "infinity", "nan":
		if strings.HasPrefix(t, "-") {
			return math.Inf(-1), nil
		}
		return math.Inf(1), nil // nan and inf both mean "no wait"
	}
	if strings.Contains(t, "__") || strings.HasPrefix(t, "_") || strings.HasSuffix(t, "_") || strings.Contains(t, "x") {
		return 0, errors.New("not a float")
	}
	return strconv.ParseFloat(strings.ReplaceAll(t, "_", ""), 64)
}
