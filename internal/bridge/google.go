package bridge

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Gooder24/matrix-gmail/internal/codes"
	"github.com/Gooder24/matrix-gmail/internal/imapc"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

const (
	googleRevoked   = "Google prístup pre Weft zrušil alebo vypršal. Pripoj účet znova cez Google."
	googleDown      = "Google neodpovedá. Skús to o chvíľu."
	badGoogleClient = "Google nepozná klienta Weftu (zmazaný alebo zmenený projekt v Google Cloud). " +
		"Oprav google-client.json na asuse a pripoj účet znova."
	noGoogleClient = "Prihlásenie cez Google ešte nie je na serveri nastavené (chýba Google Cloud klient). " +
		"Zatiaľ sa dá pripojiť heslom aplikácie."
	unreachable = "Gmail neodpovedá. Skús to o chvíľu."
	// a loopback address is the only redirect a Desktop app client may use; the port is arbitrary
	redirectURI  = "http://127.0.0.1:47823/"
	mailScope    = "https://mail.google.com/"
	googleStepID = "sk.karchi.gmail.google"
)

type client struct{ ID, Secret string }

func (b *Bridge) googleClient() *client {
	raw, err := os.ReadFile(filepath.Join(b.cfg.StateDir, "google-client.json"))
	if err != nil {
		return nil
	}
	var c struct {
		ID     any `json:"client_id"`
		Secret any `json:"client_secret"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	id, ok1 := c.ID.(string)
	secret, ok2 := c.Secret.(string)
	if !ok1 || !ok2 || id == "" || secret == "" {
		return nil
	}
	return &client{id, secret}
}

// TokenRequest posts to Google's token endpoint. A refusal (invalid_grant: revoked, expired, used code) is
// BAD_CREDENTIALS; anything else is an outage.
func (b *Bridge) TokenRequest(fields url.Values) (pyjson.Obj, error) {
	c := b.googleClient()
	if c == nil {
		return nil, apiErr(503, "SK.KARCHI.NO_GOOGLE_CLIENT", noGoogleClient)
	}
	fields.Set("client_id", c.ID)
	fields.Set("client_secret", c.Secret)
	resp, err := b.http.PostForm(b.cfg.TokenURL, fields)
	if err != nil {
		return nil, apiErr(504, "SK.KARCHI.UNREACHABLE", googleDown)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var code any
		if v, err := pyjson.Decode(raw); err == nil {
			if o, ok := v.(pyjson.Obj); ok {
				code = o.Get("error")
			}
		}
		switch code {
		case "invalid_grant":
			return nil, apiErr(400, "SK.KARCHI.BAD_CREDENTIALS", googleRevoked)
		case "unauthorized_client", "invalid_client", "invalid_request", "redirect_uri_mismatch":
			return nil, apiErr(400, "SK.KARCHI.BAD_CREDENTIALS", badGoogleClient)
		}
		return nil, apiErr(504, "SK.KARCHI.UNREACHABLE", googleDown)
	}
	if err != nil {
		return nil, apiErr(504, "SK.KARCHI.UNREACHABLE", googleDown)
	}
	v, err := pyjson.Decode(raw)
	if err != nil {
		return nil, apiErr(504, "SK.KARCHI.UNREACHABLE", googleDown)
	}
	answer, ok := v.(pyjson.Obj)
	if !ok || !pytext.Truthy(answer.Get("access_token")) {
		return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", googleDown)
	}
	return answer, nil
}

func (b *Bridge) refresh(token string) (string, error) {
	answer, err := b.TokenRequest(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}})
	if err != nil {
		return "", err
	}
	return pytext.Str(answer.Get("access_token")), nil
}

var alertRe = regexp.MustCompile(`\[(WEB)?ALERT\b`)

// IMAPCheck signs in (app password, or an OAuth access token when password is nil) and out; the error says what
// the Accounts page shows. Only Gmail's AUTHENTICATIONFAILED means a wrong or revoked login; any other refusal or a
// dropped connection is an outage worth retrying.
func (b *Bridge) IMAPCheck(email string, password *string, access string) error {
	conn, err := imapc.Dial(b.cfg.IMAPHost, b.cfg.IMAPPort, b.tls, 20*time.Second)
	if err != nil {
		return apiErr(504, "SK.KARCHI.UNREACHABLE", unreachable)
	}
	defer conn.Logout()
	if password == nil {
		err = conn.XOAuth2(email, access)
	} else {
		err = conn.Login(email, *password)
	}
	var refused *imapc.Refused
	switch {
	case err == nil:
		return nil
	case errors.As(err, &refused):
		reply := strings.ToUpper(refused.Text)
		if alertRe.MatchString(reply) { // Google wants Karchi to act, retrying will not help
			return apiErr(400, "SK.KARCHI.GOOGLE_ALERT",
				"Google prihlásenie zastavil. Prihlás sa raz na mail.google.com v prehliadači a potom účet pripoj znova.")
		}
		if !strings.Contains(reply, "AUTHENTICATIONFAILED") {
			return apiErr(503, "SK.KARCHI.UNREACHABLE", "Gmail teraz prihlásenie dočasne odmieta. Skús to o chvíľu.")
		}
		if password == nil {
			return apiErr(400, "SK.KARCHI.BAD_CREDENTIALS", googleRevoked)
		}
		return apiErr(400, "SK.KARCHI.BAD_CREDENTIALS",
			"Gmail heslo neprijal. Skontroluj adresu a vytvor nové heslo aplikácie na myaccount.google.com/apppasswords.")
	}
	return apiErr(504, "SK.KARCHI.UNREACHABLE", unreachable)
}

// WatchLogin is a signed-in IMAP connection (the code watcher's, replies'); a refused login is codes.ErrAuthFailed.
func (b *Bridge) WatchLogin(c codes.Creds) (*imapc.Conn, error) {
	access := ""
	if c.RefreshToken != "" {
		a, err := b.refresh(c.RefreshToken)
		if err != nil {
			if e, ok := err.(*ApiError); ok && needsKarchi(e.Errcode) {
				return nil, codes.ErrAuthFailed
			}
			return nil, err
		}
		access = a
	}
	conn, err := imapc.Dial(b.cfg.IMAPHost, b.cfg.IMAPPort, b.tls, 30*time.Second)
	if err != nil {
		return nil, err
	}
	if c.RefreshToken == "" {
		err = conn.Login(c.Email, c.Password)
	} else {
		err = conn.XOAuth2(c.Email, access)
	}
	if err != nil {
		conn.Close()
		var refused *imapc.Refused
		if errors.As(err, &refused) {
			up := strings.ToUpper(refused.Text)
			if strings.Contains(up, "AUTHENTICATIONFAILED") || alertRe.MatchString(up) {
				return nil, codes.ErrAuthFailed
			}
		}
		return nil, err
	}
	return conn, nil
}

// loginCheck signs in with a stored login, whichever kind it is.
func (b *Bridge) loginCheck(c codes.Creds) error {
	if c.RefreshToken != "" {
		if b.googleClient() == nil {
			return apiErr(503, "SK.KARCHI.NO_GOOGLE_CLIENT", "Na asuse chýba google-client.json. Keď ho vrátiš, pripoj účet znova cez Google.")
		}
		access, err := b.refresh(c.RefreshToken)
		if err != nil {
			return err
		}
		return b.IMAPCheck(c.Email, nil, access)
	}
	p := c.Password
	return b.IMAPCheck(c.Email, &p, "")
}

func b64url(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// tokenURLSafe is secrets.token_urlsafe(n).
func tokenURLSafe(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	return b64url(raw)
}

func query(pairs ...string) string {
	var out []string
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, url.QueryEscape(pairs[i])+"="+url.QueryEscape(pairs[i+1]))
	}
	return strings.Join(out, "&")
}

func (b *Bridge) startGoogle(processID string) (pyjson.Obj, error) {
	c := b.googleClient()
	if c == nil {
		return nil, apiErr(503, "SK.KARCHI.NO_GOOGLE_CLIENT", noGoogleClient)
	}
	verifier := tokenURLSafe(48)
	b.procs.put(processID, &process{created: time.Now(), verifier: verifier})
	sum := sha256.Sum256([]byte(verifier))
	link := b.cfg.AuthURL + "?" + query(
		"client_id", c.ID,
		"redirect_uri", redirectURI,
		"response_type", "code",
		"scope", mailScope+" openid email",
		"access_type", "offline",
		"prompt", "consent select_account", // consent: Google sends a refresh token every time
		"state", processID,
		"code_challenge", b64url(sum[:]),
		"code_challenge_method", "S256",
	)
	return pyjson.Obj{
		{"login_id", processID},
		{"type", "user_input"},
		{"step_id", googleStepID},
		{"instructions", "Otvor Google, vyber účet a povoľ Weftu prístup k pošte. Keď Google napíše, že aplikáciu " +
			"neoveril, klikni Advanced → Go to Weft. Prehliadač potom ukáže, že sa stránka nedá načítať; to je " +
			"v poriadku. Skopíruj celú adresu z jeho riadku a vlož ju sem."},
		{"sk.karchi.open_url", link},
		{"user_input", pyjson.Obj{{"fields", []any{pyjson.Obj{{"type", "text"}, {"id", "redirect"}, {"name", "Adresa stránky, ktorá sa nenačítala"}}}}}},
	}, nil
}

// emailFromIDToken is the address in the id token. It came straight from Google's token endpoint over TLS, so its
// signature needs no check here.
func emailFromIDToken(idToken string) (string, error) {
	parts := strings.Split(idToken, ".")
	bad := apiErr(502, "SK.KARCHI.UNREACHABLE", "Google neposlal adresu účtu.")
	if len(parts) < 2 {
		return "", bad
	}
	raw, err := base64.URLEncoding.DecodeString(parts[1] + strings.Repeat("=", (4-len(parts[1])%4)%4))
	if err != nil {
		return "", bad
	}
	v, err := pyjson.Decode(raw)
	claims, ok := v.(pyjson.Obj)
	if err != nil || !ok || !has(claims, "email") {
		return "", bad
	}
	return pytext.Str(claims.Get("email")), nil
}

func first(q map[string][]string, k string) string {
	if v := q[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (b *Bridge) submitGoogle(processID string, found *process, body pyjson.Obj) (pyjson.Obj, error) {
	pasted := spaces.ReplaceAllString(pytext.Or(body.Get("redirect")), "") // a copy can carry spaces or line breaks
	// The whole address, or only what follows "?" when the browser hid the http:// part.
	rest := pasted
	if _, after, ok := strings.Cut(pasted, "?"); ok {
		rest = after
	}
	rest, _, _ = strings.Cut(rest, "#")
	q := pytext.ParseQS(rest)
	code, state := first(q, "code"), first(q, "state")
	if state != "" && state != processID { // nothing traded: this sign-in stays open for the newest tab's address
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Táto adresa patrí k staršiemu pokusu. Vlož adresu z poslednej "+
			"karty Googlu, alebo klikni znova Otvoriť Google.")
	}
	if first(q, "error") != "" {
		return nil, apiErr(400, "SK.KARCHI.DENIED", "Google prístup nepovolil; na konci treba kliknúť Allow.")
	}
	if code == "" || state == "" {
		return nil, apiErr(400, "SK.KARCHI.INVALID_INPUT", "Toto nie je celá adresa od Googlu. Skopíruj celý riadok adresy, začína http://127.0.0.1.")
	}
	token, err := b.TokenRequest(url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirectURI}, "code_verifier": {found.verifier}})
	if err != nil {
		if e, ok := err.(*ApiError); ok && e.Message == googleRevoked { // the code was used already or is too old
			e.Message = "Tento kód od Googlu už neplatí."
		}
		return nil, err
	}
	scope := ""
	if has(token, "scope") {
		scope = pytext.Str(token.Get("scope"))
	}
	if !containsWord(scope, mailScope) {
		return nil, apiErr(400, "SK.KARCHI.DENIED", "Google nedal prístup k pošte; nechaj zaškrtnutý prístup ku Gmailu.")
	}
	if !pytext.Truthy(token.Get("refresh_token")) {
		return nil, apiErr(502, "SK.KARCHI.UNREACHABLE", "Google neposlal trvalý prístup.")
	}
	refreshToken := pytext.Str(token.Get("refresh_token"))
	email, err := emailFromIDToken(pytext.Or(token.Get("id_token")))
	if err != nil {
		return nil, err
	}
	if err := b.IMAPCheck(email, nil, pytext.Str(token.Get("access_token"))); err != nil {
		if e, ok := err.(*ApiError); ok && e.Errcode == "SK.KARCHI.BAD_CREDENTIALS" { // the grant is minutes old, so it is not "revoked"
			e.Message = "Google prístup povolil, ale Gmail prihlásenie cez IMAP odmietol."
		}
		return nil, err
	}
	key := b.accounts.put(email, "", refreshToken)
	b.procs.drop(processID)
	b.log("connected an account through Google")
	return complete(processID, email, key), nil
}

func containsWord(s, w string) bool {
	for _, x := range pytext.Split(s) {
		if x == w {
			return true
		}
	}
	return false
}

func complete(processID, email, key string) pyjson.Obj {
	return pyjson.Obj{
		{"login_id", processID},
		{"type", "complete"},
		{"step_id", "sk.karchi.gmail.complete"},
		{"instructions", "Pripojené: " + email},
		{"complete", pyjson.Obj{{"user_login_id", key}}},
	}
}
