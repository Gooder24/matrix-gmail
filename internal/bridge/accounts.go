package bridge

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Gooder24/matrix-gmail/internal/codes"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

type state struct{ event, message string }

type failure struct {
	count int
	since time.Time
}

// Accounts are the stored logins (address and app password or Google refresh token, file mode 600) and their last
// known state. Each login is kept as the object accounts.json holds, keys in their order.
type Accounts struct {
	b      *Bridge
	file   string
	mu     sync.Mutex
	keys   []string // in the file's order
	logins map[string]pyjson.Obj
	state  map[string]state
	fails  map[string]failure   // network failures in a row, since when
	nextAt map[string]time.Time // when each login is checked next
	// codes modes of mail the bridge reads from the archive, not from Gmail ("outlook:a@b.sk"), in codes-modes.json
	other map[string]string
}

// OtherPrefix is the login of an Outlook account's codes (codes.ArchiveWatch): "outlook:" and its address.
const OtherPrefix = "outlook:"

func (a *Accounts) otherFile() string { return filepath.Join(a.b.cfg.StateDir, "codes-modes.json") }

func (a *Accounts) loadOther() {
	a.other = map[string]string{}
	if raw, err := os.ReadFile(a.otherFile()); err == nil {
		_ = json.Unmarshal(raw, &a.other)
	}
}

func (a *Accounts) saveOther() {
	raw, _ := json.Marshal(a.other)
	tmp := a.otherFile() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err == nil {
		err = os.Rename(tmp, a.otherFile())
		if err != nil {
			a.b.log("saving the codes modes failed:", err)
		}
	}
}

// otherMode is an Outlook account's mode; DefaultMode until Karchi picks one.
func (a *Accounts) otherMode(key string) string {
	if m, ok := a.other[key]; ok {
		return m
	}
	return codes.DefaultMode
}

// OtherModes are the modes Karchi picked for Outlook accounts (Settings shows the rest as DefaultMode).
func (a *Accounts) OtherModes() pyjson.Obj {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := pyjson.Obj{}
	keys := make([]string, 0, len(a.other))
	for k := range a.other {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		out = append(out, pyjson.KV{K: k, V: a.other[k]})
	}
	return out
}

func newAccounts(b *Bridge) *Accounts {
	a := &Accounts{b: b, file: filepath.Join(b.cfg.StateDir, "accounts.json"), logins: map[string]pyjson.Obj{},
		state: map[string]state{}, fails: map[string]failure{}, nextAt: map[string]time.Time{}}
	a.load()
	a.loadOther()
	for _, k := range a.keys {
		a.state[k] = state{"CONNECTING", ""}
	}
	return a
}

func str(o pyjson.Obj, k string) string {
	s, _ := o.Get(k).(string)
	return s
}

func has(o pyjson.Obj, k string) bool {
	return slices.ContainsFunc(o, func(kv pyjson.KV) bool { return kv.K == k })
}

// load reads the stored logins; a file that cannot be read is set aside, so the bridge still starts.
func (a *Accounts) load() {
	raw, err := os.ReadFile(a.file)
	if os.IsNotExist(err) {
		return
	}
	if err == nil {
		if v, derr := pyjson.Decode(raw); derr == nil {
			if top, ok := v.(pyjson.Obj); ok && a.take(top) {
				return
			}
		}
	}
	aside := filepath.Join(filepath.Dir(a.file), fmt.Sprintf("accounts.json.bad-%d", time.Now().Unix()))
	if err := os.Rename(a.file, aside); err != nil {
		a.b.log("unreadable accounts file could not be moved:", err)
		os.Exit(1)
	}
	a.b.log(fmt.Sprintf("unreadable accounts file moved to %s; starting without logins", filepath.Base(aside)))
}

func (a *Accounts) take(top pyjson.Obj) bool {
	for _, kv := range top {
		o, ok := kv.V.(pyjson.Obj)
		if !ok || !has(o, "email") || !(has(o, "password") || has(o, "refresh_token")) {
			return false
		}
	}
	a.keys, a.logins = nil, map[string]pyjson.Obj{}
	for _, kv := range top {
		a.keys = append(a.keys, kv.K)
		a.logins[kv.K] = kv.V.(pyjson.Obj)
	}
	return true
}

// save writes the logins through a new file of mode 600, renamed into place.
func (a *Accounts) save() {
	top := pyjson.Obj{}
	for _, k := range a.keys {
		top = append(top, pyjson.KV{K: k, V: a.logins[k]})
	}
	tmp := strings.TrimSuffix(a.file, ".json") + ".tmp"
	_ = os.Remove(tmp) // a leftover from a crash could carry other permissions
	if err := os.WriteFile(tmp, pyjson.Marshal(top), 0o600); err != nil {
		a.b.log("saving the logins failed:", err)
		return
	}
	if err := os.Rename(tmp, a.file); err != nil {
		a.b.log("saving the logins failed:", err)
	}
}

func credsOf(o pyjson.Obj) codes.Creds {
	c := codes.Creds{Email: str(o, "email")}
	if has(o, "refresh_token") {
		c.RefreshToken = pytext.Str(o.Get("refresh_token"))
	} else {
		c.Password = pytext.Str(o.Get("password"))
	}
	return c
}

func secretOf(c codes.Creds) string {
	if c.RefreshToken != "" {
		return c.RefreshToken
	}
	return c.Password
}

func (a *Accounts) creds(key string) (codes.Creds, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, ok := a.logins[key]
	if !ok {
		return codes.Creds{}, false
	}
	return credsOf(o), true
}

func number(v any) float64 {
	switch x := v.(type) {
	case int64:
		return float64(x)
	case float64:
		return x
	case json.RawMessage:
		f, _ := strconv.ParseFloat(string(x), 64)
		return f
	}
	return 0
}

func (a *Accounts) codesMode(o pyjson.Obj) string {
	if has(o, "codes") {
		return pytext.Str(o.Get("codes"))
	}
	return codes.DefaultMode
}

func (a *Accounts) view() []any {
	a.mu.Lock()
	defer a.mu.Unlock()
	keys := slices.Clone(a.keys)
	slices.SortStableFunc(keys, func(x, y string) int {
		ax, ay := number(a.logins[x].Get("added")), number(a.logins[y].Get("added"))
		switch {
		case ax < ay:
			return -1
		case ax > ay:
			return 1
		}
		return 0
	})
	out := []any{}
	for _, k := range keys {
		o := a.logins[k]
		st, ok := a.state[k]
		if !ok {
			st = state{"CONNECTING", ""}
		}
		email := o.Get("email")
		out = append(out, pyjson.Obj{
			{"id", k},
			{"name", email},
			{"state", pyjson.Obj{{"state_event", st.event}, {"message", st.message}}},
			{"profile", pyjson.Obj{{"email", email}, {"name", email}}},
			{"sk.karchi.codes", a.codesMode(o)},
		})
	}
	return out
}

// put stores a login (an app password, or a Google refresh token when password is ""); a new one replaces the old
// kind. The key is the address in lower case.
func (a *Accounts) put(email, password, refreshToken string) string {
	key := strings.ToLower(email)
	a.mu.Lock()
	old, existed := a.logins[key]
	var added any = float64(time.Now().UnixNano()) / 1e9
	if existed && pyTruthyNumber(old.Get("added")) {
		added = old.Get("added")
	}
	o := pyjson.Obj{{"email", email}}
	if refreshToken != "" {
		o = append(o, pyjson.KV{K: "refresh_token", V: refreshToken})
	} else {
		o = append(o, pyjson.KV{K: "password", V: password})
	}
	o = append(o, pyjson.KV{K: "added", V: added})
	if existed && has(old, "codes") {
		o = append(o, pyjson.KV{K: "codes", V: old.Get("codes")})
	}
	if !existed {
		a.keys = append(a.keys, key)
	}
	a.logins[key] = o
	a.state[key] = state{"CONNECTED", ""}
	delete(a.fails, key)
	a.nextAt[key] = time.Now().Add(a.b.cfg.Check)
	a.save()
	a.mu.Unlock()
	a.b.watchers.Sync([]string{key})
	return key
}

func pyTruthyNumber(v any) bool { return pytext.Truthy(v) }

func (a *Accounts) remove(key string) bool {
	a.mu.Lock()
	if _, ok := a.logins[key]; !ok {
		a.mu.Unlock()
		return false
	}
	delete(a.logins, key)
	a.keys = slices.DeleteFunc(a.keys, func(k string) bool { return k == key })
	delete(a.state, key)
	delete(a.fails, key)
	delete(a.nextAt, key)
	a.save()
	a.mu.Unlock()
	a.b.watchers.Forget(key)
	a.b.codes.Changed()
	return true
}

func (a *Accounts) setMode(key, mode string) error {
	if !slices.Contains(codes.Modes, mode) {
		return apiErr(400, "SK.KARCHI.INVALID_INPUT", "Neznáme nastavenie kódov.")
	}
	a.mu.Lock()
	if strings.HasPrefix(key, OtherPrefix) && len(key) > len(OtherPrefix) {
		a.other[strings.ToLower(key)] = mode
		a.saveOther()
		a.mu.Unlock()
		a.b.codes.Changed()
		return nil
	}
	o, ok := a.logins[key]
	if !ok {
		a.mu.Unlock()
		return apiErr(404, "SK.KARCHI.NO_LOGIN", "Tento účet tu už nie je.")
	}
	if i := slices.IndexFunc(o, func(kv pyjson.KV) bool { return kv.K == "codes" }); i >= 0 {
		o[i].V = mode
	} else {
		o = append(o, pyjson.KV{K: "codes", V: mode})
	}
	a.logins[key] = o
	a.save()
	a.mu.Unlock()
	if mode == "off" {
		a.b.watchers.Forget(key)
	} else {
		a.b.watchers.BackOn(key)
	}
	a.b.codes.Changed()
	a.b.watchers.Sync([]string{key})
	return nil
}

// watched is the login whose INBOX the code watcher should follow, or nil (codes off, removed, refused).
func (a *Accounts) watched(key string) *codes.Creds {
	a.mu.Lock()
	defer a.mu.Unlock()
	o, ok := a.logins[key]
	if !ok || a.codesMode(o) == "off" || a.state[key].event == "BAD_CREDENTIALS" {
		return nil
	}
	c := credsOf(o)
	return &c
}

// shownCodes are the codes Weft may show: of accounts still here and not switched off, each with its account's mode.
func (a *Accounts) shownCodes(items []codes.Item) []any {
	a.mu.Lock()
	modes := map[string]string{}
	for k, o := range a.logins {
		modes[k] = a.codesMode(o)
	}
	for _, x := range items {
		if strings.HasPrefix(x.Login, OtherPrefix) {
			modes[x.Login] = a.otherMode(x.Login)
		}
	}
	a.mu.Unlock()
	out := []any{}
	for _, x := range items {
		if m, ok := modes[x.Login]; ok && m != "off" {
			out = append(out, x.Obj(m))
		}
	}
	return out
}

func (a *Accounts) mode(key string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if strings.HasPrefix(key, OtherPrefix) {
		return a.otherMode(key)
	}
	o, ok := a.logins[key]
	if !ok {
		return "off"
	}
	return a.codesMode(o)
}

// checkDue tries each login that is due and says how long until the next one is.
func (a *Accounts) checkDue() time.Duration {
	now := time.Now()
	type todo struct {
		key   string
		creds codes.Creds
	}
	var list []todo
	a.mu.Lock()
	for _, k := range a.keys {
		if a.state[k].event != "BAD_CREDENTIALS" && !a.nextAt[k].After(now) {
			list = append(list, todo{k, credsOf(a.logins[k])})
		}
	}
	a.mu.Unlock()
	for _, t := range list {
		var result *state
		err := a.b.loginCheck(t.creds)
		if err == nil {
			result = &state{"CONNECTED", ""}
		} else if e, ok := err.(*ApiError); ok && needsKarchi(e.Errcode) {
			result = &state{"BAD_CREDENTIALS", e.Message}
		}
		a.mu.Lock()
		// A login replaced or removed while this check ran keeps what put() or remove() decided.
		o, still := a.logins[t.key]
		if !still || secretOf(credsOf(o)) != secretOf(t.creds) {
			a.mu.Unlock()
			continue
		}
		if result == nil {
			f, ok := a.fails[t.key]
			if !ok {
				f = failure{0, time.Now()}
			}
			a.fails[t.key] = failure{f.count + 1, f.since}
			a.nextAt[t.key] = time.Now().Add(min(a.b.cfg.Retry*time.Duration(1<<min(f.count, 30)), a.b.cfg.Check))
			if f.count+1 >= transientLimit {
				a.state[t.key] = state{"TRANSIENT_DISCONNECT", "Gmail neodpovedá od " + f.since.Format("15:04") + "."}
			}
		} else {
			delete(a.fails, t.key)
			a.nextAt[t.key] = time.Now().Add(a.b.cfg.Check)
			a.state[t.key] = *result
		}
		a.mu.Unlock()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	next := time.Now().Add(a.b.cfg.Check)
	for _, k := range a.keys {
		if a.state[k].event != "BAD_CREDENTIALS" && a.nextAt[k].Before(next) {
			next = a.nextAt[k]
		}
	}
	return max(time.Second, time.Until(next))
}

// run checks the logins for as long as the bridge runs; the API never waits on it.
func (a *Accounts) run() {
	for {
		wait := a.checkDue()
		a.mu.Lock()
		keys := slices.Clone(a.keys)
		a.mu.Unlock()
		a.b.watchers.Sync(keys) // also restarts a watcher whose login Gmail refused once it checks out again
		time.Sleep(wait)
	}
}
