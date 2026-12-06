package codes

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Gooder24/matrix-gmail/internal/imapc"
	"github.com/Gooder24/matrix-gmail/internal/mail"
	"github.com/Gooder24/matrix-gmail/internal/pyjson"
)

// Modes: Weft shows a window; a window and a system notification; nothing.
var Modes = []string{"popup", "notify", "off"}

// DefaultMode is an account's mode until Karchi picks one.
const DefaultMode = "popup"

const (
	// TTL: a code older than this has most likely expired, so Weft stops showing it.
	TTL = 10 * 60
	// fresh: mail that came longer ago than this is not a code to show (Gmail delivered it late).
	fresh = 15 * 60
	// startBack: on the bridge's start (or a new UIDVALIDITY) mail of the last two minutes is still looked at.
	startBack = 120
	backMails = 50 // at most this many of them
	maxFetch  = 65536
)

func envSeconds(name string, def int) time.Duration {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return time.Duration(v) * time.Second
	}
	return time.Duration(def) * time.Second
}

var (
	idleFor      = envSeconds("CODES_IDLE_SECONDS", 4*60)       // one IDLE; Gmail drops quiet ones after ~10 min
	reconnectFor = envSeconds("CODES_RECONNECT_SECONDS", 25*60) // a fresh connection (and token)
	retryFor     = envSeconds("CODES_RETRY_SECONDS", 30)
)

// ErrAuthFailed: Gmail refused the stored login; the watcher stops until the login is checked or replaced.
var ErrAuthFailed = errors.New("codes: login refused")

func now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

// Item is one code as Weft gets it. A mail that signs in by a link instead (FindLink) has Link and no Code.
type Item struct {
	Login, Account, Mail, Code, Link, From, Address, Subject string
	At                                                       int64
	ID                                                       string
	Dismissed                                                bool
}

// Obj is the code as the Python bridge wrote it, with the account's mode last.
func (x Item) Obj(mode string) pyjson.Obj {
	return pyjson.Obj{{"login", x.Login}, {"account", x.Account}, {"mail", x.Mail}, {"code", x.Code}, {"link", x.Link}, {"from", x.From},
		{"address", x.Address}, {"subject", x.Subject}, {"at", x.At}, {"id", x.ID}, {"dismissed", x.Dismissed}, {"mode", mode}}
}

// Store keeps the codes of the last TTL seconds, in memory only (never on disk). Seq changes with every new or
// dismissed code, so a waiting Weft wakes; it starts from the clock, so a restart never repeats a number.
type Store struct {
	mu    sync.Mutex
	seq   int64
	items []Item
	wake  chan struct{}
	// OnNew is called with each new code, outside the lock (Web Push).
	OnNew func(Item)
}

// NewStore starts an empty store.
func NewStore() *Store {
	return &Store{seq: time.Now().UnixMilli(), wake: make(chan struct{})}
}

func (s *Store) bump() {
	s.seq++
	close(s.wake)
	s.wake = make(chan struct{})
}

func (s *Store) prune() {
	n := now()
	kept := s.items[:0]
	for _, x := range s.items {
		if n-float64(x.At)/1000 < TTL {
			kept = append(kept, x)
		}
	}
	s.items = kept
}

// Add keeps a new code; false when the same mail was seen already (after a reconnect).
func (s *Store) Add(item Item) bool {
	s.mu.Lock()
	s.prune()
	for _, x := range s.items {
		if x.Login == item.Login && x.Mail == item.Mail {
			s.mu.Unlock()
			return false
		}
	}
	// The id follows the mail, so a Weft that closed a code before a restart of the bridge still knows it.
	sum := sha256.Sum256([]byte(item.Login + "|" + item.Mail))
	item.ID = hex.EncodeToString(sum[:])[:16]
	item.Dismissed = false
	s.items = append(s.items, item)
	s.bump()
	on := s.OnNew
	s.mu.Unlock()
	if on != nil {
		on(item)
	}
	return true
}

// Dismiss marks a code closed on every device.
func (s *Store) Dismiss(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.items {
		if s.items[i].ID == id && !s.items[i].Dismissed {
			s.items[i].Dismissed = true
			s.bump()
			return true
		}
	}
	for _, x := range s.items {
		if x.ID == id {
			return true
		}
	}
	return false
}

// Changed: something outside changed what is shown (an account's mode); waiting Wefts ask again.
func (s *Store) Changed() {
	s.mu.Lock()
	s.bump()
	s.mu.Unlock()
}

// Wait answers when seq differs from since, at the latest after timeout.
func (s *Store) Wait(since int64, timeout time.Duration) (int64, []Item) {
	s.mu.Lock()
	if s.seq == since && timeout > 0 {
		ch := s.wake
		s.mu.Unlock()
		t := time.NewTimer(timeout)
		select {
		case <-ch:
		case <-t.C:
		}
		t.Stop()
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	s.prune()
	return s.seq, append([]Item(nil), s.items...)
}

// Creds is a stored login.
type Creds struct {
	Email, Password, RefreshToken string
}

// Watchers runs one goroutine per Gmail account whose codes are wanted: an IDLE connection on INBOX, read-only
// (EXAMINE, BODY.PEEK; nothing in the mailbox changes). Wanted(key) decides, Login signs in.
type Watchers struct {
	Wanted func(key string) *Creds
	Login  func(Creds) (*imapc.Conn, error)
	Store  *Store
	Log    func(...any)

	mu      sync.Mutex
	running map[string]bool
	// where each account's watch got to, so mail that came while the connection was down is still looked at
	marks map[string]mark
	// accounts switched off since this process started: mail that came before they were back on (+Inf while
	// still off) is never shown
	since map[string]float64
}

type mark struct {
	validity string
	last     int
	checked  float64
}

// NewWatchers starts none yet.
func NewWatchers(wanted func(string) *Creds, login func(Creds) (*imapc.Conn, error), store *Store, log func(...any)) *Watchers {
	return &Watchers{Wanted: wanted, Login: login, Store: store, Log: log, running: map[string]bool{}, marks: map[string]mark{}, since: map[string]float64{}}
}

// Forget: the account was switched off or removed; what comes until it is back on is never shown.
func (w *Watchers) Forget(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.marks, key)
	w.since[key] = math.Inf(1)
}

// BackOn: the account's codes were switched on again; mail from now on counts.
func (w *Watchers) BackOn(key string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if math.IsInf(w.since[key], 1) {
		w.since[key] = now()
	}
}

// Sync starts a watcher for each wanted account that has none (after a change, and on every login check).
func (w *Watchers) Sync(keys []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, key := range keys {
		if !w.running[key] && w.Wanted(key) != nil {
			w.running[key] = true
			go w.run(key)
		}
	}
}

func (w *Watchers) run(key string) {
	wait := retryFor
	var refused *Creds // the login Gmail refused; a new one (signed in again) is tried at once
	for {
		creds := w.Wanted(key)
		if creds == nil || (refused != nil && *creds == *refused) {
			w.mu.Lock() // decided under the lock Sync holds, so a change meanwhile is never missed
			creds = w.Wanted(key)
			if creds == nil || (refused != nil && *creds == *refused) {
				delete(w.running, key)
				if creds == nil {
					delete(w.marks, key) // switched on again later, it starts from then
					w.since[key] = math.Inf(1)
				}
				w.mu.Unlock()
				return
			}
			w.mu.Unlock()
		}
		watching := false // once INBOX is open: a dropped watch is retried at once, a failing one ever later
		err := w.session(key, *creds, &watching)
		switch {
		case err == nil:
			wait = retryFor
		case errors.Is(err, ErrAuthFailed):
			w.Log("codes: login refused, waiting for the next login check")
			c := *creds
			refused = &c
		default:
			w.Log("codes: watch failed:", kind(err))
			if watching {
				wait = retryFor
			}
			time.Sleep(wait)
			wait = min(wait*2, 600*time.Second)
		}
	}
}

// kind names an error by its kind only: IMAP errors can carry account details.
func kind(err error) string {
	var r *imapc.Refused
	switch {
	case errors.As(err, &r):
		return "IMAP4.error"
	case errors.Is(err, imapc.ErrClosed):
		return "IMAP4.abort"
	}
	return "OSError"
}

var searchNums = regexp.MustCompile(`\d+`)

func uids(res imapc.Result) []int {
	var out []int
	for _, it := range res.Of("SEARCH") {
		for _, m := range searchNums.FindAll(it.Text, -1) {
			n, _ := strconv.Atoi(string(m))
			out = append(out, n)
		}
	}
	return out
}

func (w *Watchers) session(key string, creds Creds, watching *bool) error {
	conn, err := w.Login(creds)
	if err != nil {
		return err
	}
	defer conn.Logout()
	res, err := conn.Select("INBOX", true)
	if err != nil {
		return err
	}
	if res.Status != "OK" {
		return imapc.ErrClosed
	}
	validity := conn.Codes["UIDVALIDITY"]
	next := conn.Codes["UIDNEXT"]
	w.mu.Lock()
	old, hasMark := w.marks[key]
	w.mu.Unlock()
	back := 0.0
	var last int
	// The same UIDVALIDITY goes on from the mark; under a new one its UIDs mean nothing, but its time says how far back to look.
	if hasMark && old.validity == validity {
		last = old.last // a reconnect or a new login of the same account: nothing in between is missed
	} else {
		if n, err := strconv.Atoi(next); err == nil && next != "" {
			last = n - 1
		} else {
			found, err := conn.Run("UID SEARCH ALL")
			if err != nil {
				return err
			}
			if all := uids(found); len(all) > 0 {
				last = all[len(all)-1]
			}
		}
		// A start of the bridge or a new UIDVALIDITY: the newest mails of the last two minutes too. After it was
		// off, from when it was switched back on (Gmail may have been away since then).
		w.mu.Lock()
		if math.IsInf(w.since[key], 1) { // wanted again (signed in again, say) without BackOn
			w.since[key] = now()
		}
		since, hasSince := w.since[key]
		w.mu.Unlock()
		var start *float64
		if hasSince {
			start = &since
		} else if hasMark {
			start = &old.checked
		}
		if start == nil {
			back = startBack
		} else {
			back = math.Min(fresh, math.Max(startBack, now()-*start+5))
		}
		last = max(0, last-backMails)
	}
	w.setMark(key, mark{validity, last, now()})
	*watching = true
	started := time.Now()
	for {
		// First what came while the connection was down (after a reconnect), then each time INBOX grows.
		conn.TakeExists()
		checked := now()
		res, err := conn.Run(fmt.Sprintf("UID SEARCH UID %d:*", last+1))
		if err != nil {
			return err
		}
		if res.Status != "OK" {
			return imapc.ErrClosed
		}
		var news []int
		for _, u := range uids(res) {
			if u > last {
				news = append(news, u)
			}
		}
		sort.Ints(news)
		for _, uid := range news {
			f := float64(fresh)
			if back != 0 {
				f = back
			}
			if err := w.look(conn, key, creds, validity, uid, f); err != nil {
				return err
			}
			last = uid
			w.setMark(key, mark{validity, last, checked})
		}
		w.setMark(key, mark{validity, last, checked})
		back = 0
		if time.Since(started) >= reconnectFor {
			return nil
		}
		if cur := w.Wanted(key); cur == nil || *cur != creds {
			return nil // turned off, removed or signed in again: run decides
		}
		// Mail that came during the search or fetch was announced to the command, not to an IDLE.
		if conn.TakeExists() {
			continue
		}
		if _, err := conn.Idle(idleFor); err != nil {
			return err
		}
		if w.Wanted(key) == nil {
			return nil // switched off while waiting: what came meanwhile is not shown later either
		}
	}
}

func (w *Watchers) setMark(key string, m mark) {
	w.mu.Lock()
	w.marks[key] = m
	w.mu.Unlock()
}

var internalDate = regexp.MustCompile(`INTERNALDATE "([ 0-9]{2}-[A-Za-z]{3}-[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} [-+][0-9]{4})"`)

// InternalDate reads the INTERNALDATE in a FETCH answer.
func InternalDate(text []byte) (time.Time, bool) {
	m := internalDate.FindSubmatch(text)
	if m == nil {
		return time.Time{}, false
	}
	t, err := time.Parse("_2-Jan-2006 15:04:05 -0700", string(m[1]))
	return t, err == nil
}

// look reads one new mail; a code in it goes to the store. A refused fetch is an error, so the mail is tried
// again after the reconnect instead of being skipped.
func (w *Watchers) look(conn *imapc.Conn, key string, creds Creds, validity string, uid int, freshFor float64) error {
	res, err := conn.Run(fmt.Sprintf("UID FETCH %d (INTERNALDATE)", uid))
	if err != nil {
		return err
	}
	if res.Status != "OK" {
		return imapc.ErrClosed
	}
	var stamps []time.Time
	for _, it := range res.Of("FETCH") {
		if t, ok := InternalDate(it.Text); ok {
			stamps = append(stamps, t)
		}
	}
	// INTERNALDATE has whole seconds: mail of the second it was switched on counts (a code must not be lost).
	w.mu.Lock()
	since := math.Floor(math.Min(w.since[key], now()))
	w.mu.Unlock()
	n := now()
	old := true
	for _, t := range stamps {
		at := float64(t.Unix())
		if !(n-at > freshFor || at < since) {
			old = false
		}
	}
	if len(stamps) == 0 || old {
		return nil // old mail (a long outage, a moved message, while off): only its date was read
	}
	res, err = conn.Run(fmt.Sprintf("UID FETCH %d (BODY.PEEK[]<0.%d>)", uid, maxFetch))
	if err != nil {
		return err
	}
	if res.Status != "OK" {
		return imapc.ErrClosed
	}
	for _, it := range res.Of("FETCH") {
		if len(it.Lits) == 0 {
			continue
		}
		raw := it.Lits[0]
		name, address, subject, text := ReadMail(raw)
		if strings.EqualFold(address, creds.Email) {
			continue // sent by the account itself
		}
		code, link := Find(subject, text), ""
		if code == "" {
			if link = FindLink(subject, text); link == "" {
				continue
			}
		}
		id := messageID(raw)
		if id == "" {
			id = fmt.Sprintf("%s:%d", validity, uid)
		}
		from := name
		if from == "" {
			from = address
		}
		if w.Store.Add(Item{Login: key, Account: creds.Email, Mail: id, Code: code, Link: link, From: from, Address: address,
			Subject: string([]rune(subject)[:min(160, len([]rune(subject)))]), At: time.Now().UnixMilli()}) {
			w.Log("codes: a code arrived")
		}
	}
	return nil
}

// ReadMail gives a mail's sender name and address, subject and text, also of one cut off after maxFetch bytes.
func ReadMail(raw []byte) (name, address, subject, text string) {
	msg := mail.Parse(raw)
	name, address = mail.ParseAddr(msg.Address("from", ""))
	var texts []string
	for _, kind := range []string{"plain", "html"} {
		if part := msg.Body(kind); part != nil {
			if s, err := part.Content(); err == nil {
				texts = append(texts, s)
			}
		}
	}
	if len(texts) == 0 && !msg.IsMultipart() {
		texts = append(texts, mail.UTF8Replace(msg.Payload()))
	}
	return name, address, msg.Text("subject", ""), strings.Join(texts, "\n")
}

var messageIDRe = regexp.MustCompile(`(?im)^message-id:\s*(<[^>\r\n]{1,250}>)`)

// messageID is the mail's Message-ID: the same mail under a new UIDVALIDITY is still one code.
func messageID(raw []byte) string {
	head := raw
	if i := strings.Index(string(raw), "\r\n\r\n"); i >= 0 {
		head = raw[:i]
	}
	if i := strings.Index(string(head), "\n\n"); i >= 0 {
		head = head[:i]
	}
	m := messageIDRe.FindSubmatch(head)
	if m == nil {
		return ""
	}
	return strings.ToValidUTF8(string(m[1]), "�")
}
