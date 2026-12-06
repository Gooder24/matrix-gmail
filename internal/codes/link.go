package codes

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

// FindLink gives the sign-in link of a mail that signs in by a link instead of a code ("Your secure link to
// Claude is here", "Log in to Wolt", "Sign in to Perplexity"), or "". Weft shows it like a code; one click opens it.
//
// The subject (or the mail's first words) must say it is a sign-in or an e-mail confirmation, and not an alert
// about one ("New sign-in to your account"). The link is the one a button or text names as signing in ("Sign in",
// "Prihlásiť sa", "Log in to Wolt through this link: https://…") or a bare address whose path does
// (magic-link, login, auth/callback, verify) and that carries a token. Only https, never an unsubscribe, help or
// image address. text is the mail's HTML and/or plain text; HTML anchors and Outlook's "Label<https://…>" both count.
func FindLink(subject, text string) string {
	head := subject + "\n" + firstWords(text, 300)
	if !linkMail.MatchString(head) || linkAlert.MatchString(subject) {
		return ""
	}
	// <a href="…">Label</a>
	for _, m := range anchor.FindAllStringSubmatch(text, -1) {
		label := strings.TrimSpace(htmlTags.ReplaceAllString(pytext.Unescape(m[2]), " "))
		if linkLabel.MatchString(label) {
			if u := usable(pytext.Unescape(m[1])); u != "" {
				return u
			}
		}
	}
	// Outlook's text: "Sign in<https://…>"
	for _, m := range labelled.FindAllStringSubmatch(text, -1) {
		if linkLabel.MatchString(strings.TrimSpace(m[1])) {
			if u := usable(m[2]); u != "" {
				return u
			}
		}
	}
	// A bare address that is itself a sign-in link.
	for _, m := range bare.FindAllStringIndex(text, -1) {
		raw := strings.TrimRight(text[m[0]:m[1]], ".,;:)]>\"'")
		u, err := url.Parse(raw)
		if err != nil || !linkPath.MatchString(u.Path) || (u.RawQuery == "" && u.Fragment == "") {
			continue
		}
		if v := usable(raw); v != "" {
			return v
		}
	}
	return ""
}

var (
	linkMail = regexp.MustCompile(`(?i)\b(?:sign[ -]?in|log[ -]?in|magic[ -]?link|secure link|login link|verify your e-?mail|confirm your e-?mail` +
		`|prihlás\w*|prihlasovac\w*|přihláš\w*|přihlašovac\w*|over\w* e-?mail\w*|potvr\w* e-?mail\w*)`)
	// Alerts about a sign-in carry links too ("Check activity"), and never one to click blindly.
	linkAlert = regexp.MustCompile(`(?i)alert|new sign[ -]?in|new log[ -]?in|nové prihlásenie|upozornenie|suspicious|podozriv\w*|unusual|unrecogni[sz]ed|signed in|new device|new web|access from|nov\w* zariaden\w*|nového prohlížeče|access your account|forget|password|heslo|hesla`)
	linkLabel = regexp.MustCompile(`(?i)^(?:sign[ -]?in|log[ -]?in|log me in|sign me in|continue|pokračovať|verify|confirm|overiť|potvrdiť|prihlásiť|přihlásit|` +
		`open|otvoriť|access)(?:$|[^\pL\pN].{0,40}$)|^(?:click here to )?(?:sign|log)[ -]?in(?:$|[^\pL\pN])`)
	linkPath = regexp.MustCompile(`(?i)magic|login|log-in|signin|sign-in|sign_in|auth\b|auth/|callback|verify|confirm|token`)
	anchor   = regexp.MustCompile(`(?is)<a\b[^>]*?\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	htmlTags = regexp.MustCompile(`<[^>]+>`)
	labelled = regexp.MustCompile(`(?m)([^\s<>\[\]][^<>\n\[\]]{0,60}?)\s*<(https://[^>\s]+)>`)
	bare     = regexp.MustCompile(`https://[^\s<>"']+`)
	notLogin = regexp.MustCompile(`(?i)unsubscribe|unauthori[sz]ed|odhlásiť|optout|opt-out|/help|support|privacy|preferences|\.(?:png|jpe?g|gif|svg|webp)(?:$|\?)`)
)

// usable is the address when it is an https link that is not an unsubscribe, help or image one.
func usable(raw string) string {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || notLogin.MatchString(raw) {
		return ""
	}
	return raw
}

// firstWords is the start of a mail's text without its HTML, for a subject that does not say what the mail is.
func firstWords(text string, n int) string {
	plain := Plain(text)
	r := []rune(plain)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}
