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
	if !linkMail.MatchString(head) || linkAlert.MatchString(subject) || bodyAlert.MatchString(head) {
		return ""
	}
	// <a href="…">Label</a>
	for _, m := range anchor.FindAllStringSubmatch(text, -1) {
		label := strings.TrimSpace(htmlTags.ReplaceAllString(pytext.Unescape(m[2]), " "))
		if linkLabel.MatchString(label) {
			if u := usable(pytext.Unescape(m[1])); u != "" && token(u) {
				return u
			}
		}
	}
	// Outlook's text: "Sign in<https://…>"
	for _, m := range labelled.FindAllStringSubmatch(text, -1) {
		if linkLabel.MatchString(strings.TrimSpace(m[1])) {
			if u := usable(m[2]); u != "" && token(u) {
				return u
			}
		}
	}
	// A bare address that is itself a sign-in link.
	for _, m := range bare.FindAllStringIndex(text, -1) {
		raw := strings.TrimRight(text[m[0]:m[1]], ".,;:)]>\"'")
		u, err := url.Parse(raw)
		if err != nil || !linkPath.MatchString(u.Path) || !token(raw) {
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
	linkAlert = regexp.MustCompile(`(?i)alert|new sign[ -]?in|new log[ -]?in|nové prihlásenie|upozornenie|suspicious|podozriv\w*|unusual|unrecogni[sz]ed|(?:just|was|were|has been) signed in|signed in (?:from|on|with)|new device|new web|access from|nov\w* zariaden\w*|nového prohlížeče|access your account|forget|password|heslo|hesla` +
		`|detected|zisten\w*|recover\w*|obnov\w*|reset|successful\w*|úspešn\w*`)
	// In the mail's first words only what an alert or a reset says of itself („No password needed“ is a sign-in mail).
	bodyAlert = regexp.MustCompile(`(?i)security alert|new sign[ -]?in|new log[ -]?in|nové prihlásenie|suspicious|podozriv\w*|unusual|unrecogni[sz]ed|(?:just|was|were|has been|successfully) signed in|signed in (?:from|on|with)` +
		`|detected|zisten\w*|recover\w*|reset your|reset password|sign[ -]?in (?:was )?successful|log[ -]?in (?:was )?successful|successful (?:sign|log)[ -]?in|signed in successfully|logged in successfully` +
		`|úspešne (?:(?:si|ste) sa )?prihlás\w*|úspešné prihlásenie|úspěšně (?:(?:jste|ses) se )?přihlás\w*|úspěšné přihlášení`)
	// A button that signs in or confirms; never „Continue reading“, „Open Spotify“ or a promo's „Pokračovať“.
	linkLabel = regexp.MustCompile(`(?i)^(?:sign[ -]?in|log[ -]?in|log me in|sign me in|verify|confirm|overiť|potvrdiť|prihlásiť|přihlásit)(?:$|[^\pL\pN].{0,40}$)` +
		`|^(?:click here to )?(?:sign|log)[ -]?in(?:$|[^\pL\pN])`)
	linkPath = regexp.MustCompile(`(?i)magic|login|log-in|signin|sign-in|sign_in|auth\b|auth/|callback|verify|confirm|token`)
	anchor   = regexp.MustCompile(`(?is)<a\b[^>]*?\bhref\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	htmlTags = regexp.MustCompile(`<[^>]+>`)
	labelled = regexp.MustCompile(`(?m)([^\s<>\[\]][^<>\n\[\]]{0,60}?)\s*<(https://[^>\s]+)>`)
	bare     = regexp.MustCompile(`https://[^\s<>"']+`)
	notLogin = regexp.MustCompile(`(?i)unsubscribe|unauthori[sz]ed|odhlásiť|optout|opt-out|/help|support|privacy|preferences|reset|recover|\.(?:png|jpe?g|gif|svg|webp)(?:$|\?)`)
	// Parameters any plain login page carries: where to go after it, tracking, language.
	tracking = regexp.MustCompile(`(?i)^(?:utm_\w+|ref|source|mc_\w+|redirect\w*|return\w*|next|continue|callback\w*|operation|from|lang|locale|hl|client_id|response_type|scope|state|prompt|nonce|code_challenge\w*|audience|login_hint|display|max_age|ui_locales)$`)
)

// token tells a one-time link from a site's plain login page: what it carries besides tracking (query and fragment,
// or a long id in its path) is at least 16 characters.
func token(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	q := u.Query()
	for k := range q {
		if tracking.MatchString(k) {
			q.Del(k)
		}
	}
	if len(q.Encode())+len(u.Fragment) >= 16 {
		return true
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if len(seg) >= 16 && strings.ContainsAny(seg, "0123456789") {
			return true
		}
	}
	return false
}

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
