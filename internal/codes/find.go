// Package codes finds one-time codes in mail and watches each account's INBOX for them.
//
// Find(subject, text) gives the code ("482913", "G-482913", "A7K2PQ") or "". Only a code that something calls a
// code counts: a keyword (code, kód, verification, one-time, PIN…) in the subject or right before the number.
// Discount codes, order and phone numbers, sums, dates and years do not. A parcel locker's or pickup point's code
// (Packeta: "Kód pre otvorenie schránky", "Heslo pre vydanie zásielky") counts too.
//
// The rules are the Python bridge's, word for word: its patterns need lookbehind, so they run in regexp2, and every
// position is counted in characters, as Python counts them.
package codes

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/dlclark/regexp2"

	"github.com/Gooder24/matrix-gmail/internal/pytext"
)

func re(pattern string, opts regexp2.RegexOptions) *regexp2.Regexp {
	r := regexp2.MustCompile(pattern, opts)
	r.MatchTimeout = 5e9
	return r
}

const I = regexp2.IgnoreCase

var (
	keyword = re(`\bcodes?\b|\bpasscode\b|\botp\b|\bpin\b|\b2fa\b|\bverif\w*|\bone[- ]time\b`+
		`|\bk[oó]d\w*|\boverova\w*|\boveren\w*|\bpotvrdzova\w*|\bpotvrzova\w*|\bjednoraz\w*|\bprihlasova\w*`+
		`|\bověřov\w*|\bbest[äa]tigungs\w*|\bsicherheitscode\w*|\bc[oó]digo\w*|\bcodice\w*`, I)
	// Words that make a "code" something else: shopping, tracking, places.
	notOTP = re(`zľav\w*|zlav\w*|sleva\w*|slev\w*|discount|coupon|kup[oó]n\w*|promo\w*|voucher|gift|darček\w*|rabatt\w*|`+
		`tracking|sledovan\w*|zásielk\w*|zasielk\w*|parcel|package|order|objedn\w*|faktúr\w*|invoice|`+
		`postal|zip|psč|poštov\w*|qr|iban|swift|referral|booking|rezerv\w*|reservation|ticket|letenk\w*|vstupenk\w*|`+
		`zákazník\w*|zakaznik\w*|customer|klient\w*|client|transakc\w*|transaction|platb\w*|payment|doklad\w*|`+
		`referen\w*|variabil\w*|symbol\w*|account number|checkout|\bsave\b|ušetr\w*|nákup\w*|`+
		`deliver\w*|courier|kuriér\w*|doruč\w*|vyzdvihn\w*|pickup|wi-?fi|wlan`, I)
	// Keywords that only a one-time code wears: right before a number they win over notOTP.
	strong = re(`\bverif\w*|\bone[- ]time\b|\botp\b|\b2fa\b|\bpasscode\b|\bsecurity code|\boverova\w*|\boveren\w*`+
		`|\bpotvrdzova\w*|\bpotvrzova\w*|\bjednoraz\w*|\bověřov\w*|\bbezpečnostn\w* k[oó]d|\bbest[äa]tigungs\w*`+
		`|\bsicherheitscode\w*`, I)
	// A candidate: digits (4–8, or 3+3 split by a space or dash, or a letter prefix like G-123456), or 6–8
	// capitals and digits mixed.
	candidate = re(`(?<![\w+€$£#./:,-])(?<!\d )`+
		`(?<code>[A-Z]{1,3}-[0-9]{4,8}|[0-9]{3}[ -][0-9]{3}|[0-9]{4,8}|(?=[A-Z0-9]*[0-9])(?=[A-Z0-9]*[A-Z])[A-Z0-9]{6,8})`+
		`(?![\w€$£%/:-]|[.,]\d| \d| ?(?:€|eur|kč|czk|usd|\$|%|ks|min|km|kg|m\b|h\b))`, I)
	digit  = `[0-9](?=\s|$)`
	pickup = re(`(?i:k[oó]d\s+pr[eo]\s+(?:otvorenie|otevření)\s+schránky|heslo\s+pr[eo]\s+(?:vydanie|vydání)\s+(?:zásielky|zásilky)`+
		`|vyzdvihnúť\s+pomocou\s+mobilnej\s+aplikácie\s+alebo\s+kódu)\s*(?:je\s*)?:?\s*`+
		`(?<code>`+digit+`(?:\s+`+digit+`){5}(?!\s+`+digit+`)|(?=[A-Z0-9]*[0-9])[A-Z0-9]{4,8}(?![\w-]|[./:]\w))`, 0)
	labeled    = re(`(?m)^(?<label>[^\d\n]{1,40})\n[ \t]*(?<code>[A-Z0-9]{5,8})[ \t]*$`, 0)
	labelLogin = re(`\b(?:log[ -]?in|sign[ -]?in|steam guard|prihlas\w*|přihlaš\w*)\b`, I)
	labelWord  = re(`\b(?:code|k[oó]d|pin|otp|passcode)\b`, I)
	labelAuth  = re(`\b(?:log[ -]?in|sign[ -]?in|verif\w*|security|one[- ]time|2fa|otp|passcode|guard|authenticat\w*|confirm\w*`+
		`|prihlas\w*|přihlaš\w*|overov\w*|ověřov\w*|bezpečnost\w*|potvrdzov\w*|potvrzov\w*|jednoraz\w*|jednoráz\w*)\b`, I)
	// A number right after these is a phone number to call, whatever the mail is about.
	phone = re(`\bcall\b|\bzavolaj\w*|\bvolajte\b|\bphone\b|\btelef\w*|\btel\b|\bhotline\b|\blink[au]\b|\bmobil\w*`, I)

	scriptStyle = re(`(?is)<(script|style)\b.*?</\1>`, 0)
	blockquote  = re(`(?is)<blockquote\b(?:(?!<blockquote\b).)*?</blockquote>`, 0)
	breaks      = re(`(?i)<br\s*/?>|</(p|div|tr|td|h\d|li|table)>`, 0)
	tags        = re(`<[^>]+>`, 0)
	quoted      = re(`(?m)^\s*>.*$`, 0)
	links       = re(`\bhttps?://\S+|\bwww\.\S+|\S+@\S+\.\w+`, 0)
	spaces      = re("[ \\t\u00a0\u200b]+", 0)
	blankLines  = re(`\n\s*\n+`, 0)
	yearBefore  = re(`\b(pin|code|k[oó]d|passcode)\s*(is|je|:)?\s*$`, I)
	plainCode   = re(`^(?:\d+|\d{3}[ -]\d{3}|[A-Z]{1,3}-\d+)$`, 0)
	plainCode2  = re(`^(?:\d{3}[ -]\d{3}|[A-Z]{1,3}-\d+)$`, 0)
	alnum68     = re(`^[A-Za-z0-9]{6,8}$`, 0)
	noVowels    = re(`^[B-DF-HJ-NP-TV-Z]{5,8}$`, 0)
	labelBefore = re(`^[^\d\n]{0,40}:$`, 0)
)

// near is how far before a code its keyword may be (characters).
const near = 80

func replace(r *regexp2.Regexp, s, with string) string {
	out, err := r.Replace(s, with, -1, -1)
	if err != nil {
		return s
	}
	return out
}

func search(r *regexp2.Regexp, s string) *regexp2.Match {
	m, err := r.FindStringMatch(s)
	if err != nil {
		return nil
	}
	return m
}

func all(r *regexp2.Regexp, s string) []*regexp2.Match {
	var out []*regexp2.Match
	m, err := r.FindStringMatch(s)
	for err == nil && m != nil {
		out = append(out, m)
		m, err = r.FindNextMatch(m)
	}
	return out
}

// Plain is mail text without HTML, links and runs of blank space.
func Plain(text string) string {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	text = replace(scriptStyle, text, " ")
	// The quoted earlier mail of a reply: innermost first, so a nested quote goes whole and text between two stays.
	for {
		out := replace(blockquote, text, " ")
		if out == text {
			break
		}
		text = out
	}
	text = replace(breaks, text, "\n")
	text = pytext.Unescape(replace(tags, text, " "))
	text = replace(quoted, text, " ")
	text = replace(links, text, " ")
	text = replace(spaces, text, " ")
	return pyStrip(replace(blankLines, text, "\n"), "")
}

// pySpace is Python's str.isspace().
func pySpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// pyStrip is Python's str.strip(chars); chars "" strips whitespace.
func pyStrip(s, chars string) string {
	if chars == "" {
		return strings.TrimFunc(s, pySpace)
	}
	return strings.Trim(s, chars)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// isUpper is Python's str.isupper(): some cased character, and none in lower case.
func isUpper(s string) bool {
	cased := false
	for _, r := range s {
		if unicode.IsLower(r) || unicode.IsTitle(r) {
			return false
		}
		if unicode.IsUpper(r) {
			cased = true
		}
	}
	return cased
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func plausible(code, before string) bool {
	digits := onlyDigits(code)
	if isDigits(code) && len([]rune(code)) == 4 {
		if n, err := strconv.Atoi(code); err == nil && n >= 1900 && n <= 2099 && search(yearBefore, before) == nil {
			return false // a year, unless it is what "PIN is" or "kód:" introduces
		}
	}
	if digits != "" && len([]rune(digits)) >= 6 && strings.Count(digits, digits[:1]) == len(digits) {
		return false // 000000, a placeholder
	}
	if !isDigits(code) && digits == "" {
		return false
	}
	if search(alnum68, code) != nil && !isUpper(code) && !isDigits(code) {
		return false // mixed-case words are words
	}
	return true
}

// runes slices s by characters, as Python does: s[a:b] with a and b clamped.
func runes(s []rune, a, b int) string {
	a = max(0, min(a, len(s)))
	b = max(a, min(b, len(s)))
	return string(s[a:b])
}

// alone says whether the code at [start, end) stands on its own line (perhaps after a colon), as code mails print it.
func alone(src []rune, start, end int) bool {
	ls := 0
	for i := start - 1; i >= 0; i-- {
		if src[i] == '\n' {
			ls = i + 1
			break
		}
	}
	le := len(src)
	for i := end; i < len(src); i++ {
		if src[i] == '\n' {
			le = i
			break
		}
	}
	rest := pyStrip(string(src[ls:start])+string(src[end:le]), " :.-–\t*")
	return len([]rune(rest)) <= 2 || search(labelBefore, pyStrip(string(src[ls:start]), "")) != nil
}

// Find gives the one-time code in a mail, or "".
func Find(subject, text string) string {
	subject = Plain(subject)
	body := []rune(Plain(text))
	if len(body) > 6000 {
		body = body[:6000]
	}
	bodyText := string(body)
	subjectSays := search(keyword, subject) != nil && search(notOTP, subject) == nil
	type pick struct {
		score float64
		code  string
	}
	var best *pick
	for where, source := range []string{subject, bodyText} {
		src := []rune(source)
		for _, m := range all(candidate, source) {
			code := m.GroupByName("code").String()
			start, end := m.Index, m.Index+m.Length
			if !plausible(code, runes(src, start-20, start)) {
				continue
			}
			// Letters and digits mixed are mostly order or booking numbers: only one alone on its line counts.
			if search(plainCode, code) == nil && !alone(src, start, end) {
				continue
			}
			before := []rune(runes(src, start-near, start))
			after := []rune(runes(src, end, end+40))
			last40 := runes(before, len(before)-40, len(before))
			around := last40 + " " + string(after)
			if search(phone, runes(before, len(before)-25, len(before))) != nil {
				continue
			}
			strongs := all(strong, last40)
			isStrong := len(strongs) > 0
			if isStrong {
				l := []rune(last40)
				s := strongs[len(strongs)-1]
				isStrong = search(notOTP, runes(l, s.Index+s.Length, len(l))) == nil
			}
			if search(notOTP, around) != nil && !isStrong {
				continue
			}
			nears := all(keyword, string(before))
			var follows *regexp2.Match
			if len(nears) == 0 {
				follows = search(keyword, runes(after, 0, 30))
			}
			if len(nears) == 0 && follows == nil && !(subjectSays && where == 1 && alone(src, start, end)) {
				continue
			}
			if len(nears) > 0 && !isStrong {
				from := 0
				if k := nears[len(nears)-1].Index; k >= 20 {
					from = k - 20
				}
				if search(notOTP, runes(before, from, len(before))) != nil {
					continue
				}
			}
			distance := 30.0
			if len(nears) > 0 {
				k := nears[len(nears)-1]
				distance = float64(len(before) - (k.Index + k.Length))
			}
			// Python adds the bonuses first and subtracts the distance last; the same order keeps its rounding.
			score := bonus(alone(src, start, end), len([]rune(onlyDigits(code))) == 6, isDigits(code) || search(plainCode2, code) != nil, where == 1) - distance/40
			if best == nil || score > best.score {
				best = &pick{score, code}
			}
		}
	}
	for _, m := range all(labeled, bodyText) {
		label := pyStrip(m.GroupByName("label").String(), " :\t")
		code := m.GroupByName("code").String()
		if search(labelWord, label) == nil || search(labelAuth, label) == nil || len(strings.FieldsFunc(label, pySpace)) > 4 || search(notOTP, label) != nil {
			continue
		}
		if !plausible(code, "") && !(search(labelLogin, label) != nil && search(noVowels, code) != nil) {
			continue
		}
		if isDigits(code) || (best != nil && best.score >= 4) {
			continue // digits are the candidates' own; a better one already won
		}
		best = &pick{4, code}
	}
	if best == nil {
		if m := search(pickup, bodyText); m != nil {
			return strings.Map(func(r rune) rune {
				if unicode.IsSpace(r) || pySpace(r) {
					return -1
				}
				return r
			}, m.GroupByName("code").String())
		}
	}
	if best == nil {
		return ""
	}
	return best.code
}

func bonus(alone, six, digits, inBody bool) float64 {
	n := 0
	if alone {
		n += 3
	}
	if six {
		n += 2
	}
	if digits {
		n++
	}
	if inBody {
		n++
	}
	return float64(n)
}
