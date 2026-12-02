package mail

import (
	"strings"
	"time"
	"unicode"
)

var monthNames = []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
	"january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november",
	"december"}

var dayNames = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}

var zones = map[string]int{"UT": 0, "UTC": 0, "GMT": 0, "Z": 0, "AST": -400, "ADT": -300, "EST": -500, "EDT": -400,
	"CST": -600, "CDT": -500, "MST": -700, "MDT": -600, "PST": -800, "PDT": -700}

// pyInt is Python's int() of a string: a sign, decimal digits (any script) with single underscores between them.
func pyInt(s string) (int, bool) {
	s = strings.TrimFunc(s, isPySpace)
	neg := false
	if s != "" && (s[0] == '+' || s[0] == '-') {
		neg = s[0] == '-'
		s = s[1:]
	}
	n, digits, under := 0, 0, false
	for _, r := range s {
		switch {
		case r == '_' && digits > 0 && !under:
			under = true
		case unicode.Is(unicode.Nd, r):
			n = n*10 + digitValue(r)
			if n > 1<<40 {
				return 0, false
			}
			digits++
			under = false
		default:
			return 0, false
		}
	}
	if digits == 0 || under {
		return 0, false
	}
	if neg {
		n = -n
	}
	return n, true
}

// digitValue is a decimal digit's value: Unicode puts each script's ten digits in a run starting at its zero.
func digitValue(r rune) int {
	start := r
	for unicode.Is(unicode.Nd, start-1) {
		start--
	}
	return int((r - start) % 10)
}

func isPySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

func index(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

// parseDate is email.utils._parsedate_tz: the fields of a date and its offset in seconds; zone false for -0000, an
// unknown zone name or none (the date is local time then).
func parseDate(data string) (y, mo, d, h, mi, s, off int, zone, ok bool) {
	f := strings.FieldsFunc(data, isPySpace)
	if len(f) == 0 {
		return
	}
	if strings.HasSuffix(f[0], ",") || index(dayNames, strings.ToLower(f[0])) >= 0 {
		f = f[1:]
	} else if i := strings.LastIndex(f[0], ","); i >= 0 {
		f[0] = f[0][i+1:]
	}
	if len(f) == 3 {
		if stuff := strings.Split(f[0], "-"); len(stuff) == 3 {
			f = append(stuff, f[1:]...)
		}
	}
	if len(f) == 4 {
		s := f[3]
		i := strings.Index(s, "+")
		if i == -1 {
			i = strings.Index(s, "-")
		}
		if i > 0 {
			f = append(f[:3], s[:i], s[i:])
		} else {
			f = append(f, "")
		}
	}
	if len(f) < 5 {
		return
	}
	dd, mm, yy, tm, tz := f[0], f[1], f[2], f[3], f[4]
	if dd == "" || mm == "" || yy == "" {
		return
	}
	mm = strings.ToLower(mm)
	if index(monthNames, mm) < 0 {
		dd, mm = mm, strings.ToLower(dd)
		if index(monthNames, mm) < 0 {
			return
		}
	}
	mo = index(monthNames, mm) + 1
	if mo > 12 {
		mo -= 12
	}
	dd = strings.TrimSuffix(dd, ",")
	if i := strings.Index(yy, ":"); i > 0 {
		yy, tm = tm, yy
	}
	if strings.HasSuffix(yy, ",") {
		yy = yy[:len(yy)-1]
		if yy == "" {
			return
		}
	}
	if yy == "" || !unicode.IsDigit([]rune(yy)[0]) {
		yy, tz = tz, yy
	}
	if tm == "" {
		return // Python fails here on tm[-1] (an IndexError the callers do not catch: never seen in a mail)
	}
	tm = strings.TrimSuffix(tm, ",")
	var thh, tmm, tss string
	parts := strings.Split(tm, ":")
	switch {
	case len(parts) == 2:
		thh, tmm, tss = parts[0], parts[1], "0"
	case len(parts) == 3:
		thh, tmm, tss = parts[0], parts[1], parts[2]
	case len(parts) == 1 && strings.Contains(tm, "."):
		parts = strings.Split(tm, ".")
		switch len(parts) {
		case 2:
			thh, tmm, tss = parts[0], parts[1], "0"
		case 3:
			thh, tmm, tss = parts[0], parts[1], parts[2]
		default:
			return
		}
	default:
		return
	}
	var good [5]bool
	y, good[0] = pyInt(yy)
	d, good[1] = pyInt(dd)
	h, good[2] = pyInt(thh)
	mi, good[3] = pyInt(tmm)
	s, good[4] = pyInt(tss)
	for _, g := range good {
		if !g {
			return
		}
	}
	if y < 100 {
		if y > 68 {
			y += 1900
		} else {
			y += 2000
		}
	}
	tz = strings.ToUpper(tz)
	offset, has := zones[tz]
	if !has {
		offset, has = pyInt(tz)
		if has && offset == 0 && strings.HasPrefix(tz, "-") {
			has = false
		}
	}
	if has && offset != 0 {
		sign := 1
		if offset < 0 {
			sign, offset = -1, -offset
		}
		offset = sign * ((offset/100)*3600 + (offset%100)*60)
	}
	return y, mo, d, h, mi, s, offset, has, true
}

func daysIn(y, m int) int { return time.Date(y, time.Month(m)+1, 0, 0, 0, 0, 0, time.UTC).Day() }

// ParseDate is email.utils.parsedate_to_datetime(v).timestamp(): false where Python raised ValueError (a date that
// does not read, a field out of range, an offset of a day or more). A date without a known zone counts as local.
func ParseDate(v string) (time.Time, bool) {
	y, mo, d, h, mi, s, off, zone, ok := parseDate(v)
	if !ok || y < 1 || y > 9999 || d < 1 || d > daysIn(y, mo) || h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 59 {
		return time.Time{}, false
	}
	if !zone {
		return time.Date(y, time.Month(mo), d, h, mi, s, 0, time.Local), true
	}
	if off <= -86400 || off >= 86400 {
		return time.Time{}, false
	}
	return time.Date(y, time.Month(mo), d, h, mi, s, 0, time.FixedZone("", off)), true
}
