package pytext

import "testing"

// The answers are Python 3.13's html.unescape.
func TestUnescape(t *testing.T) {
	for in, want := range map[string]string{
		"a&#11;b":                 "ab",
		"&#127;x":                 "x",
		"&#xFDD0;":                "",
		"&#x80;":                  "\u20ac",
		"&#0;":                    "\ufffd",
		"&#xD800;":                "\ufffd",
		"&#1114112;":              "\ufffd",
		"&amp":                    "&",
		"&ampx":                   "&x",
		"&notit;":                 "\u00acit;",
		"&notin":                  "\u00acin",
		"&#65":                    "A",
		"&#x41;;":                 "A;",
		"& x":                     "& x",
		"&lt;&gt;&quot;&#39;":     "<>\"'",
		"&Aacutex":                "\u00c1x",
		"&#99999999999999999999;": "\ufffd",
		"&nbsp;":                  "\u00a0",
	} {
		if got := Unescape(in); got != want {
			t.Errorf("Unescape(%q) = %q, want %q", in, got, want)
		}
	}
}
