package mail

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// testdata/addresses.json is what Python 3.13 made of each From value: [header, str(header), parseaddr(str(header))].
func TestAddressesAsPython(t *testing.T) {
	raw, err := os.ReadFile("testdata/addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][]any
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		in, want := c[0].(string), c[1].(string)
		pair := c[2].([]any)
		if strings.HasPrefix(want, "error ") {
			// Python raised here (a group followed by junk: AttributeError), which stopped the importer and the
			// code watcher on that mail; Go reads something and goes on.
			_ = AddressText(in)
			continue
		}
		if got := AddressText(in); got != want {
			t.Errorf("str(%q) = %q, Python %q", in, got, want)
		}
		name, addr := ParseAddr(want)
		if name != pair[0].(string) || addr != pair[1].(string) {
			t.Errorf("parseaddr(%q) = %q %q, Python %q %q", want, name, addr, pair[0], pair[1])
		}
	}
}
