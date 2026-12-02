package mail

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// testdata/dbcs_cases.json: random bytes and what Python's bytes.decode(codec, "replace") made of them.
func TestDBCS(t *testing.T) {
	raw, err := os.ReadFile("testdata/dbcs_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Codec, Hex, Text string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		b, _ := hex.DecodeString(c.Hex)
		enc, err := Charset(c.Codec)
		if err != nil {
			t.Fatal(err)
		}
		if got := DecodeBytes(enc, b); got != c.Text {
			t.Errorf("%s %s: got %q, Python %q", c.Codec, c.Hex, got, c.Text)
		}
	}
}
