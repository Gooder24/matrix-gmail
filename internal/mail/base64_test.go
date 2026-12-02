package mail

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// testdata/base64_cases.json: random strings and what asus's Python made of them with binascii.a2b_base64.
func TestA2BBase64(t *testing.T) {
	raw, err := os.ReadFile("testdata/base64_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		In, Out string
		Strict  bool
		Err     bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		in, _ := hex.DecodeString(c.In)
		got, ok := a2bBase64(in, c.Strict)
		if ok == c.Err || (ok && hex.EncodeToString(got) != c.Out) {
			t.Errorf("%q strict=%v: got %x %v, Python %s err=%v", in, c.Strict, got, ok, c.Out, c.Err)
		}
	}
}
