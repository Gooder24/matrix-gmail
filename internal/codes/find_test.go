package codes

import (
	"encoding/json"
	"os"
	"testing"
)

// The Python bridge's corpus: code mails, and mails that only look like them.
func TestCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Hit  [][3]string `json:"hit"`
		Miss [][2]string `json:"miss"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Hit {
		if got := Find(c[0], c[1]); got != c[2] {
			t.Errorf("hit %q: got %q, want %q", c[0], got, c[2])
		}
	}
	for _, c := range corpus.Miss {
		if got := Find(c[0], c[1]); got != "" {
			t.Errorf("miss %q: got %q", c[0], got)
		}
	}
}
