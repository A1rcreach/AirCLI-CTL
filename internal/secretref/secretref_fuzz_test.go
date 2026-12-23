package secretref

import (
	"strings"
	"testing"
)

func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"secret://a",
		"secret://probe-agent/token",
		"secret://",
		"secret://A",
		"a",
		"",
		"secret://" + strings.Repeat("a", 80),
		"hunter2-plaintext",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := Parse(s)
		if err != nil {
			// Refuse echoing a pasted secret-looking plaintext (existing unit guarantee).
			if !strings.Contains(s, "secret://") && len(s) >= 8 && strings.Contains(err.Error(), s) {
				t.Fatalf("error echoes input %q: %v", s, err)
			}
			return
		}
		if r.String() != "secret://"+r.Name {
			t.Fatalf("string %q", r.String())
		}
		if _, err := Parse(r.String()); err != nil {
			t.Fatalf("round-trip: %v", err)
		}
	})
}

func FuzzExtractRefs(f *testing.F) {
	f.Add("env: secret://db_pass\n")
	f.Add("no refs here")
	f.Add("secret://a secret://a/b")
	f.Fuzz(func(t *testing.T, raw string) {
		_ = ExtractRefs(raw)
	})
}
