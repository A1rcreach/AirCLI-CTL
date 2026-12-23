package authkeys

import "testing"

func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		key1,
		key2,
		"ssh-ed25519 notbase64!!",
		"ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIFIJsyUu5Olo3KGF95mqVM4l+dKlBAqlVw3SS8nTGdKL",
		"",
		"# comment only",
		DisabledPrefix + key1,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		k, err := Parse(line)
		if err != nil {
			return
		}
		again, err := Parse(k.Line())
		if err != nil {
			t.Fatalf("round-trip parse: %v from %q", err, k.Line())
		}
		if again.Type != k.Type || again.Blob != k.Blob || again.Fingerprint != k.Fingerprint {
			t.Fatalf("round-trip mismatch: %+v vs %+v", k, again)
		}
	})
}
