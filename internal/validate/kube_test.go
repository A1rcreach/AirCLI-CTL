package validate

import (
	"strings"
	"testing"
)

func TestKubeName(t *testing.T) {
	valid := []string{
		"a",
		"0",
		"default",
		"kube-system",
		"app.example.com",
		"a1-b2.c3-d4.e5",
		strings.Repeat("a", 63),
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61), // 253
	}
	for _, s := range valid {
		if err := KubeName(s, "name"); err != nil {
			t.Errorf("KubeName(%q) unexpected error: %v", s, err)
		}
	}

	invalid := []string{
		"",
		"a/b",
		"a;b",
		"a b",
		"a_b",
		"a:b",
		"a..b",
		".a",
		"a.",
		"-a",
		"a-",
		"a.-b",
		"a-.b",
		"Upper",
		strings.Repeat("a", 64),
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62), // 254
	}
	for _, s := range invalid {
		if err := KubeName(s, "name"); err == nil {
			t.Errorf("KubeName(%q) expected error, got nil", s)
		}
	}
}

func FuzzKubeName(f *testing.F) {
	for _, seed := range []string{
		"default", "kube-system", "app.example.com",
		"", "a/b", "a;b", "a b", "a..b", ".a", "a.", "-a", "a-", "a_b", "A.b",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		err := KubeName(s, "name")
		if err != nil {
			return
		}
		if len(s) == 0 || len(s) > 253 {
			t.Fatalf("accepted invalid length %d: %q", len(s), s)
		}
		for _, label := range strings.Split(s, ".") {
			if len(label) == 0 || len(label) > 63 {
				t.Fatalf("accepted invalid label %q in %q", label, s)
			}
			if label[0] == '-' || label[len(label)-1] == '-' {
				t.Fatalf("accepted leading/trailing hyphen in %q", s)
			}
			for i := 0; i < len(label); i++ {
				c := label[i]
				if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
					t.Fatalf("accepted illegal char %q in %q", c, s)
				}
			}
		}
	})
}
