package secretref

import (
	"errors"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, ok := range []string{"secret://a", "secret://komari-agent/token", "secret://x.y_z-1"} {
		r, err := Parse(ok)
		if err != nil || r.String() != ok {
			t.Errorf("%s: %v %v", ok, r, err)
		}
	}
	for _, bad := range []string{"", "a", "secret://", "secret://A", "secret://a/b/c", "secret://-a", "secret://a/../b", "file://a", "secret://" + strings.Repeat("a", 64)} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := Parse("hunter2-plaintext"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error echoes input: %v", err)
	}
}

func TestVersionPath(t *testing.T) {
	if p := VersionPath("/s", Ref{Name: "komari-agent/token"}, 3); p != "/s/komari-agent/token/3.cred" {
		t.Fatal(p)
	}
}

func TestExtractAndResolveRefs(t *testing.T) {
	raw := "env:\n  A: secret://db_pass\n  B: secret://api/token\n  C: secret://db_pass\n"
	refs := ExtractRefs(raw)
	if len(refs) != 2 || refs[0] != "db_pass" || refs[1] != "api/token" {
		t.Fatalf("refs=%v", refs)
	}
	if _, err := ResolveText(raw, func(name string) (string, error) {
		if name == "db_pass" {
			return "s3cr3t", nil
		}
		return "", errors.New("missing")
	}); err == nil {
		t.Fatal("expected error for missing secret")
	}
	resolved, err := ResolveText("A: secret://db_pass", func(string) (string, error) { return "s3cr3t", nil })
	if err != nil || !strings.Contains(resolved, "s3cr3t") {
		t.Fatalf("resolved=%q err=%v", resolved, err)
	}
}
