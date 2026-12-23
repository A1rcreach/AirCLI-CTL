package sshdconf_test

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"
)

func TestNormalize(t *testing.T) {
	t.Parallel()
	cases := []struct {
		key, val, wantKey, wantVal string
		kind                       fault.Kind
	}{
		{"PasswordAuthentication", "Yes", "passwordauthentication", "yes", ""},
		{"PermitRootLogin", "prohibit-password", "permitrootlogin", "prohibit-password", ""},
		{"MaxAuthTries", "6", "maxauthtries", "6", ""},
		{"PubkeyAuthentication", "yes", "", "", fault.Invalid},
		{"PasswordAuthentication", "maybe", "", "", fault.Invalid},
		{"PermitRootLogin", "yes", "", "", fault.Invalid},
		{"UnknownSetting", "yes", "", "", fault.Invalid},
		{"MaxAuthTries", "0", "", "", fault.Invalid},
	}
	for _, c := range cases {
		k, v, err := sshdconf.Normalize(c.key, c.val)
		if c.kind == "" {
			if err != nil || k != c.wantKey || v != c.wantVal {
				t.Fatalf("%s=%s: got (%q,%q,%v)", c.key, c.val, k, v, err)
			}
			continue
		}
		if fault.KindOf(err) != c.kind {
			t.Fatalf("%s=%s: kind %v want %v (%v)", c.key, c.val, fault.KindOf(err), c.kind, err)
		}
	}
}

func TestKeyRenderParseRoundTrip(t *testing.T) {
	t.Parallel()
	if sshdconf.Key("PasswordAuthentication") != "passwordauthentication" {
		t.Fatal("Key canonical")
	}
	if sshdconf.Key("PubkeyAuthentication") != "" {
		t.Fatal("PubkeyAuthentication must stay off the allow list")
	}
	in := map[string]string{
		"passwordauthentication": "no",
		"clientaliveinterval":    "30",
		"x11forwarding":          "no",
	}
	content := sshdconf.Render(in)
	if !strings.HasPrefix(content, "# Managed by airctl") {
		t.Fatalf("header: %q", content)
	}
	if !strings.Contains(content, "ClientAliveInterval 30") || !strings.Contains(content, "PasswordAuthentication no") {
		t.Fatalf("render:\n%s", content)
	}
	if err := sshdconf.CheckDropIn(content); err != nil {
		t.Fatal(err)
	}
	got := sshdconf.ParseDropIn(content)
	for k, v := range in {
		if got[k] != v {
			t.Fatalf("ParseDropIn[%s]=%q want %q in %#v", k, got[k], v, got)
		}
	}
}

func TestCheckDropInRejects(t *testing.T) {
	t.Parallel()
	bads := []string{
		"PasswordAuthentication yes no",
		"PubkeyAuthentication yes",
		"PermitRootLogin yes",
		"NotAKey no",
		"PasswordAuthentication maybe",
	}
	for _, line := range bads {
		if err := sshdconf.CheckDropIn(line); fault.KindOf(err) != fault.SafetyCheck {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if err := sshdconf.CheckDropIn("# comment\n\n"); err != nil {
		t.Fatal(err)
	}
}

func TestParseEffective(t *testing.T) {
	t.Parallel()
	out := sshdconf.ParseEffective("passwordauthentication no\npubkeyauthentication yes\nunknownsetting x\n")
	if out["passwordauthentication"] != "no" || out["pubkeyauthentication"] != "yes" {
		t.Fatalf("%#v", out)
	}
	if _, ok := out["unknownsetting"]; ok {
		t.Fatal("unknown key leaked")
	}
}
