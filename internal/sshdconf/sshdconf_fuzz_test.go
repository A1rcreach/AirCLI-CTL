package sshdconf_test

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"
)

func FuzzNormalize(f *testing.F) {
	for _, seed := range [][2]string{
		{"PasswordAuthentication", "yes"},
		{"PermitRootLogin", "no"},
		{"MaxAuthTries", "6"},
		{"PubkeyAuthentication", "yes"},
		{"", ""},
		{"PasswordAuthentication", "maybe"},
	} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, key, value string) {
		k, v, err := sshdconf.Normalize(key, value)
		if err != nil {
			return
		}
		if k == "" || v == "" {
			t.Fatalf("empty success: %q %q", k, v)
		}
		content := sshdconf.Render(map[string]string{k: v})
		if err := sshdconf.CheckDropIn(content); err != nil {
			t.Fatalf("render not checkable: %v", err)
		}
	})
}

func FuzzCheckDropIn(f *testing.F) {
	f.Add("# Managed\nPasswordAuthentication no\n")
	f.Add("PubkeyAuthentication yes\n")
	f.Add("")
	f.Add("PasswordAuthentication yes no\n")
	f.Fuzz(func(t *testing.T, content string) {
		_ = sshdconf.CheckDropIn(content)
		_ = sshdconf.ParseDropIn(content)
		_ = sshdconf.ParseEffective(content)
	})
}
