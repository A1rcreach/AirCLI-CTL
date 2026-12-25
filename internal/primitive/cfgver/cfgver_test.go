package cfgver

import (
	"strings"
	"testing"
)

func TestParseDomainDefaultDeny(t *testing.T) {
	allowed := []string{"compose", "systemd_unit", "gateway"}
	for _, s := range allowed {
		d, ok := ParseDomain(s)
		if !ok || string(d) != s {
			t.Fatalf("ParseDomain(%q) = %q, %v; want ok", s, d, ok)
		}
	}
	// Bad samples: excluded domains and garbage must all be denied by default.
	denied := []string{"", "env", "secret", "secrets", "firewall", "backup", "notify", "COMPOSE", "systemd", "gateway ", "../gateway"}
	for _, s := range denied {
		if d, ok := ParseDomain(s); ok {
			t.Fatalf("ParseDomain(%q) unexpectedly succeeded: %q", s, d)
		}
	}
}

func TestClampLimitBounded(t *testing.T) {
	cases := [][2]int{
		{-10, DefaultLimit},
		{0, DefaultLimit},
		{1, 1},
		{50, 50},
		{MaxLimit, MaxLimit},
		{MaxLimit + 1, MaxLimit},
		{1_000_000, MaxLimit},
	}
	for _, tc := range cases {
		if got := ClampLimit(tc[0]); got != tc[1] {
			t.Errorf("ClampLimit(%d) = %d, want %d", tc[0], got, tc[1])
		}
	}
}

func TestValidateTextBounds(t *testing.T) {
	if err := ValidateText("", false); err == nil {
		t.Fatal("expected error for empty text when allowEmpty=false")
	}
	if err := ValidateText("", true); err != nil {
		t.Fatalf("unexpected error for empty text when allowEmpty=true: %v", err)
	}
	if err := ValidateText(string([]byte{0xff, 0xfe}), false); err == nil {
		t.Fatal("expected error for invalid UTF-8")
	}
	if err := ValidateText(strings.Repeat("a", MaxConfigBytes+1), false); err == nil {
		t.Fatal("expected error for oversized text")
	}
}

func TestSanitizeSystemdUnitRedactsPlaintextEnvAndSecrets(t *testing.T) {
	raw := "[Unit]\nDescription=api\n\n[Service]\nEnvironment=\nEnvironment=\"HOME=/srv/api\"\nEnvironment=\"DB_PASSWORD=supersecret\"\nLoadCredentialEncrypted=db:/var/lib/airctl/secrets/db.cred\nExecStart=\"/usr/bin/api\" \"--token=abc123\"\n"
	got, n := Sanitize(DomainSystemdUnit, raw)
	if n != 3 {
		t.Fatalf("redacted lines = %d, want 3; got:\n%s", n, got)
	}
	if strings.Contains(got, "supersecret") || strings.Contains(got, "/srv/api") || strings.Contains(got, "abc123") {
		t.Fatalf("plaintext env or secret leaked into sanitized unit:\n%s", got)
	}
	if !strings.Contains(got, "Environment=\n") {
		t.Fatalf("empty Environment= reset directive should be preserved:\n%s", got)
	}
	if !strings.Contains(got, "DB_PASSWORD=<redacted>") {
		t.Fatalf("env key name should be preserved with <redacted> value:\n%s", got)
	}
	if !strings.Contains(got, "LoadCredentialEncrypted=db:/var/lib/airctl/secrets/db.cred") {
		t.Fatalf("LoadCredentialEncrypted path should be preserved:\n%s", got)
	}
}

func TestSanitizeComposeRedactsEnvBlockAndSecrets(t *testing.T) {
	raw := "services:\n  api:\n    image: app:1\n    environment:\n      - API_KEY=topsecret\n      - PASSTHROUGH_VAR\n      DB_PASS: hunter2\n    ports:\n      - 8080:8080\n"
	got, n := Sanitize(DomainCompose, raw)
	if n != 2 {
		t.Fatalf("redacted lines = %d, want 2; got:\n%s", n, got)
	}
	if strings.Contains(got, "topsecret") || strings.Contains(got, "hunter2") {
		t.Fatalf("plaintext env leaked in compose:\n%s", got)
	}
	if !strings.Contains(got, "- API_KEY=<redacted>") || !strings.Contains(got, "DB_PASS: <redacted>") || !strings.Contains(got, "- PASSTHROUGH_VAR") {
		t.Fatalf("unexpected compose sanitization:\n%s", got)
	}
	// Clean compose without secrets stays verbatim.
	clean := "services:\n  api:\n    image: shop-api:1\n"
	gotClean, nClean := Sanitize(DomainCompose, clean)
	if nClean != 0 || gotClean != clean {
		t.Fatalf("clean compose modified: n=%d got=%q", nClean, gotClean)
	}
}

func TestCheckLockTOCTOU(t *testing.T) {
	if m := CheckLock(2, "aaa", 2, "aaa"); m != nil {
		t.Fatalf("expected match, got %v", m)
	}
	if m := CheckLock(3, "bbb", 2, "aaa"); m == nil {
		t.Fatal("expected mismatch on revision")
	}
	if m := CheckLock(2, "bbb", 2, "aaa"); m == nil {
		t.Fatal("expected mismatch on sha256")
	}
}

func TestDiffAccuracyAndRisk(t *testing.T) {
	before := "services:\n  api:\n    image: app:1\n    restart: always\n"
	after := "services:\n  api:\n    image: app:2\n    privileged: true\n    restart: always\n"
	d := Diff(before, after, "a/compose.yaml", "b/compose.yaml")
	if !d.Changed || d.Added != 2 || d.Removed != 1 || len(d.Hunks) != 1 {
		t.Fatalf("unexpected diff: %+v", d)
	}
	if !strings.Contains(d.Unified, "-    image: app:1") || !strings.Contains(d.Unified, "+    privileged: true") {
		t.Fatalf("unexpected unified diff:\n%s", d.Unified)
	}
	if r := AssessRisk(DomainCompose, before, after, d, nil); r != RiskCritical {
		t.Fatalf("risk = %s, want critical", r)
	}

	// Gateway console route change is critical.
	gwBefore := "[{\"name\":\"ctl\",\"routes\":[{\"path\":\"/\",\"upstream\":\"console\"}]}]\n"
	gwAfter := "[]\n"
	gd := Diff(gwBefore, gwAfter, "a/gateway", "b/gateway")
	if r := AssessRisk(DomainGateway, gwBefore, gwAfter, gd, nil); r != RiskCritical {
		t.Fatalf("gateway risk = %s, want critical", r)
	}
}
