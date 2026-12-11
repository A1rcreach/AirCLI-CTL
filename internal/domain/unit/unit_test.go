package unit

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

var update = flag.Bool("update", false, "rewrite golden files")

func spec() service.Spec {
	s := service.Spec{Name: "web", Kind: "server", Description: "demo",
		Exec: service.Exec{Argv: []string{"bin/web", "--listen", "127.0.0.1:8080", "50%$x"}, WorkingDir: "app",
			Env: map[string]string{"MODE": "prod"}, EnvPaths: map[string]string{"XDG_CACHE_HOME": "cache"}},
		Unit: service.UnitConfig{ReadWritePaths: []string{"data"}}}
	s.Normalize(service.OriginManaged, service.Identity{User: "ops", Group: "ops"})
	return s
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("%s differs:\n%s", name, got)
	}
}

func TestRenderGolden(t *testing.T) {
	o := Options{Root: "/aircreach"}
	a, err := Render(spec(), o)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Render(spec(), o)
	if string(a) != string(b) {
		t.Fatal("render is not deterministic")
	}
	golden(t, "plain.service", a)
}

func TestRenderCredentials(t *testing.T) {
	s := spec()
	s.Credentials = []service.Credential{{Name: "tok", Ref: "secret://agent-token", Deliver: "arg:2"},
		{Name: "cfg", Ref: "secret://cfg", Deliver: "file"}}
	s.Unit.Hardening = service.HardeningRelaxed
	o := Options{Root: "/aircreach", CredExec: "/usr/local/lib/airctl/airctl",
		CredentialPaths: map[string]string{"tok": "/aircreach/.system/state/secrets/agent-token/1.cred", "cfg": "/aircreach/.system/state/secrets/cfg/3.cred"}}
	got, err := Render(s, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"LoadCredentialEncrypted=tok:/aircreach/.system/state/secrets/agent-token/1.cred", "NoNewPrivileges=no",
		`ExecStart="/usr/local/lib/airctl/airctl" "--arg" "2=tok" "--" "/aircreach/server/web/bin/web"`} {
		if !strings.Contains(string(got), want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	golden(t, "credentials.service", got)
	delete(o.CredentialPaths, "cfg")
	if _, err := Render(s, o); err == nil {
		t.Fatal("unresolved credential rendered")
	}
}

func TestDependsOnNotRendered(t *testing.T) {
	s := spec()
	s.DependsOn = []string{"db.service"}
	got, _ := Render(s, Options{Root: "/aircreach"})
	if strings.Contains(string(got), "db.service") {
		t.Fatal("depends_on reached the unit")
	}
}
