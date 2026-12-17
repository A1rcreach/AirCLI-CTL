package unit

import (
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

func spec() service.Spec {
	s := service.Spec{Name: "web", Description: "demo",
		Runtime: service.RuntimeSpec{Kind: service.RuntimeSystemd, Systemd: &service.SystemdSpec{Exec: service.Exec{Argv: []string{"bin/web", "--listen", "127.0.0.1:8080", "50%$x"}, WorkingDir: "app",
			Env: map[string]string{"MODE": "prod"}, EnvPaths: map[string]string{"XDG_CACHE_HOME": "cache"}}, Unit: service.UnitConfig{ReadWritePaths: []string{"data"}}}}}
	s.Normalize(service.OriginManaged, service.Defaults{Ops: service.Identity{User: "ops", Group: "ops"}, Home: "services"})
	return s
}

func field(fs []Field, key string) (Field, bool) {
	for _, f := range fs {
		if f.Key == key {
			return f, true
		}
	}
	return Field{}, false
}

// List settings reset the vendor's values before assigning airctl's; the
// result is deterministic and carries no [Install] section (enablement
// belongs to the unit, not to an override).
func TestOverrides(t *testing.T) {
	o := Options{Dir: "/aircreach/services/web"}
	a, err := Overrides(spec(), o)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Overrides(spec(), o)
	if !slices.EqualFunc(a, b, func(x, y Field) bool {
		return x.Key == y.Key && x.Reset == y.Reset && slices.Equal(x.Values, y.Values)
	}) {
		t.Fatal("overrides are not deterministic")
	}
	exec, _ := field(a, "ExecStart")
	if !exec.Reset || len(exec.Values) != 1 || exec.Values[0] != `"/aircreach/services/web/bin/web" "--listen" "127.0.0.1:8080" "50%%$$x"` {
		t.Fatalf("ExecStart %+v", exec)
	}
	env, _ := field(a, "Environment")
	if !env.Reset || !slices.Equal(env.Values, []string{`"HOME=/aircreach/services/web"`, `"MODE=prod"`, `"TMPDIR=/aircreach/services/web"`, `"XDG_CACHE_HOME=/aircreach/services/web/cache"`}) {
		t.Fatalf("Environment %+v", env)
	}
	for _, k := range []string{"SupplementaryGroups", "CapabilityBoundingSet", "LoadCredentialEncrypted"} {
		if f, ok := field(a, k); !ok || !f.Reset || len(f.Values) != 0 {
			t.Fatalf("%s %+v", k, f)
		}
	}
	if u, _ := field(a, "User"); u.Reset || u.Values[0] != "ops" {
		t.Fatalf("User %+v", u)
	}
	if rw, _ := field(a, "ReadWritePaths"); !rw.Reset || rw.Values[0] != "/aircreach/services/web /aircreach/services/web/data" {
		t.Fatalf("ReadWritePaths %+v", rw)
	}
	for _, f := range a {
		if f.Section != "Unit" && f.Section != "Service" {
			t.Fatalf("section %s", f.Section)
		}
	}
}

func TestOverridesCredentials(t *testing.T) {
	s := spec()
	s.Runtime.Systemd.Credentials = []service.Credential{{Name: "tok", Ref: "secret://agent-token", Deliver: "arg:2"},
		{Name: "cfg", Ref: "secret://cfg", Deliver: "file"}}
	s.Runtime.Systemd.Unit.Hardening = service.HardeningRelaxed
	o := Options{Dir: "/aircreach/services/web", CredExec: "/usr/local/bin/airctl",
		CredentialPaths: map[string]string{"tok": "/aircreach/.airctl/secrets/services/agent-token/1.cred", "cfg": "/aircreach/.airctl/secrets/services/cfg/3.cred"}}
	got, err := Overrides(s, o)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := field(got, "LoadCredentialEncrypted"); !slices.Equal(c.Values, []string{"tok:/aircreach/.airctl/secrets/services/agent-token/1.cred", "cfg:/aircreach/.airctl/secrets/services/cfg/3.cred"}) {
		t.Fatalf("credentials %+v", c)
	}
	if n, _ := field(got, "NoNewPrivileges"); n.Values[0] != "no" {
		t.Fatal("relaxed hardening")
	}
	if e, _ := field(got, "ExecStart"); !strings.HasPrefix(e.Values[0], `"/usr/local/bin/airctl" "__credexec" "--arg" "2=tok" "--" "/aircreach/services/web/bin/web"`) {
		t.Fatalf("launcher %q", e.Values[0])
	}
	delete(o.CredentialPaths, "cfg")
	if _, err := Overrides(s, o); err == nil {
		t.Fatal("unresolved credential rendered")
	}
}

func TestDependsOnNotRendered(t *testing.T) {
	s := spec()
	s.DependsOn = []string{"db.service"}
	got, _ := Overrides(s, Options{Dir: "/aircreach/services/web"})
	for _, f := range got {
		if strings.Contains(strings.Join(f.Values, " "), "db.service") {
			t.Fatal("depends_on reached the unit")
		}
	}
}

// TestNoExecReloadInDropIn: the rendered drop-in never sets ExecReload=
// (systemd would run it on every reload); the host agent's floor refuses one
// (TestPlanDropInFloor, "exec-reload").
func TestNoExecReloadInDropIn(t *testing.T) {
	for _, o := range []Options{{Dir: "/aircreach/services/web"}, {Dir: "/aircreach/services/web", CredentialPaths: map[string]string{"token": "/aircreach/.airctl/secrets/creds/web/token.cred"}, CredExec: "/usr/local/bin/airctl"}} {
		fs, err := Overrides(spec(), o)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := field(fs, "ExecReload"); ok {
			t.Fatalf("ExecReload= rendered (%+v)", o)
		}
	}
}
