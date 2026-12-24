package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
)

// The test binary runs itself confined: with these variables set it
// enters the policy and execs the command instead of running tests.
const (
	envPolicy = "AIRCTL_SANDBOX_TEST_POLICY"
	envArgv   = "AIRCTL_SANDBOX_TEST_ARGV"
)

func TestMain(m *testing.M) {
	if pol := os.Getenv(envPolicy); pol != "" {
		p, err := ParsePolicy([]byte(pol))
		if err == nil {
			err = Enter(p, strings.Split(os.Getenv(envArgv), "\x1f"), []string{"PATH=/usr/bin:/bin"})
		}
		os.Stderr.WriteString("enter: " + err.Error() + "\n")
		os.Exit(111)
	}
	os.Exit(m.Run())
}

// libs are what a dynamically linked system program needs to start.
var libs = []string{"/lib", "/lib64", "/usr/lib", "/etc/ld.so.cache"}

func confined(t *testing.T, p Policy, argv ...string) (string, int) {
	t.Helper()
	for _, l := range libs {
		if _, err := os.Stat(l); err == nil {
			p.Exec = append(p.Exec, l)
		}
	}
	b, _ := json.Marshal(p)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	res, err := execx.Run(context.Background(), []string{self}, execx.Options{Env: []string{envPolicy + "=" + string(b), envArgv + "=" + strings.Join(argv, "\x1f")}})
	var ee *execx.Error
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return string(res.Stdout) + string(res.Stderr), res.Code
}

func TestEnterConfinesTheProgram(t *testing.T) {
	if ABI() < 1 {
		t.Skip("no Landlock on this kernel: Enter refuses (see TestHandledFollowsTheABI)")
	}
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	for _, d := range []string{in, out} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(in, "ok"), []byte("readable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "no"), []byte("hidden"), 0o600); err != nil {
		t.Fatal(err)
	}
	cat := "/usr/bin/cat"
	p := Policy{Exec: []string{cat}, Read: []string{in}}
	if got, code := confined(t, p, cat, filepath.Join(in, "ok")); code != 0 || got != "readable" {
		t.Fatalf("read inside: %d %q", code, got)
	}
	if got, code := confined(t, p, cat, filepath.Join(out, "no")); code == 0 || strings.Contains(got, "hidden") {
		t.Fatalf("read outside: %d %q", code, got)
	}
	// a program outside Exec is not executed
	if got, code := confined(t, Policy{Exec: []string{cat}}, "/usr/bin/true"); code == 0 {
		t.Fatalf("exec outside: %d %q", code, got)
	}
	// Write lets it create files; Read does not
	touch := "/usr/bin/touch"
	if got, code := confined(t, Policy{Exec: []string{touch}, Write: []string{out}}, touch, filepath.Join(out, "new")); code != 0 {
		t.Fatalf("write inside: %d %q", code, got)
	}
	if got, code := confined(t, Policy{Exec: []string{touch}, Read: []string{in}}, touch, filepath.Join(in, "new")); code == 0 {
		t.Fatalf("write in a read tree: %d %q", code, got)
	}
}

func TestPolicyRefusesRelativePaths(t *testing.T) {
	for _, p := range []Policy{{Read: []string{"etc"}}, {Write: []string{"/run/../etc"}}, {Exec: []string{"/usr/bin/"}}} {
		if p.Check() == nil {
			t.Errorf("%+v accepted", p)
		}
		b, _ := json.Marshal(p)
		if _, err := ParsePolicy(b); err == nil {
			t.Errorf("ParsePolicy %s accepted", b)
		}
	}
	if _, err := ParsePolicy([]byte("{")); err == nil {
		t.Error("broken JSON accepted")
	}
}

func TestHandledFollowsTheABI(t *testing.T) {
	a1, s1 := handled(1, Policy{})
	if s1 != 8 || a1.fs != 1<<13-1 || a1.net != 0 || a1.scoped != 0 {
		t.Fatalf("ABI 1: %+v %d", a1, s1)
	}
	a4, s4 := handled(4, Policy{})
	if s4 != 16 || a4.net == 0 {
		t.Fatalf("ABI 4 without bind: %+v %d", a4, s4)
	}
	if a, _ := handled(4, Policy{BindTCP: true}); a.net != 0 {
		t.Fatalf("ABI 4 with bind: %+v", a)
	}
	a6, s6 := handled(6, Policy{})
	if s6 != 24 || a6.scoped == 0 {
		t.Fatalf("ABI 6: %+v %d", a6, s6)
	}
}
