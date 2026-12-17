package service

import (
	"strings"
	"testing"
)

var ops = Identity{User: "ops", Group: "ops"}

var defaults = Defaults{Ops: ops, Home: "services"}

func managed() Spec {
	s := Spec{Name: "web", Runtime: RuntimeSpec{Kind: RuntimeSystemd, Systemd: &SystemdSpec{Exec: Exec{Argv: []string{"bin/web", "--port", "8080"}}}}}
	s.Normalize(OriginManaged, defaults)
	return s
}

func registered() Spec {
	s := Spec{Name: "ext", Runtime: RuntimeSpec{Kind: RuntimeSystemd, Systemd: &SystemdSpec{Unit: UnitConfig{Name: "ext.service"}}},
		ListenPorts: []int{9000}}
	s.Normalize(OriginRegistered, defaults)
	return s
}

func TestNormalizeDefaults(t *testing.T) {
	s := managed()
	if s.Runtime.Kind != RuntimeSystemd || s.Runtime.Systemd.Run != (RunIdentity{"ops", "ops"}) || s.Runtime.Systemd.Unit.Name != "web.service" ||
		s.Runtime.Systemd.Unit.Restart != "on-failure" || s.Runtime.Systemd.Unit.RestartSec != 3 || s.Runtime.Systemd.Unit.Hardening != HardeningStrict ||
		s.Runtime.Systemd.Exec.WorkingDir != "." || s.Desired.State != RunRunning || !*s.Desired.Enabled || s.Desired.Policy != PolicyReport {
		t.Fatalf("%+v", s)
	}
	r := registered()
	if r.Desired.State != RunRunning || r.Desired.Enabled != nil || r.Runtime.Systemd.Run != (RunIdentity{}) {
		t.Fatalf("registered %+v", r)
	}
}

// The validation matrix: every group × origin has a positive and a
// negative case.
func TestValidateMatrix(t *testing.T) {
	type tc struct {
		name   string
		origin Origin
		mut    func(*Spec)
		ok     bool
	}
	base := map[Origin]func() Spec{
		OriginManaged: managed,
		OriginAdopted: func() Spec {
			s := Spec{Name: "web", Runtime: RuntimeSpec{Kind: RuntimeSystemd, Systemd: &SystemdSpec{Exec: Exec{Argv: []string{"/usr/bin/web"}}, Unit: UnitConfig{Name: "legacy.service"}}}}
			s.Normalize(OriginAdopted, defaults)
			return s
		},
		OriginRegistered: registered,
	}
	cases := []tc{
		// Run
		{"run ok", OriginManaged, nil, true},
		{"run bad user", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Run.User = "Bad User" }, false},
		{"registered run optional", OriginRegistered, nil, true},
		{"registered run checked", OriginRegistered, func(s *Spec) { s.Runtime.Systemd.Run = RunIdentity{User: "x"} }, false},
		// Exec
		{"exec missing", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Exec.Argv = nil }, false},
		{"exec relative escape", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Exec.Argv = []string{"../x"} }, false},
		{"exec control char", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Exec.Argv = []string{"/bin/x", "a\nb"} }, false},
		{"registered no exec", OriginRegistered, func(s *Spec) { s.Runtime.Systemd.Exec.Argv = []string{"/bin/x"} }, false},
		{"env ok", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Exec.Env = map[string]string{"MODE": "prod"} }, true},
		{"env path bad key", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Exec.EnvPaths = map[string]string{"PATH": "x"} }, false},
		// Unit
		{"managed unit name fixed", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Unit.Name = "other.service" }, false},
		{"adopted unit required", OriginAdopted, func(s *Spec) { s.Runtime.Systemd.Unit.Name = "" }, false},
		{"adopted unit ok", OriginAdopted, nil, true},
		{"restart bad", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Unit.Restart = "sometimes" }, false},
		{"restart_sec range", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Unit.RestartSec = 601 }, false},
		{"hardening relaxed", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Unit.Hardening = HardeningRelaxed }, true},
		{"hardening bad", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Unit.Hardening = "off" }, false},
		{"rw path ok", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Unit.ReadWritePaths = []string{"data"} }, true},
		{"rw path abs", OriginManaged, func(s *Spec) { s.Runtime.Systemd.Unit.ReadWritePaths = []string{"/etc"} }, false},
		{"registered unit name optional", OriginRegistered, func(s *Spec) { s.Runtime.Systemd.Unit.Name = "ext.service" }, true},
		{"registered no unit config", OriginRegistered, func(s *Spec) { s.Runtime.Systemd.Unit.Restart = "always" }, false},
		// Credentials
		{"credential file", OriginManaged, func(s *Spec) {
			s.Runtime.Systemd.Credentials = []Credential{{Name: "tok", Ref: "secret://tok", Deliver: "file"}}
		}, true},
		{"credential env", OriginManaged, func(s *Spec) {
			s.Runtime.Systemd.Credentials = []Credential{{Name: "tok", Ref: "secret://tok", Deliver: "env:TOKEN"}}
		}, true},
		{"credential arg", OriginManaged, func(s *Spec) {
			s.Runtime.Systemd.Credentials = []Credential{{Name: "tok", Ref: "secret://tok", Deliver: "arg:2"}}
		}, true},
		{"credential arg out of range", OriginManaged, func(s *Spec) {
			s.Runtime.Systemd.Credentials = []Credential{{Name: "tok", Ref: "secret://tok", Deliver: "arg:9"}}
		}, false},
		{"credential bad ref", OriginManaged, func(s *Spec) {
			s.Runtime.Systemd.Credentials = []Credential{{Name: "tok", Ref: "file:///x", Deliver: "file"}}
		}, false},
		{"registered no credentials", OriginRegistered, func(s *Spec) {
			s.Runtime.Systemd.Credentials = []Credential{{Name: "tok", Ref: "secret://tok", Deliver: "file"}}
		}, false},
		// Monitor
		{"listen ports ok", OriginManaged, func(s *Spec) { s.ListenPorts = []int{80} }, true},
		{"listen ports bad", OriginRegistered, func(s *Spec) { s.ListenPorts = []int{0} }, false},

		// Desired
		{"auto managed", OriginManaged, func(s *Spec) { s.Desired.Policy = PolicyAuto }, true},
		{"auto adopted", OriginAdopted, func(s *Spec) { s.Desired.Policy = PolicyAuto }, false},
		{"registered apply", OriginRegistered, func(s *Spec) { s.Desired.Policy = PolicyApply }, false},
		{"bad state", OriginManaged, func(s *Spec) { s.Desired.State = "paused" }, false},
		// Runtime
		{"unknown runtime", OriginManaged, func(s *Spec) { s.Runtime.Kind = "nohup" }, false},
		{"systemd part missing", OriginRegistered, func(s *Spec) { s.Runtime.Systemd = nil }, false},
		{"registered needs a unit", OriginRegistered, func(s *Spec) { s.Runtime.Systemd.Unit.Name = "" }, false},
		// Name
		{"reserved name", OriginManaged, func(s *Spec) { s.Name = "airctl-x" }, false},
		{"bad home", OriginManaged, func(s *Spec) { s.Home = "../x" }, false},
		{"group too deep", OriginManaged, func(s *Spec) { s.Group = "a/b/c" }, false},
		{"group without home", OriginRegistered, func(s *Spec) { s.Group = "a" }, false},
		{"registered with home", OriginRegistered, func(s *Spec) { s.Home = "services" }, false},
		{"group", OriginManaged, func(s *Spec) { s.Group = "web/prod" }, true},
		{"depends_on free text", OriginManaged, func(s *Spec) { s.DependsOn = []string{"no-such-service"} }, true},
	}
	for _, c := range cases {
		s := base[c.origin]()
		if c.mut != nil {
			c.mut(&s)
		}
		if err := s.Validate(c.origin); (err == nil) != c.ok {
			t.Errorf("%s: err=%v", c.name, err)
		}
	}
}

func TestSecretsRefusedWithoutEcho(t *testing.T) {
	for _, mut := range []func(*Spec){
		func(s *Spec) { s.Runtime.Systemd.Exec.Env = map[string]string{"API_TOKEN": "hunter2-value"} },
		func(s *Spec) { s.Runtime.Systemd.Exec.Argv = []string{"/bin/agent", "--token=hunter2-value"} },
		func(s *Spec) { s.Runtime.Systemd.Exec.Argv = []string{"/bin/agent", "--api-key", "hunter2-value"} },
		func(s *Spec) { s.Runtime.Systemd.Exec.Argv = []string{"/bin/agent", "-t", "hunter2-value"} },
	} {
		s := managed()
		mut(&s)
		err := s.Validate(OriginManaged)
		if err == nil || !strings.Contains(err.Error(), "credentials") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%+v: %v", s.Runtime.Systemd.Exec, err)
		}
		if ve, ok := err.(interface{ Error() string }); !ok || ve == nil {
			t.Fatal("no error")
		}
	}
	s := managed()
	s.Runtime.Systemd.Exec.Argv = []string{"/bin/agent", "-v", "--port", "1"}
	if err := s.Validate(OriginManaged); err != nil {
		t.Fatal(err)
	}
}

func TestDigestScope(t *testing.T) {
	s := managed()
	d := Digest(s)
	for _, mut := range []func(*Spec){
		func(s *Spec) { s.Desired.Policy = PolicyAuto },
		func(s *Spec) { s.ListenPorts = []int{1} },
		func(s *Spec) { s.DependsOn = []string{"db"} },
		func(s *Spec) { s.Description = "x" },
	} {
		c := s
		mut(&c)
		if Digest(c) != d {
			t.Errorf("digest changed by a non-identity field: %+v", c)
		}
	}
	for _, mut := range []func(*Spec){
		func(s *Spec) { s.Runtime.Systemd.Run.User = "svc" },
		func(s *Spec) { s.Runtime.Systemd.Exec.Argv = []string{"/bin/other"} },
		func(s *Spec) { s.Runtime.Systemd.Unit.Hardening = HardeningRelaxed },
		func(s *Spec) {
			s.Runtime.Systemd.Credentials = []Credential{{Name: "a", Ref: "secret://a", Deliver: "file"}}
		},
	} {
		c := s
		c.Runtime.Systemd.Exec.Argv = append([]string{}, s.Runtime.Systemd.Exec.Argv...)
		mut(&c)
		if Digest(c) == d {
			t.Errorf("digest unchanged by an identity field: %+v", c)
		}
	}
}

func TestClassifyPlain(t *testing.T) {
	r := Record{Spec: managed(), Origin: OriginManaged}
	if !Classify(r, nil, ops).Plain {
		t.Fatal("managed ops service not plain")
	}
	for _, mut := range []func(*Record){
		func(r *Record) { r.Spec.Runtime.Systemd.Run.User = "svc" },
		func(r *Record) { r.Spec.Runtime.Systemd.Unit.Hardening = HardeningRelaxed },
		func(r *Record) { r.Origin = OriginAdopted },
	} {
		c := r
		mut(&c)
		if Classify(c, nil, ops).Plain {
			t.Errorf("plain: %+v", c)
		}
	}
	if Classify(r, []string{GrantSandbox}, ops).Plain {
		t.Error("grant keeps plain")
	}
}
