package service

import (
	"strings"
	"testing"
)

func spec() Spec {
	s := Spec{Name: "demo", Kind: "server", ExecStart: []string{"app/run", "--port", "8080"}, Environment: map[string]string{"API_TOKEN": "s3cr$t%x"}}
	s.Normalize("ops", "ops")
	return s
}

func TestValidateAndRender(t *testing.T) {
	s := spec()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	u := RenderUnit("/aircreach", s, RenderOptions{})
	for _, want := range []string{
		"User=ops", "NoNewPrivileges=yes", "ReadWritePaths=/aircreach/server/demo",
		`ExecStart="/aircreach/server/demo/app/run" "--port" "8080"`,
		`Environment="API_TOKEN=s3cr$$t%%x"`, "CapabilityBoundingSet=",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit lacks %q:\n%s", want, u)
		}
	}
	if !HasSecret(s) {
		t.Error("secret env not detected (M3)")
	}
	if !strings.Contains(RenderUnit("/aircreach", s, RenderOptions{AllowNewPrivileges: true}), "NoNewPrivileges=no") {
		t.Error("sandbox exception not rendered")
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []func(*Spec){
		func(s *Spec) { s.Name = "../x" },
		func(s *Spec) { s.Kind = "etc" },
		func(s *Spec) { s.Directories = []string{"../../etc"} },
		func(s *Spec) { s.WorkingDirectory = "/etc" },
		func(s *Spec) { s.ExecStart = []string{"a/../../b"} },
		func(s *Spec) { s.Environment = map[string]string{"HOME": "/root"} },
		func(s *Spec) { s.Environment = map[string]string{"X": "a\nExecStartPre=/bin/evil"} },
		func(s *Spec) { s.User = "root;" },
	}
	for i, mut := range cases {
		s := spec()
		mut(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestDigestChangesWithSpec(t *testing.T) {
	a := spec()
	b := spec()
	b.ExecStart = []string{"app/other"}
	if Digest(a) == Digest(b) || Digest(a) != Digest(spec()) {
		t.Fatal("digest not bound to spec")
	}
}

func TestRedact(t *testing.T) {
	in := `started with --token abc123 and API_TOKEN=zzz password: hunter2`
	out := Redact(in)
	for _, leak := range []string{"abc123", "zzz", "hunter2"} {
		if strings.Contains(out, leak) {
			t.Errorf("leak %q in %q", leak, out)
		}
	}
}

func TestRedactKnownSecretValues(t *testing.T) {
	sp := Spec{Environment: map[string]string{"API_TOKEN": "s3cr3t-value", "MODE": "prod", "DB_PASSWORD": "x"}}
	got := Redact("value is s3cr3t-value in prod", SecretValues(sp)...)
	if got != "value is *** in prod" {
		t.Fatal(got)
	}
}

func TestDesiredValidate(t *testing.T) {
	ok := func() Desired {
		d := Desired{}
		d.Normalize()
		return d
	}
	cases := []struct {
		name   string
		origin string
		mut    func(*Desired)
		valid  bool
	}{
		{"defaults", OriginManaged, func(*Desired) {}, true},
		{"stopped disabled apply", OriginManaged, func(d *Desired) { d.State, d.Enabled, d.Policy = RunStopped, Bool(false), PolicyApply }, true},
		{"bad state", OriginManaged, func(d *Desired) { d.State = "paused" }, false},
		{"empty state managed", OriginManaged, func(d *Desired) { d.State = "" }, false},
		{"enabled nil managed", OriginManaged, func(d *Desired) { d.Enabled = nil }, false},
		{"bad policy", OriginManaged, func(d *Desired) { d.Policy = "fix" }, false},
		{"port 0", OriginManaged, func(d *Desired) { d.Ports = []int{0} }, false},
		{"duplicate port", OriginManaged, func(d *Desired) { d.Ports = []int{80, 80} }, false},
		{"depends_on free text kept", OriginManaged, func(d *Desired) { d.DependsOn = []string{"db", "redis.service", "anything at all"} }, true},
		{"depends_on control char", OriginManaged, func(d *Desired) { d.DependsOn = []string{"a\nb"} }, false},
		{"auto adopted", OriginAdopted, func(d *Desired) { d.Policy = PolicyAuto }, false},
		{"apply adopted", OriginAdopted, func(d *Desired) { d.Policy = PolicyApply }, true},
		{"registration report", OriginRegistered, func(d *Desired) { d.State, d.Enabled = "", nil }, true},
		{"registration apply", OriginRegistered, func(d *Desired) { d.Policy = PolicyApply }, false},
	}
	for _, c := range cases {
		d := ok()
		c.mut(&d)
		if err := d.Validate("web", c.origin); (err == nil) != c.valid {
			t.Errorf("%s: err=%v", c.name, err)
		}
	}
	s := spec()
	before := Digest(s)
	s.Desired.Policy, s.Desired.Ports = PolicyAuto, []int{8080}
	if Digest(s) != before {
		t.Error("desired state must not change the approval digest")
	}
}
