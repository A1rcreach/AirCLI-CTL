package service

import "testing"

func TestApplyRestoreRemapsChangesLanding(t *testing.T) {
	s := Spec{
		Name:        "web",
		ListenPorts: []int{8080},
		Runtime: RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{
			User:  "old:old",
			Ports: []DockerPort{{Container: 80, Host: 8080, Proto: "tcp"}},
			Mounts: []DockerMount{
				{Type: "bind", Source: "data", Target: "/data"},
				{Type: "bind", Source: "logs", Target: "/logs"},
			},
		}},
	}
	err := ApplyRestoreRemaps(&s, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PathFrom: "data", PathTo: "data-b", PortFrom: 8080, PortTo: 18080},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Runtime.Docker.User != "app:app" {
		t.Fatalf("user %q", s.Runtime.Docker.User)
	}
	if s.Runtime.Docker.Mounts[0].Source != "data-b" || s.Runtime.Docker.Mounts[1].Source != "logs" {
		t.Fatalf("mounts %+v", s.Runtime.Docker.Mounts)
	}
	if s.Runtime.Docker.Ports[0].Host != 18080 || s.ListenPorts[0] != 18080 {
		t.Fatalf("ports %+v listen %+v", s.Runtime.Docker.Ports, s.ListenPorts)
	}
}

func TestApplyRestoreRemapsConflicts(t *testing.T) {
	self := Spec{Name: "web", ListenPorts: []int{8080}, Runtime: RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{
		Ports:  []DockerPort{{Container: 80, Host: 8080}},
		Mounts: []DockerMount{{Type: "bind", Source: "data", Target: "/data"}},
	}}}
	other := Spec{Name: "api", ListenPorts: []int{18080}, Runtime: RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{
		Ports:  []DockerPort{{Container: 80, Host: 18080}},
		Mounts: []DockerMount{{Type: "bind", Source: "data-b", Target: "/data"}},
	}}}
	if err := RemapPortConflict([]Spec{self, other}, "web", 18080); err == nil {
		t.Fatal("expected port conflict")
	}
	if err := RemapPathConflict([]Spec{self, other}, "web", "data-b"); err == nil {
		t.Fatal("expected path conflict")
	}
	if err := ApplyRestoreRemaps(&self, []RestoreRemap{{RunAsUser: "a"}}); err == nil {
		t.Fatal("expected missing group")
	}
	if err := ApplyRestoreRemaps(&self, []RestoreRemap{{RunAsUser: "a", RunAsGroup: "g", PathFrom: "missing", PathTo: "x"}}); err == nil {
		t.Fatal("expected missing path")
	}
}

func TestApplyRestoreRemapsSystemd(t *testing.T) {
	s := Spec{Name: "web", Runtime: RuntimeSpec{Kind: RuntimeSystemd, Systemd: &SystemdSpec{
		Run:  RunIdentity{User: "ops", Group: "ops"},
		Exec: Exec{WorkingDir: "old"},
		Unit: UnitConfig{ReadWritePaths: []string{"old", "keep"}},
	}}}
	if err := ApplyRestoreRemaps(&s, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PathFrom: "old", PathTo: "new"},
	}); err != nil {
		t.Fatal(err)
	}
	if s.Runtime.Systemd.Run != (RunIdentity{User: "app", Group: "app"}) {
		t.Fatalf("%+v", s.Runtime.Systemd.Run)
	}
	if s.Runtime.Systemd.Exec.WorkingDir != "new" || s.Runtime.Systemd.Unit.ReadWritePaths[0] != "new" {
		t.Fatalf("%+v", s.Runtime.Systemd)
	}
}
