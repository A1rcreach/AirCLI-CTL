package service

import (
	"reflect"
	"testing"
)

func TestApplyRestoreRemapsChangesLandingWithoutMutatingInput(t *testing.T) {
	orig := Spec{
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
	snapshot := cloneSpec(orig)

	got, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PathFrom: "data", PathTo: "data-b", PortFrom: 8080, PortTo: 18080},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(orig, snapshot) {
		t.Fatalf("input Spec was mutated on success: got %+v, want %+v", orig, snapshot)
	}
	if got.Runtime.Docker.User != "app:app" {
		t.Fatalf("user %q", got.Runtime.Docker.User)
	}
	if got.Runtime.Docker.Mounts[0].Source != "data-b" || got.Runtime.Docker.Mounts[1].Source != "logs" {
		t.Fatalf("mounts %+v", got.Runtime.Docker.Mounts)
	}
	if got.Runtime.Docker.Ports[0].Host != 18080 || got.ListenPorts[0] != 18080 {
		t.Fatalf("ports %+v listen %+v", got.Runtime.Docker.Ports, got.ListenPorts)
	}
}

func TestApplyRestoreRemapsFailureDoesNotMutateInput(t *testing.T) {
	orig := Spec{
		Name:        "web",
		ListenPorts: []int{8080},
		Runtime: RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{
			User:   "old:old",
			Ports:  []DockerPort{{Container: 80, Host: 8080}},
			Mounts: []DockerMount{{Type: "bind", Source: "data", Target: "/data"}},
		}},
	}
	snapshot := cloneSpec(orig)

	// First remap entry modifies path/port, second entry fails (missing group).
	if _, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", PathFrom: "data", PathTo: "data-new", PortFrom: 8080, PortTo: 18080},
	}); err == nil {
		t.Fatal("expected error for missing run_as_group")
	}
	if !reflect.DeepEqual(orig, snapshot) {
		t.Fatalf("input Spec was mutated on failed remap: got %+v, want %+v", orig, snapshot)
	}

	// Missing path on second remap entry must also leave orig untouched.
	if _, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PortFrom: 8080, PortTo: 18080},
		{PathFrom: "missing", PathTo: "x"},
	}); err == nil {
		t.Fatal("expected missing path error")
	}
	if !reflect.DeepEqual(orig, snapshot) {
		t.Fatalf("input Spec was mutated after partial remap error: got %+v, want %+v", orig, snapshot)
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
	if _, err := ApplyRestoreRemaps(self, []RestoreRemap{{RunAsUser: "a"}}); err == nil {
		t.Fatal("expected missing group")
	}
	if _, err := ApplyRestoreRemaps(self, []RestoreRemap{{RunAsUser: "a", RunAsGroup: "g", PathFrom: "missing", PathTo: "x"}}); err == nil {
		t.Fatal("expected missing path")
	}
}

func TestApplyRestoreRemapsSystemd(t *testing.T) {
	orig := Spec{Name: "web", Runtime: RuntimeSpec{Kind: RuntimeSystemd, Systemd: &SystemdSpec{
		Run:  RunIdentity{User: "ops", Group: "ops"},
		Exec: Exec{WorkingDir: "old"},
		Unit: UnitConfig{ReadWritePaths: []string{"old", "keep"}},
	}}}
	snapshot := cloneSpec(orig)
	got, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PathFrom: "old", PathTo: "new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(orig, snapshot) {
		t.Fatalf("systemd input Spec mutated: got %+v, want %+v", orig, snapshot)
	}
	if got.Runtime.Systemd.Run != (RunIdentity{User: "app", Group: "app"}) {
		t.Fatalf("%+v", got.Runtime.Systemd.Run)
	}
	if got.Runtime.Systemd.Exec.WorkingDir != "new" || got.Runtime.Systemd.Unit.ReadWritePaths[0] != "new" {
		t.Fatalf("%+v", got.Runtime.Systemd)
	}
}
