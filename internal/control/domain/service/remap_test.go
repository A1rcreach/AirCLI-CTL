package service

import (
	"encoding/json"
	"reflect"
	"testing"
)

// snapshotSpec is an independent deep copy used by tests so a broken
// cloneSpec (e.g. forgetting Mounts/ListenPorts) cannot hide mutations.
func snapshotSpec(s Spec) Spec {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	var out Spec
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func assertInputUntouched(t *testing.T, orig, before Spec) {
	t.Helper()
	if !reflect.DeepEqual(orig, before) {
		t.Fatalf("input Spec was mutated: got %+v, want %+v", orig, before)
	}
}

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
	before := snapshotSpec(orig)

	got, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PathFrom: "data", PathTo: "data-b", PortFrom: 8080, PortTo: 18080},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertInputUntouched(t, orig, before)
	// Reverse check: mutating the result must not affect the input.
	got.Runtime.Docker.Mounts[0].Source = "mutated"
	got.ListenPorts[0] = 1
	assertInputUntouched(t, orig, before)

	if got.Runtime.Docker.User != "app:app" {
		t.Fatalf("user %q", got.Runtime.Docker.User)
	}
	// Re-run for positive assertions on a fresh result.
	got, err = ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PathFrom: "data", PathTo: "data-b", PortFrom: 8080, PortTo: 18080},
	})
	if err != nil {
		t.Fatal(err)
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
	before := snapshotSpec(orig)

	if _, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", PathFrom: "data", PathTo: "data-new", PortFrom: 8080, PortTo: 18080},
	}); err == nil {
		t.Fatal("expected error for missing run_as_group")
	}
	assertInputUntouched(t, orig, before)

	if _, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PortFrom: 8080, PortTo: 18080},
		{PathFrom: "missing", PathTo: "x"},
	}); err == nil {
		t.Fatal("expected missing path error")
	}
	assertInputUntouched(t, orig, before)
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
	before := snapshotSpec(orig)
	got, err := ApplyRestoreRemaps(orig, []RestoreRemap{
		{RunAsUser: "app", RunAsGroup: "app", PathFrom: "old", PathTo: "new"},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertInputUntouched(t, orig, before)
	if got.Runtime.Systemd.Run != (RunIdentity{User: "app", Group: "app"}) {
		t.Fatalf("%+v", got.Runtime.Systemd.Run)
	}
	if got.Runtime.Systemd.Exec.WorkingDir != "new" || got.Runtime.Systemd.Unit.ReadWritePaths[0] != "new" {
		t.Fatalf("%+v", got.Runtime.Systemd)
	}
}

// TestCloneSpecFieldCompleteness guards cloneSpec against silent field drops:
// every non-zero field of a fully-populated Spec must survive cloneSpec.
func TestCloneSpecFieldCompleteness(t *testing.T) {
	src := Spec{
		Name: "web", ListenPorts: []int{8080, 8443}, DependsOn: []string{"db"},
		Runtime: RuntimeSpec{Kind: RuntimeDocker, Docker: &DockerSpec{
			User: "u:g", Image: "img", Command: []string{"run"},
			Env:    map[string]string{"A": "1"},
			Ports:  []DockerPort{{Container: 80, Host: 8080}},
			Mounts: []DockerMount{{Type: "bind", Source: "data", Target: "/data"}},
		}},
	}
	got := cloneSpec(src)
	if !reflect.DeepEqual(got, src) {
		t.Fatalf("cloneSpec dropped fields:\n got %+v\nwant %+v", got, src)
	}
	got.ListenPorts[0] = 1
	got.Runtime.Docker.Mounts[0].Source = "x"
	if src.ListenPorts[0] != 8080 || src.Runtime.Docker.Mounts[0].Source != "data" {
		t.Fatal("cloneSpec shared backing arrays with input")
	}
}
