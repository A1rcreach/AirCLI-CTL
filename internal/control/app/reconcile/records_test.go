package reconcile

import (
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

func TestFromShowSystemdAndDocker(t *testing.T) {
	t.Parallel()
	enabled := true
	sh := api.ServiceShowResult{
		Info: api.ServiceInfo{
			Name: "web", Origin: "managed", Revision: 3, Installed: true,
			Home: "services", Runtime: "systemd",
		},
		Spec: api.ServiceSpec{
			Desired:     api.DesiredState{State: "running", Enabled: &enabled, Policy: "auto"},
			ListenPorts: []int{80},
			Runtime: api.RuntimeSpec{
				Kind: "systemd",
				Systemd: &api.SystemdSpec{
					Unit: api.ServiceUnit{Name: "web.service", Hardening: "strict"},
					Run:  api.RunIdentity{User: "web", Group: "web"},
				},
			},
		},
		Expected: api.ServiceExpected{
			InstalledDigest: "abc", ExecStart: []string{"/bin/web"}, UID: 1001, GID: 1001,
		},
		ArtifactDigest: "art",
		Plain:          false,
		Grants:         []string{"ops"},
	}
	got := FromShow(sh)
	if got.Record.Name != "web" || got.Record.Unit != "web.service" || got.Record.User != "web" {
		t.Fatalf("systemd record: %+v", got.Record)
	}
	if got.Facts.RunUser != "web" || got.Facts.Hardening != "strict" || got.Facts.Runtime != "systemd" {
		t.Fatalf("facts: %+v", got.Facts)
	}

	sh.Spec.Runtime = api.RuntimeSpec{Kind: "docker", Docker: &api.DockerSpec{Container: "web", ID: "deadbeef", Restart: "unless-stopped"}}
	sh.Info.Runtime = "docker"
	got = FromShow(sh)
	if got.Record.Object != "web" || got.Record.ObjectKind != "container" || got.Record.Identity != "deadbeef" || got.Record.Restart != "unless-stopped" {
		t.Fatalf("docker record: %+v", got.Record)
	}
}

func TestServiceFactAttrsAndScope(t *testing.T) {
	t.Parallel()
	attrs := serviceFactAttrs(svc.Facts{
		Name: "api", Home: "services", Runtime: "docker", Origin: "managed",
		RunUser: "api", RunGroup: "api", Hardening: "", Plain: true,
	})
	want := map[string]string{
		"kind": module.Service, "name": "api", "home": "services", "runtime": "docker",
		"plain": "true", "origin": "managed", "run_user": "api", "run_group": "api", "hardening": "",
	}
	if !reflect.DeepEqual(attrs, want) {
		t.Fatalf("got %#v want %#v", attrs, want)
	}
	out, err := attrsFromServices([]Service{{Facts: svc.Facts{Name: "a"}}, {Facts: svc.Facts{Name: "b"}}})
	if err != nil || len(out) != 2 || out[0]["name"] != "a" {
		t.Fatalf("%v %#v", err, out)
	}
	_, err = attrsFromServices([]Service{{Facts: svc.Facts{}}})
	if err == nil {
		t.Fatal("expected missing name error")
	}
}
