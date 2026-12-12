package world

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func site(name string, hosts []string, routes ...api.GatewayRoute) api.GatewaySiteSetParams {
	return api.GatewaySiteSetParams{Site: api.GatewaySite{Name: name, Hosts: hosts, Routes: routes}}
}

var consoleRoute = api.GatewayRoute{Path: "/", Upstream: "console"}

// Sites are stored by admins only; a host belongs to one site.
func TestGatewaySites(t *testing.T) {
	w := New(t)
	if err := w.As("bob", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob set a site: %v", err)
	}
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewaySiteSet, site("grafana", []string{"grafana.example.org"}, api.GatewayRoute{Path: "/", Upstream: "127.0.0.1:3000"}), nil)
	if err := w.As("alice", api.OpGatewaySiteSet, site("dup", []string{"ctl.example.org"}, consoleRoute), nil); Code(err) != api.CodeInvalid {
		t.Fatalf("host on two sites: %v", err)
	}
	if err := w.As("alice", api.OpGatewaySiteSet, site("bad", []string{"bad.example.org"}, api.GatewayRoute{Path: "/", Upstream: "10.0.0.9:80"}), nil); Code(err) != api.CodeInvalid {
		t.Fatalf("non-loopback upstream: %v", err)
	}
	var l api.GatewaySiteListResult
	w.Must("bob", api.OpGatewaySiteList, api.Empty{}, &l)
	if len(l.Sites) != 2 || l.Sites[0].Name != "ctl" || l.Sites[1].Routes[0].Upstream != "127.0.0.1:3000" {
		t.Fatalf("list %+v", l)
	}
	w.Must("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "grafana"}, nil)
	if err := w.As("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "grafana"}, nil); Code(err) != api.CodeNotFound {
		t.Fatalf("second delete: %v", err)
	}
}

// apply renders, validates, installs into the gateway's directory and
// reloads the gateway service through its backend; a failed reload puts
// the previous configuration back.
func TestGatewayApply(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeNotFound {
		t.Fatalf("apply without the gateway service: %v", err)
	}
	if err := create(w, "alice", GatewayService, nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: GatewayService}, nil)
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: GatewayService}, nil)
	if err := w.As("bob", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob applied: %v", err)
	}
	var r api.OpResult
	w.Must("alice", api.OpGatewayApply, api.Empty{}, &r)
	conf, fi, err := w.Files.ReadFile(GatewayConfig, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "reverse_proxy unix/"+ConsoleSocket) || fi.UID != GatewayUID || fi.Mode != 0o640 {
		t.Fatalf("installed %o uid %d:\n%s", fi.Mode, fi.UID, conf)
	}
	reloaded := false
	for _, c := range w.Units.Calls {
		reloaded = reloaded || c == "reload "+GatewayService+".service"
	}
	if !reloaded {
		t.Fatalf("gateway not reloaded: %v", w.Units.Calls)
	}
	// A stopped gateway cannot reload: the new configuration is rolled back.
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org", "www.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: GatewayService}, nil)
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeUnit {
		t.Fatalf("apply with a stopped gateway: %v", err)
	}
	after, _, _ := w.Files.ReadFile(GatewayConfig, 1<<20)
	if string(after) != string(conf) {
		t.Fatalf("configuration not restored:\n%s", after)
	}
}
