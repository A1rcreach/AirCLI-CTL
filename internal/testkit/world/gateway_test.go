package world

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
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

// apply renders, validates through Caddy's admin API, installs into the
// gateway's directory and loads the configuration; a failed load puts the
// previous configuration back.
func TestGatewayApply(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	if err := w.As("bob", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob applied: %v", err)
	}
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeNotInstalled {
		t.Fatalf("apply before install: %v", err)
	}
	if err := w.As("bob", api.OpGatewayInstall, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob installed: %v", err)
	}
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	if !slices.Contains(w.Units.CallLog(), "start "+GatewayUnit) {
		t.Fatalf("the first apply did not start the gateway: %v", w.Units.CallLog())
	}
	// a running gateway loads the configuration in place
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	conf, fi, err := w.Files.ReadFile(GatewayConfig, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "reverse_proxy unix/"+ConsoleSocket) || fi.UID != GatewayUID || fi.Mode != 0o640 {
		t.Fatalf("installed %o uid %d:\n%s", fi.Mode, fi.UID, conf)
	}
	w.caddyRuns(t, conf)
	// Caddy refuses the load: the file goes back to the previous one.
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org", fakecaddy.LoadRefusedHost}, consoleRoute), nil)
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeUnit {
		t.Fatalf("apply with a failing load: %v", err)
	}
	after, _, _ := w.Files.ReadFile(GatewayConfig, 1<<20)
	if string(after) != string(conf) {
		t.Fatalf("configuration not restored:\n%s", after)
	}
	w.caddyRuns(t, conf)
}

// caddyRuns checks through Caddy's admin API that it runs conf.
func (w *World) caddyRuns(t *testing.T, conf []byte) {
	t.Helper()
	running, err := fakecaddy.Running(w.Caddy.Socket)
	if err != nil {
		t.Fatal(err)
	}
	want, err := fakecaddy.Adapted(w.Caddy.Socket, string(conf))
	if err != nil || running != want {
		t.Fatalf("caddy runs %s, want %s (%v)", running, want, err)
	}
}

// The daemon's floor for proxy.apply: the fixed target only, site blocks
// only (no global options, no admin endpoint); the installed file is an
// owned proxy-config recorded with its digest.
func TestProxyApplyFloor(t *testing.T) {
	w := New(t)
	step := func(target, content string) api.Step {
		b, _ := json.Marshal(api.ProxyApply{Content: content})
		return api.Step{Intent: api.IntentProxyApply, Target: target, Payload: b}
	}
	for i, s := range []api.Step{
		step("/etc/passwd", "\nx.example.org {\n}\n"),
		step("gateway", "{\n\tadmin localhost:2019\n}\n"),
		step("gateway", "\nx.example.org {\n\tadmin off\n}\n"),
	} {
		key := fmt.Sprintf("ctl:proxy-floor-%d", i)
		if err := w.Daemon(api.OpPlanApply, api.Plan{RequestID: "req-" + key, Key: key, Subject: "gateway", Steps: []api.Step{s}}, nil); err == nil {
			t.Fatalf("step %d accepted", i)
		}
	}
	if _, _, err := w.Files.ReadFile(GatewayConfig, 1<<20); err == nil {
		t.Fatal("a refused step installed a configuration")
	}
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	conf, _, _ := w.Files.ReadFile(GatewayConfig, 1<<20)
	if it, ok := ownedOf(t, w, GatewayConfig); !ok || it.Kind != string(machine.KindProxyConfig) || it.Digest != machine.Digest(conf) {
		t.Fatalf("owned %+v %v", it, ok)
	}
}
