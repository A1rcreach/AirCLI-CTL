package world

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dgateway "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

func site(name string, hosts []string, routes ...api.GatewayRoute) api.GatewaySiteSetParams {
	return api.GatewaySiteSetParams{Site: api.GatewaySite{Name: name, Hosts: hosts, Routes: routes}}
}

var consoleRoute = api.GatewayRoute{Path: "/", Upstream: "console"}

// Sites are stored by admins only; a host belongs to one site.
func TestGatewaySites(t *testing.T) {
	t.Parallel()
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

// apply needs a ready generation of the gateway's process: it loads the
// sites through that generation's management socket and records them as
// what last passed; with no generation running it is refused (the
// supervisor restarts it by itself).
func TestGatewayApply(t *testing.T) {
	t.Parallel()
	w := New(t)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	if err := w.As("bob", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob applied: %v", err)
	}
	if start := w.caddyConfig(t); strings.Contains(start, "reverse_proxy") || !strings.Contains(start, "admin unix/") {
		t.Fatalf("a new generation runs more than its startup configuration:\n%s", start)
	}
	w.Gateway.Crash("exited 1")
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeServiceFailed {
		t.Fatalf("apply without a running generation: %v", err)
	}
	w.Gateway.Start()
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	if !strings.Contains(w.caddyConfig(t), "reverse_proxy unix/"+ConsoleSocket) {
		t.Fatalf("caddy runs:\n%s", w.caddyConfig(t))
	}
	sites, ok := w.applied(t)
	if !ok || len(sites) != 1 || sites[0].Name != "ctl" {
		t.Fatalf("applied %v %+v", ok, sites)
	}
}

// The supervisor's reports: a ready generation is gateway.process_started,
// an ended one gateway.process_exited with a notification to the
// administrators; status shows the process as the supervisor sees it.
func TestGatewayProcessReports(t *testing.T) {
	t.Parallel()
	w := New(t)
	if n := w.ctlEvents(t, api.EventGatewayProcessStarted); n != 1 {
		t.Fatalf("%d process_started events for the first generation", n)
	}
	w.Gateway.Crash("signal: killed")
	if n := w.ctlEvents(t, api.EventGatewayProcessExited); n != 1 {
		t.Fatalf("%d process_exited events", n)
	}
	var st api.GatewayStatusResult
	w.Must("alice", api.OpGatewayStatus, api.Empty{}, &st)
	if st.Phase != "backoff" || st.PID != 0 || st.LastExit != "signal: killed" {
		t.Fatalf("status after the crash %+v", st)
	}
	var inbox api.NotifyListResult
	w.Must("alice", api.OpNotifyList, api.NotifyListParams{}, &inbox)
	found := false
	for _, n := range inbox.Notifications {
		found = found || n.Title.Key == api.NotifyTitle(api.EventGatewayProcessExited)
	}
	if !found {
		t.Fatalf("no notification of the ended process: %+v", inbox.Notifications)
	}
	w.Gateway.Start()
	w.Must("alice", api.OpGatewayStatus, api.Empty{}, &st)
	if st.Phase != "running" || st.Generation != 2 || st.Restarts != 1 {
		t.Fatalf("status after the restart %+v", st)
	}
}

// caddyConfig is the configuration fakecaddy runs.
func (w *World) caddyConfig(t *testing.T) string {
	t.Helper()
	running, err := fakecaddy.Running(w.Gateway.Admin().Socket)
	if err != nil {
		t.Fatal(err)
	}
	return running
}

// applied reads gateway_applied.
func (w *World) applied(t *testing.T) (sites []dgateway.Site, ok bool) {
	t.Helper()
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) error {
		s, k, err := tx.Applied()
		sites, ok = s, k
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return sites, ok
}

// placedRefs reads gateway_placed.
func (w *World) placedRefs(t *testing.T) []ctlport.GatewayPlaced {
	t.Helper()
	var out []ctlport.GatewayPlaced
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) (err error) {
		out, err = tx.ListPlaced()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// ctlEvents counts the control service's events of kind; none may carry key
// material.
func (w *World) ctlEvents(t *testing.T, kind string) int {
	t.Helper()
	n := 0
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) error {
		es, err := tx.ListEvents(0, 100000)
		for _, e := range es {
			if strings.Contains(e.Data, "BEGIN") {
				t.Fatalf("event %s carries PEM: %s", e.Kind, e.Data)
			}
			if e.Kind == kind {
				n++
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}
