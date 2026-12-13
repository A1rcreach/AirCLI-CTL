package world

import (
	"context"
	"log/slog"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	appplan "github.com/A1rcreach/AirCLI-CTL/internal/app/plan"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// withCertSite installs the gateway, imports certificate web and applies
// a site using it; it returns the stored sites.
func withCertSite(t *testing.T, w *World) []byte {
	t.Helper()
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewaySiteSet, api.GatewaySiteSetParams{Site: api.GatewaySite{Name: "web", Hosts: []string{"web.example.org"}, Cert: "web", Routes: []api.GatewayRoute{consoleRoute}}}, nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	sites, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20)
	return sites
}

// failures counts the placement loop's failure log records.
type failures struct{ n atomic.Int32 }

func (f *failures) Enabled(context.Context, slog.Level) bool { return true }
func (f *failures) Handle(_ context.Context, r slog.Record) error {
	if strings.Contains(r.Message, "placement failed") {
		f.n.Add(1)
	}
	return nil
}
func (f *failures) WithAttrs([]slog.Attr) slog.Handler { return f }
func (f *failures) WithGroup(string) slog.Handler      { return f }

// runPlacement starts the daemon's placement loop with a short debounce.
func runPlacement(t *testing.T, w *World, debounce time.Duration) (*appplan.Placement, *failures) {
	t.Helper()
	p := w.App.Scheduler.Placement
	f := &failures{}
	p.Debounce, p.Log = debounce, slog.New(f)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go p.Run(ctx)
	return p, f
}

// restartGateway restarts the gateway unit: the new process runs its
// startup file only.
func restartGateway(t *testing.T, w *World) {
	t.Helper()
	if _, err := w.Units.Restart(context.Background(), GatewayUnit); err != nil {
		t.Fatal(err)
	}
	start, _, _ := w.Files.ReadFile(GatewayConfig, 1<<20)
	w.Caddy.Reset(string(start))
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never: %s", what)
}

func (w *World) runs(t *testing.T, conf []byte) bool {
	t.Helper()
	cur, err1 := fakecaddy.Running(w.Caddy.Socket)
	want, err2 := fakecaddy.Adapted(w.Caddy.Socket, string(conf))
	return err1 == nil && err2 == nil && cur == want
}

func placedBase(t *testing.T, w *World) map[string]string {
	t.Helper()
	l := placedFiles(t, w)
	if len(l) != 2 {
		return nil
	}
	return map[string]string{"web": path.Join(gwCerts, strings.TrimSuffix(l[0], ".crt"))}
}

// The daemon's start: the gateway process the apply placed is skipped
// (same MainPID, no load); a gateway restarted (new MainPID) gets its
// sites back after the debounce, once; the unit signals of the same
// process afterwards (reloading/active) place nothing again.
func TestPlacementFollowsGatewayProcess(t *testing.T) {
	w := New(t)
	sites := withCertSite(t, w)
	loads := w.Caddy.Loads()
	runPlacement(t, w, 20*time.Millisecond)
	time.Sleep(150 * time.Millisecond)
	if n := w.Caddy.Loads(); n != loads {
		t.Fatalf("the placed process was loaded again: %d loads (was %d)", n, loads)
	}
	restartGateway(t, w)
	eventually(t, "sites placed after the restart", func() bool { return w.runs(t, w.composed(t, sites, placedBase(t, w))) })
	loads = w.Caddy.Loads()
	for _, s := range []string{"reloading", "active", "active"} {
		w.Units.Emit(port.UnitEvent{Unit: GatewayUnit, ActiveState: s, SubState: "running", Kind: port.UnitChanged})
	}
	time.Sleep(150 * time.Millisecond)
	if n := w.Caddy.Loads(); n != loads {
		t.Fatalf("placement triggered itself: %d loads (was %d)", n, loads)
	}
}

// A daemon started while the gateway runs only its startup file (the
// daemon restarted after the gateway): the first pass places the stored
// sites without waiting for an apply.
func TestPlacementAtDaemonStart(t *testing.T) {
	w := New(t)
	sites := withCertSite(t, w)
	restartGateway(t, w) // before the loop: no signal reaches it
	runPlacement(t, w, 20*time.Millisecond)
	eventually(t, "sites placed at start", func() bool { return w.runs(t, w.composed(t, sites, placedBase(t, w))) })
}

// Signals and triggers within the debounce merge into one placement;
// triggers from many goroutines at once still give one.
func TestPlacementDebounceMerges(t *testing.T) {
	w := New(t)
	withCertSite(t, w)
	p, _ := runPlacement(t, w, 200*time.Millisecond)
	time.Sleep(300 * time.Millisecond) // the start pass (skipped)
	loads := w.Caddy.Loads()
	for range 3 {
		restartGateway(t, w)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); p.Trigger() }()
	}
	wg.Wait()
	time.Sleep(700 * time.Millisecond)
	if n := w.Caddy.Loads(); n != loads+1 {
		t.Fatalf("%d loads for one burst, want 1", n-loads)
	}
}

// A referenced certificate installed again is placed without an apply:
// new files loaded, the old pair removed. An unreferenced one is not.
func TestPlacementAfterReferencedCertInstall(t *testing.T) {
	w := New(t)
	sites := withCertSite(t, w)
	runPlacement(t, w, 20*time.Millisecond)
	before := placedFiles(t, w)
	loads := w.Caddy.Loads()
	importCert(t, w, "other", []string{"other.example.org"})
	time.Sleep(150 * time.Millisecond)
	if n := w.Caddy.Loads(); n != loads {
		t.Fatalf("an unreferenced certificate caused %d loads", n-loads)
	}
	importCert(t, w, "web", []string{"web.example.org"})
	eventually(t, "the new certificate placed", func() bool {
		l := placedFiles(t, w)
		return len(l) == 2 && l[0] != before[0] && w.runs(t, w.composed(t, sites, placedBase(t, w)))
	})
}

// placementReports counts the daemon's placement events and the
// placement notifications it handed to the CTL service; none may carry
// key material.
func placementReports(t *testing.T, w *World) (failed, recovered, notified int) {
	t.Helper()
	es, err := w.App.Scheduler.Events.Since(context.Background(), 0, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if strings.Contains(e.Data, "PRIVATE KEY") || strings.Contains(e.Data, "BEGIN") {
			t.Fatalf("event %s carries key material: %s", e.Kind, e.Data)
		}
		switch {
		case e.Kind == api.EventGatewayPlacementFailed:
			failed++
		case e.Kind == api.EventGatewayPlacementRecovered:
			recovered++
		case e.Kind == "notify.draft" && e.Subject == api.EventGatewayPlacementFailed:
			notified++
		}
	}
	return
}

// A placement that fails (a referenced certificate's key gone) leaves
// the stored sites and the files alone and backs off: a storm of signals
// within FailBackoff gives one attempt. Every failed attempt is a
// gateway.placement_failed event, the administrators are notified once
// per run of failures; the first success is gateway.placement_recovered,
// and a later failure is a new run with a new notification.
func TestPlacementFailureBacksOff(t *testing.T) {
	w := New(t)
	sites := withCertSite(t, w)
	key := path.Join(w.Layout.Certs(), "web", "key.cred")
	saved, _, _ := w.Files.ReadFile(key, 1<<20)
	if err := w.Files.Remove(key); err != nil {
		t.Fatal(err)
	}
	restartGateway(t, w)
	_, f := runPlacement(t, w, 10*time.Millisecond)
	eventually(t, "a failed placement", func() bool { return f.n.Load() == 1 })
	for range 20 {
		w.Units.Emit(port.UnitEvent{Unit: GatewayUnit, ActiveState: "active", SubState: "running", Kind: port.UnitChanged})
		time.Sleep(20 * time.Millisecond)
	}
	if n := f.n.Load(); n != 1 {
		t.Fatalf("%d attempts within the backoff", n)
	}
	if after, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20); string(after) != string(sites) {
		t.Fatalf("stored sites changed:\n%s", after)
	}
	if l := placedFiles(t, w); len(l) != 2 {
		t.Fatalf("placed files after the failure: %v", l)
	}
	// the retry after the backoff fails too: a second event, no second notification
	eventually(t, "the retry", func() bool { return f.n.Load() == 2 })
	if fl, rc, nt := placementReports(t, w); fl != 2 || rc != 0 || nt != 1 {
		t.Fatalf("failed %d recovered %d notified %d, want 2 0 1", fl, rc, nt)
	}
	if err := w.Files.WriteFile(key, saved, 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	w.Units.Emit(port.UnitEvent{Unit: GatewayUnit, ActiveState: "active", SubState: "running", Kind: port.UnitChanged})
	eventually(t, "placed after the backoff", func() bool { return w.runs(t, w.composed(t, sites, placedBase(t, w))) })
	eventually(t, "the recovery reported", func() bool { _, rc, _ := placementReports(t, w); return rc == 1 })
	// a new run of failures notifies again
	if err := w.Files.Remove(key); err != nil {
		t.Fatal(err)
	}
	restartGateway(t, w)
	eventually(t, "a new failure", func() bool { return f.n.Load() == 3 })
	if fl, rc, nt := placementReports(t, w); fl != 3 || rc != 1 || nt != 2 {
		t.Fatalf("failed %d recovered %d notified %d, want 3 1 2", fl, rc, nt)
	}
}
