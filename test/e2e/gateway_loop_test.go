package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/gateway"
)

// failures counts the placement loop's failure log records.
type failures struct{ n atomic.Int32 }

func (f *failures) Enabled(context.Context, slog.Level) bool { return true }
func (f *failures) Handle(_ context.Context, r slog.Record) error {
	if strings.Contains(r.Message, "placement pass failed") {
		f.n.Add(1)
	}
	return nil
}
func (f *failures) WithAttrs([]slog.Attr) slog.Handler { return f }
func (f *failures) WithGroup(string) slog.Handler      { return f }

// runLoop starts the control service's placement loop with a short debounce.
func runLoop(t *testing.T, w *world.World, debounce time.Duration) (*gateway.Module, *failures) {
	t.Helper()
	m := w.CTL.Gateway
	f := &failures{}
	m.Debounce, m.Log = debounce, slog.New(f)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	return m, f
}

// restartGateway ends the gateway's generation and starts the next: it
// runs its startup configuration only (the placed files stay: the
// placement root is the control service's); its ready report reaches the
// loop.
func restartGateway(t *testing.T, w *world.World) {
	t.Helper()
	w.Gateway.Restart()
}

// reportReady repeats the ready report of the running generation.
func reportReady(w *world.World) {
	if g, ok := w.Gateway.Current(); ok {
		w.CTL.Gateway.Started(g.Number, g.PID)
	}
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

// settle waits until get() stops changing for quiet, then returns the value.
func settle(t *testing.T, what string, get func() int, quiet time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	last := get()
	quietUntil := time.Now().Add(quiet)
	for time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		n := get()
		if n != last {
			last = n
			quietUntil = time.Now().Add(quiet)
			continue
		}
		if time.Now().After(quietUntil) {
			return last
		}
	}
	t.Fatalf("never settled: %s (last %d)", what, last)
	return 0
}

// stable asserts get() stays at want for the whole window.
func stable(t *testing.T, what string, get func() int, want int, window time.Duration) {
	t.Helper()
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		if n := get(); n != want {
			t.Fatalf("%s: got %d, want stable %d", what, n, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// servesWeb reports whether the gateway runs the web site with its
// certificate placed.
func servesWeb(t *testing.T, w *world.World) bool {
	t.Helper()
	return strings.Contains(caddyConfig(t, w), "tls "+world.PlacementRoot+"/web-") && len(placedFiles(t, w)) == 2
}

// The control service's start: the generation apply loaded is skipped; a
// new generation gets what last passed back after the debounce, once;
// ready reports of the same generation afterwards load nothing.
func TestPlacementFollowsGatewayProcess(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	runLoop(t, w, 20*time.Millisecond)
	eventually(t, "certificate import placed", func() bool { return servesWeb(t, w) })
	_ = settle(t, "certificate import pass", func() int { return w.Gateway.Admin().Loads() }, 100*time.Millisecond)
	restartGateway(t, w)
	eventually(t, "sites placed after the restart", func() bool { return servesWeb(t, w) })
	loads := w.Gateway.Admin().Loads()
	for range 3 {
		reportReady(w)
	}
	stable(t, "placement triggered itself", func() int { return w.Gateway.Admin().Loads() }, loads, 150*time.Millisecond)
}

// Events within the debounce merge into one pass.
func TestPlacementDebounceMerges(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	runLoop(t, w, 120*time.Millisecond)
	_ = settle(t, "start pass idle", func() int { return w.Gateway.Admin().Loads() }, 120*time.Millisecond)
	for range 3 {
		restartGateway(t, w)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reportReady(w)
		}()
	}
	wg.Wait()
	eventually(t, "one load after the burst", func() bool { return w.Gateway.Admin().Loads() >= 1 })
	stable(t, "one load for the burst", func() int { return w.Gateway.Admin().Loads() }, 1, 200*time.Millisecond)
}

// A referenced certificate installed again is placed without an apply:
// a new target loaded, the old files removed.
func TestPlacementAfterCertInstall(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	runLoop(t, w, 20*time.Millisecond)
	before := placedFiles(t, w)
	importCert(t, w, "web", []string{"web.example.org"})
	eventually(t, "the new certificate placed", func() bool {
		l := placedFiles(t, w)
		return len(l) == 2 && l[0] != before[0] && servesWeb(t, w)
	})
}

// A pass that fails (the sealed key gone) backs off: a storm of events
// within FailBackoff gives one attempt; every failed pass is
// gateway.placement_failed, the first success after
// gateway.placement_recovered.
func TestPlacementFailureBacksOff(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	key := w.Layout.Certs() + "/web/key.cred"
	saved, _, _ := w.Files.ReadFile(key, 1<<20)
	if err := w.Files.Remove(key); err != nil {
		t.Fatal(err)
	}
	_, f := runLoop(t, w, 10*time.Millisecond)
	restartGateway(t, w)
	eventually(t, "a failed pass", func() bool { return f.n.Load() >= 1 })
	n := f.n.Load()
	for range 20 {
		reportReady(w)
		time.Sleep(20 * time.Millisecond)
	}
	if f.n.Load() > n+1 {
		t.Fatalf("%d attempts within the backoff", f.n.Load()-n)
	}
	if err := w.Files.WriteFile(key, saved, 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	eventually(t, "placed after the backoff", func() bool { return servesWeb(t, w) })
	eventually(t, "the recovery reported", func() bool { return ctlEventCount(t, w, api.EventGatewayPlacementRecovered) == 1 })
	if ctlEventCount(t, w, api.EventGatewayPlacementFailed) < 1 {
		t.Fatal("no placement_failed event")
	}
}
