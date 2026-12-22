package systemd

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi/spitest"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// masked reports every unit in Masked as masked.
type masked struct {
	*hostfake.Units
	Masked map[string]bool
}

func (m masked) Status(ctx context.Context, unit string) (spi.UnitStatus, error) {
	s, err := m.Units.Status(ctx, unit)
	if m.Masked[unit] {
		s.LoadState = "masked"
	}
	return s, err
}

func fixture(t *testing.T) (*Backend, *hostfake.Units) {
	t.Helper()
	fs := hostfake.NewFiles("/etc/systemd/system", "/usr/lib/systemd/system")
	uf := hostfake.NewUnitFiles(fs, "/etc/systemd/system")
	units := hostfake.NewUnits(uf)
	for name, text := range map[string]string{
		"plain.service":   "[Service]\nExecStart=/usr/bin/plain\n",
		"reload.service":  "[Service]\nExecStart=/usr/bin/r\nExecReload=/bin/kill -HUP $MAINPID\n",
		"masked.service":  "[Service]\nExecStart=/usr/bin/m\n",
		"airctld.service": "[Service]\nExecStart=/usr/bin/airctl\n",
		"tmpl@.service":   "[Service]\nExecStart=/usr/bin/t %i\n",
		"backup.timer":    "[Timer]\nOnCalendar=daily\n",
	} {
		if err := fs.WriteFile("/etc/systemd/system/"+name, []byte(text), 0o644, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	b := &Backend{Units: masked{units, map[string]bool{"masked.service": true}}, UnitFiles: uf, Protected: []string{"airctld.service"},
		Clock: fixed{}}
	return b, units
}

// fixed is a clock at unix second 1700000000.
type fixed struct{}

func (fixed) Now() time.Time { return time.Unix(1700000000, 0) }

func ref(unit string) spi.Ref {
	return spi.Ref{Kind: spi.RuntimeSystemd, Systemd: &spi.SystemdRef{Unit: unit}}
}

func describe(t *testing.T, b *Backend, unit string) (spi.Observation, spi.Capabilities) {
	t.Helper()
	o, err := b.Observe(context.Background(), ref(unit))
	if err != nil {
		t.Fatal(err)
	}
	return o, b.Describe(context.Background(), ref(unit), o)
}

// Describe: a missing unit supports nothing, a masked one only stop,
// reload needs ExecReload=, stats only a .service unit.
func TestDescribe(t *testing.T) {
	b, _ := fixture(t)
	if o, c := describe(t, b, "gone.service"); o.Present || c.Ops[spi.ActStart].OK || c.Ops[spi.ActStart].Reason.Key != "err.detail.systemd.unit_missing" {
		t.Fatalf("missing unit: %+v %+v", o, c)
	}
	if _, c := describe(t, b, "masked.service"); c.Ops[spi.ActStart].OK || c.Ops[spi.ActEnable].OK || !c.Ops[spi.ActStop].OK {
		t.Fatalf("masked: %+v", c.Ops)
	}
	if _, c := describe(t, b, "plain.service"); !c.Ops[spi.ActStart].OK || c.Ops[spi.ActReload].OK || !c.Read[spi.ReadStats].OK {
		t.Fatalf("plain: %+v", c)
	}
	if _, c := describe(t, b, "reload.service"); !c.Ops[spi.ActReload].OK {
		t.Fatalf("reload: %+v", c.Ops)
	}
	if _, c := describe(t, b, "backup.timer"); c.Read[spi.ReadStats].OK {
		t.Fatalf("a timer has stats: %+v", c.Read)
	}
	if _, err := b.Observe(context.Background(), spi.Ref{Kind: spi.RuntimeSystemd}); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("ref without a unit: %v", err)
	}
}

// Discover offers the .service units sorted, template units left out,
// airctl's own blocked.
func TestDiscover(t *testing.T) {
	b, _ := fixture(t)
	cs, err := b.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cs {
		names = append(names, c.Ref.Systemd.Unit)
		if (c.Blocked != "") != (c.Ref.Systemd.Unit == "airctld.service") || c.Source != spi.SourceUnit {
			t.Errorf("%+v", c)
		}
	}
	want := []string{"airctld.service", "masked.service", "plain.service", "reload.service"}
	if len(names) != len(want) {
		t.Fatalf("candidates %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("candidates %v", names)
		}
	}
}

// Stats samples a running service; a stopped one keeps no counters
// (Unsupported); systemd has no network counters (-1).
func TestStats(t *testing.T) {
	b, units := fixture(t)
	ctx := context.Background()
	if _, err := b.Stats(ctx, ref("plain.service")); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("stopped: %v", err)
	}
	if _, err := units.Start(ctx, "plain.service"); err != nil {
		t.Fatal(err)
	}
	s, err := b.Stats(ctx, ref("plain.service"))
	if err != nil || s.CPUNanos != 1_000_000_000 || s.MemBytes != 8<<20 || s.MemLimit != 0 || s.Pids != 1 || s.NetRx != -1 || s.NetTx != -1 || s.At != 1700000000 {
		t.Fatalf("running: %+v %v", s, err)
	}
	if _, err := b.Stats(ctx, ref("backup.timer")); !errors.Is(err, fault.Unsupported) {
		t.Fatalf("timer: %v", err)
	}
}

// Act runs each action's job; Logs reads the unit's journal.
func TestActAndLogs(t *testing.T) {
	b, units := fixture(t)
	ctx := context.Background()
	for _, a := range []spi.Action{spi.ActEnable, spi.ActStart, spi.ActReload, spi.ActRestart, spi.ActStop, spi.ActDisable} {
		if err := b.Act(ctx, ref("reload.service"), a); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
	}
	want := []string{"enable reload.service", "start reload.service", "reload reload.service", "restart reload.service", "stop reload.service", "disable reload.service"}
	got := units.CallLog()
	if len(got) < len(want) {
		t.Fatalf("calls %v", got)
	}
	for i, w := range want {
		if got[len(got)-len(want)+i] != w {
			t.Fatalf("calls %v", got)
		}
	}
	if err := b.Act(ctx, ref("reload.service"), "scale"); fault.KindOf(err) != fault.Unsupported {
		t.Fatalf("unknown action: %v", err)
	}
	b.UnitFiles.(*hostfake.UnitFiles).Journal["plain.service"] = []string{"a", "b"}
	ch, err := b.Logs(ctx, ref("plain.service"), spi.LogQuery{Tail: 1, MaxLines: 10, MaxBytes: 1 << 20})
	if err != nil || len(ch.Lines) != 1 || ch.Lines[0].Text != "b" {
		t.Fatalf("logs %+v %v", ch, err)
	}
}

// The backend keeps the spi contract for every kind of unit.
func TestBackendContract(t *testing.T) {
	b, units := fixture(t)
	if _, err := units.Start(context.Background(), "reload.service"); err != nil {
		t.Fatal(err)
	}
	var refs []spi.Ref
	for _, u := range []string{"gone.service", "masked.service", "plain.service", "reload.service", "backup.timer"} {
		refs = append(refs, ref(u))
	}
	spitest.Backend(t, b, refs)
}
