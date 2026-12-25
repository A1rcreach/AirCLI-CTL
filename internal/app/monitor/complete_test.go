package monitor

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

type incompleteWalk struct{ fakeTree }

func (incompleteWalk) Walk(context.Context, string, spi.ScanLimits, []string, func(spi.Entry) error) (bool, error) {
	return false, nil
}

type monRepo struct{}

func (monRepo) Read(_ context.Context, fn func(Repo) error) error  { return fn(monRepo{}) }
func (monRepo) Write(_ context.Context, fn func(Repo) error) error { return fn(monRepo{}) }
func (monRepo) PutItems([]dm.Item, int64, bool) error              { return nil }
func (monRepo) ListItems(bool) ([]port.StoredItem, error)          { return nil, nil }
func (monRepo) AddScan(port.MonitorScan) (int64, error)            { return 1, nil }
func (monRepo) LastScans(string, int) ([]port.MonitorScan, error)  { return nil, nil }

type nopPub struct{}

func (nopPub) Publish(context.Context, event.Kind, string, string) {}

func TestScanIncompleteWalkMarksScanIncomplete(t *testing.T) {
	m := monitorWith([]machine.Service{{Name: "shop", Origin: runtimes.OriginRegistered}}, []spi.TreeItem{item("services", "shop")})
	m.Scanner = incompleteWalk{fakeTree{"/r/services": []spi.TreeItem{item("services", "shop")}}}
	m.Store = monRepo{}
	m.Env.Clock = hostfake.NewClock(time.Unix(1700000000, 0))
	m.Env.Events = nopPub{}
	info, err := m.Scan(context.Background(), discovery.Everything())
	if err != nil {
		t.Fatal(err)
	}
	if info.Complete {
		t.Fatalf("walk complete=false must make scan incomplete: %+v", info)
	}
}
