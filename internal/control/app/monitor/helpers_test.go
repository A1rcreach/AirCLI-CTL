package monitor

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

func TestReadingMapsCollected(t *testing.T) {
	t.Parallel()
	now := int64(1_700_000_000)
	it := api.Collected{Present: true, Restarts: 2, Running: 1, Desired: 1,
		Sample: &api.Sample{CPUNanos: 10, CPURate: 50, MemBytes: 100, Pids: 3, IORead: 1, IOWrite: 2, NetRx: 3, NetTx: 4}}
	r := reading(it, now)
	if r.At != now || !r.Present || r.Restarts != 2 || r.Running != 1 || r.Desired != 1 {
		t.Fatalf("%+v", r)
	}
	if r.Usage == nil || r.Usage.CPUNanos != 10 || r.Usage.MemBytes != 100 || r.Usage.Pids != 3 {
		t.Fatalf("usage %+v", r.Usage)
	}
	empty := reading(api.Collected{}, now)
	if empty.Usage != nil || empty.Present {
		t.Fatalf("empty %+v", empty)
	}
}

func TestRecordIDPrefersID(t *testing.T) {
	t.Parallel()
	if got := recordID(service.Record{ID: "uuid-1", Spec: service.Spec{Name: "web"}}); got != "uuid-1" {
		t.Fatalf("%q", got)
	}
	if got := recordID(service.Record{Spec: service.Spec{Name: "web"}}); got != "web" {
		t.Fatalf("%q", got)
	}
}
