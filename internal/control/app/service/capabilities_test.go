package service

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// The record's origin is folded into the runtime's capabilities: a
// registration (systemd or docker) and a managed service not yet
// installed have no lifecycle operation, with the refusal the operation
// itself answers as the reason; reads and other records keep what the
// runtime reports.
func TestCapabilitiesFoldOrigin(t *testing.T) {
	runtime := api.Capabilities{
		Ops:  map[string]api.Support{"start": {OK: true}, "stop": {OK: false, Reason: api.Detail("err.detail.systemd.unit_missing")}, "reload": {OK: true}},
		Read: map[string]api.Support{"logs": {OK: true}},
	}
	rec := func(name string, o svc.Origin, rt svc.RuntimeKind, installed bool) svc.Record {
		return svc.Record{Origin: o, Installed: installed, Spec: svc.Spec{Name: name, Runtime: svc.RuntimeSpec{Kind: rt}}}
	}
	for _, c := range []struct {
		rec svc.Record
		key string
	}{
		{rec("minio", svc.OriginRegistered, svc.RuntimeDocker, false), "err.detail.service.registered"},
		{rec("ext", svc.OriginRegistered, svc.RuntimeSystemd, false), "err.detail.service.registered"},
		{rec("draft", svc.OriginManaged, svc.RuntimeSystemd, false), "err.detail.service.is_not_installed"},
	} {
		got := capabilities(c.rec, runtime)
		if len(got.Ops) != len(runtime.Ops) {
			t.Fatalf("%s: ops %v", c.rec.Name(), got.Ops)
		}
		for op, s := range got.Ops {
			if s.OK || s.Reason.Key != c.key {
				t.Errorf("%s %s: %+v", c.rec.Name(), op, s)
			}
		}
		if !got.Read["logs"].OK {
			t.Errorf("%s: reads changed: %v", c.rec.Name(), got.Read)
		}
		if why := lifecycleRefusal(c.rec); why.Key != c.key {
			t.Errorf("%s: the operation refuses with %q", c.rec.Name(), why.Key)
		}
	}
	if !runtime.Ops["start"].OK {
		t.Fatal("the runtime's capabilities were changed in place")
	}
	for _, r := range []svc.Record{rec("web", svc.OriginManaged, svc.RuntimeSystemd, true), rec("app", svc.OriginAdopted, svc.RuntimeSystemd, false),
		rec("db", svc.OriginAdopted, svc.RuntimeDocker, false)} {
		got := capabilities(r, runtime)
		if !got.Ops["start"].OK || got.Ops["stop"].Reason.Key != "err.detail.systemd.unit_missing" {
			t.Errorf("%s: %v", r.Name(), got.Ops)
		}
	}
}
