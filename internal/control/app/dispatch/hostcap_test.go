package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type stubHostCapSource struct {
	snap hostcap.Snapshot
	err  error
}

func (s stubHostCapSource) HostCapabilities(context.Context) (hostcap.Snapshot, error) {
	return s.snap, s.err
}

func TestDispatchEnforcesDeclarativeHostCap(t *testing.T) {
	allowAll := port.AccessGrant{
		ID:      "g1",
		Account: "alice",
		Source:  port.GrantDirect,
		Rules:   []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{"runtime.*"}}},
	}
	caller := module.Caller{User: "alice", Via: "cli"}
	newDisp := func(src module.HostCapabilitySource, req module.HostCapRequirement, calls *int) *Dispatcher {
		ops := map[api.Op]module.OpDef{
			api.OpRuntimeDockerInventory: {
				Op:       api.OpRuntimeDockerInventory,
				Meta:     api.OpMeta{Mode: api.ModeAuthorized},
				Effect:   module.Read,
				Resource: module.SystemResource,
				HostCap:  req,
				Handler: func(*module.Call) (any, error) {
					*calls++
					return api.DockerInventory{}, nil
				},
			},
		}
		pdp := newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowAll)
		pdp.Metas = testOpMetas(ops)
		return &Dispatcher{
			Ops:      ops,
			PDP:      pdp,
			Audit:    &memAudit{},
			HostCaps: src,
			Contract: "fp",
		}
	}

	t.Run("ready allows handler", func(t *testing.T) {
		calls := 0
		d := newDisp(stubHostCapSource{snap: hostcap.Snapshot{Capabilities: []hostcap.Capability{
			{Kind: runtimes.Docker, State: hostcap.StateReady},
		}}}, module.RequireHostCap(runtimes.Docker), &calls)
		res, _ := run(d, caller, api.Request{ID: "1", Op: api.OpRuntimeDockerInventory, Params: json.RawMessage("{}")})
		if !res.OK || calls != 1 {
			t.Fatalf("want OK and 1 call, got res=%+v calls=%d", res, calls)
		}
	})

	t.Run("stopped blocks handler and audits refusal", func(t *testing.T) {
		calls := 0
		d := newDisp(stubHostCapSource{snap: hostcap.Snapshot{Capabilities: []hostcap.Capability{
			{Kind: runtimes.Docker, State: hostcap.StateStopped},
		}}}, module.RequireHostCap(runtimes.Docker), &calls)
		res, records := run(d, caller, api.Request{ID: "2", Op: api.OpRuntimeDockerInventory, Params: json.RawMessage("{}")})
		if res.OK || res.Error == nil || res.Error.Code != api.CodeUnsupported {
			t.Fatalf("want Unsupported error, got %+v", res)
		}
		if calls != 0 {
			t.Fatalf("handler must not run when host capability is not ready, calls=%d", calls)
		}
		var gotResult *audit.Record
		for i := range records {
			if records[i].Phase == audit.Result {
				gotResult = &records[i]
			}
		}
		if gotResult == nil || gotResult.Code != string(api.CodeUnsupported) {
			t.Fatalf("expected audited refusal with error_code %s, got %+v", api.CodeUnsupported, gotResult)
		}
	})

	t.Run("unwired HostCaps fails closed", func(t *testing.T) {
		calls := 0
		d := newDisp(nil, module.RequireHostCap(runtimes.Docker), &calls)
		res, _ := run(d, caller, api.Request{ID: "3", Op: api.OpRuntimeDockerInventory, Params: json.RawMessage("{}")})
		if res.OK || res.Error == nil || res.Error.Code != api.CodeInternal {
			t.Fatalf("want Internal error when HostCaps unwired, got %+v", res)
		}
		if calls != 0 {
			t.Fatalf("handler must not run when HostCaps unwired, calls=%d", calls)
		}
	})

	t.Run("probe error fails closed", func(t *testing.T) {
		calls := 0
		d := newDisp(stubHostCapSource{err: errors.New("daemon unreachable")}, module.RequireHostCap(runtimes.Docker), &calls)
		res, _ := run(d, caller, api.Request{ID: "4", Op: api.OpRuntimeDockerInventory, Params: json.RawMessage("{}")})
		if res.OK || res.Error == nil {
			t.Fatalf("want error on probe failure, got %+v", res)
		}
		if calls != 0 {
			t.Fatalf("handler must not run on probe failure, calls=%d", calls)
		}
	})

	t.Run("empty dynamic capability bypasses gate", func(t *testing.T) {
		calls := 0
		d := newDisp(nil, func(context.Context, *module.Call) (string, error) { return "", nil }, &calls)
		res, _ := run(d, caller, api.Request{ID: "5", Op: api.OpRuntimeDockerInventory, Params: json.RawMessage("{}")})
		if !res.OK || calls != 1 {
			t.Fatalf("empty dynamic capability should allow handler, got res=%+v calls=%d", res, calls)
		}
	})
}

func TestSpokeExecuteEnforcesDeclarativeHostCap(t *testing.T) {
	calls := 0
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpRuntimeDockerInventory: {
				Op:       api.OpRuntimeDockerInventory,
				Meta:     api.OpMeta{Mode: api.ModeAuthorized},
				Effect:   module.Read,
				Resource: module.SystemResource,
				HostCap:  module.RequireHostCap(runtimes.Docker),
				Handler: func(*module.Call) (any, error) {
					calls++
					return api.DockerInventory{}, nil
				},
			},
		},
		HostCaps: stubHostCapSource{snap: hostcap.Snapshot{Capabilities: []hostcap.Capability{
			{Kind: runtimes.Docker, State: hostcap.StateNotInstalled},
		}}},
		Contract: "fp",
	}
	req := api.Request{
		ID:     "spoke-1",
		Op:     api.OpRuntimeDockerInventory,
		Params: json.RawMessage("{}"),
		Acting: &api.Acting{
			Account: "alice",
			Via:     "cli",
			Control: &api.Control{Allow: true, AuthzRevision: 1},
		},
	}
	var got api.Response
	d.Execute(context.Background(), "req-spoke-1", req, func(r api.Response) bool { got = r; return true })
	if got.OK || got.Error == nil || got.Error.Code != api.CodeUnsupported {
		t.Fatalf("spoke execute must reject unready host capability with Unsupported, got %+v", got)
	}
	if calls != 0 {
		t.Fatalf("spoke handler must not run when host capability is not ready, calls=%d", calls)
	}

	// Flip Spoke's own capability to ready and verify execution succeeds.
	d.HostCaps = stubHostCapSource{snap: hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: runtimes.Docker, State: hostcap.StateReady},
	}}}
	d.Execute(context.Background(), "req-spoke-2", req, func(r api.Response) bool { got = r; return true })
	if !got.OK || calls != 1 {
		t.Fatalf("spoke execute must succeed when host capability is ready, got %+v calls=%d", got, calls)
	}
}
