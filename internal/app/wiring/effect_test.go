package wiring

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type noopAudit struct{}

func (noopAudit) Record(_ context.Context, _ ...audit.Entry) (int64, error) { return 1, nil }

type rootResolver struct{}

func (rootResolver) Resolve(_ context.Context, p access.Peer) (access.Subject, error) {
	return access.Subject{UID: p.UID, PID: p.PID, User: access.Root}, nil
}

func TestEffectCapabilityEnforcement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := teststore.Open(t, filepath.Join(t.TempDir(), "airctl.db"))
	j := journal.New(st, nil, "", clock.System{}, ids.Random{Clock: clock.System{}})
	j.Recoverer(string(api.OpSystemCertPrune), journal.Recoverer{})
	j.Recoverer(string(api.OpSystemCertPlace), journal.Recoverer{})

	var readSawCap, localSawCap, journalSawCap bool
	defs := map[api.Op]module.OpDef{
		api.OpSystemHealth: module.ReadOp(api.OpSystemHealth, access.OpMeta{Mode: access.ModeInternal}, module.NoResource, func(c *module.Call) (any, error) {
			readSawCap = c.HostWrite != nil
			return api.HealthResult{}, nil
		}),
		api.OpEventsAck: module.BookkeepingOp(api.OpEventsAck, access.OpMeta{Mode: access.ModeInternal}, module.SystemResource, func(c *module.Call) (any, error) {
			localSawCap = c.HostWrite != nil
			return api.Empty{}, nil
		}),
		api.OpSystemCertPrune: module.HostWriteOp(api.OpSystemCertPrune, access.OpMeta{Mode: access.ModeInternal}, journal.Recoverer{}, module.SystemResource, func(c *module.Call, hw *module.HostWriteCap) (any, error) {
			journalSawCap = hw != nil
			op, err := hw.Begin(c.Ctx, "placement", nil)
			if err != nil {
				return nil, err
			}
			if err := op.Finish(c.Ctx); err != nil {
				return nil, err
			}
			return api.CertPruneResult{}, nil
		}),
		api.OpSystemCertPlace: {
			Op:       api.OpSystemCertPlace,
			Meta:     access.OpMeta{Mode: access.ModeInternal},
			Effect:   module.Journaled,
			Resource: module.SystemResource,
			Handler: func(c *module.Call) (any, error) {
				return api.CertPlaceResult{}, nil
			},
		},
	}

	d := &dispatch.Dispatcher{
		Resolver:   rootResolver{},
		Audit:      noopAudit{},
		Clock:      clock.System{},
		IDs:        ids.Random{Clock: clock.System{}},
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		HostWrites: module.NewHostWriteFactory(j),
	}
	d.SetOps(defs)

	sess, err := d.Open(ctx, access.Peer{UID: 0, PID: 1})
	if err != nil {
		t.Fatal(err)
	}
	invoke := func(op api.Op, params any) api.Response {
		t.Helper()
		pb, _ := json.Marshal(params)
		raw, _ := json.Marshal(api.Request{ID: "1", Op: op, Params: pb})
		var got api.Response
		d.Handle(ctx, sess, raw, func(r api.Response) bool { got = r; return true })
		return got
	}

	if r := invoke(api.OpSystemHealth, api.Empty{}); !r.OK {
		t.Fatalf("Read op failed: %+v", r.Error)
	}
	if readSawCap {
		t.Fatal("Read op must NOT receive HostWrite capability")
	}

	if r := invoke(api.OpEventsAck, api.EventsAckParams{Through: 1}); !r.OK {
		t.Fatalf("Local op failed: %+v", r.Error)
	}
	if localSawCap {
		t.Fatal("Local op must NOT receive HostWrite capability")
	}

	if r := invoke(api.OpSystemCertPrune, api.CertPruneParams{}); !r.OK {
		t.Fatalf("HostWriteOp failed: %+v", r.Error)
	}
	if !journalSawCap {
		t.Fatal("HostWriteOp must receive HostWrite capability")
	}

	if r := invoke(api.OpSystemCertPlace, api.CertPlaceParams{}); r.OK || r.Error == nil || r.Error.Code != api.CodeInternal {
		t.Fatalf("Journaled op without OpID must be rejected as internal error, got OK=%v err=%+v", r.OK, r.Error)
	}
}
