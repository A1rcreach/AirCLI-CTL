package dispatch

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// telemetryStreamDispatcher registers node.telemetry.stream the way
// telemetry.Hub does: per-frame StreamItems, one emitted snapshot, then end.
func telemetryStreamDispatcher(end func(c *module.Call) (any, error)) (*Dispatcher, *memAudit) {
	a := &memAudit{}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpNodeTelemetryStream: {
				Op:     api.OpNodeTelemetryStream,
				Meta:   api.OpMeta{Mode: api.ModeAuthorized},
				Effect: module.Read,
				Resource: module.Named(module.Node, func(p *api.NodeTelemetryStreamParams) string {
					return p.NodeID
				}),
				StreamFilter: module.StreamItems(api.OpNodeShow, module.Node, func(s api.NodeTelemetrySnapshot) string { return s.NodeID }),
				Handler: func(c *module.Call) (any, error) {
					if err := c.Emit(api.NodeTelemetrySnapshot{NodeID: "n1", Online: true}); err != nil {
						return nil, err
					}
					return end(c)
				},
			},
			api.OpNodeShow: {
				Op: api.OpNodeShow, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read, Resource: module.NoResource,
				Handler: func(*module.Call) (any, error) { return nil, nil },
			},
		},
		PDP: &authz.PDP{Store: &fakeAuthzRepo{rev: 1}, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas{
			api.OpNodeTelemetryStream: {Meta: api.OpMeta{Mode: api.ModeAuthorized}},
			api.OpNodeShow:            {Meta: api.OpMeta{Mode: api.ModeAuthorized}},
		}},
		Audit:    a,
		Contract: "fp",
	}
	return d, a
}

// TestStreamEndOnCancelSkipsListPostFilter: a stream that ends normally
// (client disconnected -> ctx cancelled, or subscription closed) returns a
// zero snapshot with no error. That terminal value is not a list result and
// must not enter the list post-filter (regression: nil StreamItems.Names
// panicked on every authenticated SSE disconnect).
func TestStreamEndOnCancelSkipsListPostFilter(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(c *module.Call) (any, error)
	}{
		{"ctx cancelled", func(c *module.Call) (any, error) {
			<-c.Ctx.Done()
			return api.NodeTelemetrySnapshot{}, nil
		}},
		{"subscription closed", func(c *module.Call) (any, error) {
			return api.NodeTelemetrySnapshot{}, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, a := telemetryStreamDispatcher(tc.end)
			ctx, cancel := context.WithCancel(context.Background())
			if tc.name == "ctx cancelled" {
				cancel()
			} else {
				defer cancel()
			}
			var frames []api.Response
			d.Dispatch(ctx, module.Caller{User: "root", Via: "web"}, "req-sse", api.Request{
				ID: "1", Op: api.OpNodeTelemetryStream, Params: []byte(`{}`), Contract: "fp",
			}, func(r api.Response) bool { frames = append(frames, r); return true })
			// one emitted frame (more:true) and the terminal response (more:false)
			if len(frames) != 2 || !frames[0].More || frames[1].More {
				t.Fatalf("want [frame more, terminal], got %+v", frames)
			}
			for _, f := range frames {
				if f.Error != nil {
					t.Fatalf("unexpected error response: %+v", f.Error)
				}
			}
			results := 0
			for _, r := range a.records {
				if r.Phase == audit.Result {
					results++
					if r.Outcome != "ok" {
						t.Fatalf("audit result outcome %q, want ok", r.Outcome)
					}
				}
			}
			if results != 1 {
				t.Fatalf("audit result records = %d, want 1 (records %+v)", results, a.records)
			}
		})
	}
}

// TestStreamClientGoneEndsWithError: when the consumer stops reading
// (send returns false) the emit reports "client gone" and the stream ends
// with an error response, without list post-filtering and with one audit result.
func TestStreamClientGoneEndsWithError(t *testing.T) {
	d, a := telemetryStreamDispatcher(func(*module.Call) (any, error) {
		t.Fatal("handler must stop at the failed emit")
		return nil, nil
	})
	var frames []api.Response
	d.Dispatch(context.Background(), module.Caller{User: "root", Via: "web"}, "req-gone", api.Request{
		ID: "1", Op: api.OpNodeTelemetryStream, Params: []byte("{}"), Contract: "fp",
	}, func(r api.Response) bool { frames = append(frames, r); return false })
	if len(frames) != 2 || frames[1].Error == nil {
		t.Fatalf("want frame then error response, got %+v", frames)
	}
	results := 0
	for _, r := range a.records {
		if r.Phase == audit.Result {
			results++
		}
	}
	if results != 1 {
		t.Fatalf("audit result records = %d, want 1", results)
	}
}

type panicForwarder struct{ fakeNodeForwarder }

func (f panicForwarder) ForwardOp(context.Context, string, api.Request, func(api.Response) bool) api.Response {
	panic("ForwardOp must not be called for remote stream op with StreamFilter")
}

// TestRemoteStreamWithStreamFilterRefusedFailClosed verifies the I-13 defensive
// guard in Dispatcher.run: even if wiring is bypassed, a NodeLocal streaming op
// with a StreamFilter targeting a remote Spoke is refused fail-closed without
// invoking ForwardOp.
func TestRemoteStreamWithStreamFilterRefusedFailClosed(t *testing.T) {
	a := &memAudit{}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpSystemEvents: {
				Op:           api.OpSystemEvents,
				Meta:         api.OpMeta{Mode: api.ModeAuthorized},
				Effect:       module.Read,
				Resource:     module.NoResource,
				StreamFilter: module.StreamItems(api.OpNodeShow, module.Node, func(ev api.Event) string { return ev.Source }),
				Handler:      func(*module.Call) (any, error) { return []api.Event{}, nil },
			},
			api.OpNodeShow: {
				Op:       api.OpNodeShow,
				Meta:     api.OpMeta{Mode: api.ModeAuthorized},
				Effect:   module.Read,
				Resource: module.NoResource,
				Handler:  func(*module.Call) (any, error) { return nil, nil },
			},
		},
		PDP: &authz.PDP{Store: &fakeAuthzRepo{rev: 1}, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas{
			api.OpSystemEvents: {Meta: api.OpMeta{Mode: api.ModeAuthorized}},
			api.OpNodeShow:     {Meta: api.OpMeta{Mode: api.ModeAuthorized}},
		}},
		Audit:    a,
		Node:     panicForwarder{fakeNodeForwarder{local: "hub"}},
		Contract: "fp",
	}
	var resps []api.Response
	d.Dispatch(context.Background(), module.Caller{User: "root", Via: "cli"}, "req-remote-stream", api.Request{
		ID:       "r-remote-stream",
		Op:       api.OpSystemEvents,
		Params:   []byte("{}"),
		NodeID:   "spoke-1",
		Contract: "fp",
	}, func(r api.Response) bool {
		resps = append(resps, r)
		return true
	})
	if len(resps) != 1 {
		t.Fatalf("expected 1 error response, got %d: %+v", len(resps), resps)
	}
	if resps[0].OK || resps[0].Error == nil || resps[0].Error.Code != api.CodeDenied {
		t.Fatalf("expected denied error response, got %+v", resps[0])
	}
	hasResult := false
	for _, rec := range a.records {
		if rec.Phase == audit.Result && rec.Outcome == "error" && rec.Code == string(api.CodeDenied) {
			hasResult = true
		}
	}
	if !hasResult {
		t.Fatalf("expected denied audit result record, got %+v", a.records)
	}
}
