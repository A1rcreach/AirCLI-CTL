package dispatch

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type streamTestNode struct {
	local     string
	desc      api.NodeDescribed
	descN     int
	onFwd     func(req api.Request, send func(api.Response) bool) api.Response
	onSession func(req api.Request) (net.Conn, error)
}

func (n *streamTestNode) IsLocal(nodeID string) bool { return nodeID == "" || nodeID == n.local }
func (n *streamTestNode) LocalID() string            { return n.local }
func (n *streamTestNode) Describe(context.Context, string, api.NodeDescribeParams) (api.NodeDescribed, error) {
	n.descN++
	return n.desc, nil
}
func (n *streamTestNode) ForwardOp(_ context.Context, _ string, req api.Request, send func(api.Response) bool) api.Response {
	return n.onFwd(req, send)
}
func (n *streamTestNode) OpenSession(_ context.Context, _ string, req api.Request) (net.Conn, error) {
	return n.onSession(req)
}
func (n *streamTestNode) DropPlan(context.Context, string, string) error { return nil }

func TestRemoteStreamGuardFastPathNoRedundantDescribe(t *testing.T) {
	repo := &fakeAuthzRepo{
		rev: 1,
		grants: []port.AccessGrant{{
			ID: "g1", Account: "alice", Source: port.GrantDirect,
			Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpServiceLogs)}, Fields: dpol.AllFields()}},
		}},
	}
	pdp := &authz.PDP{Store: repo, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas(nil)}
	node := &streamTestNode{
		local: "hub",
		desc:  api.NodeDescribed{Kind: module.Service, Name: "web", Service: map[string]string{"name": "web"}},
		onFwd: func(req api.Request, send func(api.Response) bool) api.Response {
			for i := 0; i < 5; i++ {
				if !send(api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"lines":["ok"]}`)}) {
					return api.Response{ID: req.ID, OK: false}
				}
			}
			return api.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{"lines":[]}`)}
		},
	}
	d := &Dispatcher{
		Ops:      map[api.Op]module.OpDef{api.OpServiceLogs: {Op: api.OpServiceLogs, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read}},
		PDP:      pdp,
		Audit:    &memAudit{},
		Contract: "fp",
		Node:     node,
	}
	var frames []api.Response
	d.Dispatch(context.Background(), module.Caller{User: "alice", Via: "cli"}, "req-1", api.Request{
		ID: "1", Op: api.OpServiceLogs, Params: json.RawMessage(`{"name":"web"}`), NodeID: "spoke-1",
	}, func(r api.Response) bool {
		frames = append(frames, r)
		return true
	})
	if len(frames) != 6 {
		t.Fatalf("want 5 stream frames + 1 final frame, got %d: %+v", len(frames), frames)
	}
	if node.descN != 1 {
		t.Fatalf("expected O(1) fast path with exactly 1 initial StreamDescribe, got %d", node.descN)
	}
	for i, f := range frames {
		if !f.OK || f.AuthzRevision != 1 {
			t.Fatalf("frame %d unexpected: %+v", i, f)
		}
	}
}

func TestRemoteStreamGuardRevisionChangeContinuesAndRevokes(t *testing.T) {
	t.Run("continues_with_updated_revision", func(t *testing.T) {
		repo := &fakeAuthzRepo{
			rev: 1,
			grants: []port.AccessGrant{{
				ID: "g1", Account: "alice", Source: port.GrantDirect,
				Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpServiceLogs)}, Fields: dpol.AllFields()}},
			}},
		}
		pdp := &authz.PDP{Store: repo, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas(nil)}
		node := &streamTestNode{
			local: "hub",
			desc:  api.NodeDescribed{Kind: module.Service, Name: "web", Service: map[string]string{"name": "web"}},
			onFwd: func(req api.Request, send func(api.Response) bool) api.Response {
				if !send(api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"lines":["a"]}`)}) {
					return api.Response{}
				}
				// Bump revision while still authorized.
				repo.rev = 2
				if !send(api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"lines":["b"]}`)}) {
					return api.Response{}
				}
				// Third frame at same revision 2 must not trigger another describe.
				if !send(api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"lines":["c"]}`)}) {
					return api.Response{}
				}
				return api.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{"lines":[]}`)}
			},
		}
		d := &Dispatcher{Ops: map[api.Op]module.OpDef{api.OpServiceLogs: {Op: api.OpServiceLogs, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read}}, PDP: pdp, Audit: &memAudit{}, Contract: "fp", Node: node}
		var frames []api.Response
		d.Dispatch(context.Background(), module.Caller{User: "alice", Via: "cli"}, "req-2", api.Request{
			ID: "2", Op: api.OpServiceLogs, Params: json.RawMessage(`{"name":"web"}`), NodeID: "spoke-1",
		}, func(r api.Response) bool {
			frames = append(frames, r)
			return true
		})
		if len(frames) != 4 {
			t.Fatalf("want 4 frames, got %d: %+v", len(frames), frames)
		}
		if node.descN != 2 {
			t.Fatalf("expected 2 describes (initial + 1 revision change), got %d", node.descN)
		}
		if frames[0].AuthzRevision != 1 || frames[1].AuthzRevision != 2 || frames[2].AuthzRevision != 2 || frames[3].AuthzRevision != 2 {
			t.Fatalf("unexpected revisions: %d, %d, %d, %d", frames[0].AuthzRevision, frames[1].AuthzRevision, frames[2].AuthzRevision, frames[3].AuthzRevision)
		}
	})

	t.Run("aborts_when_revoked", func(t *testing.T) {
		repo := &fakeAuthzRepo{
			rev: 1,
			grants: []port.AccessGrant{{
				ID: "g1", Account: "alice", Source: port.GrantDirect,
				Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpServiceLogs)}, Fields: dpol.AllFields()}},
			}},
		}
		pdp := &authz.PDP{Store: repo, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas(nil)}
		node := &streamTestNode{
			local: "hub",
			desc:  api.NodeDescribed{Kind: module.Service, Name: "web", Service: map[string]string{"name": "web"}},
			onFwd: func(req api.Request, send func(api.Response) bool) api.Response {
				if !send(api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"lines":["a"]}`)}) {
					return api.Response{}
				}
				// Revoke permission and advance revision before frame 2.
				repo.rev = 2
				repo.grants = nil
				if send(api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"lines":["leaked"]}`)}) {
					t.Error("expected stream send to return false after revocation")
				}
				return api.Response{ID: req.ID, OK: true}
			},
		}
		d := &Dispatcher{Ops: map[api.Op]module.OpDef{api.OpServiceLogs: {Op: api.OpServiceLogs, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read}}, PDP: pdp, Audit: &memAudit{}, Contract: "fp", Node: node}
		var frames []api.Response
		d.Dispatch(context.Background(), module.Caller{User: "alice", Via: "cli"}, "req-3", api.Request{
			ID: "3", Op: api.OpServiceLogs, Params: json.RawMessage(`{"name":"web"}`), NodeID: "spoke-1",
		}, func(r api.Response) bool {
			frames = append(frames, r)
			return true
		})
		if len(frames) != 2 || !frames[0].OK || frames[1].Error == nil || frames[1].Error.Code != api.CodeDenied {
			t.Fatalf("expected 1 OK frame then CodeDenied, got %+v", frames)
		}
		if node.descN != 2 {
			t.Fatalf("expected 2 describes (initial + revocation recheck), got %d", node.descN)
		}
	})
}

func TestRemoteSessionGuardFastPathAndRevoke(t *testing.T) {
	repo := &fakeAuthzRepo{
		rev: 1,
		grants: []port.AccessGrant{{
			ID: "g1", Account: "alice", Source: port.GrantDirect,
			Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpSessionExec)}, Fields: dpol.AllFields()}},
		}},
	}
	sessOps := map[api.Op]module.OpDef{api.OpSessionExec: {Op: api.OpSessionExec, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Write}}
	pdp := &authz.PDP{Store: repo, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas(sessOps)}
	// Synchronize mutations with hub frame delivery so -race sees a clean happens-before.
	nextStep := make(chan struct{})
	spokeDone := make(chan struct{})
	node := &streamTestNode{
		local: "hub",
		desc:  api.NodeDescribed{Kind: module.System},
		onSession: func(req api.Request) (net.Conn, error) {
			hubConn, spokeConn := net.Pipe()
			go func() {
				defer close(spokeDone)
				defer spokeConn.Close()
				for i := 0; i < 6; i++ {
					if i > 0 {
						<-nextStep
					}
					if err := api.WriteFrame(spokeConn, api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"stream":"stdout","data":"x"}`)}); err != nil {
						return
					}
				}
			}()
			return hubConn, nil
		},
	}
	d := &Dispatcher{Ops: sessOps, PDP: pdp, Audit: &memAudit{}, Contract: "fp", Node: node}
	var frames []api.Response
	d.Dispatch(context.Background(), module.Caller{User: "alice", Via: "cli"}, "req-sess", api.Request{
		ID: "s1", Op: api.OpSessionExec, Params: json.RawMessage(`{}`), NodeID: "spoke-1",
	}, func(r api.Response) bool {
		frames = append(frames, r)
		switch len(frames) {
		case 3:
			// After 3 frames at rev 1, bump rev to 2 while still allowed.
			repo.rev = 2
		case 5:
			// After 2 frames at rev 2, revoke permission at rev 3.
			repo.rev = 3
			repo.grants = nil
		}
		if r.More {
			nextStep <- struct{}{}
		}
		return true
	})
	<-spokeDone
	if len(frames) != 6 {
		t.Fatalf("expected 5 OK frames + 1 denied frame, got %d: %+v", len(frames), frames)
	}
	for i := 0; i < 3; i++ {
		if !frames[i].OK || frames[i].AuthzRevision != 1 {
			t.Fatalf("frame %d expected rev 1, got %+v", i, frames[i])
		}
	}
	for i := 3; i < 5; i++ {
		if !frames[i].OK || frames[i].AuthzRevision != 2 {
			t.Fatalf("frame %d expected rev 2, got %+v", i, frames[i])
		}
	}
	if frames[5].Error == nil || frames[5].Error.Code != api.CodeDenied {
		t.Fatalf("expected final frame CodeDenied, got %+v", frames[5])
	}
	// 1 initial + 1 at rev 2 + 1 at rev 3 = 3 describes for 6 frames.
	if node.descN != 3 {
		t.Fatalf("expected 3 describes (initial + rev 2 + rev 3), got %d", node.descN)
	}
}
