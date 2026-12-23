package e2e_test

import (
	"context"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// Both audit layers record the resource a request was about (target) and
// filter on the server by target, entry (via, a channel and its named
// channels) and request id.
func TestAuditTargetViaRequestID(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	const pw = "a long enough password"
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "bob", Password: pw}, nil)
	_, b := login(t, w, "bob", pw)
	if e := webCall(w, b, api.OpServiceRestart, api.NameParams{Name: "web"}, nil); e != nil {
		t.Fatal(e)
	}
	_ = w.As("bob", api.OpSystemConfigShow, api.Empty{}, nil) // denied: a target-less system op
	q := api.AuditQuery{Target: "service:web", Limit: api.AuditPageMax}
	recs := w.AuthzAudit("alice", q)
	if len(recs) == 0 {
		t.Fatal("no records of service:web")
	}
	var rid string
	for _, r := range recs {
		if r.Target != "service:web" {
			t.Fatalf("target filter: %+v", r)
		}
		if r.Op == string(api.OpServiceRestart) && r.Via == "web" {
			rid = r.RequestID
		}
	}
	if rid == "" {
		t.Fatalf("no web restart among %d records", len(recs))
	}
	byID := w.AuthzAudit("alice", api.AuditQuery{RequestID: rid})
	if len(byID) != 2 || byID[0].RequestID != rid || byID[1].RequestID != rid || byID[0].Phase != "result" || byID[1].Phase != "intent" || byID[0].Target != "service:web" {
		t.Fatalf("by request id: %+v", byID)
	}
	for _, via := range []string{"web", "web:"} {
		got := w.AuthzAudit("alice", api.AuditQuery{Via: strings.TrimSuffix(via, ":"), Limit: api.AuditPageMax})
		if len(got) == 0 {
			t.Fatalf("via %s: none", via)
		}
		for _, r := range got {
			if r.Via != "web" && !strings.HasPrefix(r.Via, "web:") {
				t.Fatalf("via filter: %+v", r)
			}
		}
	}
	if got := w.AuthzAudit("alice", api.AuditQuery{Via: "we"}); len(got) != 0 {
		t.Fatalf("via is not a bare prefix: %+v", got)
	}
	// the host agent's execution layer: the forwarded requests name their
	// target, their channel and their delegate
	ex := w.ExecAudit("alice", api.AuditQuery{Target: "service:web", Limit: api.AuditPageMax})
	if len(ex) == 0 {
		t.Fatal("no exec records of service:web")
	}
	for _, r := range ex {
		if r.Target != "service:web" {
			t.Fatalf("exec target filter: %+v", r)
		}
	}
	all := w.ExecAudit("alice", api.AuditQuery{Limit: api.AuditPageMax})
	var one api.AuditRecord
	for _, r := range all {
		if r.Via != "" {
			one = r
			break
		}
	}
	if one.RequestID == "" {
		t.Fatal("no exec record names its channel")
	}
	got := w.ExecAudit("alice", api.AuditQuery{RequestID: one.RequestID, Via: one.Via})
	if len(got) == 0 {
		t.Fatalf("exec by request id %s via %s: none", one.RequestID, one.Via)
	}
	for _, r := range got {
		if r.RequestID != one.RequestID {
			t.Fatalf("exec request id filter: %+v", r)
		}
	}
	// a filter is part of the cursor's filters
	page := api.AuditAuthzListResult{}
	w.Must("alice", api.OpAuditAuthzList, api.AuditQuery{Target: "service:web", Limit: 1}, &page)
	if page.NextCursor == "" {
		t.Fatal("no next page")
	}
	if c := world.Code(w.As("alice", api.OpAuditAuthzList, api.AuditQuery{Target: "service:db", Limit: 1, Cursor: page.NextCursor}, nil)); c != api.CodeInvalid {
		t.Fatalf("a cursor of another target: %s", c)
	}
}

// identity.session.revoke_all: an administrator ends every session of
// one account (held confirmation on the web); others' sessions stay; a
// non-administrator may not, not even for itself.
func TestSessionRevokeAll(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	const pw = "a long enough password"
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "bob", Password: pw}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "alice", Password: pw}, nil)
	tok1, b1 := login(t, w, "bob", pw)
	tok2, _ := login(t, w, "bob", pw)
	_, a1 := login(t, w, "alice", pw)
	if d := w.CTL.Dispatcher.Ops[api.OpIdentitySessionRevokeAll]; d.Confirm != api.ConfirmCritical {
		t.Fatalf("confirm %s", d.Confirm)
	}
	if e := webCall(w, b1, api.OpIdentitySessionRevokeAll, api.SessionRevokeAllParams{Account: "bob"}, nil); e == nil || e.Code != api.CodeDenied {
		t.Fatalf("bob revoked his own sessions: %v", e)
	}
	var res api.OpResult
	if e := webCall(w, a1, api.OpIdentitySessionRevokeAll, api.SessionRevokeAllParams{Account: "bob"}, &res); e != nil {
		t.Fatal(e)
	}
	if res.Text.Key != "result.identity.sessions_revoked" || res.Text.Args["n"] != "2" || res.Text.Args["account"] != "bob" {
		t.Fatalf("result %+v", res)
	}
	for _, tok := range []string{tok1, tok2} {
		if _, err := w.CTL.Identity.Bearer(context.Background(), tok, "control-service", "web"); err == nil {
			t.Fatal("a revoked token still signs in")
		}
	}
	var l api.SessionListResult
	if e := webCall(w, a1, api.OpIdentitySessionList, api.SessionListParams{}, &l); e != nil || len(l.Sessions) != 1 {
		t.Fatalf("alice's own session: %v %+v", e, l)
	}
	if e := webCall(w, a1, api.OpIdentitySessionRevokeAll, api.SessionRevokeAllParams{Account: "nobody"}, nil); e == nil || e.Code != api.CodeNotFound {
		t.Fatalf("an unknown account: %v", e)
	}
	if e := webCall(w, a1, api.OpIdentitySessionRevokeAll, api.SessionRevokeAllParams{}, nil); e == nil || e.Code != api.CodeInvalid {
		t.Fatalf("no account named: %v", e)
	}
}

// service.create from the web: a permitted account creates a plain
// service with the click confirmation; without it, or without the rule,
// it is refused. service.adopt needs the held confirmation.
func TestServiceCreateFromWeb(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	const pw = "a long enough password"
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "bob", Password: pw}, nil)
	_, b := login(t, w, "bob", pw)
	spec := api.ServiceSpec{Name: "site",
		Runtime: api.RuntimeSpec{Kind: "systemd", Systemd: &api.SystemdSpec{Exec: api.ServiceExec{Argv: []string{"/aircreach/services/site/run"}}}}}
	if e := webCall(w, b, api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil); e == nil || e.Code != api.CodeDenied {
		t.Fatalf("bob created without a rule: %v", e)
	}
	w.Permit("bob", "service.create")
	_, b = login(t, w, "bob", pw)
	raw, _ := json.Marshal(api.ServiceCreateParams{ServiceSpec: spec})
	var last api.Response
	w.CTL.Dispatcher.Dispatch(context.Background(), b, "web-noconfirm", api.Request{ID: "1", Op: api.OpServiceCreate, Params: raw, Contract: w.CTL.Dispatcher.Contract}, func(r api.Response) bool {
		last = r
		return true
	})
	if last.Error == nil || last.Error.Code != api.CodeInvalid {
		t.Fatalf("created without the confirmation: %+v", last)
	}
	if d := w.CTL.Dispatcher.Ops[api.OpServiceCreate]; d.Confirm != api.ConfirmStandard {
		t.Fatalf("create confirm %s", d.Confirm)
	}
	if e := webCall(w, b, api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil); e != nil {
		t.Fatal(e)
	}
	var si api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "site"}, &si)
	if si.Name != "site" || si.Origin != "managed" || si.Installed || si.ChangedAt == 0 {
		t.Fatalf("created %+v", si)
	}
	if d := w.CTL.Dispatcher.Ops[api.OpServiceAdopt]; d.Confirm != api.ConfirmCritical {
		t.Fatalf("adopt confirm %s", d.Confirm)
	}
}

// A runtime phase change the reconcile pass observes is an event of the
// merged stream (service.phase_changed: what /api/events pushes) and
// moves the service's changed_at.
func TestServicePhaseChangedEvent(t *testing.T) {
	t.Parallel()
	clk := &hostfake.Clock{}
	clk.Set(time.Now())
	w := world.NewWith(t, world.Options{Clock: clk})
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	ctx := context.Background()
	w.Pass(ctx)
	var before api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "web"}, &before)
	if before.ChangedAt == 0 {
		t.Fatalf("changed_at %+v", before)
	}
	clk.Set(clk.Now().Add(90 * time.Second))
	_, _ = w.Units.Stop(ctx, "web.service") // behind airctl's back
	w.Pass(ctx)
	w.Pass(ctx) // a second pass of the same phase announces nothing
	var es []api.Event
	w.Must("bob", api.OpSystemEvents, api.EventsParams{Limit: 1000}, &es)
	var got []api.ServicePhaseChange
	for _, e := range es {
		if e.Kind == api.EventServicePhaseChanged && e.Subject == "web" {
			var c api.ServicePhaseChange
			if err := json.Unmarshal([]byte(e.Data), &c); err != nil {
				t.Fatal(err)
			}
			got = append(got, c)
		}
	}
	if len(got) != 1 || got[0].Previous != before.Phase || got[0].Phase == before.Phase {
		t.Fatalf("phase events %+v (was %s)", got, before.Phase)
	}
	var after api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "web"}, &after)
	if after.ChangedAt <= before.ChangedAt {
		t.Fatalf("changed_at %d -> %d", before.ChangedAt, after.ChangedAt)
	}
	var l api.ServiceListResult
	w.Must("bob", api.OpServiceList, api.Empty{}, &l)
	if len(l.Services) != 1 || l.Services[0].ChangedAt != after.ChangedAt {
		t.Fatalf("list changed_at %+v", l.Services)
	}
}

// The contract's kill signals are the ones the Docker backend sends; a
// console request built for another contract is refused with its own
// code.
func TestContractCodes(t *testing.T) {
	t.Parallel()
	if !reflect.DeepEqual(docker.Signals, api.ExtKillSignals) {
		t.Fatalf("signals %v, contract %v", docker.Signals, api.ExtKillSignals)
	}
	w := world.New(t)
	const pw = "a long enough password"
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "bob", Password: pw}, nil)
	_, b := login(t, w, "bob", pw)
	var last api.Response
	w.CTL.Dispatcher.Dispatch(context.Background(), b, "web-old", api.Request{ID: "1", Op: api.OpIdentityWhoami, Params: json.RawMessage("{}"), Contract: "old"}, func(r api.Response) bool {
		last = r
		return true
	})
	if last.Error == nil || last.Error.Code != api.CodeContract {
		t.Fatalf("another contract: %+v", last.Error)
	}
}
