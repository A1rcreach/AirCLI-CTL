package world

import (
	"context"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
)

// highRisk is the reviewed list of operations a web request must
// confirm by press-and-hold (module.ConfirmHold): privilege changes,
// approvals, sshd and removals. Every other write is click-confirmed.
var highRisk = []string{
	"cert.delete", "cert.remote.revoke", "gateway.apply", "gateway.install", "gateway.restart", "gateway.site.delete", "gateway.uninstall",
	"group.delete", "group.remove_member",
	"identity.account.bind", "identity.account.delete", "identity.account.disable", "identity.account.role.add", "identity.account.role.remove", "identity.account.unbind",
	"identity.oidc.client.create", "identity.oidc.client.delete", "identity.oidc.key.rotate",
	"policy.role.delete", "policy.role.edit", "policy.role.reset", "policy.role.rollback",
	"secret.delete", "secret.prune",
	"service.delete",
	"service.run_as.approve", "service.run_as.revoke", "service.sandbox.approve", "service.sandbox.revoke",
	"sshd.set", "sshkey.revoke", "system.ctl.rekey", "system.ctl.restart", "system.link.rotate", "system.settings.set",
	"user.delete", "user.sudo.grant", "user.sudo.revoke",
}

func TestConfirmTable(t *testing.T) {
	w := New(t)
	var got []string
	check := func(op string, hold, write, confirmed bool) {
		if hold {
			got = append(got, op)
		}
		if (strings.HasSuffix(op, ".delete") || strings.HasSuffix(op, ".approve") || strings.HasPrefix(op, "user.sudo.")) && !hold {
			t.Errorf("%s must be hold-confirmed on the web", op)
		}
		if write != confirmed {
			t.Errorf("%s: confirmation does not fit its effect", op)
		}
	}
	// the daemon's operations export their tier in the operation table
	// (link-only writes, which no account sends, have none); the control
	// plane's declare it in their definitions
	for op, def := range w.App.Ops {
		c := api.Ops[op].Confirm
		check(string(op), c == api.ConfirmHold, def.Effect.Write() && def.Class != access.LinkOnly, c != api.ConfirmNone)
	}
	for op, def := range w.CTL.Dispatcher.Ops {
		check(string(op), def.Confirm == ctlmodule.ConfirmHold, def.Effect == ctlmodule.Write, def.Confirm != ctlmodule.ConfirmNone)
	}
	sort.Strings(got)
	if !slices.Equal(got, highRisk) {
		t.Fatalf("confirmed ops\n got %v\nwant %v", got, highRisk)
	}
}

// TestReadOnlyWebOnly: the control plane enforces the read-only mode and
// the confirmation tiers on web requests of signed-in accounts, for its
// own operations and the daemon's it forwards alike; the CLI is bound by
// neither.
func TestReadOnlyWebOnly(t *testing.T) {
	w := New(t)
	admin := ctlmodule.Caller{User: "alice", Roles: []string{"admin"}, Via: "web"}
	call := func(op api.Op, confirm string) *api.Error {
		var last api.Response
		w.CTL.Dispatcher.Dispatch(context.Background(), admin, "rid", api.Request{ID: "1", Op: op, Params: []byte("{}"), Confirm: confirm}, func(r api.Response) bool {
			last = r
			return true
		})
		return last.Error
	}
	// a forwarded daemon write needs its exported tier, a CTL write its own
	if e := call(api.OpMonitorScan, ""); Code(e) != api.CodeInvalid {
		t.Fatalf("forwarded web write without confirmation: %+v", e)
	}
	if e := call(api.OpMonitorScan, "click:"+string(api.OpMonitorScan)); e != nil {
		t.Fatalf("confirmed forwarded web write: %+v", e)
	}
	if e := call(api.OpNotifyReadAll, "click:"+string(api.OpNotifyReadAll)); e != nil {
		t.Fatalf("confirmed web write: %+v", e)
	}
	w.CTL.Dispatcher.WebReadOnly = true
	for _, op := range []api.Op{api.OpMonitorScan, api.OpNotifyReadAll} {
		if e := call(op, "click:"+string(op)); Code(e) != api.CodeDenied {
			t.Errorf("web write %s in read-only mode: %+v", op, e)
		}
	}
	if e := call(api.OpNotifyCount, ""); e != nil {
		t.Errorf("web read in read-only mode: %+v", e)
	}
	if e := call(api.OpGatewayStatus, ""); e != nil {
		t.Errorf("forwarded web read in read-only mode: %+v", e)
	}
	w.Must("alice", api.OpMonitorScan, api.Empty{}, nil)
	w.Must("alice", api.OpNotifyReadAll, api.Empty{}, nil)
}
