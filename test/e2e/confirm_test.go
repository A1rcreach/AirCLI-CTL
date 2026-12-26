package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
)

// highRisk is the reviewed list of operations a web request must
// confirm by press-and-hold (api.ConfirmCritical): privilege changes,
// grants, sshd, removals and the multi-node trust and placement
// operations. Every other write is click-confirmed.
var highRisk = []string{
	"cert.delete", "cert.channel.revoke", "cert.remote_cli.revoke", "gateway.apply", "gateway.rollback", "gateway.site.delete",
	"group.delete", "group.member.remove",
	"identity.account.bind", "identity.account.delete", "identity.account.disable", "identity.account.unbind",
	"identity.group.delete",
	"identity.session.revoke_all",
	"jit.grant.request", "jit.grant.revoke",
	"access.grant.create", "access.grant.revoke",
	"access.role.delete", "access.role.edit", "access.role.reset", "access.role.rollback",
	"runtime.ext.docker.engine.set", "runtime.ext.docker.image.prune", "runtime.ext.docker.image.remove", "runtime.ext.docker.volume.remove",
	"secret.delete", "secret.prune",
	"service.adopt", "service.compose.set", "service.delete", "service.ext.docker.exec", "service.ext.docker.purge", "service.ext.kube.rollout.undo", "service.restore",
	"service.run_as.grant", "service.run_as.revoke", "service.sandbox.grant", "service.sandbox.revoke", "service.unit.apply",
	"setting.lock.clear", "setting.lock.set", "setting.system.set",
	"sshd.set", "sshkey.revoke",
	"sso.account.delete", "sso.key.rotate", "sso.oidc.client.create", "sso.oidc.client.delete", "sso.oidc.key.rotate",
	"system.control.rekey", "system.control.restart",
	"host_user.delete", "host_user.sudo.grant", "host_user.sudo.revoke",
	"node.desired.submit", "node.enroll", "node.hub.disable", "node.hub.enable", "node.join", "node.leave",
	"node.restore.create", "node.revoke", "node.sync.create", "node.token.create", "node.token.revoke",
	"notify.channel.delete", "notify.route.delete", "notify.silence.delete", "notify.inhibit.delete",
	"backup.target.delete", "backup.recovery_key.rotate", "backup.policy.delete", "backup.snapshot.delete",
}

func TestConfirmTable(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var got []string
	check := func(op string, internal, hold, write, confirmed bool) {
		if hold {
			got = append(got, op)
		}
		if !internal && (strings.HasSuffix(op, ".delete") || strings.HasSuffix(op, ".grant") || strings.HasPrefix(op, "host_user.sudo.")) && !hold {
			t.Errorf("%s must be hold-confirmed on the web", op)
		}
		if write != confirmed {
			t.Errorf("%s: confirmation does not fit its effect", op)
		}
	}
	// the host agent's operations export their tier in the operation table
	// (internal writes, which no account sends, have none); the control
	// plane's declare it in their definitions
	for op, def := range w.App.Ops {
		c := api.Ops[op].Confirm
		internal := def.Meta.Mode == access.ModeInternal
		check(string(op), internal, c == api.ConfirmCritical, def.Effect.Write() && !internal, c != api.ConfirmNone)
	}
	for op, def := range w.CTL.Dispatcher.Ops {
		internal := def.Meta.Mode == api.ModeInternal
		check(string(op), internal, def.Confirm == api.ConfirmCritical, def.Effect == ctlmodule.Write, def.Confirm != api.ConfirmNone)
	}
	sort.Strings(got)
	want := slices.Sorted(slices.Values(highRisk))
	if !slices.Equal(got, want) {
		t.Fatalf("confirmed ops\n got %v\nwant %v", got, want)
	}
}

// TestReadOnlyWebOnly: the control plane enforces the read-only mode and
// the confirmation tiers on web requests of signed-in accounts, for its
// own operations and the host agent's it forwards alike; the CLI is bound by
// neither. Self-service operations (the caller's own settings and reading state)
// need no confirmation and stay allowed in the read-only mode.
func TestReadOnlyWebOnly(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	admin := ctlmodule.Caller{User: "alice", Via: "web"}
	call := func(op api.Op, params, confirm string) *api.Error {
		var last api.Response
		w.CTL.Dispatcher.Dispatch(context.Background(), admin, "rid", api.Request{ID: "1", Op: op, Params: []byte(params), Confirm: confirm, Contract: w.CTL.Dispatcher.Contract}, func(r api.Response) bool {
			last = r
			return true
		})
		return last.Error
	}
	const sysSet = `{"key":"cert.notice_days","value":30}`
	const theme = `{"key":"ui.theme","value":"light"}`
	// a forwarded daemon write needs its exported tier, a CTL write its own
	if e := call(api.OpServiceMonitorScan, "{}", ""); world.Code(e) != api.CodeInvalid {
		t.Fatalf("forwarded web write without confirmation: %+v", e)
	}
	if e := call(api.OpServiceMonitorScan, "{}", "standard:"+string(api.OpServiceMonitorScan)); e != nil {
		t.Fatalf("confirmed forwarded web write: %+v", e)
	}
	if e := call(api.OpSettingSystemSet, sysSet, "standard:"+string(api.OpSettingSystemSet)); world.Code(e) != api.CodeInvalid {
		t.Fatalf("web write with the wrong tier: %+v", e)
	}
	if e := call(api.OpSettingSystemSet, sysSet, "critical:"+string(api.OpSettingSystemSet)); e != nil {
		t.Fatalf("confirmed web write: %+v", e)
	}
	for _, p := range []struct {
		op     api.Op
		params string
	}{{api.OpNotifyReadAll, "{}"}, {api.OpSettingSet, theme}} {
		if e := call(p.op, p.params, ""); e != nil {
			t.Fatalf("self-service web write %s without confirmation: %+v", p.op, e)
		}
	}
	w.CTL.Dispatcher.WebReadOnly = true
	if e := call(api.OpServiceMonitorScan, "{}", "standard:"+string(api.OpServiceMonitorScan)); world.Code(e) != api.CodeDenied {
		t.Errorf("forwarded web write in read-only mode: %+v", e)
	}
	if e := call(api.OpSettingSystemSet, sysSet, "critical:"+string(api.OpSettingSystemSet)); world.Code(e) != api.CodeDenied {
		t.Errorf("web write in read-only mode: %+v", e)
	}
	if e := call(api.OpNotifyReadAll, "{}", ""); e != nil {
		t.Errorf("self-service web write in read-only mode: %+v", e)
	}
	if e := call(api.OpSettingSet, theme, ""); e != nil {
		t.Errorf("self-service setting in read-only mode: %+v", e)
	}
	if e := call(api.OpNotifyCount, "{}", ""); e != nil {
		t.Errorf("web read in read-only mode: %+v", e)
	}
	if e := call(api.OpGatewayStatus, "{}", ""); e != nil {
		t.Errorf("forwarded web read in read-only mode: %+v", e)
	}
	w.Must("alice", api.OpServiceMonitorScan, api.MonitorScanParams{All: true}, nil)
	w.Must("alice", api.OpSettingSystemSet, api.SettingSetParams{Key: "cert.notice_days", Value: []byte("40")}, nil)
}
