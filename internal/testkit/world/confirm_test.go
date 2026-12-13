package world

import (
	"slices"
	"sort"
	"strings"
	"testing"

	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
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
	// the daemon's operations and the control plane's
	for op, def := range w.App.Ops {
		check(string(op), def.Confirm == module.ConfirmHold, def.Effect.Write(), def.Confirm != module.ConfirmNone)
	}
	for op, def := range w.CTL.Dispatcher.Ops {
		check(string(op), def.Confirm == ctlmodule.ConfirmHold, def.Effect == ctlmodule.Write, def.Confirm != ctlmodule.ConfirmNone)
	}
	sort.Strings(got)
	if !slices.Equal(got, highRisk) {
		t.Fatalf("confirmed ops\n got %v\nwant %v", got, highRisk)
	}
}
