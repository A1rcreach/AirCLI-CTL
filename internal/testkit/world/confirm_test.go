package world

import (
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
)

// highRisk is the reviewed list of operations a web request must
// confirm by press-and-hold (module.ConfirmHold): privilege changes,
// approvals, sshd and removals. Every other write is click-confirmed.
var highRisk = []string{
	"gateway.apply", "gateway.restart", "gateway.site.delete",
	"group.delete", "group.remove_member",
	"identity.account.bind", "identity.account.delete", "identity.account.disable", "identity.account.set_role", "identity.account.unbind",
	"identity.oidc.client.create", "identity.oidc.client.delete", "identity.oidc.key.rotate",
	"policy.grant", "policy.revoke", "policy.role.delete",
	"secret.delete", "secret.prune",
	"service.delete",
	"service.run_as.approve", "service.run_as.revoke", "service.sandbox.approve", "service.sandbox.revoke",
	"sshd.set", "sshkey.revoke", "system.ctl.restart", "system.link.rotate", "system.settings.set",
	"user.delete", "user.sudo.grant", "user.sudo.revoke",
}

func TestConfirmTable(t *testing.T) {
	w := New(t)
	var got []string
	for op, def := range w.App.Ops {
		if def.Confirm == module.ConfirmHold {
			got = append(got, string(op))
		}
		name := string(op)
		if (strings.HasSuffix(name, ".delete") || strings.HasSuffix(name, ".approve") || strings.HasPrefix(name, "user.sudo.")) && def.Confirm != module.ConfirmHold {
			t.Errorf("%s must be hold-confirmed on the web", op)
		}
		if def.Effect.Write() != (def.Confirm != module.ConfirmNone) {
			t.Errorf("%s: tier %s does not fit effect %s", op, def.Confirm, def.Effect)
		}
	}
	sort.Strings(got)
	if !slices.Equal(got, highRisk) {
		t.Fatalf("confirmed ops\n got %v\nwant %v", got, highRisk)
	}
}
