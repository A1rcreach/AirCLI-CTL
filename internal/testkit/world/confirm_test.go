package world

import (
	"slices"
	"sort"
	"strings"
	"testing"
)

// sensitive is the reviewed list of operations a web request must
// confirm (OpDef.Confirm): privilege changes, approvals, sshd and
// deletions. Changing an op's Confirm flag means changing this list.
var sensitive = []string{
	"group.delete", "group.remove_member",
	"policy.grant", "policy.revoke", "policy.set_admin_groups", "policy.set_admin_users",
	"secret.delete", "secret.prune",
	"service.delete", "service.restore",
	"service.run_as.approve", "service.run_as.revoke", "service.sandbox.approve", "service.sandbox.revoke",
	"sshd.set", "sshkey.revoke",
	"user.delete", "user.sudo.grant", "user.sudo.revoke",
}

func TestConfirmTable(t *testing.T) {
	w := New(t)
	var got []string
	for op, def := range w.App.Ops {
		if def.Confirm {
			got = append(got, string(op))
		}
		name := string(op)
		if (strings.HasSuffix(name, ".delete") || strings.HasSuffix(name, ".approve") || strings.HasPrefix(name, "user.sudo.")) && !def.Confirm {
			t.Errorf("%s must be confirmed on the web", op)
		}
		if def.Confirm && !def.Effect.Write() {
			t.Errorf("%s is confirmed but writes nothing", op)
		}
	}
	sort.Strings(got)
	if !slices.Equal(got, sensitive) {
		t.Fatalf("confirmed ops\n got %v\nwant %v", got, sensitive)
	}
}
