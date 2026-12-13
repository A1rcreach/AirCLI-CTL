package world

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// TestFactoryChangeNotifiesOnly: a factory template of user the database
// has not noted yet (as after an upgrade that changed it) is announced to
// the administrators once, and the version in effect stays: adopting the
// template is an administrator's reset.
func TestFactoryChangeNotifiesOnly(t *testing.T) {
	w := New(t)
	ctx := context.Background()
	note := func(d string) {
		t.Helper()
		if err := w.CTLDB.Write(ctx, func(tx ctlport.Tx) error { return tx.NoteFactory(d) }); err != nil {
			t.Fatal(err)
		}
	}
	notices := func(as string) []api.NotificationInfo {
		t.Helper()
		var r api.NotifyListResult
		w.Must(as, api.OpNotifyList, api.NotifyListParams{}, &r)
		var out []api.NotificationInfo
		for _, n := range r.Notifications {
			if n.Topic == "policy.factory" {
				out = append(out, n)
			}
		}
		return out
	}
	// an unchanged template says nothing
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil || len(notices("alice")) != 0 {
		t.Fatalf("unchanged template: %v %v", err, notices("alice"))
	}
	w.Must("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "user", ExpectVersion: 1, Rules: []api.RoleRule{{Ops: []string{"user.list", "group.list"}}}}, nil)
	note("an-older-template")
	for range 2 {
		if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
			t.Fatal(err)
		}
		note("an-older-template") // a crash before the digest was noted repeats the check
	}
	got := notices("alice")
	if len(got) != 1 || !strings.Contains(got[0].Body, "adds: cert.list, cert.show, gateway.site.list") || !strings.Contains(got[0].Body, "--expect-version 2") {
		t.Fatalf("notices %+v", got)
	}
	if len(notices("bob")) != 0 {
		t.Error("a non-admin was told")
	}
	if r := roleShow(t, w, "user"); r.Role.Version != 2 || r.Current.Source != "edit" {
		t.Fatalf("the change touched user: %+v", r)
	}
	// noted now: the next start is quiet
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
		t.Fatal(err)
	}
	_ = w.CTLDB.Read(ctx, func(tx ctlport.Tx) error {
		if d, err := tx.FactoryNoted(); err != nil || d != policy.Digest(policy.UserFactory()) {
			t.Errorf("noted digest %q %v", d, err)
		}
		return nil
	})
	if got := notices("alice"); len(got) != 1 || got[0].Count != 1 {
		t.Errorf("notices after the digest was noted %+v", got)
	}
}
