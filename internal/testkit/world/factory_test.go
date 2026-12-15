package world

import (
	"context"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// putNotice replaces the factory notice (as an older build, or a crash
// between a reset and its decision, left it).
func putNotice(t *testing.T, w *World, n policy.FactoryNotice) {
	t.Helper()
	if err := w.CTLDB.Write(context.Background(), func(tx ctlport.Tx) error { return tx.PutFactoryNotice(n) }); err != nil {
		t.Fatal(err)
	}
}

func factoryShow(t *testing.T, w *World) api.PolicyFactoryResult {
	t.Helper()
	var r api.PolicyFactoryResult
	w.Must("alice", api.OpPolicyFactoryShow, api.Empty{}, &r)
	return r
}

func unreadOf(t *testing.T, w *World, as string) int64 {
	t.Helper()
	var c api.NotifyCountResult
	w.Must(as, api.OpNotifyCount, api.Empty{}, &c)
	return c.Unread
}

// TestFactoryChangeNotifiesOnly: a factory template of user the notice
// does not hold yet (as after an upgrade that changed it) is announced to
// the administrators once, and the version in effect stays: adopting the
// template is an administrator's reset. Dismissing it ends the
// notification for every administrator; the next start stays quiet.
func TestFactoryChangeNotifiesOnly(t *testing.T) {
	w := New(t)
	ctx := context.Background()
	d := policy.Digest(policy.UserFactory())
	// a fresh database holds its own template, adopted: nothing to say
	if f := factoryShow(t, w); f.Digest != d || f.State != policy.FactoryAdopted || f.DecidedBy != "airctl" || f.Version != 1 {
		t.Fatalf("fresh notice %+v", f)
	}
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil || len(topicNotices(t, w, "alice", "policy.factory")) != 0 {
		t.Fatalf("unchanged template: %v", err)
	}
	w.Must("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "user", ExpectVersion: 1, Rules: []api.RoleRule{{Ops: []string{"user.list", "group.list"}}}}, nil)
	older := policy.FactoryNotice{Digest: "an-older-template", Version: 1, State: policy.FactoryAdopted, DecidedBy: "airctl"}
	putNotice(t, w, older)
	for range 2 {
		if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
			t.Fatal(err)
		}
		putNotice(t, w, older) // a crash before the notice was stored repeats the check
	}
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
		t.Fatal(err)
	}
	got := topicNotices(t, w, "alice", "policy.factory")
	if len(got) != 1 || got[0].Count != 1 || !strings.Contains(got[0].Body, "adds: cert.list, cert.show, gateway.site.list") || !strings.Contains(got[0].Body, "--expect-version 2") {
		t.Fatalf("notices %+v", got)
	}
	if len(topicNotices(t, w, "bob", "policy.factory")) != 0 {
		t.Error("a non-admin was told")
	}
	f := factoryShow(t, w)
	if f.Digest != d || f.State != policy.FactoryPending || f.Version != 2 || f.CurrentVersion != 2 || len(f.Added) == 0 || f.Added[0] != "cert.list" {
		t.Fatalf("pending notice %+v", f)
	}
	if r := roleShow(t, w, "user"); r.Role.Version != 2 || r.Current.Source != "edit" {
		t.Fatalf("the change touched user: %+v", r)
	}
	// one per start that found the template pending (here three)
	if n := w.ctlEvents(t, api.EventPolicyFactoryChanged); n != 3 {
		t.Fatalf("%d policy.factory_changed events", n)
	}
	// dismissing: only the current template, only once, for everyone
	if err := w.As("bob", api.OpPolicyFactoryDismiss, api.PolicyFactoryDismissParams{Digest: d}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("bob dismissed: %v", err)
	}
	if err := w.As("alice", api.OpPolicyFactoryDismiss, api.PolicyFactoryDismissParams{Digest: "an-older-template"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("dismissing another template: %v", err)
	}
	before := unreadOf(t, w, "alice")
	w.Must("alice", api.OpPolicyFactoryDismiss, api.PolicyFactoryDismissParams{Digest: d}, nil)
	if f := factoryShow(t, w); f.State != policy.FactoryDismissed || f.DecidedBy != "alice" || f.DecidedAt == 0 {
		t.Fatalf("dismissed notice %+v", f)
	}
	if len(topicNotices(t, w, "alice", "policy.factory")) != 0 || unreadOf(t, w, "alice") != before-1 {
		t.Fatal("the notification outlived the dismissal")
	}
	if err := w.As("alice", api.OpPolicyFactoryDismiss, api.PolicyFactoryDismissParams{Digest: d}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("dismissed twice: %v", err)
	}
	if n := w.ctlEvents(t, api.EventPolicyFactoryChanged); n != 4 {
		t.Fatalf("%d policy.factory_changed events after the dismissal", n)
	}
	// the next start is quiet and the notification stays ended
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
		t.Fatal(err)
	}
	if len(topicNotices(t, w, "alice", "policy.factory")) != 0 || w.ctlEvents(t, api.EventPolicyFactoryChanged) != 4 {
		t.Fatal("a dismissed template came back")
	}
}

// TestFactoryAdoptedByReset: a reset of user to the pending template
// adopts it and ends the notification; a crash between the reset and the
// decision is adopted by the next start.
func TestFactoryAdoptedByReset(t *testing.T) {
	w := New(t)
	ctx := context.Background()
	d := policy.Digest(policy.UserFactory())
	w.Must("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "user", ExpectVersion: 1, Rules: []api.RoleRule{{Ops: []string{"user.list"}}}}, nil)
	putNotice(t, w, policy.FactoryNotice{Digest: "an-older-template", State: policy.FactoryAdopted})
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
		t.Fatal(err)
	}
	// a dry run decides nothing
	w.Must("alice", api.OpPolicyRoleReset, api.PolicyRoleResetParams{Name: "user", ExpectVersion: 2, DryRun: true}, nil)
	if f := factoryShow(t, w); f.State != policy.FactoryPending {
		t.Fatalf("a dry run decided: %+v", f)
	}
	w.Must("alice", api.OpPolicyRoleReset, api.PolicyRoleResetParams{Name: "user", ExpectVersion: 2}, nil)
	if f := factoryShow(t, w); f.State != policy.FactoryAdopted || f.DecidedBy != "alice" || f.CurrentVersion != 3 {
		t.Fatalf("after the reset %+v", f)
	}
	if len(topicNotices(t, w, "alice", "policy.factory")) != 0 {
		t.Fatal("the notification outlived the adoption")
	}
	// a crash after the reset committed, before the decision
	putNotice(t, w, policy.FactoryNotice{Digest: d, Version: 2, State: policy.FactoryPending})
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
		t.Fatal(err)
	}
	if f := factoryShow(t, w); f.State != policy.FactoryAdopted || f.DecidedBy != "alice" {
		t.Fatalf("not adopted at start: %+v", f)
	}
	// a crash after a decision committed, before its notification ended:
	// the next start ends it
	key := "policy.factory.user:" + d
	if err := w.CTL.Notify.Notify(ctx, dn.Draft{Topic: "policy.factory", Severity: dn.Info, Subject: "user", Title: "t", Body: "b",
		Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: key}, ""); err != nil {
		t.Fatal(err)
	}
	if len(topicNotices(t, w, "alice", "policy.factory")) != 1 {
		t.Fatal("the notification did not open again")
	}
	if err := w.CTL.Policy.CheckFactory(ctx); err != nil {
		t.Fatal(err)
	}
	if len(topicNotices(t, w, "alice", "policy.factory")) != 0 {
		t.Fatal("the start did not end the decided notice's notification")
	}
}
