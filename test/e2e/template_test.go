package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// putNotice replaces the managed-template notice (as an older build, or a crash
// between a reset and its decision, left it).
func putNotice(t *testing.T, w *world.World, n ctlport.TemplateNotice) {
	t.Helper()
	if err := w.CTLDB.Write(context.Background(), func(tx ctlport.Tx) error { return tx.PutTemplateNotice(n) }); err != nil {
		t.Fatal(err)
	}
}

func templateShow(t *testing.T, w *world.World) api.AccessTemplateResult {
	t.Helper()
	var r api.AccessTemplateResult
	w.Must("alice", api.OpAccessTemplateShow, api.Empty{}, &r)
	return r
}

func unreadOf(t *testing.T, w *world.World, as string) int64 {
	t.Helper()
	var c api.NotifyCountResult
	w.Must(as, api.OpNotifyCount, api.Empty{}, &c)
	return c.Unread
}

// TestTemplateChangeNotifiesOnly: a managed template of user the notice
// does not hold yet (as after an upgrade that changed it) is announced to
// the administrators once, and the version in effect stays: adopting the
// template is an administrator's reset. Dismissing it ends the
// notification for every administrator; the next start stays quiet.
func TestTemplateChangeNotifiesOnly(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	ctx := context.Background()
	d := authz.RuleDigest(authz.MemberTemplate())
	// a fresh database holds its own template, adopted: nothing to say
	if f := templateShow(t, w); f.Digest != d || f.State != ctlport.TemplateAdopted || f.DecidedBy != "airctl" || f.Version != 1 {
		t.Fatalf("fresh notice %+v", f)
	}
	if err := w.CTL.Policy.CheckTemplate(ctx); err != nil || len(topicNotices(t, w, "alice", "access.template_changed")) != 0 {
		t.Fatalf("unchanged template: %v", err)
	}
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: 1, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"host_user.list", "group.list"}, Fields: api.AllFields()}}}, nil)
	older := ctlport.TemplateNotice{Digest: "an-older-template", Version: 1, State: ctlport.TemplateAdopted, DecidedBy: "airctl"}
	putNotice(t, w, older)
	for range 2 {
		if err := w.CTL.Policy.CheckTemplate(ctx); err != nil {
			t.Fatal(err)
		}
		putNotice(t, w, older) // a crash before the notice was stored repeats the check
	}
	if err := w.CTL.Policy.CheckTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	got := topicNotices(t, w, "alice", "access.template_changed")
	if len(got) != 1 || got[0].Count != 1 || !strings.HasPrefix(got[0].Body.Args["added"], "cert.list, cert.show, gateway.site.list, ") || got[0].Body.Args["version"] != "2" {
		t.Fatalf("notices %+v", got)
	}
	if len(topicNotices(t, w, "bob", "access.template_changed")) != 0 {
		t.Error("a non-admin was told")
	}
	f := templateShow(t, w)
	if f.Digest != d || f.State != ctlport.TemplatePending || f.Version != 2 || f.CurrentVersion != 2 || len(f.Added) == 0 || f.Added[0] != "cert.list" {
		t.Fatalf("pending notice %+v", f)
	}
	if r := roleShow(t, w, "member"); r.Role.Version != 2 || r.Current.Source != "edit" {
		t.Fatalf("the change touched user: %+v", r)
	}
	// one per start that found the template pending (here three)
	if n := ctlEventCount(t, w, api.EventAccessTemplateChanged); n != 3 {
		t.Fatalf("%d access.template_changed events", n)
	}
	// dismissing: only the current template, only once, for everyone
	if err := w.As("bob", api.OpAccessTemplateDismiss, api.AccessTemplateDismissParams{Digest: d}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob dismissed: %v", err)
	}
	if err := w.As("alice", api.OpAccessTemplateDismiss, api.AccessTemplateDismissParams{Digest: "an-older-template"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("dismissing another template: %v", err)
	}
	before := unreadOf(t, w, "alice")
	w.Must("alice", api.OpAccessTemplateDismiss, api.AccessTemplateDismissParams{Digest: d}, nil)
	if f := templateShow(t, w); f.State != ctlport.TemplateDismissed || f.DecidedBy != "alice" || f.DecidedAt == 0 {
		t.Fatalf("dismissed notice %+v", f)
	}
	if len(topicNotices(t, w, "alice", "access.template_changed")) != 0 || unreadOf(t, w, "alice") != before-1 {
		t.Fatal("the notification outlived the dismissal")
	}
	if err := w.As("alice", api.OpAccessTemplateDismiss, api.AccessTemplateDismissParams{Digest: d}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("dismissed twice: %v", err)
	}
	if n := ctlEventCount(t, w, api.EventAccessTemplateChanged); n != 4 {
		t.Fatalf("%d access.template_changed events after the dismissal", n)
	}
	// the next start is quiet and the notification stays ended
	if err := w.CTL.Policy.CheckTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	if len(topicNotices(t, w, "alice", "access.template_changed")) != 0 || ctlEventCount(t, w, api.EventAccessTemplateChanged) != 4 {
		t.Fatal("a dismissed template came back")
	}
}

// TestTemplateAdoptedByReset: a reset of user to the pending template
// adopts it and ends the notification; a crash between the reset and the
// decision is adopted by the next start.
func TestTemplateAdoptedByReset(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	ctx := context.Background()
	d := authz.RuleDigest(authz.MemberTemplate())
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: 1, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"host_user.list"}, Fields: api.AllFields()}}}, nil)
	putNotice(t, w, ctlport.TemplateNotice{Digest: "an-older-template", State: ctlport.TemplateAdopted})
	if err := w.CTL.Policy.CheckTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	// a dry run decides nothing
	w.Must("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "member", ExpectVersion: 2, DryRun: true}, nil)
	if f := templateShow(t, w); f.State != ctlport.TemplatePending {
		t.Fatalf("a dry run decided: %+v", f)
	}
	w.Must("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "member", ExpectVersion: 2}, nil)
	if f := templateShow(t, w); f.State != ctlport.TemplateAdopted || f.DecidedBy != "alice" || f.CurrentVersion != 3 {
		t.Fatalf("after the reset %+v", f)
	}
	if len(topicNotices(t, w, "alice", "access.template_changed")) != 0 {
		t.Fatal("the notification outlived the adoption")
	}
	// a crash after the reset committed, before the decision
	putNotice(t, w, ctlport.TemplateNotice{Digest: d, Version: 2, State: ctlport.TemplatePending})
	if err := w.CTL.Policy.CheckTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	if f := templateShow(t, w); f.State != ctlport.TemplateAdopted || f.DecidedBy != "alice" {
		t.Fatalf("not adopted at start: %+v", f)
	}
	// a crash after a decision committed, before its notification ended:
	// the next start ends it
	key := "access.template.member:" + d
	if err := w.CTL.Notify.Emit(ctx, dn.SignalFromDraft(dn.Draft{Topic: "access.template_changed", Severity: dn.Info, Subject: "member", Title: dn.T("notify.access.template_changed.title", "role", "member"),
		Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: key}, "")); err != nil {
		t.Fatal(err)
	}
	if len(topicNotices(t, w, "alice", "access.template_changed")) != 1 {
		t.Fatal("the notification did not open again")
	}
	if err := w.CTL.Policy.CheckTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	if len(topicNotices(t, w, "alice", "access.template_changed")) != 0 {
		t.Fatal("the start did not end the decided notice's notification")
	}
}
