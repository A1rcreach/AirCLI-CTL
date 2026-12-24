package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"

	ctldn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

func notifyAdmins(w *world.World, key string) {
	w.App.Scheduler.Notify.Notify(context.Background(), api.NotifyDraft{Topic: "test.topic", Severity: api.NotifyWarn, Subject: "s",
		Title: api.T("notify.test.topic.title"), Body: api.T("notify.test.topic.body", "detail", "details"), Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, DedupeKey: key})
}

func unread(t *testing.T, w *world.World, user string) int64 {
	t.Helper()
	var r api.NotifyCountResult
	w.Must(user, api.OpNotifyCount, api.Empty{}, &r)
	return r.Unread
}

func list(t *testing.T, w *world.World, user string) []api.NotificationInfo {
	t.Helper()
	var r api.NotifyListResult
	w.Must(user, api.OpNotifyList, api.NotifyListParams{}, &r)
	return r.Notifications
}

// Notify acceptance 1–3: per-reader read marks, audience visibility
// without existence leaks, deduplication that resurfaces as unread.
func TestNotifyInbox(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Accounts.AddUser("dave")
	w.Account("dave", "admin", "dave")
	notifyAdmins(w, "")
	if unread(t, w, "alice") != 1 || unread(t, w, "dave") != 1 || unread(t, w, "bob") != 0 {
		t.Fatal("admins audience")
	}
	id := list(t, w, "alice")[0].ID
	var m api.NotifyMarkResult
	w.Must("alice", api.OpNotifyRead, api.NotifyIDsParams{IDs: []int64{id}}, &m)
	if m.Changed != 1 || unread(t, w, "alice") != 0 || unread(t, w, "dave") != 1 {
		t.Fatalf("read marks are per reader: %+v", m)
	}
	w.Must("bob", api.OpNotifyRead, api.NotifyIDsParams{IDs: []int64{id, 9999}}, &m)
	if m.Changed != 0 || len(list(t, w, "bob")) != 0 {
		t.Fatal("bob touched an admins notification")
	}
	var who api.WhoamiResult
	w.Must("dave", api.OpIdentityWhoami, api.Empty{}, &who)
	if who.Unread != 1 {
		t.Fatalf("whoami unread %d", who.Unread)
	}

	for i := 0; i < 50; i++ {
		notifyAdmins(w, "same")
	}
	var dedup *api.NotificationInfo
	for _, n := range list(t, w, "alice") {
		if n.Count == 50 {
			n := n
			dedup = &n
		}
	}
	if dedup == nil || len(list(t, w, "alice")) != 2 {
		t.Fatalf("dedupe: %+v", list(t, w, "alice"))
	}
	w.Must("alice", api.OpNotifyReadAll, api.Empty{}, &m)
	if unread(t, w, "alice") != 0 {
		t.Fatal("mark all read")
	}
	notifyAdmins(w, "same")
	if unread(t, w, "alice") != 1 {
		t.Fatal("a repeated notification must be unread again")
	}
	w.Must("alice", api.OpNotifyUnread, api.NotifyIDsParams{IDs: []int64{id}}, &m)
	if unread(t, w, "alice") != 2 {
		t.Fatal("mark unread")
	}

	// user and group audiences
	w.App.Scheduler.Notify.Notify(context.Background(), api.NotifyDraft{Topic: "t", Severity: api.NotifyInfo, Title: api.T("notify.t.title", "for", "bob"),
		Audience: api.NotifyAudience{Kind: string(ctldn.Account), Name: "bob"}})
	if l := list(t, w, "bob"); len(l) != 1 || l[0].Audience != "account:bob" {
		t.Fatalf("user audience: %+v", l)
	}
	if strings.Contains(listTitles(list(t, w, "alice")), "for bob") {
		t.Fatal("a user's notification is not the admins'")
	}
	// secrets never get in
	w.App.Scheduler.Notify.Notify(context.Background(), api.NotifyDraft{Topic: "t", Severity: api.NotifyInfo, Title: api.T("notify.t.title", "for", "x"),
		Body: api.T("notify.t.body", "detail", "password=hunter2hunter2"), Audience: api.NotifyAudience{Kind: api.NotifyAdmins}})
	if strings.Contains(listTitles(list(t, w, "alice")), "x|") {
		t.Fatal("secret-looking notification stored")
	}
}

func listTitles(ns []api.NotificationInfo) string {
	var b strings.Builder
	for _, n := range ns {
		b.WriteString(n.Title.Args["for"] + "|")
	}
	return b.String()
}

type failingSender struct{ calls int }

func (*failingSender) Kind() ctldn.ChannelKind { return ctldn.ChannelWebhook }
func (c *failingSender) Send(context.Context, ctldn.Channel, []byte, ctldn.DeliveryMessage) (ctlport.SendResult, error) {
	c.calls++
	return ctlport.SendResult{StatusCode: 503}, errors.New("webhook down")
}

// Notify acceptance 7: a failing channel never loses the notification nor
// fails the producer.
func TestNotifyChannelFailure(t *testing.T) {
	t.Parallel()
	snd := &failingSender{}
	w := world.NewWith(t, world.Options{
		ChannelSenders: map[ctldn.ChannelKind]ctlport.ChannelSender{ctldn.ChannelWebhook: snd},
	})
	var chInfo api.NotifyChannelInfo
	w.Must("alice", api.OpNotifyChannelCreate, api.NotifyChannelCreateParams{
		Name:   "ops-hook",
		Kind:   "webhook",
		Config: json.RawMessage(`{"url":"https://hooks.example.com/alert"}`),
	}, &chInfo)
	var rtInfo api.NotifyRouteInfo
	w.Must("alice", api.OpNotifyRouteCreate, api.NotifyRouteCreateParams{
		Name:       "default-route",
		Priority:   100,
		ChannelIDs: []string{chInfo.ID},
	}, &rtInfo)
	notifyAdmins(w, "k")
	notifyAdmins(w, "k")
	w.Sync()
	if err := w.CTL.Notify.ProcessDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	if snd.calls != 1 {
		t.Fatalf("delivered %d times (only new notifications are delivered)", snd.calls)
	}
	if unread(t, w, "alice") != 1 {
		t.Fatal("not stored")
	}
}

// Producers are wired: a new monitor finding reaches the admins' inbox.
func TestMonitorFindingNotifiesAdmins(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	_ = w.Files.EnsureDir(world.Root+"/services/stray", layout.ServiceMode, 0, 0)
	scan(t, w)
	scan(t, w)
	n := 0
	for _, x := range list(t, w, "alice") {
		if x.Topic == "monitor.unregistered" && x.Subject == world.Root+"/services/stray" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("monitor notifications: %+v", list(t, w, "alice"))
	}
}
