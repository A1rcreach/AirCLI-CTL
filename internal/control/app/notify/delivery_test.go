package notify

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type deliveryTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *deliveryTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *deliveryTestClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type deliveryTestMembers struct{}

func (deliveryTestMembers) Members(context.Context, string) ([]string, error) {
	return []string{"alice"}, nil
}

type deliveryTestChannel struct {
	mu        sync.Mutex
	crashOnce bool
	keys      []string
	delay     time.Duration
}

func (*deliveryTestChannel) ID() string { return "test" }

func (c *deliveryTestChannel) Deliver(_ context.Context, _ dn.Notification, _ []port.Recipient, key string) error {
	c.mu.Lock()
	c.keys = append(c.keys, key)
	crash := c.crashOnce
	if crash {
		c.crashOnce = false
	}
	delay := c.delay
	c.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if crash {
		panic("simulated process exit after delivery claim")
	}
	return nil
}

// memoryRepo is a NotificationRepo used only by notify package tests.
type memoryRepo struct {
	mu         sync.Mutex
	nextID     int64
	notes      map[int64]dn.Notification
	events     map[string]int64
	deliveries map[string]deliveryRow // "id:channel"
}

type deliveryRow struct {
	channel string
	state   string
	errText string
	at      int64
	noteID  int64
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{
		notes:      map[int64]dn.Notification{},
		events:     map[string]int64{},
		deliveries: map[string]deliveryRow{},
	}
}

type memoryStore struct{ repo *memoryRepo }

func (s memoryStore) Read(_ context.Context, fn func(Repo) error) error  { return fn(s.repo) }
func (s memoryStore) Write(_ context.Context, fn func(Repo) error) error { return fn(s.repo) }

func (r *memoryRepo) UpsertNotification(n dn.Notification) (dn.Notification, port.NotifyUpsert, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n.EventKey != "" {
		if id, ok := r.events[n.EventKey]; ok {
			n.ID = id
			return n, port.NotifyReplay, nil
		}
	}
	if n.DedupeKey != "" {
		for id, cur := range r.notes {
			if cur.DedupeKey == n.DedupeKey {
				cur.Count++
				cur.LastAt = n.LastAt
				cur.Severity, cur.Title, cur.Body, cur.Subject = n.Severity, n.Title, n.Body, n.Subject
				cur.EventKey = n.EventKey
				r.notes[id] = cur
				if n.EventKey != "" {
					r.events[n.EventKey] = id
				}
				return cur, port.NotifyUpdated, nil
			}
		}
	}
	r.nextID++
	n.ID = r.nextID
	n.Count = 1
	r.notes[n.ID] = n
	if n.EventKey != "" {
		r.events[n.EventKey] = n.ID
	}
	return n, port.NotifyInserted, nil
}

func (r *memoryRepo) ListNotifications(port.NotifyReader, port.NotifyFilter) ([]port.NotifyView, error) {
	return nil, nil
}
func (r *memoryRepo) CountNotifications(port.NotifyReader) (int64, int64, error) { return 0, 0, nil }
func (r *memoryRepo) MarkRead(port.NotifyReader, []int64, int64) (int64, error)  { return 0, nil }
func (r *memoryRepo) MarkUnread(port.NotifyReader, []int64) (int64, error)       { return 0, nil }
func (r *memoryRepo) MarkAllRead(port.NotifyReader, int64) (int64, error)        { return 0, nil }
func (r *memoryRepo) PruneNotifications(int64) (int64, error)                    { return 0, nil }
func (r *memoryRepo) ResolveNotifications(string, int64) (int64, error)          { return 0, nil }

func (r *memoryRepo) RecordDelivery(id int64, channel, state, errText string, at int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deliveries[deliveryKey(id, channel)] = deliveryRow{channel: channel, state: state, errText: errText, at: at, noteID: id}
	return nil
}

func (r *memoryRepo) ClaimNotificationDelivery(id int64, channel string, now, staleBefore int64) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := deliveryKey(id, channel)
	row, ok := r.deliveries[key]
	if !ok {
		return false, nil
	}
	switch {
	case row.state == "queued" || row.state == "failed":
	case row.state == "sending" && row.at <= staleBefore:
	default:
		return false, nil
	}
	row.state, row.errText, row.at = "sending", "", now
	r.deliveries[key] = row
	return true, nil
}

func (r *memoryRepo) ListNotificationDeliveries(retryBefore, staleBefore int64, limit int) ([]port.NotificationDelivery, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []port.NotificationDelivery
	for _, row := range r.deliveries {
		switch {
		case row.state == "queued":
		case row.state == "failed" && row.at <= retryBefore:
		case row.state == "sending" && row.at <= staleBefore:
		default:
			continue
		}
		n := r.notes[row.noteID]
		out = append(out, port.NotificationDelivery{Notification: n, Channel: row.channel})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func TestQueuedNotificationDeliveryRecoversWithSameIdempotencyKey(t *testing.T) {
	clock := &deliveryTestClock{now: time.Unix(1_800_000_000, 0)}
	channel := &deliveryTestChannel{crashOnce: true}
	repo := newMemoryRepo()
	store := memoryStore{repo: repo}
	newModule := func() *Module {
		return &Module{
			Env:      module.Env{Clock: clock},
			Store:    store,
			Members:  deliveryTestMembers{},
			Channels: []port.NotifyChannel{channel},
		}
	}
	first := newModule()
	if err := first.ValidateChannels(); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if got := recover(); got == nil {
				t.Fatal("expected simulated process exit")
			}
		}()
		if err := first.Notify(context.Background(), dn.Draft{
			Topic: "test", Severity: dn.Info, Title: dn.T("notify.test.title"), Audience: dn.Audience{Kind: dn.Admins},
		}, "agent:event:1"); err != nil {
			t.Fatal(err)
		}
	}()

	// A new process after the lease expires reclaims the interrupted job.
	clock.advance(deliveryLease + time.Second)
	second := newModule()
	if err := second.RetryDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(channel.keys) != 2 || channel.keys[0] != channel.keys[1] || channel.keys[0] != "notification:1:test" {
		t.Fatalf("delivery idempotency keys = %v", channel.keys)
	}
	var pending []port.NotificationDelivery
	if err := store.Read(context.Background(), func(tx Repo) error {
		var err error
		pending, err = tx.ListNotificationDeliveries(clock.now.Unix(), clock.now.Unix(), 10)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatalf("delivered job is still pending: %+v", pending)
	}
}

func TestMissingChannelRestoresQueuedState(t *testing.T) {
	clock := &deliveryTestClock{now: time.Unix(1_800_000_000, 0)}
	repo := newMemoryRepo()
	store := memoryStore{repo: repo}
	m := &Module{Env: module.Env{Clock: clock}, Store: store, Members: deliveryTestMembers{}}
	n, _, err := repo.UpsertNotification(dn.Notification{
		Draft:     dn.Draft{Topic: "test", Severity: dn.Info, Title: dn.T("notify.test.title"), Audience: dn.Audience{Kind: dn.Admins}},
		CreatedAt: clock.now.Unix(), LastAt: clock.now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordDelivery(n.ID, "email", "sending", "", clock.now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := m.deliver(context.Background(), port.NotificationDelivery{Notification: n, Channel: "email"}); err != nil {
		t.Fatal(err)
	}
	row := repo.deliveries[deliveryKey(n.ID, "email")]
	if row.state != "queued" || row.errText != "channel not configured" {
		t.Fatalf("missing channel state = %+v", row)
	}
}

func TestInflightDeliveryIsNotReclaimedBySameProcess(t *testing.T) {
	clock := &deliveryTestClock{now: time.Unix(1_800_000_000, 0)}
	channel := &deliveryTestChannel{delay: 80 * time.Millisecond}
	repo := newMemoryRepo()
	store := memoryStore{repo: repo}
	m := &Module{
		Env:      module.Env{Clock: clock},
		Store:    store,
		Members:  deliveryTestMembers{},
		Channels: []port.NotifyChannel{channel},
	}
	n, _, err := repo.UpsertNotification(dn.Notification{
		Draft:     dn.Draft{Topic: "test", Severity: dn.Info, Title: dn.T("notify.test.title"), Audience: dn.Audience{Kind: dn.Admins}},
		CreatedAt: clock.now.Unix(), LastAt: clock.now.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordDelivery(n.ID, "test", "queued", "", clock.now.Unix()); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		done <- m.deliver(context.Background(), port.NotificationDelivery{Notification: n, Channel: "test"})
	}()
	<-started
	time.Sleep(10 * time.Millisecond)
	// Lease already stale while the first send still runs in this process.
	clock.advance(deliveryLease + time.Second)
	if err := m.RetryDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(channel.keys) != 1 {
		t.Fatalf("same-process reclaim delivered twice: %v", channel.keys)
	}
}

func TestValidateChannelsRejectsDuplicateIDs(t *testing.T) {
	ch := &deliveryTestChannel{}
	m := &Module{Members: deliveryTestMembers{}, Channels: []port.NotifyChannel{ch, ch}}
	if err := m.ValidateChannels(); err == nil || !strings.Contains(err.Error(), "configured twice") {
		t.Fatalf("duplicate channel IDs were accepted: %v", err)
	}
}
