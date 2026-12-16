package notify

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type deliveryTestClock struct{ now time.Time }

func (c *deliveryTestClock) Now() time.Time { return c.now }

type deliveryTestStore struct{ db *sqlite.DB }

func (s deliveryTestStore) Read(ctx context.Context, fn func(Repo) error) error {
	return s.db.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (s deliveryTestStore) Write(ctx context.Context, fn func(Repo) error) error {
	return s.db.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

type deliveryTestMembers struct{}

func (deliveryTestMembers) Members(context.Context, string) ([]string, error) { return []string{"alice"}, nil }

type deliveryTestChannel struct {
	mu        sync.Mutex
	crashOnce bool
	keys      []string
}

func (*deliveryTestChannel) ID() string { return "test" }

func (c *deliveryTestChannel) Deliver(_ context.Context, _ dn.Notification, _ []port.Recipient, key string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = append(c.keys, key)
	if c.crashOnce {
		c.crashOnce = false
		panic("simulated process exit after delivery claim")
	}
	return nil
}

func TestQueuedNotificationDeliveryRecoversWithSameIdempotencyKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "ctl.db")
	db, err := sqlite.Open(path, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	clock := &deliveryTestClock{now: time.Unix(1_800_000_000, 0)}
	channel := &deliveryTestChannel{crashOnce: true}
	newModule := func(db *sqlite.DB) *Module {
		return &Module{
			Env:      module.Env{Clock: clock},
			Store:    deliveryTestStore{db: db},
			Members:  deliveryTestMembers{},
			Channels: []port.NotifyChannel{channel},
		}
	}
	first := newModule(db)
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
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen the same database as a new process would, then let the sending
	// lease expire so the recovery worker can reclaim the interrupted job.
	db, err = sqlite.Open(path, "test-key")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clock.now = clock.now.Add(deliveryLease + time.Second)
	if err := newModule(db).RetryDeliveries(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(channel.keys) != 2 || channel.keys[0] != channel.keys[1] || channel.keys[0] != "notification:1:test" {
		t.Fatalf("delivery idempotency keys = %v", channel.keys)
	}
	var pending []port.NotificationDelivery
	store := deliveryTestStore{db: db}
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

func TestValidateChannelsRejectsDuplicateIDs(t *testing.T) {
	ch := &deliveryTestChannel{}
	m := &Module{Members: deliveryTestMembers{}, Channels: []port.NotifyChannel{ch, ch}}
	if err := m.ValidateChannels(); err == nil || !strings.Contains(err.Error(), "configured twice") {
		t.Fatalf("duplicate channel IDs were accepted: %v", err)
	}
}
