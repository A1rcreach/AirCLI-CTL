package notify

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type sqliteNotifyUOW struct {
	db interface {
		Read(context.Context, func(port.Tx) error) error
		Write(context.Context, func(port.Tx) error) error
	}
}

func (u sqliteNotifyUOW) Read(ctx context.Context, fn func(Repo) error) error {
	return u.db.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (u sqliteNotifyUOW) Write(ctx context.Context, fn func(Repo) error) error {
	return u.db.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

func BenchmarkNotifyPipeline(b *testing.B) {
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))

	b.Run("EmitBurst64", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			m := &Module{
				Env:    module.Env{Clock: clk, IDs: &fakeIDs{}},
				Store:  newMemStore(),
				Sealer: &hostfake.Sealer{},
			}
			for j := range 64 {
				if err := m.Emit(ctx, dn.AlertSignal{
					EventKey:  fmt.Sprintf("ev-%d-%d", i, j),
					DedupeKey: fmt.Sprintf("dd-%d", j%16),
					Topic:     "service.down",
					Severity:  dn.Warn,
					Audience:  dn.Audience{Kind: dn.Admins},
					Title:     dn.Text{Key: "notify.service.down"},
					Body:      dn.Text{Key: "notify.service.down"},
					Origin:    dn.OriginLocal,
				}); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	b.Run("SpokeBufferAndOverflow32", func(b *testing.B) {
		db := ctlstore.New(b, "bench")
		m := &Module{
			Env:    module.Env{Clock: clk, IDs: &fakeIDs{}},
			Store:  sqliteNotifyUOW{db: db},
			Sealer: &hostfake.Sealer{},
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for j := range 32 {
				if err := m.BufferForSpoke(ctx, dn.AlertSignal{
					EventKey:    fmt.Sprintf("sev-%d-%d", i, j),
					DedupeKey:   fmt.Sprintf("sdd-%d", j),
					Fingerprint: fmt.Sprintf("fp-%d-%d", i%4, j),
					Topic:       "service.down",
					Severity:    dn.Warn,
					Audience:    dn.Audience{Kind: dn.Admins},
					Title:       dn.Text{Key: "notify.service.down"},
					Body:        dn.Text{Key: "notify.service.down"},
					Origin:      dn.OriginLocal,
				}); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
}
