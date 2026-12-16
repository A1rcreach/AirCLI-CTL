package monitor

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/periodic"
)

// HistoryServices lists services that may have background history sampling.
type HistoryServices interface {
	List(ctx context.Context) ([]service.Record, error)
}

// Sampler collects one live resource sample for a service.
type Sampler interface {
	Stats(ctx context.Context, name string) (api.Sample, error)
}

// SamplePass stores one history point for every service with History.Enabled.
func (m *Module) SamplePass(ctx context.Context, services HistoryServices, sampler Sampler) {
	if services == nil || sampler == nil {
		return
	}
	recs, err := services.List(ctx)
	if err != nil {
		slog.Default().Error("history sample list", "err", err)
		return
	}
	now := m.Env.Now().UnixMilli()
	for _, r := range recs {
		if !r.Monitor.History.Enabled {
			continue
		}
		sample, err := sampler.Stats(ctx, r.Name())
		if err != nil {
			slog.Default().Warn("history sample", "service", r.Name(), "err", err)
			continue
		}
		raw, _ := json.Marshal(sample)
		id := r.ID
		if id == "" {
			id = r.Name()
		}
		_ = m.Store.Write(ctx, func(tx Repo) error {
			if err := tx.PutHistoryPoint(port.HistoryPoint{
				ServiceID: id, At: now, CPU: float64(sample.CPURate), Memory: sample.MemBytes, Raw: raw,
			}); err != nil {
				return err
			}
			if days := parseDays(r.Monitor.History.RawRetention); days > 0 {
				_, _ = tx.PruneHistory(id, now-int64(days)*86400*1000)
			}
			return nil
		})
	}
}

func parseDays(s string) int {
	if len(s) < 2 || s[len(s)-1] != 'd' {
		return 0
	}
	n := 0
	for _, c := range s[:len(s)-1] {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// RunHistory samples every minute until ctx ends.
func (m *Module) RunHistory(ctx context.Context, services HistoryServices, sampler Sampler) {
	periodic.Run(ctx, time.Minute, func(ctx context.Context) {
		m.SamplePass(ctx, services, sampler)
	})
}
