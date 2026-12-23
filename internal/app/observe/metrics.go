package observe

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// metricsFanout runs at most ONE active HostMetricsSampler loop per generation
// while subscribers are connected and fans frames out safely so delta baselines
// are never corrupted and rapid unsub→resub never starves new subscribers.
type metricsFanout struct {
	mu       sync.Mutex
	subs     map[chan api.HostMetricsEnvelope]struct{}
	last     map[string]api.HostMetricsEnvelope
	gen      uint64
	cancel   context.CancelFunc
	interval time.Duration
}

func (f *metricsFanout) startLocked(sampler spi.HostMetricsSampler, interval time.Duration) {
	if f.cancel != nil {
		f.cancel()
	}
	f.gen++
	gen := f.gen
	f.interval = interval
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	go func() {
		_ = sampler.Run(ctx, interval, metricsSinkFunc(func(_ context.Context, frame spi.HostMetricsFrame) error {
			env := api.HostMetricsEnvelope{
				NodeID: frame.NodeID,
				Kind:   string(frame.Kind),
				Seq:    frame.Seq,
				TS:     frame.TS,
				Data:   frame.Data,
			}
			f.mu.Lock()
			if f.gen != gen {
				f.mu.Unlock()
				return nil
			}
			f.last[env.Kind] = env
			for s := range f.subs {
				select {
				case s <- env:
				default:
				}
			}
			f.mu.Unlock()
			return nil
		}))
		f.mu.Lock()
		if f.gen == gen {
			f.cancel = nil
			f.interval = 0
		}
		f.mu.Unlock()
	}()
}

func (f *metricsFanout) subscribe(sampler spi.HostMetricsSampler, interval time.Duration) (ch chan api.HostMetricsEnvelope, replay []api.HostMetricsEnvelope, unsub func()) {
	ch = make(chan api.HostMetricsEnvelope, 64)
	f.mu.Lock()
	if f.subs == nil {
		f.subs = map[chan api.HostMetricsEnvelope]struct{}{}
		f.last = map[string]api.HostMetricsEnvelope{}
	}
	f.subs[ch] = struct{}{}
	for _, k := range []string{"static", "fast", "slow", "cap"} {
		if env, ok := f.last[k]; ok {
			replay = append(replay, env)
		}
	}
	if sampler != nil && (f.cancel == nil || (interval > 0 && interval < f.interval)) {
		f.startLocked(sampler, interval)
	}
	f.mu.Unlock()

	return ch, replay, func() {
		f.mu.Lock()
		delete(f.subs, ch)
		if len(f.subs) == 0 && f.cancel != nil {
			f.cancel()
			f.cancel = nil
			f.interval = 0
			f.gen++
			f.last = map[string]api.HostMetricsEnvelope{}
		}
		f.mu.Unlock()
	}
}

type metricsSinkFunc func(ctx context.Context, frame spi.HostMetricsFrame) error

func (f metricsSinkFunc) Push(ctx context.Context, frame spi.HostMetricsFrame) error {
	return f(ctx, frame)
}

func (m *Module) hostTelemetry(c *module.Call) (any, error) {
	if m.Metrics == nil {
		return nil, fault.User(fault.Unsupported, "err.detail.unsupported", nil, "host metrics sampler unavailable")
	}
	p := c.Params.(*api.StateHostTelemetryParams)
	interval := 2 * time.Second
	if p.IntervalMs >= 250 {
		interval = time.Duration(p.IntervalMs) * time.Millisecond
	}
	ch, replay, unsub := m.fanout.subscribe(m.Metrics, interval)
	defer unsub()
	for _, env := range replay {
		if err := c.Emit(env); err != nil {
			return nil, err
		}
	}
	for {
		select {
		case <-c.Ctx.Done():
			return api.HostMetricsEnvelope{}, nil
		case env := <-ch:
			if err := c.Emit(env); err != nil {
				return nil, err
			}
		}
	}
}

func (m *Module) hostTop(c *module.Call) (any, error) {
	if m.ProcessTop == nil {
		return nil, fault.User(fault.Unsupported, "err.detail.unsupported", nil, "host process top unavailable")
	}
	p := c.Params.(*api.StateHostTopParams)
	byCPU, byMem, err := m.ProcessTop.SampleTop(c.Ctx, p.Limit)
	if err != nil {
		return nil, err
	}
	// Strip the host's unit prefix only inside the host observer when naming
	// managed services; keep unknown units empty.
	serviceOf := func(unit string) string {
		if strings.HasSuffix(unit, ".service") {
			return strings.TrimSuffix(unit, ".service")
		}
		return ""
	}
	conv := func(in []spi.HostProcessTopEntry) []api.NodeTelemetryProcess {
		out := make([]api.NodeTelemetryProcess, 0, len(in))
		for _, e := range in {
			out = append(out, api.NodeTelemetryProcess{
				PID:         e.PID,
				Comm:        e.Comm,
				State:       e.State,
				CPUPct:      e.CPUPct,
				RSSBytes:    e.RSSBytes,
				ServiceName: serviceOf(e.UnitName),
			})
		}
		return out
	}
	return api.NodeTelemetryTopResult{
		TimestampUnix: m.Env.Clock.Now().Unix(),
		ByCPU:         conv(byCPU),
		ByMem:         conv(byMem),
	}, nil
}
