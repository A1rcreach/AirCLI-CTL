// Package event is the machine event stream: a typed publish/subscribe
// bus (observer pattern) that persists every event and wakes followers.
// Modules publish facts ("service.start", "unit.state", …) instead of
// calling the modules that react to them; reactions subscribe at wiring.
package event

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Kind names an event "<source>.<fact>"; the source is the module (or
// "unit" for systemd signals, "daemon" for the daemon itself).
type Kind string

// Source is the part of k before the first dot.
func (k Kind) Source() string {
	s, _, _ := strings.Cut(string(k), ".")
	return s
}

// Event is one published fact.
type Event struct {
	Kind    Kind
	Subject string
	Data    string
}

// Publisher is how a module publishes an event.
type Publisher interface {
	Publish(ctx context.Context, k Kind, subject, data string)
}

// Filter selects the events a subscriber is told about.
type Filter func(Kind) bool

// Except matches every event whose source is none of sources.
func Except(sources ...string) Filter {
	return func(k Kind) bool {
		for _, s := range sources {
			if k.Source() == s {
				return false
			}
		}
		return true
	}
}

type subscriber struct {
	match Filter
	fn    func(context.Context, Event)
}

// Bus persists events and fans them out.
type Bus struct {
	repo  port.UnitOfWork[port.EventRepo]
	clock clock.Clock
	log   *slog.Logger

	mu   sync.Mutex
	subs []subscriber
	wake chan struct{}
}

var _ Publisher = (*Bus)(nil)

// NewBus builds a bus over the event repository.
func NewBus(repo port.UnitOfWork[port.EventRepo], clock clock.Clock, log *slog.Logger) *Bus {
	return &Bus{repo: repo, clock: clock, log: log}
}

// Subscribe registers fn for the events match selects. fn runs on the
// publisher's goroutine and must not block (hand work to a loop).
func (b *Bus) Subscribe(match Filter, fn func(context.Context, Event)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.subs = append(b.subs, subscriber{match, fn})
}

// Publish appends an event, wakes followers and tells subscribers.
// Recording is best effort: a failed append is logged, never returned,
// because the fact it reports already happened.
func (b *Bus) Publish(ctx context.Context, k Kind, subject, data string) {
	err := b.repo.Write(context.WithoutCancel(ctx), func(r port.EventRepo) error {
		_, err := r.AppendEvent(port.Event{TS: b.clock.Now().Unix(), Kind: string(k), Subject: subject, Data: data})
		return err
	})
	if err != nil {
		b.log.Error("event", "kind", k, "err", err)
	}
	b.mu.Lock()
	if b.wake != nil {
		close(b.wake)
		b.wake = nil
	}
	subs := b.subs
	b.mu.Unlock()
	e := Event{Kind: k, Subject: subject, Data: data}
	for _, s := range subs {
		if s.match(k) {
			s.fn(ctx, e)
		}
	}
}

// Changed returns a channel closed at the next publish.
func (b *Bus) Changed() <-chan struct{} {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.wake == nil {
		b.wake = make(chan struct{})
	}
	return b.wake
}

// Since lists up to limit recorded events after seq.
func (b *Bus) Since(ctx context.Context, seq int64, limit int) ([]port.Event, error) {
	var es []port.Event
	err := b.repo.Read(ctx, func(r port.EventRepo) error {
		var err error
		es, err = r.ListEvents(seq, limit)
		return err
	})
	return es, err
}

// Prune drops the recorded events through seq.
func (b *Bus) Prune(ctx context.Context, through int64) error {
	return b.repo.Write(ctx, func(r port.EventRepo) error { return r.PruneEvents(through) })
}

// For returns a publisher that may publish only events of the given
// sources (a module's Contract.Emits). Publishing another source is a
// wiring bug and panics: the contract is the module's declaration of
// what it emits.
func (b *Bus) For(sources ...string) Publisher {
	return scoped{b, sources}
}

type scoped struct {
	bus     *Bus
	sources []string
}

func (s scoped) Publish(ctx context.Context, k Kind, subject, data string) {
	if !slices.Contains(s.sources, k.Source()) {
		panic(fmt.Sprintf("event %s published outside the declared sources %v", k, s.sources))
	}
	s.bus.Publish(ctx, k, subject, data)
}
