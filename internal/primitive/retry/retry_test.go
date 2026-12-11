package retry

import (
	"context"
	"errors"
	"testing"
	"time"
)

var errBusy = errors.New("busy")

func TestDo(t *testing.T) {
	p := Policy{Attempts: 3, Base: time.Millisecond, Max: 2 * time.Millisecond}
	busy := func(err error) bool { return errors.Is(err, errBusy) }
	n := 0
	if err := Do(context.Background(), p, busy, func() error {
		n++
		if n < 3 {
			return errBusy
		}
		return nil
	}); err != nil || n != 3 {
		t.Fatalf("recovered: %v after %d", err, n)
	}
	n = 0
	if err := Do(context.Background(), p, busy, func() error { n++; return errBusy }); !errors.Is(err, errBusy) || n != 3 {
		t.Fatalf("bounded: %v after %d", err, n)
	}
	n = 0
	other := errors.New("other")
	if err := Do(context.Background(), p, busy, func() error { n++; return other }); err != other || n != 1 {
		t.Fatalf("not retryable: %v after %d", err, n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Do(ctx, Policy{Attempts: 5, Base: time.Hour}, busy, func() error { return errBusy }); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx: %v", err)
	}
}
