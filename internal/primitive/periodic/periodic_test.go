package periodic

import (
	"context"
	"testing"
	"time"
)

// The task runs at once, then every period, and Run returns when the
// context ends.
func TestRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Run(ctx, time.Millisecond, func(context.Context) {
			n++
			if n == 3 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its context ended")
	}
	if n != 3 {
		t.Fatalf("ran %d times", n)
	}
}
