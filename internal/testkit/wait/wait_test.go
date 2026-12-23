package wait_test

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

func TestEventuallyAndSettleAndStable(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	go func() {
		time.Sleep(30 * time.Millisecond)
		n.Store(1)
	}()
	wait.Eventually(t, "n==1", func() bool { return n.Load() == 1 })

	n.Store(0)
	go func() {
		for i := 1; i <= 3; i++ {
			n.Store(int32(i))
			time.Sleep(20 * time.Millisecond)
		}
	}()
	got := wait.Settle(t, "counter", func() int { return int(n.Load()) }, 50*time.Millisecond)
	if got != 3 {
		t.Fatalf("settle=%d", got)
	}
	wait.Stable(t, "held", func() int { return int(n.Load()) }, 3, 40*time.Millisecond)
}
