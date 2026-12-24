package leak

import (
	"testing"
)

func TestCheckPassesWhenGoroutinesConverge(t *testing.T) {
	Check(t)
	done := make(chan struct{})
	go func() { close(done) }()
	<-done
}
