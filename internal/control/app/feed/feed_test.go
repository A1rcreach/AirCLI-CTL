package feed

import (
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	b := Backoff{Min: time.Second, Max: 30 * time.Second}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	var logged []int
	for i, w := range want {
		d, loud := b.Fail()
		if d != w*time.Second {
			t.Fatalf("failure %d: delay %v, want %v", i+1, d, w*time.Second)
		}
		if loud {
			logged = append(logged, i+1)
		}
	}
	if len(logged) != 4 || logged[0] != 1 || logged[1] != 2 || logged[2] != 4 || logged[3] != 8 {
		t.Fatalf("logged failures %v, want [1 2 4 8]", logged)
	}
	if n := b.Succeed(); n != len(want) {
		t.Fatalf("succeed reported %d failures", n)
	}
	if d, loud := b.Fail(); d != time.Second || !loud {
		t.Fatalf("after a success: %v %v", d, loud)
	}
}
