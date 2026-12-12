package dbusx

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

// The latest reload is the newest start time over every ExecReload=
// entry, not the first entry's.
func TestExecStartedTakesNewest(t *testing.T) {
	row := func(start uint64) []any {
		return []any{"/bin/true", []string{"/bin/true"}, false, start, uint64(0), uint64(0), uint64(0), uint32(0), int32(0), int32(0)}
	}
	for _, c := range []struct {
		rows [][]any
		want uint64
	}{
		{nil, 0},
		{[][]any{row(5)}, 5},
		{[][]any{row(5), row(9), row(7)}, 9},
		{[][]any{row(0), {"short"}}, 0},
	} {
		if got := execStarted(dbus.MakeVariant(c.rows)); got != c.want {
			t.Errorf("%v: %d, want %d", c.rows, got, c.want)
		}
	}
}
