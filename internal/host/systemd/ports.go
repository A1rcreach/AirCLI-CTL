package systemd

import (
	"slices"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

var _ spi.PortReporter = (*Backend)(nil)

// ObservedPorts implements spi.PortReporter for systemd units.
// It attributes a listening TCP socket only when:
//  1. Its holder belongs to the unit itself (l.Unit == ref.Systemd.Unit),
//  2. Its holder is the unit's MainPID,
//  3. Its holder belongs to a TriggeredBy .socket unit of this service, or
//  4. It is held by PID 1 / init.scope on a port configured by a TriggeredBy
//     .socket unit (socket activation).
func (b *Backend) ObservedPorts(ref spi.Ref, o spi.Observation, listeners []spi.Listener) []int {
	n := o.Native.Systemd
	if !o.Present || n == nil || ref.Systemd == nil || ref.Systemd.Unit == "" {
		return nil
	}
	unit := ref.Systemd.Unit
	seen := map[int]bool{}
	var out []int
	add := func(p int) {
		if p > 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, l := range listeners {
		switch {
		case l.Unit == unit:
			add(l.Port)
		case n.MainPID > 0 && l.PID == n.MainPID:
			add(l.Port)
		case l.Unit != "" && slices.Contains(n.SocketUnits, l.Unit):
			add(l.Port)
		case (l.PID == 1 || l.Unit == "init.scope") && slices.Contains(n.SocketPorts, l.Port):
			add(l.Port)
		}
	}
	sort.Ints(out)
	return out
}
