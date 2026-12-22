// Package systemd is the systemd runtime: it reads and acts on a
// registered service's unit through the Units (D-Bus) and UnitFiles
// ports it is given.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Backend implements spi.Backend and spi.Stats over systemd.
type Backend struct {
	Units     spi.Units
	UnitFiles spi.UnitFiles
	// Protected are units no service may name (airctl's own).
	Protected []string
	// Clock is the unix time samples are stamped with.
	Clock clock.Clock
}

var (
	_ spi.Backend = (*Backend)(nil)
	_ spi.Stats   = (*Backend)(nil)
)

func (b *Backend) Kind() spi.RuntimeKind { return spi.RuntimeSystemd }

// Probe: systemd is always ready (without D-Bus the host agent itself is
// not healthy).
func (b *Backend) Probe(context.Context) spi.RuntimeStatus {
	return spi.RuntimeStatus{Kind: spi.RuntimeSystemd, State: spi.RuntimeReady, Endpoint: "system bus"}
}

func unitOf(r spi.Ref) (string, error) {
	if r.Kind != spi.RuntimeSystemd || r.Systemd == nil || r.Systemd.Unit == "" {
		return "", fault.User(fault.Invalid, "err.detail.systemd.not_a_systemd_unit_reference", nil, "not a systemd unit reference")
	}
	return r.Systemd.Unit, nil
}

// Observe reads the unit's D-Bus properties and airctl's drop-in;
// DropIns lists the other drop-ins (airctl's own is not drift).
func (b *Backend) Observe(ctx context.Context, r spi.Ref) (spi.Observation, error) {
	unit, err := unitOf(r)
	if err != nil {
		return spi.Observation{}, err
	}
	st, err := b.Units.Status(ctx, unit)
	if err != nil && !errors.Is(err, fault.NotFound) {
		return spi.Observation{}, err
	}
	if st.LoadState == "" && errors.Is(err, fault.NotFound) {
		st.LoadState = "not-found"
	}
	var sockUnits []string
	for _, u := range st.TriggeredBy {
		if strings.HasSuffix(u, ".socket") {
			sockUnits = append(sockUnits, u)
		}
	}
	o := spi.Observation{
		Present: err == nil && st.LoadState != "not-found",
		Native: spi.Native{Systemd: &spi.SystemdNative{LoadState: st.LoadState, LoadError: st.LoadError, ActiveState: st.ActiveState, SubState: st.SubState,
			UnitFileState: st.UnitFileState, FragmentPath: st.FragmentPath, DropIns: b.foreign(unit, st.DropInPaths), ExecStart: st.ExecStart,
			User: st.User, Group: st.Group, WorkingDir: st.WorkingDir, MainPID: st.MainPID, NRestarts: st.NRestarts, ExecMainStatus: st.ExecMainStatus,
			CanReload: st.CanReload, SocketUnits: sockUnits, SocketPorts: st.SocketPorts}},
		RunUser: st.User,
	}
	if text, _, err := b.UnitFiles.Read(unit); err == nil {
		o.Artifact = text
	} else if !errors.Is(err, fault.NotFound) {
		return o, err
	}
	return o, nil
}

// Describe: every action needs the unit loaded; a masked unit cannot be
// started; reload needs ExecReload=; stats only for a .service unit.
func (b *Backend) Describe(_ context.Context, r spi.Ref, o spi.Observation) spi.Capabilities {
	yes := spi.Support{OK: true}
	no := func(key string) spi.Support { return spi.Support{Reason: spi.Key(key)} }
	c := spi.Capabilities{Ops: map[spi.Action]spi.Support{}, Read: map[string]spi.Support{spi.ReadLogs: yes, spi.ReadLogsFollow: yes, spi.ReadStats: yes}}
	unit, _ := unitOf(r)
	if !strings.HasSuffix(unit, ".service") {
		c.Read[spi.ReadStats] = no("err.detail.systemd.stats_service_only")
	}
	n := o.Native.Systemd
	for _, a := range spi.Actions {
		switch {
		case !o.Present || n == nil:
			c.Ops[a] = no("err.detail.systemd.unit_missing")
		case n.LoadState == "masked" && a != spi.ActStop:
			c.Ops[a] = no("err.detail.systemd.unit_masked")
		case a == spi.ActReload && !n.CanReload:
			c.Ops[a] = no("err.detail.systemd.no_reload")
		default:
			c.Ops[a] = yes
		}
	}
	return c
}

// Discover lists the .service units systemd knows; airctl's own units
// are blocked, template instances are not offered.
func (b *Backend) Discover(ctx context.Context) ([]spi.Candidate, error) {
	list, err := b.Units.List(ctx, "*.service")
	if err != nil {
		return nil, err
	}
	var out []spi.Candidate
	for _, u := range list {
		if strings.Contains(u.Name, "@") {
			continue
		}
		c := spi.Candidate{Source: spi.SourceUnit, Ref: spi.Ref{Kind: spi.RuntimeSystemd, Systemd: &spi.SystemdRef{Unit: u.Name}},
			Summary: "result.candidate.summary.unit", SummaryArgs: map[string]string{"active": u.ActiveState, "sub": u.SubState, "file": u.FileState}}
		if slices.Contains(b.Protected, u.Name) {
			c.Blocked = "result.candidate.blocked.own_unit"
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(x, y spi.Candidate) int { return strings.Compare(x.Ref.Systemd.Unit, y.Ref.Systemd.Unit) })
	return out, nil
}

// Logs reads the unit's journal.
func (b *Backend) Logs(ctx context.Context, r spi.Ref, q spi.LogQuery) (spi.LogChunk, error) {
	unit, err := unitOf(r)
	if err != nil {
		return spi.LogChunk{}, err
	}
	return b.UnitFiles.Logs(ctx, unit, q)
}

// Act runs the action's job.
func (b *Backend) Act(ctx context.Context, r spi.Ref, a spi.Action) error {
	unit, err := unitOf(r)
	if err != nil {
		return err
	}
	switch a {
	case spi.ActStart:
		_, err = b.Units.Start(ctx, unit)
	case spi.ActStop:
		_, err = b.Units.Stop(ctx, unit)
	case spi.ActRestart:
		_, err = b.Units.Restart(ctx, unit)
	case spi.ActReload:
		_, err = b.Units.Reload(ctx, unit)
	case spi.ActEnable:
		err = b.Units.Enable(ctx, unit)
	case spi.ActDisable:
		err = b.Units.Disable(ctx, unit)
	default:
		err = fault.User(fault.Unsupported, "err.detail.systemd.has_no_action", map[string]string{"action": fmt.Sprint(a)}, "systemd has no action %q", a)
	}
	return err
}

// Stats reads the service's resource counters; systemd keeps no network
// counters per unit.
func (b *Backend) Stats(ctx context.Context, r spi.Ref) (spi.Sample, error) {
	unit, err := unitOf(r)
	if err != nil {
		return spi.Sample{}, err
	}
	if !strings.HasSuffix(unit, ".service") {
		return spi.Sample{}, fault.User(fault.Unsupported, "err.detail.systemd.stats_service_only", nil, "resource samples exist only for .service units")
	}
	st, err := b.Units.Status(ctx, unit)
	if err != nil {
		return spi.Sample{}, err
	}
	if st.CPUUsageNSec == math.MaxUint64 && st.MemoryCurrent == math.MaxUint64 && st.TasksCurrent == math.MaxUint64 {
		return spi.Sample{}, fault.User(fault.Unsupported, "err.detail.systemd.unit_keeps_no_resource_counters_resource", map[string]string{"unit": fmt.Sprint(unit)}, "unit %s keeps no resource counters (resource accounting is off or it is not running)", unit)
	}
	n := func(v uint64) int64 {
		if v == math.MaxUint64 {
			return -1
		}
		return int64(v)
	}
	limit := n(st.MemoryMax)
	if limit < 0 {
		limit = 0
	}
	return spi.Sample{CPUNanos: n(st.CPUUsageNSec), MemBytes: n(st.MemoryCurrent), MemLimit: limit, Pids: n(st.TasksCurrent),
		IORead: n(st.IOReadBytes), IOWrite: n(st.IOWriteBytes), NetRx: -1, NetTx: -1, CPURate: -1, At: b.Clock.Now().Unix()}, nil
}

// foreign drops airctl's own drop-in from the unit's drop-in paths.
func (b *Backend) foreign(unit string, paths []string) []string {
	own := b.UnitFiles.DropInPath(unit)
	var out []string
	for _, p := range paths {
		if p != own {
			out = append(out, p)
		}
	}
	return out
}
