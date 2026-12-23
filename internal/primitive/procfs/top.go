package procfs

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ProcessTopEntry is one process entry returned by on-demand Top N diagnostics.
// By design it NEVER collects cmdline or environ.
type ProcessTopEntry struct {
	PID         int
	Comm        string
	State       string
	CPUPct      float64
	RSSBytes    uint64
	ServiceName string
}

type procStatSnap struct {
	pid      int
	comm     string
	state    string
	cpuTicks uint64
	rssBytes uint64
	svcName  string
}

func parseProcPIDStat(raw string, pageSize uint64) (comm, state string, cpuTicks, rssBytes uint64, ok bool) {
	open := strings.IndexByte(raw, '(')
	close := strings.LastIndexByte(raw, ')')
	if open < 0 || close <= open || close+2 >= len(raw) {
		return "", "", 0, 0, false
	}
	comm = raw[open+1 : close]
	fields := strings.Fields(raw[close+2:])
	// After ") ", field[0]=state, field[11]=utime, field[12]=stime, field[21]=rss
	if len(fields) < 22 {
		return "", "", 0, 0, false
	}
	state = fields[0]
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	rssPages, err3 := strconv.ParseInt(fields[21], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return "", "", 0, 0, false
	}
	if rssPages > 0 {
		rssBytes = uint64(rssPages) * pageSize
	}
	return comm, state, utime + stime, rssBytes, true
}

func serviceNameFromCgroup(raw string) string {
	unit := UnitOfCgroup(raw)
	if !strings.HasPrefix(unit, "airctl-") || !strings.HasSuffix(unit, ".service") {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(unit, "airctl-"), ".service")
}

func snapshotProcs(procRoot string, pageSize uint64) map[int]procStatSnap {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	out := make(map[int]procStatSnap, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		pid, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procRoot, name, "stat"))
		if err != nil {
			continue
		}
		comm, state, ticks, rss, ok := parseProcPIDStat(string(b), pageSize)
		if !ok {
			continue
		}
		var svc string
		if cb, err := os.ReadFile(filepath.Join(procRoot, name, "cgroup")); err == nil {
			svc = serviceNameFromCgroup(string(cb))
		}
		out[pid] = procStatSnap{
			pid:      pid,
			comm:     comm,
			state:    state,
			cpuTicks: ticks,
			rssBytes: rss,
			svcName:  svc,
		}
	}
	return out
}

// SampleTopProcesses performs an on-demand, non-persisted Top N process snapshot
// over /proc using two short-interval readings (never reading cmdline or environ).
func SampleTopProcesses(ctx context.Context, limit int, window time.Duration) (byCPU []ProcessTopEntry, byMem []ProcessTopEntry, err error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	if window <= 0 {
		window = 200 * time.Millisecond
	}
	pageSize := uint64(os.Getpagesize())
	cpu1, err := ReadHostCPU()
	if err != nil {
		return nil, nil, err
	}
	snap1 := snapshotProcs("/proc", pageSize)

	timer := time.NewTimer(window)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, nil, ctx.Err()
	case <-timer.C:
	}

	cpu2, err := ReadHostCPU()
	if err != nil {
		return nil, nil, err
	}
	snap2 := snapshotProcs("/proc", pageSize)
	totalDelta := uint64(0)
	if cpu2.Total() > cpu1.Total() {
		totalDelta = cpu2.Total() - cpu1.Total()
	}
	ncpu := float64(runtime.NumCPU())
	if ncpu < 1 {
		ncpu = 1
	}

	all := make([]ProcessTopEntry, 0, len(snap2))
	for pid, s2 := range snap2 {
		var pct float64
		if s1, ok := snap1[pid]; ok && totalDelta > 0 && s2.cpuTicks >= s1.cpuTicks {
			pct = float64(s2.cpuTicks-s1.cpuTicks) / float64(totalDelta) * 100.0 * ncpu
		}
		all = append(all, ProcessTopEntry{
			PID:         pid,
			Comm:        s2.comm,
			State:       s2.state,
			CPUPct:      pct,
			RSSBytes:    s2.rssBytes,
			ServiceName: s2.svcName,
		})
	}

	byCPU = make([]ProcessTopEntry, len(all))
	copy(byCPU, all)
	sort.Slice(byCPU, func(i, j int) bool {
		if byCPU[i].CPUPct != byCPU[j].CPUPct {
			return byCPU[i].CPUPct > byCPU[j].CPUPct
		}
		return byCPU[i].RSSBytes > byCPU[j].RSSBytes
	})
	if len(byCPU) > limit {
		byCPU = byCPU[:limit]
	}

	byMem = make([]ProcessTopEntry, len(all))
	copy(byMem, all)
	sort.Slice(byMem, func(i, j int) bool {
		if byMem[i].RSSBytes != byMem[j].RSSBytes {
			return byMem[i].RSSBytes > byMem[j].RSSBytes
		}
		return byMem[i].CPUPct > byMem[j].CPUPct
	})
	if len(byMem) > limit {
		byMem = byMem[:limit]
	}
	return byCPU, byMem, nil
}
