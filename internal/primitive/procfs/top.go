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
	PID      int
	Comm     string
	State    string
	CPUPct   float64
	RSSBytes uint64
	UnitName string
}

type procKey struct {
	pid       int
	startTime uint64
}

type procStatSnap struct {
	pid       int
	startTime uint64
	comm      string
	state     string
	cpuTicks  uint64
	rssBytes  uint64
	unitName  string
}

func parseProcPIDStat(raw string, pageSize uint64) (comm, state string, cpuTicks, startTime, rssBytes uint64, ok bool) {
	open := strings.IndexByte(raw, '(')
	close := strings.LastIndexByte(raw, ')')
	if open < 0 || close <= open || close+2 >= len(raw) {
		return "", "", 0, 0, 0, false
	}
	comm = raw[open+1 : close]
	fields := strings.Fields(raw[close+2:])
	// After ") ", field[0]=state, field[11]=utime, field[12]=stime, field[19]=starttime, field[21]=rss
	if len(fields) < 22 {
		return "", "", 0, 0, 0, false
	}
	state = fields[0]
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	startTime, errStart := strconv.ParseUint(fields[19], 10, 64)
	rssPages, err3 := strconv.ParseInt(fields[21], 10, 64)
	if err1 != nil || err2 != nil || errStart != nil || err3 != nil {
		return "", "", 0, 0, 0, false
	}
	if rssPages > 0 {
		rssBytes = uint64(rssPages) * pageSize
	}
	return comm, state, utime + stime, startTime, rssBytes, true
}

func snapshotProcs(procRoot string, pageSize uint64) map[procKey]procStatSnap {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	out := make(map[procKey]procStatSnap, len(entries))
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
		comm, state, ticks, startTime, rss, ok := parseProcPIDStat(string(b), pageSize)
		if !ok {
			continue
		}
		var unit string
		if cb, err := os.ReadFile(filepath.Join(procRoot, name, "cgroup")); err == nil {
			unit = UnitOfCgroup(string(cb))
		}
		out[procKey{pid: pid, startTime: startTime}] = procStatSnap{
			pid:       pid,
			startTime: startTime,
			comm:      comm,
			state:     state,
			cpuTicks:  ticks,
			rssBytes:  rss,
			unitName:  unit,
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

	byCPU, byMem = computeTopProcesses(snap1, snap2, totalDelta, ncpu, limit)
	return byCPU, byMem, nil
}

func computeTopProcesses(snap1, snap2 map[procKey]procStatSnap, totalDelta uint64, ncpu float64, limit int) (byCPU []ProcessTopEntry, byMem []ProcessTopEntry) {
	all := make([]ProcessTopEntry, 0, len(snap2))
	for key, s2 := range snap2 {
		var pct float64
		if s1, ok := snap1[key]; ok && totalDelta > 0 && s2.cpuTicks >= s1.cpuTicks {
			pct = float64(s2.cpuTicks-s1.cpuTicks) / float64(totalDelta) * 100.0 * ncpu
		}
		all = append(all, ProcessTopEntry{
			PID:      s2.pid,
			Comm:     s2.comm,
			State:    s2.state,
			CPUPct:   pct,
			RSSBytes: s2.rssBytes,
			UnitName: s2.unitName,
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
	return byCPU, byMem
}
