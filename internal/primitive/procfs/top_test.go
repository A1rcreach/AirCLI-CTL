package procfs

import (
	"context"
	"testing"
	"time"
)

func TestParseProcPIDStatAndCgroupService(t *testing.T) {
	line := "1234 (my (worker)) R 1 1234 1234 0 -1 4194304 10 0 0 0 150 50 0 0 20 0 4 0 1000 10485760 256 18446744073709551615"
	comm, state, ticks, startTime, rss, ok := parseProcPIDStat(line, 4096)
	if !ok {
		t.Fatal("expected parse success")
	}
	if comm != "my (worker)" || state != "R" || ticks != 200 || startTime != 1000 || rss != 256*4096 {
		t.Fatalf("unexpected parse: comm=%q state=%q ticks=%d startTime=%d rss=%d", comm, state, ticks, startTime, rss)
	}
}

func TestComputeTopProcessesIgnoresPIDReuse(t *testing.T) {
	snap1 := map[procKey]procStatSnap{
		{pid: 42, startTime: 1000}: {pid: 42, startTime: 1000, comm: "old-proc", state: "R", cpuTicks: 10, rssBytes: 4096},
		{pid: 99, startTime: 2000}: {pid: 99, startTime: 2000, comm: "steady", state: "R", cpuTicks: 50, rssBytes: 8192},
	}
	snap2 := map[procKey]procStatSnap{
		// Same PID 42, different startTime -> brand new process, must NOT subtract old-proc's ticks.
		{pid: 42, startTime: 5000}: {pid: 42, startTime: 5000, comm: "new-proc", state: "R", cpuTicks: 90, rssBytes: 4096},
		// Same PID 99 and same startTime -> legitimate delta of 25 ticks.
		{pid: 99, startTime: 2000}: {pid: 99, startTime: 2000, comm: "steady", state: "R", cpuTicks: 75, rssBytes: 8192},
	}

	byCPU, _ := computeTopProcesses(snap1, snap2, 100, 1, 10)
	if len(byCPU) != 2 {
		t.Fatalf("got %d entries, want 2", len(byCPU))
	}
	if byCPU[0].PID != 99 || byCPU[0].CPUPct != 25 {
		t.Fatalf("top CPU entry = %+v, want PID 99 with 25%%", byCPU[0])
	}
	if byCPU[1].PID != 42 || byCPU[1].Comm != "new-proc" || byCPU[1].CPUPct != 0 {
		t.Fatalf("reused PID entry = %+v, want PID 42 (new-proc) with 0%%", byCPU[1])
	}
}

func TestSampleTopProcessesLive(t *testing.T) {
	byCPU, byMem, err := SampleTopProcesses(context.Background(), 5, 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if len(byCPU) == 0 || len(byMem) == 0 {
		t.Fatalf("expected non-empty top lists, got cpu=%d mem=%d", len(byCPU), len(byMem))
	}
	if len(byCPU) > 5 || len(byMem) > 5 {
		t.Fatalf("expected <=5 entries, got cpu=%d mem=%d", len(byCPU), len(byMem))
	}
}
