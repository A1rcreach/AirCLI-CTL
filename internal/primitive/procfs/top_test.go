package procfs

import (
	"context"
	"testing"
	"time"
)

func TestParseProcPIDStatAndCgroupService(t *testing.T) {
	line := "1234 (my (worker)) R 1 1234 1234 0 -1 4194304 10 0 0 0 150 50 0 0 20 0 4 0 1000 10485760 256 18446744073709551615"
	comm, state, ticks, rss, ok := parseProcPIDStat(line, 4096)
	if !ok {
		t.Fatal("expected parse success")
	}
	if comm != "my (worker)" || state != "R" || ticks != 200 || rss != 256*4096 {
		t.Fatalf("unexpected parse: comm=%q state=%q ticks=%d rss=%d", comm, state, ticks, rss)
	}

	if svc := serviceNameFromCgroup("0::/system.slice/airctl-web.service\n"); svc != "web" {
		t.Fatalf("expected web, got %q", svc)
	}
	if svc := serviceNameFromCgroup("0::/system.slice/sshd.service\n"); svc != "" {
		t.Fatalf("expected empty for non-managed unit, got %q", svc)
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
