package procfs

import "testing"

func TestParseHostMetrics(t *testing.T) {
	cpu, err := ParseProcStat("cpu  100 10 50 800 20 5 5 10 0 0\ncpu0 50 5 25 400 10 2 2 5 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	if cpu.Total() != 1000 || cpu.Busy() != 180 {
		t.Fatalf("cpu total=%d busy=%d", cpu.Total(), cpu.Busy())
	}

	load, err := ParseLoadAvg("0.42 0.35 0.28 1/240 12345")
	if err != nil {
		t.Fatal(err)
	}
	if load.Load1 != 0.42 || load.Load5 != 0.35 || load.Load15 != 0.28 {
		t.Fatalf("load=%+v", load)
	}

	mem := ParseMemInfo("MemTotal:        8000000 kB\nMemAvailable:    3000000 kB\nSwapTotal:       2000000 kB\nSwapFree:        1500000 kB\n")
	if mem.MemTotal != 8000000*1024 || mem.MemAvailable != 3000000*1024 || mem.SwapTotal != 2000000*1024 || mem.SwapFree != 1500000*1024 {
		t.Fatalf("mem=%+v", mem)
	}

	netTot := ParseNetDev("Inter-|   Receive\n face |bytes    packets\n    lo: 99999 100 0 0 0 0 0 0 99999 100 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n  eth1: 500 5 0 0 0 0 0 0 300 3 0 0 0 0 0 0\n")
	if netTot.RxBytes != 1500 || netTot.TxBytes != 2300 {
		t.Fatalf("net=%+v", netTot)
	}
}
