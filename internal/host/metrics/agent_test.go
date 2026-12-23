package metrics

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func TestAgentFirstSampleHasNilRatesAndSecondComputesBreakdown(t *testing.T) {
	now := time.Unix(1700000000, 0)
	cpuStep := 0
	netStep := 0
	diskStep := 0

	a := &Agent{
		Readers: Readers{
			NowMono: func() time.Time { return now },
			CPU: func() (procfs.HostCPUTicks, error) {
				cpuStep++
				if cpuStep == 1 {
					return procfs.HostCPUTicks{User: 100, System: 50, Idle: 800, IOWait: 30, Steal: 10, IRQ: 10}, nil
				}
				return procfs.HostCPUTicks{User: 140, System: 70, Idle: 820, IOWait: 40, Steal: 20, IRQ: 10}, nil
			},
			Load: func() (procfs.HostLoad, error) {
				return procfs.HostLoad{Load1: 1.5, Load5: 1.0, Load15: 0.5}, nil
			},
			Mem: func() (procfs.HostMem, error) {
				return procfs.HostMem{MemTotal: 8000, MemAvailable: 2000, Cached: 1000, Buffers: 500, SwapTotal: 1000, SwapFree: 900}, nil
			},
			NetDevs: func() ([]procfs.HostNetDev, error) {
				netStep++
				if netStep <= 2 {
					return []procfs.HostNetDev{{Name: "eth0", RxBytes: 1000, TxBytes: 2000, RxErrs: 1}}, nil
				}
				return []procfs.HostNetDev{{Name: "eth0", RxBytes: 3000, TxBytes: 6000, RxErrs: 1}}, nil
			},
			Uptime: func() (int64, error) { return 3600, nil },
			Mounts: func() ([]procfs.HostMount, error) {
				p1, p2 := 10.0, 25.0
				return []procfs.HostMount{
					{Mount: "/", FSType: "ext4", UsedBytes: 20, TotalBytes: 100, InodeUsedPct: &p1},
					{Mount: "/data", FSType: "xfs", UsedBytes: 80, TotalBytes: 100, InodeUsedPct: &p2},
				}, nil
			},
			DiskStats: func() ([]procfs.HostDiskStat, error) {
				diskStep++
				if diskStep == 1 {
					return []procfs.HostDiskStat{{Device: "sda", ReadsCompleted: 10, SectorsRead: 100, WritesCompleted: 20, SectorsWritten: 200, IOTimeMS: 100}}, nil
				}
				return []procfs.HostDiskStat{{Device: "sda", ReadsCompleted: 20, SectorsRead: 120, WritesCompleted: 40, SectorsWritten: 240, IOTimeMS: 600}}, nil
			},
			SockStat: func() (procfs.HostSockStat, error) {
				return procfs.HostSockStat{TCPInUse: 12, TCPAlloc: 20, UDPInUse: 3}, nil
			},
			FileNR: func() (procfs.HostFileNR, error) { return procfs.HostFileNR{Allocated: 512, Max: 65536}, nil },
			PSI:    func() procfs.HostPSI { return procfs.HostPSI{} }, // unsupported -> nil
			Processes: func() (procfs.HostProcessCounts, error) {
				return procfs.HostProcessCounts{Processes: 80, Threads: 240}, nil
			},
			ClockSynced: func() *bool { b := true; return &b },
		},
	}

	// First fast sample: no baseline -> CPU% and Net bps MUST be nil (never 0)
	e1, err := a.SampleFast()
	if err != nil {
		t.Fatal(err)
	}
	var f1 spi.HostFastMetrics
	if err := json.Unmarshal(e1.Data, &f1); err != nil {
		t.Fatal(err)
	}
	if f1.CPUPercent != nil || f1.NetRxBytesPerSec != nil || f1.NetTxBytesPerSec != nil {
		t.Fatalf("expected nil rates on first tick, got %+v", f1)
	}
	if f1.MemUsedBytes == nil || *f1.MemUsedBytes != 6000 {
		t.Fatalf("expected mem used 6000, got %+v", f1.MemUsedBytes)
	}

	// Advance monotonic clock by 2s and take second fast sample
	now = now.Add(2 * time.Second)
	e2, err := a.SampleFast()
	if err != nil {
		t.Fatal(err)
	}
	var f2 spi.HostFastMetrics
	if err := json.Unmarshal(e2.Data, &f2); err != nil {
		t.Fatal(err)
	}
	// Delta ticks: user=40, sys=20, idle=20, iowait=10, steal=10 -> total=100, busy=70
	if f2.CPUPercent == nil || *f2.CPUPercent != 70.0 {
		t.Fatalf("expected cpu 70%%, got %v", f2.CPUPercent)
	}
	if f2.CPUIOWaitPct == nil || *f2.CPUIOWaitPct != 10.0 || f2.CPUStealPct == nil || *f2.CPUStealPct != 10.0 {
		t.Fatalf("expected iowait=10 steal=10, got %v %v", f2.CPUIOWaitPct, f2.CPUStealPct)
	}

	// Slow sample 1 -> fullest mount is /data (80%), disk I/O rates nil (no baseline)
	s1Env, err := a.SampleSlow()
	if err != nil {
		t.Fatal(err)
	}
	var s1 spi.HostSlowMetrics
	if err := json.Unmarshal(s1Env.Data, &s1); err != nil {
		t.Fatal(err)
	}
	if s1.DiskMount != "/data" || s1.DiskUsedBytes == nil || *s1.DiskUsedBytes != 80 {
		t.Fatalf("expected fullest mount /data, got %+v", s1)
	}
	if s1.DiskReadBps != nil || s1.PSICPUSome != nil {
		t.Fatalf("expected nil disk io and nil psi, got %+v", s1)
	}

	// Slow sample 2 after 2s -> computes disk I/O & util
	now = now.Add(2 * time.Second)
	s2Env, err := a.SampleSlow()
	if err != nil {
		t.Fatal(err)
	}
	var s2 spi.HostSlowMetrics
	if err := json.Unmarshal(s2Env.Data, &s2); err != nil {
		t.Fatal(err)
	}
	// IOTime delta = 500ms / 2000ms = 25%
	if s2.DiskIOUtilPct == nil || *s2.DiskIOUtilPct != 25.0 {
		t.Fatalf("expected io util 25%%, got %v", s2.DiskIOUtilPct)
	}
	if s2.TCPEstablished == nil || *s2.TCPEstablished != 12 {
		t.Fatalf("expected tcp_established=12, got %v", s2.TCPEstablished)
	}
}

func TestAgentMissingReadersStayNil(t *testing.T) {
	a := &Agent{
		Readers: Readers{
			NowMono:     func() time.Time { return time.Unix(100, 0) },
			CPU:         func() (procfs.HostCPUTicks, error) { return procfs.HostCPUTicks{}, errors.New("unavailable") },
			Load:        func() (procfs.HostLoad, error) { return procfs.HostLoad{}, errors.New("unavailable") },
			Mem:         func() (procfs.HostMem, error) { return procfs.HostMem{}, errors.New("unavailable") },
			NetDevs:     func() ([]procfs.HostNetDev, error) { return nil, errors.New("unavailable") },
			Uptime:      func() (int64, error) { return 0, errors.New("unavailable") },
			ClockSynced: func() *bool { return nil },
		},
	}
	e, err := a.SampleFast()
	if err != nil {
		t.Fatal(err)
	}
	var f spi.HostFastMetrics
	if err := json.Unmarshal(e.Data, &f); err != nil {
		t.Fatal(err)
	}
	if f.Load1 != nil || f.MemTotalBytes != nil || f.UptimeSec != nil || f.CPUPercent != nil {
		t.Fatalf("expected all nil on reader errors, got %+v", f)
	}
}
