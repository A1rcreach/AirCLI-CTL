package proc

import (
	"context"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// HostSampler samples whole-host CPU, load, memory, swap, disk, and network
// throughput, keeping previous tick/byte counters to compute rates.
type HostSampler struct {
	Clock    clock.Clock
	DiskPath string

	mu      sync.Mutex
	have    bool
	prevAt  time.Time
	prevCPU procfs.HostCPUTicks
	prevNet procfs.HostNetTotals
}

// SampleHost collects one HostSample from /proc and statfs.
func (s *HostSampler) SampleHost(_ context.Context) (spi.HostSample, error) {
	now := time.Unix(0, 0)
	if s.Clock != nil {
		now = s.Clock.Now()
	}
	diskPath := s.DiskPath
	if diskPath == "" {
		diskPath = "/"
	}

	cpuTicks, err := procfs.ReadHostCPU()
	if err != nil {
		return spi.HostSample{}, err
	}
	load, _ := procfs.ReadHostLoad()
	mem, err := procfs.ReadHostMem()
	if err != nil {
		return spi.HostSample{}, err
	}
	netTot, _ := procfs.ReadHostNet()
	disk, _ := procfs.ReadHostDisk(diskPath)
	uptime, _ := procfs.ReadHostUptime()

	var cpuPct, rxBps, txBps float64
	s.mu.Lock()
	if s.have {
		dt := now.Sub(s.prevAt).Seconds()
		if cpuTicks.Total() > s.prevCPU.Total() && cpuTicks.Busy() >= s.prevCPU.Busy() {
			totDelta := cpuTicks.Total() - s.prevCPU.Total()
			busyDelta := cpuTicks.Busy() - s.prevCPU.Busy()
			cpuPct = (float64(busyDelta) / float64(totDelta)) * 100.0
		}
		if dt > 0 {
			if netTot.RxBytes >= s.prevNet.RxBytes {
				rxBps = float64(netTot.RxBytes-s.prevNet.RxBytes) / dt
			}
			if netTot.TxBytes >= s.prevNet.TxBytes {
				txBps = float64(netTot.TxBytes-s.prevNet.TxBytes) / dt
			}
		}
	}
	s.have = true
	s.prevAt = now
	s.prevCPU = cpuTicks
	s.prevNet = netTot
	s.mu.Unlock()

	var memUsed, swapUsed uint64
	if mem.MemTotal >= mem.MemAvailable {
		memUsed = mem.MemTotal - mem.MemAvailable
	}
	if mem.SwapTotal >= mem.SwapFree {
		swapUsed = mem.SwapTotal - mem.SwapFree
	}

	return spi.HostSample{
		TimestampUnix:    now.Unix(),
		CPUPercent:       cpuPct,
		Load1:            load.Load1,
		Load5:            load.Load5,
		Load15:           load.Load15,
		MemUsedBytes:     memUsed,
		MemTotalBytes:    mem.MemTotal,
		SwapUsedBytes:    swapUsed,
		SwapTotalBytes:   mem.SwapTotal,
		DiskUsedBytes:    disk.UsedBytes,
		DiskTotalBytes:   disk.TotalBytes,
		NetRxBytesPerSec: rxBps,
		NetTxBytesPerSec: txBps,
		NetRxTotalBytes:  netTot.RxBytes,
		NetTxTotalBytes:  netTot.TxBytes,
		UptimeSec:        uptime,
	}, nil
}
