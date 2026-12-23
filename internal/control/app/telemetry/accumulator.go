package telemetry

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type f64Stat struct {
	sum   float64
	max   float64
	count int
}

func (s *f64Stat) add(v *float64) {
	if v == nil {
		return
	}
	if s.count == 0 || *v > s.max {
		s.max = *v
	}
	s.sum += *v
	s.count++
}

func (s *f64Stat) avg() *float64 {
	if s.count == 0 {
		return nil
	}
	v := s.sum / float64(s.count)
	return &v
}

func (s *f64Stat) maxPtr() *float64 {
	if s.count == 0 {
		return nil
	}
	v := s.max
	return &v
}

type u64Stat struct {
	sum   float64
	max   uint64
	last  uint64
	count int
}

func (s *u64Stat) add(v *uint64) {
	if v == nil {
		return
	}
	if s.count == 0 || *v > s.max {
		s.max = *v
	}
	s.sum += float64(*v)
	s.last = *v
	s.count++
}

func (s *u64Stat) avg() *uint64 {
	if s.count == 0 {
		return nil
	}
	v := uint64(s.sum/float64(s.count) + 0.5)
	return &v
}

func (s *u64Stat) maxPtr() *uint64 {
	if s.count == 0 {
		return nil
	}
	v := s.max
	return &v
}

func (s *u64Stat) lastPtr() *uint64 {
	if s.count == 0 {
		return nil
	}
	v := s.last
	return &v
}

// minuteAccumulator streams P0/P1 samples into an exact 1-minute rollup bucket.
type minuteAccumulator struct {
	bucketTS     int64
	sampleCount  int
	cpu          f64Stat
	cpuIOWait    f64Stat
	cpuSteal     f64Stat
	load1        f64Stat
	memUsed      u64Stat
	memTotal     u64Stat
	swapUsed     u64Stat
	swapTotal    u64Stat
	diskUsed     u64Stat
	diskTotal    u64Stat
	diskIOUtil   f64Stat
	diskReadBps  f64Stat
	diskWriteBps f64Stat
	netRxBps     f64Stat
	netTxBps     f64Stat
	tcpEstab     u64Stat
	psiCPU       f64Stat
	psiIO        f64Stat
}

func newMinuteAccumulator(bucketTS int64) *minuteAccumulator {
	return &minuteAccumulator{bucketTS: bucketTS}
}

func (a *minuteAccumulator) addFast(f *api.NodeTelemetryFast) {
	a.sampleCount++
	a.cpu.add(f.CPUPercent)
	a.cpuIOWait.add(f.CPUIOWaitPct)
	a.cpuSteal.add(f.CPUStealPct)
	a.load1.add(f.Load1)
	a.memUsed.add(f.MemUsedBytes)
	a.memTotal.add(f.MemTotalBytes)
	a.swapUsed.add(f.SwapUsedBytes)
	a.swapTotal.add(f.SwapTotalBytes)
	a.netRxBps.add(f.NetRxBytesPerSec)
	a.netTxBps.add(f.NetTxBytesPerSec)
}

func (a *minuteAccumulator) addSlow(s *api.NodeTelemetrySlow) {
	a.diskUsed.add(s.DiskUsedBytes)
	a.diskTotal.add(s.DiskTotalBytes)
	a.diskIOUtil.add(s.DiskIOUtilPct)
	a.diskReadBps.add(s.DiskReadBps)
	a.diskWriteBps.add(s.DiskWriteBps)
	a.tcpEstab.add(s.TCPEstablished)
	a.psiCPU.add(s.PSICPUSome)
	a.psiIO.add(s.PSIIOSome)
}

func (a *minuteAccumulator) toRow(nodeID string) port.TelemetryRollupRow {
	count := a.sampleCount
	if count == 0 {
		count = 1
	}
	return port.TelemetryRollupRow{
		NodeID:          nodeID,
		BucketTS:        a.bucketTS,
		SampleCount:     count,
		CPUAvg:          a.cpu.avg(),
		CPUMax:          a.cpu.maxPtr(),
		CPUIOWaitAvg:    a.cpuIOWait.avg(),
		CPUStealAvg:     a.cpuSteal.avg(),
		Load1Avg:        a.load1.avg(),
		Load1Max:        a.load1.maxPtr(),
		MemUsedAvg:      a.memUsed.avg(),
		MemUsedMax:      a.memUsed.maxPtr(),
		MemTotal:        a.memTotal.lastPtr(),
		SwapUsedMax:     a.swapUsed.maxPtr(),
		SwapTotal:       a.swapTotal.lastPtr(),
		DiskUsedMax:     a.diskUsed.maxPtr(),
		DiskTotal:       a.diskTotal.lastPtr(),
		DiskIOUtilAvg:   a.diskIOUtil.avg(),
		DiskReadBpsAvg:  a.diskReadBps.avg(),
		DiskWriteBpsAvg: a.diskWriteBps.avg(),
		NetRxBpsAvg:     a.netRxBps.avg(),
		NetRxBpsMax:     a.netRxBps.maxPtr(),
		NetTxBpsAvg:     a.netTxBps.avg(),
		NetTxBpsMax:     a.netTxBps.maxPtr(),
		TCPEstabMax:     a.tcpEstab.maxPtr(),
		PSICPUAvg:       a.psiCPU.avg(),
		PSIIOAvg:        a.psiIO.avg(),
	}
}
