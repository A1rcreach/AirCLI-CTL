// Package sentinel implements the Sentinel host-side telemetry agent,
// collecting Static, Fast (P0), and Slow (P1) frames using monotonic clocks
// and explicit presence semantics (missing/unbaselined readings stay nil).
package metrics

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

const (
	defaultFastInterval = 2 * time.Second
	defaultSlowInterval = 15 * time.Second
	defaultCapInterval  = 60 * time.Second
	sectorBytes         = 512.0
)

// Readers allows tests to inject deterministic kernel/procfs snapshots.
type Readers struct {
	NowMono     func() time.Time
	CPU         func() (procfs.HostCPUTicks, error)
	Load        func() (procfs.HostLoad, error)
	Mem         func() (procfs.HostMem, error)
	NetDevs     func() ([]procfs.HostNetDev, error)
	Uptime      func() (int64, error)
	Mounts      func() ([]procfs.HostMount, error)
	DiskStats   func() ([]procfs.HostDiskStat, error)
	SockStat    func() (procfs.HostSockStat, error)
	FileNR      func() (procfs.HostFileNR, error)
	PSI         func() procfs.HostPSI
	Processes   func() (procfs.HostProcessCounts, error)
	ClockSynced func() *bool
	StaticSpec  func() procfs.HostStaticSpec
}

// Agent collects tiered Sentinel host telemetry frames.
type Agent struct {
	Clock        clock.Clock
	SlowInterval time.Duration
	CapInterval  time.Duration
	Probes       spi.HostCapabilityProber
	Readers      Readers

	seq atomic.Uint64

	fastMu   sync.Mutex
	haveFast bool
	prevFast time.Time
	prevCPU  procfs.HostCPUTicks
	prevNet  procfs.HostNetTotals

	slowMu    sync.Mutex
	haveSlow  bool
	prevSlow  time.Time
	prevNICs  map[string]procfs.HostNetDev
	prevDisks map[string]procfs.HostDiskStat
}

// NewAgent returns a Sentinel Agent wired to live Linux /proc and sysfs readers.
func NewAgent(clk clock.Clock) *Agent {
	return &Agent{Clock: clk, SlowInterval: defaultSlowInterval, CapInterval: defaultCapInterval}
}

func (a *Agent) nowUnix() int64 {
	if a.Clock != nil {
		return a.Clock.Now().Unix()
	}
	return 0
}

func (a *Agent) nowMono() time.Time {
	if a.Readers.NowMono != nil {
		return a.Readers.NowMono()
	}
	if a.Clock != nil {
		return a.Clock.Now()
	}
	return time.Unix(0, 0)
}

func (a *Agent) readCPU() (procfs.HostCPUTicks, error) {
	if a.Readers.CPU != nil {
		return a.Readers.CPU()
	}
	return procfs.ReadHostCPU()
}

func (a *Agent) readLoad() (procfs.HostLoad, error) {
	if a.Readers.Load != nil {
		return a.Readers.Load()
	}
	return procfs.ReadHostLoad()
}

func (a *Agent) readMem() (procfs.HostMem, error) {
	if a.Readers.Mem != nil {
		return a.Readers.Mem()
	}
	return procfs.ReadHostMem()
}

func (a *Agent) readNetDevs() ([]procfs.HostNetDev, error) {
	if a.Readers.NetDevs != nil {
		return a.Readers.NetDevs()
	}
	return procfs.ReadHostNetDevs()
}

func (a *Agent) readUptime() (int64, error) {
	if a.Readers.Uptime != nil {
		return a.Readers.Uptime()
	}
	return procfs.ReadHostUptime()
}

func (a *Agent) readMounts() ([]procfs.HostMount, error) {
	if a.Readers.Mounts != nil {
		return a.Readers.Mounts()
	}
	return procfs.ReadHostMounts()
}

func (a *Agent) readDiskStats() ([]procfs.HostDiskStat, error) {
	if a.Readers.DiskStats != nil {
		return a.Readers.DiskStats()
	}
	return procfs.ReadHostDiskStats()
}

func (a *Agent) readSockStat() (procfs.HostSockStat, error) {
	if a.Readers.SockStat != nil {
		return a.Readers.SockStat()
	}
	return procfs.ReadHostSockStat()
}

func (a *Agent) readFileNR() (procfs.HostFileNR, error) {
	if a.Readers.FileNR != nil {
		return a.Readers.FileNR()
	}
	return procfs.ReadHostFileNR()
}

func (a *Agent) readPSI() procfs.HostPSI {
	if a.Readers.PSI != nil {
		return a.Readers.PSI()
	}
	return procfs.ReadHostPSI()
}

func (a *Agent) readProcesses() (procfs.HostProcessCounts, error) {
	if a.Readers.Processes != nil {
		return a.Readers.Processes()
	}
	return procfs.ReadHostProcessCounts()
}

func (a *Agent) readClockSynced() *bool {
	if a.Readers.ClockSynced != nil {
		return a.Readers.ClockSynced()
	}
	return procfs.ReadHostClockSynced()
}

func (a *Agent) readStaticSpec() procfs.HostStaticSpec {
	if a.Readers.StaticSpec != nil {
		return a.Readers.StaticSpec()
	}
	return procfs.ReadHostStaticSpec()
}

func f64p(v float64) *float64 { return &v }
func u64p(v uint64) *uint64   { return &v }
func i64p(v int64) *int64     { return &v }

func (a *Agent) wrap(kind spi.HostFrameKind, payload any) (spi.HostMetricsFrame, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return spi.HostMetricsFrame{}, err
	}
	return spi.HostMetricsFrame{
		Kind: kind,
		Seq:  a.seq.Add(1),
		TS:   a.nowUnix(),
		Data: raw,
	}, nil
}

// SampleStatic collects a Static Spec envelope.
func (a *Agent) SampleStatic() (spi.HostMetricsFrame, error) {
	s := a.readStaticSpec()
	return a.wrap(spi.HostFrameStatic, spi.HostStaticMetrics{
		CPUModel:      s.CPUModel,
		LogicalCores:  s.LogicalCores,
		PhysicalCores: s.PhysicalCores,
		Arch:          s.Arch,
		Kernel:        s.Kernel,
		OS:            s.OS,
		BootTimeUnix:  s.BootTimeUnix,
	})
}

// SampleFast collects one P0 Fast Tick envelope.
// On the very first call (no baseline), rate/delta fields (CPU%, net bps) remain nil.
func (a *Agent) SampleFast() (spi.HostMetricsFrame, error) {
	mono := a.nowMono()
	var out spi.HostFastMetrics

	cpuTicks, cpuErr := a.readCPU()
	if load, err := a.readLoad(); err == nil {
		out.Load1 = f64p(load.Load1)
		out.Load5 = f64p(load.Load5)
		out.Load15 = f64p(load.Load15)
	}
	if mem, err := a.readMem(); err == nil && mem.MemTotal > 0 {
		var memUsed, swapUsed uint64
		if mem.MemTotal >= mem.MemAvailable {
			memUsed = mem.MemTotal - mem.MemAvailable
		}
		if mem.SwapTotal >= mem.SwapFree {
			swapUsed = mem.SwapTotal - mem.SwapFree
		}
		out.MemUsedBytes = u64p(memUsed)
		out.MemTotalBytes = u64p(mem.MemTotal)
		out.MemAvailableBytes = u64p(mem.MemAvailable)
		out.MemCachedBytes = u64p(mem.Cached)
		out.MemBuffersBytes = u64p(mem.Buffers)
		out.SwapUsedBytes = u64p(swapUsed)
		out.SwapTotalBytes = u64p(mem.SwapTotal)
	}
	var netTot procfs.HostNetTotals
	devs, netErr := a.readNetDevs()
	if netErr == nil {
		for _, d := range devs {
			netTot.RxBytes += d.RxBytes
			netTot.TxBytes += d.TxBytes
		}
		out.NetRxTotalBytes = u64p(netTot.RxBytes)
		out.NetTxTotalBytes = u64p(netTot.TxBytes)
	}
	if up, err := a.readUptime(); err == nil {
		out.UptimeSec = i64p(up)
	}

	a.fastMu.Lock()
	if a.haveFast {
		dt := mono.Sub(a.prevFast).Seconds()
		if cpuErr == nil && cpuTicks.Total() > a.prevCPU.Total() {
			tot := float64(cpuTicks.Total() - a.prevCPU.Total())
			if cpuTicks.Busy() >= a.prevCPU.Busy() {
				out.CPUPercent = f64p(float64(cpuTicks.Busy()-a.prevCPU.Busy()) / tot * 100.0)
			}
			userNow := cpuTicks.User + cpuTicks.Nice
			userPrev := a.prevCPU.User + a.prevCPU.Nice
			if userNow >= userPrev {
				out.CPUUserPct = f64p(float64(userNow-userPrev) / tot * 100.0)
			}
			if cpuTicks.System >= a.prevCPU.System {
				out.CPUSystemPct = f64p(float64(cpuTicks.System-a.prevCPU.System) / tot * 100.0)
			}
			if cpuTicks.IOWait >= a.prevCPU.IOWait {
				out.CPUIOWaitPct = f64p(float64(cpuTicks.IOWait-a.prevCPU.IOWait) / tot * 100.0)
			}
			if cpuTicks.Steal >= a.prevCPU.Steal {
				out.CPUStealPct = f64p(float64(cpuTicks.Steal-a.prevCPU.Steal) / tot * 100.0)
			}
			irqNow := cpuTicks.IRQ + cpuTicks.SoftIRQ
			irqPrev := a.prevCPU.IRQ + a.prevCPU.SoftIRQ
			if irqNow >= irqPrev {
				out.CPUIRQPct = f64p(float64(irqNow-irqPrev) / tot * 100.0)
			}
		}
		if netErr == nil && dt > 0 {
			if netTot.RxBytes >= a.prevNet.RxBytes {
				out.NetRxBytesPerSec = f64p(float64(netTot.RxBytes-a.prevNet.RxBytes) / dt)
			}
			if netTot.TxBytes >= a.prevNet.TxBytes {
				out.NetTxBytesPerSec = f64p(float64(netTot.TxBytes-a.prevNet.TxBytes) / dt)
			}
		}
	}
	if cpuErr == nil {
		a.prevCPU = cpuTicks
	}
	if netErr == nil {
		a.prevNet = netTot
	}
	a.prevFast = mono
	a.haveFast = true
	a.fastMu.Unlock()

	return a.wrap(spi.HostFrameFast, out)
}

// SampleSlow collects one P1 Slow Tick envelope.
func (a *Agent) SampleSlow() (spi.HostMetricsFrame, error) {
	mono := a.nowMono()
	var out spi.HostSlowMetrics

	if mounts, err := a.readMounts(); err == nil && len(mounts) > 0 {
		out.Mounts = make([]spi.HostMountMetric, 0, len(mounts))
		var fullest *procfs.HostMount
		fullestPct := -1.0
		for i := range mounts {
			m := &mounts[i]
			out.Mounts = append(out.Mounts, spi.HostMountMetric{
				Mount:        m.Mount,
				FS:           m.FSType,
				UsedBytes:    m.UsedBytes,
				TotalBytes:   m.TotalBytes,
				InodeUsedPct: m.InodeUsedPct,
			})
			if m.TotalBytes > 0 {
				pct := float64(m.UsedBytes) / float64(m.TotalBytes)
				if fullest == nil || pct > fullestPct || (pct == fullestPct && m.Mount == "/") {
					fullest = m
					fullestPct = pct
				}
			}
		}
		if fullest != nil {
			out.DiskUsedBytes = u64p(fullest.UsedBytes)
			out.DiskTotalBytes = u64p(fullest.TotalBytes)
			out.DiskMount = fullest.Mount
			out.DiskInodeUsedPct = fullest.InodeUsedPct
		}
	}

	devs, netErr := a.readNetDevs()
	disks, diskErr := a.readDiskStats()

	a.slowMu.Lock()
	dt := 0.0
	if a.haveSlow {
		dt = mono.Sub(a.prevSlow).Seconds()
	}
	if netErr == nil {
		nextNICs := make(map[string]procfs.HostNetDev, len(devs))
		out.NICs = make([]spi.HostNICMetric, 0, len(devs))
		for _, d := range devs {
			nextNICs[d.Name] = d
			nic := spi.HostNICMetric{
				Name:   d.Name,
				RxErrs: d.RxErrs,
				TxErrs: d.TxErrs,
				RxDrop: d.RxDrop,
				TxDrop: d.TxDrop,
			}
			if a.haveSlow && dt > 0 {
				if prev, ok := a.prevNICs[d.Name]; ok {
					if d.RxBytes >= prev.RxBytes {
						nic.RxBps = f64p(float64(d.RxBytes-prev.RxBytes) / dt)
					}
					if d.TxBytes >= prev.TxBytes {
						nic.TxBps = f64p(float64(d.TxBytes-prev.TxBytes) / dt)
					}
				}
			}
			out.NICs = append(out.NICs, nic)
		}
		a.prevNICs = nextNICs
	}
	if diskErr == nil {
		nextDisks := make(map[string]procfs.HostDiskStat, len(disks))
		var readBytes, writeBytes, readOps, writeOps, maxUtil float64
		var computed bool
		for _, d := range disks {
			nextDisks[d.Device] = d
			if a.haveSlow && dt > 0 {
				if prev, ok := a.prevDisks[d.Device]; ok {
					computed = true
					if d.SectorsRead >= prev.SectorsRead {
						readBytes += float64(d.SectorsRead-prev.SectorsRead) * sectorBytes
					}
					if d.SectorsWritten >= prev.SectorsWritten {
						writeBytes += float64(d.SectorsWritten-prev.SectorsWritten) * sectorBytes
					}
					if d.ReadsCompleted >= prev.ReadsCompleted {
						readOps += float64(d.ReadsCompleted - prev.ReadsCompleted)
					}
					if d.WritesCompleted >= prev.WritesCompleted {
						writeOps += float64(d.WritesCompleted - prev.WritesCompleted)
					}
					if d.IOTimeMS >= prev.IOTimeMS {
						util := float64(d.IOTimeMS-prev.IOTimeMS) / (dt * 1000.0) * 100.0
						if util > 100.0 {
							util = 100.0
						}
						if util > maxUtil {
							maxUtil = util
						}
					}
				}
			}
		}
		if computed {
			out.DiskReadBps = f64p(readBytes / dt)
			out.DiskWriteBps = f64p(writeBytes / dt)
			out.DiskReadIOPS = f64p(readOps / dt)
			out.DiskWriteIOPS = f64p(writeOps / dt)
			out.DiskIOUtilPct = f64p(maxUtil)
		}
		a.prevDisks = nextDisks
	}
	a.prevSlow = mono
	a.haveSlow = true
	a.slowMu.Unlock()

	if ss, err := a.readSockStat(); err == nil {
		tcpConn := ss.TCPAlloc
		if tcpConn < ss.TCPInUse {
			tcpConn = ss.TCPInUse
		}
		out.TCPConn = u64p(tcpConn)
		out.UDPConn = u64p(ss.UDPInUse)
		out.TCPEstablished = u64p(ss.TCPInUse)
	}
	if fnr, err := a.readFileNR(); err == nil {
		out.FDUsed = u64p(fnr.Allocated)
		out.FDMax = u64p(fnr.Max)
	}
	psi := a.readPSI()
	out.PSICPUSome = psi.CPUSomeAvg10
	out.PSIMemSome = psi.MemSomeAvg10
	out.PSIIOSome = psi.IOSomeAvg10

	if pc, err := a.readProcesses(); err == nil {
		out.ProcessCount = u64p(pc.Processes)
		out.ThreadCount = u64p(pc.Threads)
	}
	out.ClockSynced = a.readClockSynced()

	return a.wrap(spi.HostFrameSlow, out)
}

// SampleCapabilities collects one P2 capability-driven envelope.
func (a *Agent) SampleCapabilities(ctx context.Context) (spi.HostMetricsFrame, error) {
	if a.Probes == nil {
		return spi.HostMetricsFrame{}, nil
	}
	caps := a.Probes.Collect(ctx)
	return a.wrap(spi.HostFrameCap, caps)
}

// Run drives multi-rate Sentinel collection until ctx is cancelled.
func (a *Agent) Run(ctx context.Context, fastInterval time.Duration, sink spi.HostMetricsSink) error {
	if sink == nil {
		return nil
	}
	if fastInterval <= 0 {
		fastInterval = defaultFastInterval
	}
	slowInterval := a.SlowInterval
	if slowInterval <= 0 {
		slowInterval = defaultSlowInterval
	}
	capInterval := a.CapInterval
	if capInterval <= 0 {
		capInterval = defaultCapInterval
	}

	if env, err := a.SampleStatic(); err == nil {
		_ = sink.Push(ctx, env)
	}
	if env, err := a.SampleFast(); err == nil {
		_ = sink.Push(ctx, env)
	}
	if env, err := a.SampleSlow(); err == nil {
		_ = sink.Push(ctx, env)
	}
	if a.Probes != nil {
		if env, err := a.SampleCapabilities(ctx); err == nil && env.Kind != "" {
			_ = sink.Push(ctx, env)
		}
	}

	fastTicker := time.NewTicker(fastInterval)
	defer fastTicker.Stop()
	slowTicker := time.NewTicker(slowInterval)
	defer slowTicker.Stop()
	capTicker := time.NewTicker(capInterval)
	defer capTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-fastTicker.C:
			if env, err := a.SampleFast(); err == nil {
				_ = sink.Push(ctx, env)
			}
		case <-slowTicker.C:
			if env, err := a.SampleSlow(); err == nil {
				_ = sink.Push(ctx, env)
			}
		case <-capTicker.C:
			if a.Probes != nil {
				if env, err := a.SampleCapabilities(ctx); err == nil && env.Kind != "" {
					_ = sink.Push(ctx, env)
				}
			}
		}
	}
}

// SampleTop implements spi.HostProcessTop using /proc (without reading cmdline
// or environ). Running inside the host agent ensures visibility under hidepid.
func (a *Agent) SampleTop(ctx context.Context, limit int) (byCPU, byMem []spi.HostProcessTopEntry, err error) {
	cpuList, memList, err := procfs.SampleTopProcesses(ctx, limit, 200*time.Millisecond)
	if err != nil {
		return nil, nil, err
	}
	conv := func(in []procfs.ProcessTopEntry) []spi.HostProcessTopEntry {
		out := make([]spi.HostProcessTopEntry, 0, len(in))
		for _, p := range in {
			out = append(out, spi.HostProcessTopEntry{
				PID:      p.PID,
				Comm:     p.Comm,
				State:    p.State,
				CPUPct:   p.CPUPct,
				RSSBytes: p.RSSBytes,
				UnitName: p.UnitName,
			})
		}
		return out
	}
	return conv(cpuList), conv(memList), nil
}
