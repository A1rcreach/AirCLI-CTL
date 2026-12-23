package procfs

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// HostCPUTicks holds cumulative kernel CPU jiffies from /proc/stat.
type HostCPUTicks struct {
	User    uint64
	Nice    uint64
	System  uint64
	Idle    uint64
	IOWait  uint64
	IRQ     uint64
	SoftIRQ uint64
	Steal   uint64
}

// Total returns all ticks summed.
func (c HostCPUTicks) Total() uint64 {
	return c.User + c.Nice + c.System + c.Idle + c.IOWait + c.IRQ + c.SoftIRQ + c.Steal
}

// Busy returns non-idle ticks (excluding idle and iowait).
func (c HostCPUTicks) Busy() uint64 {
	return c.Total() - c.Idle - c.IOWait
}

// ParseProcStat parses the aggregate "cpu " line of /proc/stat.
func ParseProcStat(raw string) (HostCPUTicks, error) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 8 {
			return HostCPUTicks{}, fmt.Errorf("procfs: short cpu line")
		}
		var vals [8]uint64
		for i := 0; i < 8 && i+1 < len(fields); i++ {
			v, err := strconv.ParseUint(fields[i+1], 10, 64)
			if err != nil {
				return HostCPUTicks{}, err
			}
			vals[i] = v
		}
		return HostCPUTicks{
			User: vals[0], Nice: vals[1], System: vals[2], Idle: vals[3],
			IOWait: vals[4], IRQ: vals[5], SoftIRQ: vals[6], Steal: vals[7],
		}, nil
	}
	return HostCPUTicks{}, fmt.Errorf("procfs: missing cpu line")
}

// ReadHostCPU reads /proc/stat.
func ReadHostCPU() (HostCPUTicks, error) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return HostCPUTicks{}, err
	}
	return ParseProcStat(string(b))
}

// HostLoad holds 1, 5, and 15 minute load averages.
type HostLoad struct {
	Load1  float64
	Load5  float64
	Load15 float64
}

// ParseLoadAvg parses /proc/loadavg.
func ParseLoadAvg(raw string) (HostLoad, error) {
	fields := strings.Fields(raw)
	if len(fields) < 3 {
		return HostLoad{}, fmt.Errorf("procfs: short loadavg")
	}
	l1, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return HostLoad{}, err
	}
	l5, err := strconv.ParseFloat(fields[1], 64)
	if err != nil {
		return HostLoad{}, err
	}
	l15, err := strconv.ParseFloat(fields[2], 64)
	if err != nil {
		return HostLoad{}, err
	}
	return HostLoad{Load1: l1, Load5: l5, Load15: l15}, nil
}

// ReadHostLoad reads /proc/loadavg.
func ReadHostLoad() (HostLoad, error) {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return HostLoad{}, err
	}
	return ParseLoadAvg(string(b))
}

// HostMem holds memory and swap totals/availability in bytes.
type HostMem struct {
	MemTotal     uint64
	MemAvailable uint64
	Buffers      uint64
	Cached       uint64
	SwapTotal    uint64
	SwapFree     uint64
}

// ParseMemInfo parses /proc/meminfo.
func ParseMemInfo(raw string) HostMem {
	var m HostMem
	var memFree uint64
	var haveAvailable bool
	for _, line := range strings.Split(raw, "\n") {
		k, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		bytes := kb * 1024
		switch k {
		case "MemTotal":
			m.MemTotal = bytes
		case "MemAvailable":
			m.MemAvailable = bytes
			haveAvailable = true
		case "MemFree":
			memFree = bytes
		case "Buffers":
			m.Buffers = bytes
		case "Cached":
			m.Cached = bytes
		case "SwapTotal":
			m.SwapTotal = bytes
		case "SwapFree":
			m.SwapFree = bytes
		}
	}
	if !haveAvailable {
		m.MemAvailable = memFree + m.Buffers + m.Cached
		if m.MemAvailable > m.MemTotal {
			m.MemAvailable = m.MemTotal
		}
	}
	return m
}

// ReadHostMem reads /proc/meminfo.
func ReadHostMem() (HostMem, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return HostMem{}, err
	}
	return ParseMemInfo(string(b)), nil
}

// HostNetTotals holds cumulative rx/tx bytes across non-virtual interfaces.
type HostNetTotals struct {
	RxBytes uint64
	TxBytes uint64
}

// HostNetDev holds cumulative counters for one physical/primary network interface.
type HostNetDev struct {
	Name    string
	RxBytes uint64
	TxBytes uint64
	RxErrs  uint64
	TxErrs  uint64
	RxDrop  uint64
	TxDrop  uint64
}

func isVirtualNetIface(iface string) bool {
	if iface == "" || iface == "lo" {
		return true
	}
	for _, pfx := range []string{"docker", "veth", "br-", "virbr", "cni", "flannel", "tun", "tap"} {
		if strings.HasPrefix(iface, pfx) {
			return true
		}
	}
	return false
}

// ParseNetDevs extracts per-interface counters for non-virtual interfaces from /proc/net/dev.
func ParseNetDevs(raw string) []HostNetDev {
	var out []HostNetDev
	for _, line := range strings.Split(raw, "\n") {
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		iface = strings.TrimSpace(iface)
		if isVirtualNetIface(iface) {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 12 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		rxErrs, err2 := strconv.ParseUint(fields[2], 10, 64)
		rxDrop, err3 := strconv.ParseUint(fields[3], 10, 64)
		tx, err4 := strconv.ParseUint(fields[8], 10, 64)
		txErrs, err5 := strconv.ParseUint(fields[10], 10, 64)
		txDrop, err6 := strconv.ParseUint(fields[11], 10, 64)
		if err1 == nil && err2 == nil && err3 == nil && err4 == nil && err5 == nil && err6 == nil {
			out = append(out, HostNetDev{
				Name:    iface,
				RxBytes: rx,
				TxBytes: tx,
				RxErrs:  rxErrs,
				TxErrs:  txErrs,
				RxDrop:  rxDrop,
				TxDrop:  txDrop,
			})
		}
	}
	return out
}

// ParseNetDev sums physical/primary non-virtual rx/tx bytes from /proc/net/dev.
func ParseNetDev(raw string) HostNetTotals {
	var out HostNetTotals
	for _, d := range ParseNetDevs(raw) {
		out.RxBytes += d.RxBytes
		out.TxBytes += d.TxBytes
	}
	return out
}

// ReadHostNetDevs reads per-interface counters from /proc/net/dev.
func ReadHostNetDevs() ([]HostNetDev, error) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	return ParseNetDevs(string(b)), nil
}

// ReadHostNet reads /proc/net/dev.
func ReadHostNet() (HostNetTotals, error) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return HostNetTotals{}, err
	}
	return ParseNetDev(string(b)), nil
}

// ReadHostUptime reads /proc/uptime in whole seconds.
func ReadHostUptime() (int64, error) {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(b))
	if len(fields) == 0 {
		return 0, fmt.Errorf("procfs: empty uptime")
	}
	sec, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, err
	}
	return int64(sec), nil
}

// HostDisk holds byte and inode usage for a filesystem mount.
type HostDisk struct {
	TotalBytes  uint64
	UsedBytes   uint64
	InodesTotal uint64
	InodesUsed  uint64
}

// ReadHostDisk returns filesystem usage for path via statfs(2).
func ReadHostDisk(path string) (HostDisk, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return HostDisk{}, err
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bfree * bsize
	var used uint64
	if total >= free {
		used = total - free
	}
	var inodesUsed uint64
	if st.Files >= st.Ffree {
		inodesUsed = st.Files - st.Ffree
	}
	return HostDisk{
		TotalBytes:  total,
		UsedBytes:   used,
		InodesTotal: st.Files,
		InodesUsed:  inodesUsed,
	}, nil
}
