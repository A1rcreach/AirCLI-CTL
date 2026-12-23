package procfs

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// HostMount represents one local filesystem mount with byte and inode usage.
type HostMount struct {
	Device       string
	Mount        string
	FSType       string
	UsedBytes    uint64
	TotalBytes   uint64
	InodesUsed   uint64
	InodesTotal  uint64
	InodeUsedPct *float64
}

type procMountEntry struct {
	Device string
	Mount  string
	FSType string
}

var excludedFSTypes = map[string]struct{}{
	"proc": {}, "sysfs": {}, "tmpfs": {}, "devtmpfs": {}, "devpts": {},
	"cgroup": {}, "cgroup2": {}, "overlay": {}, "squashfs": {}, "tracefs": {},
	"debugfs": {}, "securityfs": {}, "fusectl": {}, "mqueue": {}, "hugetlbfs": {},
	"pstore": {}, "autofs": {}, "rpc_pipefs": {}, "nfsd": {}, "binfmt_misc": {},
	"configfs": {}, "ramfs": {}, "nsfs": {}, "efivarfs": {}, "bpf": {},
	"fuse.lxcfs": {}, "fuse.portal": {}, "selinuxfs": {}, "sunrpc": {},
}

func isExcludedMountPath(m string) bool {
	if m == "" {
		return true
	}
	for _, pfx := range []string{
		"/proc", "/sys", "/dev", "/run/docker/", "/run/containerd/",
		"/var/lib/docker/", "/var/lib/containerd/", "/var/lib/kubelet/", "/snap/",
	} {
		if m == strings.TrimSuffix(pfx, "/") || strings.HasPrefix(m, pfx) {
			return true
		}
	}
	return false
}

func unescapeMountField(s string) string {
	r := strings.NewReplacer("\\040", " ", "\\011", "\t", "\\012", "\n", "\\134", "\\")
	return r.Replace(s)
}

// ParseProcMounts parses /proc/mounts and returns deduplicated local mounts.
func ParseProcMounts(raw string) []procMountEntry {
	byDev := map[string]procMountEntry{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		dev := unescapeMountField(fields[0])
		mnt := unescapeMountField(fields[1])
		fs := fields[2]
		if _, skip := excludedFSTypes[fs]; skip {
			continue
		}
		if !strings.HasPrefix(dev, "/") {
			continue
		}
		if isExcludedMountPath(mnt) {
			continue
		}
		if prev, exists := byDev[dev]; !exists || len(mnt) < len(prev.Mount) {
			byDev[dev] = procMountEntry{Device: dev, Mount: mnt, FSType: fs}
		}
	}
	out := make([]procMountEntry, 0, len(byDev))
	for _, e := range byDev {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

// ReadHostMounts reads /proc/mounts and collects statfs usage for each local mount.
func ReadHostMounts() ([]HostMount, error) {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil, err
	}
	entries := ParseProcMounts(string(b))
	out := make([]HostMount, 0, len(entries))
	for _, e := range entries {
		d, err := ReadHostDisk(e.Mount)
		if err != nil || d.TotalBytes == 0 {
			continue
		}
		var inodePct *float64
		if d.InodesTotal > 0 {
			v := float64(d.InodesUsed) / float64(d.InodesTotal) * 100.0
			inodePct = &v
		}
		out = append(out, HostMount{
			Device:       e.Device,
			Mount:        e.Mount,
			FSType:       e.FSType,
			UsedBytes:    d.UsedBytes,
			TotalBytes:   d.TotalBytes,
			InodesUsed:   d.InodesUsed,
			InodesTotal:  d.InodesTotal,
			InodeUsedPct: inodePct,
		})
	}
	return out, nil
}

// HostDiskStat holds cumulative counters for one whole block device from /proc/diskstats.
type HostDiskStat struct {
	Device          string
	ReadsCompleted  uint64
	SectorsRead     uint64
	WritesCompleted uint64
	SectorsWritten  uint64
	IOTimeMS        uint64
}

func isWholeBlockDevice(name string) bool {
	if name == "" {
		return false
	}
	for _, pfx := range []string{"loop", "ram", "sr", "fd", "zram"} {
		if strings.HasPrefix(name, pfx) {
			return false
		}
	}
	if strings.HasPrefix(name, "nvme") || strings.HasPrefix(name, "mmcblk") {
		if idx := strings.LastIndexByte(name, 'p'); idx > 0 && idx+1 < len(name) {
			if _, err := strconv.Atoi(name[idx+1:]); err == nil {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(name, "dm-") || strings.HasPrefix(name, "md") {
		return true
	}
	for _, pfx := range []string{"sd", "vd", "xvd", "hd"} {
		if strings.HasPrefix(name, pfx) {
			last := name[len(name)-1]
			return last >= 'a' && last <= 'z'
		}
	}
	return false
}

// ParseDiskStats parses /proc/diskstats for whole block devices.
func ParseDiskStats(raw string) []HostDiskStat {
	var out []HostDiskStat
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 14 {
			continue
		}
		name := fields[2]
		if !isWholeBlockDevice(name) {
			continue
		}
		reads, err1 := strconv.ParseUint(fields[3], 10, 64)
		secRead, err2 := strconv.ParseUint(fields[5], 10, 64)
		writes, err3 := strconv.ParseUint(fields[7], 10, 64)
		secWrite, err4 := strconv.ParseUint(fields[9], 10, 64)
		ioMS, err5 := strconv.ParseUint(fields[12], 10, 64)
		if err1 == nil && err2 == nil && err3 == nil && err4 == nil && err5 == nil {
			out = append(out, HostDiskStat{
				Device:          name,
				ReadsCompleted:  reads,
				SectorsRead:     secRead,
				WritesCompleted: writes,
				SectorsWritten:  secWrite,
				IOTimeMS:        ioMS,
			})
		}
	}
	return out
}

// ReadHostDiskStats reads /proc/diskstats.
func ReadHostDiskStats() ([]HostDiskStat, error) {
	b, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return nil, err
	}
	return ParseDiskStats(string(b)), nil
}

// HostSockStat holds socket counts parsed from /proc/net/sockstat and sockstat6.
type HostSockStat struct {
	TCPInUse    uint64
	TCPAlloc    uint64
	TCPTimeWait uint64
	UDPInUse    uint64
}

// ParseSockStat parses /proc/net/sockstat (and optional sockstat6 text).
func ParseSockStat(raw4, raw6 string) (HostSockStat, error) {
	var out HostSockStat
	var found bool
	parse := func(raw string, ipv6 bool) {
		for _, line := range strings.Split(raw, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			proto := strings.TrimSuffix(fields[0], ":")
			kv := func(key string) (uint64, bool) {
				for i := 1; i+1 < len(fields); i += 2 {
					if fields[i] == key {
						v, err := strconv.ParseUint(fields[i+1], 10, 64)
						return v, err == nil
					}
				}
				return 0, false
			}
			switch {
			case !ipv6 && proto == "TCP":
				if v, ok := kv("inuse"); ok {
					out.TCPInUse += v
					found = true
				}
				if v, ok := kv("alloc"); ok {
					out.TCPAlloc += v
				}
				if v, ok := kv("tw"); ok {
					out.TCPTimeWait += v
				}
			case !ipv6 && proto == "UDP":
				if v, ok := kv("inuse"); ok {
					out.UDPInUse += v
					found = true
				}
			case ipv6 && proto == "TCP6":
				if v, ok := kv("inuse"); ok {
					out.TCPInUse += v
					found = true
				}
			case ipv6 && proto == "UDP6":
				if v, ok := kv("inuse"); ok {
					out.UDPInUse += v
					found = true
				}
			}
		}
	}
	parse(raw4, false)
	parse(raw6, true)
	if !found {
		return HostSockStat{}, fmt.Errorf("procfs: empty sockstat")
	}
	return out, nil
}

// ReadHostSockStat reads /proc/net/sockstat and /proc/net/sockstat6.
func ReadHostSockStat() (HostSockStat, error) {
	b4, err := os.ReadFile("/proc/net/sockstat")
	if err != nil {
		return HostSockStat{}, err
	}
	b6, _ := os.ReadFile("/proc/net/sockstat6")
	return ParseSockStat(string(b4), string(b6))
}

// HostFileNR holds system-wide open file descriptor counts from /proc/sys/fs/file-nr.
type HostFileNR struct {
	Allocated uint64
	Max       uint64
}

// ParseFileNR parses /proc/sys/fs/file-nr.
func ParseFileNR(raw string) (HostFileNR, error) {
	fields := strings.Fields(raw)
	if len(fields) < 3 {
		return HostFileNR{}, fmt.Errorf("procfs: short file-nr")
	}
	alloc, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return HostFileNR{}, err
	}
	maxVal, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil {
		return HostFileNR{}, err
	}
	return HostFileNR{Allocated: alloc, Max: maxVal}, nil
}

// ReadHostFileNR reads /proc/sys/fs/file-nr.
func ReadHostFileNR() (HostFileNR, error) {
	b, err := os.ReadFile("/proc/sys/fs/file-nr")
	if err != nil {
		return HostFileNR{}, err
	}
	return ParseFileNR(string(b))
}

// HostPSI holds Linux Pressure Stall Information (some avg10 percentages).
// Fields are nil when the kernel does not expose /proc/pressure/*.
type HostPSI struct {
	CPUSomeAvg10 *float64
	MemSomeAvg10 *float64
	IOSomeAvg10  *float64
}

// ParsePressureSomeAvg10 parses "some avg10=X.XX ..." from a /proc/pressure/* file.
func ParsePressureSomeAvg10(raw string) (*float64, error) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "some" {
			continue
		}
		for _, f := range fields[1:] {
			if val, ok := strings.CutPrefix(f, "avg10="); ok {
				v, err := strconv.ParseFloat(val, 64)
				if err != nil {
					return nil, err
				}
				return &v, nil
			}
		}
	}
	return nil, fmt.Errorf("procfs: missing pressure some avg10")
}

// ReadHostPSI reads /proc/pressure/{cpu,memory,io}. Unsupported files leave fields nil.
func ReadHostPSI() HostPSI {
	var out HostPSI
	if b, err := os.ReadFile("/proc/pressure/cpu"); err == nil {
		if v, err := ParsePressureSomeAvg10(string(b)); err == nil {
			out.CPUSomeAvg10 = v
		}
	}
	if b, err := os.ReadFile("/proc/pressure/memory"); err == nil {
		if v, err := ParsePressureSomeAvg10(string(b)); err == nil {
			out.MemSomeAvg10 = v
		}
	}
	if b, err := os.ReadFile("/proc/pressure/io"); err == nil {
		if v, err := ParsePressureSomeAvg10(string(b)); err == nil {
			out.IOSomeAvg10 = v
		}
	}
	return out
}

// HostProcessCounts holds total running process and thread counts.
type HostProcessCounts struct {
	Processes uint64
	Threads   uint64
}

// ReadHostProcessCounts counts numeric /proc/<pid> directories and their Threads field.
func ReadHostProcessCounts() (HostProcessCounts, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return HostProcessCounts{}, err
	}
	var out HostProcessCounts
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) == 0 || name[0] < '0' || name[0] > '9' {
			continue
		}
		if _, err := strconv.Atoi(name); err != nil {
			continue
		}
		out.Processes++
		b, err := os.ReadFile(filepath.Join("/proc", name, "status"))
		if err != nil {
			out.Threads++
			continue
		}
		var threads uint64
		for _, line := range strings.Split(string(b), "\n") {
			if rest, ok := strings.CutPrefix(line, "Threads:"); ok {
				if v, err := strconv.ParseUint(strings.TrimSpace(rest), 10, 64); err == nil {
					threads = v
				}
				break
			}
		}
		if threads == 0 {
			threads = 1
		}
		out.Threads += threads
	}
	return out, nil
}

// ReadHostClockSynced queries kernel NTP sync state via adjtimex(2).
// Returns nil if the syscall fails or is unsupported.
func ReadHostClockSynced() *bool {
	var tx unix.Timex
	state, err := unix.Adjtimex(&tx)
	if err != nil {
		return nil
	}
	synced := state != unix.TIME_ERROR && (tx.Status&unix.STA_UNSYNC) == 0
	return &synced
}

// HostStaticSpec holds slowly-changing host hardware and OS specifications.
type HostStaticSpec struct {
	CPUModel      string
	LogicalCores  int
	PhysicalCores int
	Arch          string
	Kernel        string
	OS            string
	BootTimeUnix  int64
}

// ParseCPUInfo extracts CPU model name, logical core count, and physical core count.
func ParseCPUInfo(raw string) (model string, logical int, physical int) {
	type coreKey struct{ physID, coreID string }
	cores := map[coreKey]struct{}{}
	var curPhys, curCore string
	flush := func() {
		if curPhys != "" && curCore != "" {
			cores[coreKey{curPhys, curCore}] = struct{}{}
		}
		curPhys, curCore = "", ""
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "processor":
			logical++
		case "model name", "Model":
			if model == "" {
				model = v
			}
		case "physical id":
			curPhys = v
		case "core id":
			curCore = v
		}
	}
	flush()
	if logical == 0 {
		logical = runtime.NumCPU()
	}
	physical = len(cores)
	if physical == 0 {
		physical = logical
	}
	return model, logical, physical
}

// ParseBootTime extracts btime from /proc/stat.
func ParseBootTime(raw string) int64 {
	for _, line := range strings.Split(raw, "\n") {
		if rest, ok := strings.CutPrefix(line, "btime "); ok {
			if v, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64); err == nil {
				return v
			}
		}
	}
	return 0
}

// ParseOSRelease extracts PRETTY_NAME (falling back to NAME/ID) from /etc/os-release.
func ParseOSRelease(raw string) string {
	var pretty, name, id string
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), "\"'")
		switch k {
		case "PRETTY_NAME":
			pretty = v
		case "NAME":
			name = v
		case "ID":
			id = v
		}
	}
	if pretty != "" {
		return pretty
	}
	if name != "" {
		return name
	}
	return id
}

// ReadHostStaticSpec collects static host specifications from /proc and /etc.
func ReadHostStaticSpec() HostStaticSpec {
	spec := HostStaticSpec{
		Arch:         runtime.GOARCH,
		LogicalCores: runtime.NumCPU(),
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		spec.CPUModel, spec.LogicalCores, spec.PhysicalCores = ParseCPUInfo(string(b))
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		spec.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		spec.OS = ParseOSRelease(string(b))
	}
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		spec.BootTimeUnix = ParseBootTime(string(b))
	}
	return spec
}
