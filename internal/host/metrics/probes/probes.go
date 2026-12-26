// Package probes implements capability-driven P2 Sentinel probes:
// systemd (D-Bus), Docker (Engine API unix socket), Kubernetes (injected),
// thermal/power (sysfs), GPU (nvidia-smi via execx or DRM sysfs),
// SMART/NVMe health + wear, mdraid (/proc/mdstat + sysfs), and ZFS (zpool via execx).
package probes

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sysfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

const (
	defaultDockerSocket  = "/var/run/docker.sock"
	defaultProcRoot      = "/proc"
	defaultSysBlockRoot  = "/sys/block"
	defaultSysModuleRoot = "/sys/module"
	defaultDevRoot       = "/dev"
	defaultSMARTInterval = 10 * time.Minute
	maxFailedUnitsListed = 20
	maxGPUPowerW         = 5000.0
	maxNVMeWearPct       = 255
	maxParseOutputBytes  = 512 << 10
)

// KubeProbeFunc optionally queries local Kubernetes node readiness and pod count
// when wired by the composition root.
type KubeProbeFunc func(ctx context.Context) (ready bool, pods int, supported bool, err error)

// ExecFunc executes an external command vector without a shell.
type ExecFunc func(ctx context.Context, argv []string, o execx.Options) (execx.Result, error)

// Collector runs all capability probes with independent SMART cadence caching.
type Collector struct {
	Clock         clock.Clock
	Units         spi.UnitObserver // reused host/systemd D-Bus observer (no extra dial)
	SysfsRoot     string           // empty = /sys/class
	ProcRoot      string           // empty = /proc
	SysBlockRoot  string           // empty = /sys/block
	SysModuleRoot string           // empty = /sys/module
	DevRoot       string           // empty = /dev
	DockerSocket  string           // empty = /var/run/docker.sock
	SMARTInterval time.Duration
	KubeProbe     KubeProbeFunc

	// Injectable command runner & binary lookup for deterministic testing
	ExecFn     ExecFunc
	LookPathFn func(candidates []string) string

	// Injectable hooks for deterministic unit testing
	ProbeSystemdFn func(ctx context.Context, now int64) *spi.SystemdProbe
	ProbeDockerFn  func(ctx context.Context, now int64) *spi.DockerProbe
	ProbeGPUFn     func(ctx context.Context, now int64) *spi.GPUProbe
	ProbeSMARTFn   func(ctx context.Context, now int64) *spi.SMARTProbe
	ProbeRAIDFn    func(ctx context.Context, now int64) *spi.RAIDProbe
	ProbeZFSFn     func(ctx context.Context, now int64) *spi.ZFSProbe

	smartMu     sync.Mutex
	smartCached *spi.SMARTProbe
	smartAt     time.Time
}

func (c *Collector) now() time.Time {
	if c.Clock != nil {
		return c.Clock.Now()
	}
	return time.Unix(0, 0)
}

func (c *Collector) procRoot() string {
	if c.ProcRoot != "" {
		return c.ProcRoot
	}
	return defaultProcRoot
}

func (c *Collector) sysBlockRoot() string {
	if c.SysBlockRoot != "" {
		return c.SysBlockRoot
	}
	return defaultSysBlockRoot
}

func (c *Collector) sysModuleRoot() string {
	if c.SysModuleRoot != "" {
		return c.SysModuleRoot
	}
	return defaultSysModuleRoot
}

func (c *Collector) devRoot() string {
	if c.DevRoot != "" {
		return c.DevRoot
	}
	return defaultDevRoot
}

func (c *Collector) runExec(ctx context.Context, argv []string, o execx.Options) (execx.Result, error) {
	if c.ExecFn != nil {
		return c.ExecFn(ctx, argv, o)
	}
	return execx.Run(ctx, argv, o)
}

func (c *Collector) lookPath(candidates []string) string {
	if c.LookPathFn != nil {
		return c.LookPathFn(candidates)
	}
	for _, bin := range candidates {
		if _, err := os.Stat(bin); err == nil {
			return bin
		}
	}
	return ""
}

func isSafeDevName(name string) bool {
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func isPermissionDenied(res execx.Result, err error) bool {
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	var b strings.Builder
	b.Write(boundedSlice(res.Stdout, 4096))
	b.WriteByte(' ')
	b.Write(boundedSlice(res.Stderr, 4096))
	if err != nil {
		b.WriteByte(' ')
		b.WriteString(err.Error())
	}
	msg := strings.ToLower(b.String())
	return strings.Contains(msg, "permission denied") ||
		strings.Contains(msg, "operation not permitted") ||
		strings.Contains(msg, "eacces") ||
		strings.Contains(msg, "eperm")
}

func boundedSlice(b []byte, limit int) []byte {
	if len(b) > limit {
		return b[:limit]
	}
	return b
}

// Collect gathers all P2 capabilities, reusing the cached SMART observation
// until SMARTInterval elapses so physical disks are not woken frequently.
func (c *Collector) Collect(ctx context.Context) spi.HostTelemetryProbes {
	nowT := c.now()
	now := nowT.Unix()

	return spi.HostTelemetryProbes{
		Systemd: c.probeSystemd(ctx, now),
		Docker:  c.probeDocker(ctx, now),
		Kube:    c.probeKube(ctx, now),
		Thermal: c.probeThermal(now),
		GPU:     c.probeGPU(ctx, now),
		SMART:   c.probeSMARTCached(ctx, nowT),
		Power:   c.probePower(now),
		RAID:    c.probeRAID(ctx, now),
		ZFS:     c.probeZFS(ctx, now),
	}
}

func (c *Collector) probeSystemd(ctx context.Context, now int64) *spi.SystemdProbe {
	if c.ProbeSystemdFn != nil {
		return c.ProbeSystemdFn(ctx, now)
	}
	if c.Units == nil {
		return &spi.SystemdProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now, Note: "systemd observer unavailable"},
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	units, err := c.Units.List(pctx, "*.service")
	if err != nil {
		return &spi.SystemdProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeDegraded, ObservedAt: now, Note: err.Error()},
		}
	}
	var failed []string
	for _, u := range units {
		if u.ActiveState == "failed" {
			failed = append(failed, u.Name)
		}
	}
	listed := failed
	if len(listed) > maxFailedUnitsListed {
		listed = listed[:maxFailedUnitsListed]
	}
	return &spi.SystemdProbe{
		ProbeState:  spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
		FailedCount: len(failed),
		FailedUnits: listed,
	}
}

func (c *Collector) probeDocker(ctx context.Context, now int64) *spi.DockerProbe {
	if c.ProbeDockerFn != nil {
		return c.ProbeDockerFn(ctx, now)
	}
	sock := c.DockerSocket
	if sock == "" {
		sock = defaultDockerSocket
	}
	if _, err := os.Stat(sock); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return &spi.DockerProbe{
				ProbeState: spi.ProbeState{Status: spi.ProbeUnprivileged, ObservedAt: now, Note: "docker socket permission denied"},
			}
		}
		return &spi.DockerProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	client := unixhttp.Client{Socket: sock, Timeout: 2 * time.Second, Limit: 2 << 20}
	resp, err := client.Do(ctx, "GET", "/containers/json?all=1", "", nil)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			return &spi.DockerProbe{
				ProbeState: spi.ProbeState{Status: spi.ProbeUnprivileged, ObservedAt: now, Note: "docker socket permission denied"},
			}
		}
		return &spi.DockerProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeDegraded, ObservedAt: now, Note: err.Error()},
		}
	}
	if !resp.OK() {
		return &spi.DockerProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeDegraded, ObservedAt: now, Note: "docker api non-2xx"},
		}
	}
	var list []struct {
		State string `json:"State"`
	}
	if err := json.Unmarshal(resp.Body, &list); err != nil {
		return &spi.DockerProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeDegraded, ObservedAt: now, Note: "docker api decode error"},
		}
	}
	var running, stopped int
	for _, ct := range list {
		if ct.State == "running" {
			running++
		} else {
			stopped++
		}
	}
	return &spi.DockerProbe{
		ProbeState: spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
		Running:    running,
		Stopped:    stopped,
		Total:      len(list),
	}
}

func (c *Collector) probeKube(ctx context.Context, now int64) *spi.KubeProbe {
	if c.KubeProbe == nil {
		return &spi.KubeProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	ready, pods, supported, err := c.KubeProbe(ctx)
	if !supported {
		return &spi.KubeProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	if err != nil {
		return &spi.KubeProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeDegraded, ObservedAt: now, Note: err.Error()},
		}
	}
	return &spi.KubeProbe{
		ProbeState: spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
		NodeReady:  &ready,
		PodCount:   &pods,
	}
}

func (c *Collector) probeThermal(now int64) *spi.ThermalProbe {
	sensors := sysfs.ReadTemperatures(c.SysfsRoot)
	if len(sensors) == 0 {
		return &spi.ThermalProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	var maxTemp float64
	var hotName string
	out := make([]spi.ThermalReading, 0, len(sensors))
	for i, s := range sensors {
		out = append(out, spi.ThermalReading{Name: s.Name, TempC: s.TempC})
		if i == 0 || s.TempC > maxTemp {
			maxTemp = s.TempC
			hotName = s.Name
		}
	}
	return &spi.ThermalProbe{
		ProbeState: spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
		MaxTempC:   &maxTemp,
		HotSensor:  hotName,
		Sensors:    out,
	}
}

func (c *Collector) probeGPU(ctx context.Context, now int64) *spi.GPUProbe {
	if c.ProbeGPUFn != nil {
		return c.ProbeGPUFn(ctx, now)
	}
	// 1. NVIDIA GPU via nvidia-smi (only when /dev/nvidia0 exists and binary is present; never sh -c)
	if _, err := os.Stat(filepath.Join(c.devRoot(), "nvidia0")); err == nil {
		if bin := c.lookPath([]string{"/usr/bin/nvidia-smi", "/usr/local/bin/nvidia-smi"}); bin != "" {
			res, err := c.runExec(ctx, []string{
				bin,
				"--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw",
				"--format=csv,noheader,nounits",
			}, execx.Options{Timeout: 3 * time.Second})
			if err != nil {
				if isPermissionDenied(res, err) {
					return &spi.GPUProbe{
						ProbeState: spi.ProbeState{Status: spi.ProbeUnprivileged, ObservedAt: now, Note: "nvidia-smi permission denied"},
					}
				}
				return &spi.GPUProbe{
					ProbeState: spi.ProbeState{Status: spi.ProbeDegraded, ObservedAt: now, Note: "nvidia-smi failed"},
				}
			}
			devs := parseNvidiaSMI(string(boundedSlice(res.Stdout, maxParseOutputBytes)))
			if len(devs) > 0 {
				return &spi.GPUProbe{
					ProbeState: spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
					Devices:    devs,
				}
			}
		}
	}
	// 2. Generic DRM sysfs (AMD/Intel)
	drm := sysfs.ReadDRMGPUs(c.SysfsRoot)
	if len(drm) == 0 {
		return &spi.GPUProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	devs := make([]spi.GPUDevice, 0, len(drm))
	for _, g := range drm {
		devs = append(devs, spi.GPUDevice{
			Name:          g.Name,
			UtilPct:       g.UtilPct,
			MemUsedBytes:  g.MemUsedBytes,
			MemTotalBytes: g.MemTotalBytes,
			TempC:         g.TempC,
			PowerW:        g.PowerW,
		})
	}
	return &spi.GPUProbe{
		ProbeState: spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
		Devices:    devs,
	}
}

func parseNvidiaSMI(raw string) []spi.GPUDevice {
	var out []spi.GPUDevice
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 5 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		if name == "" {
			continue
		}
		dev := spi.GPUDevice{Name: name}
		if v, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 100 {
			dev.UtilPct = &v
		}
		if v, err := strconv.ParseUint(strings.TrimSpace(parts[2]), 10, 64); err == nil {
			b := v * 1024 * 1024
			dev.MemUsedBytes = &b
		}
		if v, err := strconv.ParseUint(strings.TrimSpace(parts[3]), 10, 64); err == nil {
			b := v * 1024 * 1024
			dev.MemTotalBytes = &b
		}
		if v, err := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v > -100 && v < 300 {
			dev.TempC = &v
		}
		if len(parts) >= 6 {
			if v, err := strconv.ParseFloat(strings.TrimSpace(parts[5]), 64); err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= maxGPUPowerW {
				dev.PowerW = &v
			}
		}
		out = append(out, dev)
	}
	return out
}

func (c *Collector) probeSMARTCached(ctx context.Context, nowT time.Time) *spi.SMARTProbe {
	interval := c.SMARTInterval
	if interval <= 0 {
		interval = defaultSMARTInterval
	}
	c.smartMu.Lock()
	if c.smartCached != nil && nowT.Sub(c.smartAt) < interval {
		cached := c.smartCached
		c.smartMu.Unlock()
		return cached
	}
	c.smartMu.Unlock()

	fresh := c.probeSMART(ctx, nowT.Unix())
	if ctx.Err() == nil {
		c.smartMu.Lock()
		c.smartCached = fresh
		c.smartAt = nowT
		c.smartMu.Unlock()
	}
	return fresh
}

type smartctlJSON struct {
	ModelName   string `json:"model_name"`
	SmartStatus *struct {
		Passed bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current float64 `json:"current"`
	} `json:"temperature"`
	NVMeSmartHealth *struct {
		PercentageUsed *int `json:"percentage_used"`
	} `json:"nvme_smart_health_information_log"`
}

func (c *Collector) probeSMART(ctx context.Context, now int64) *spi.SMARTProbe {
	if c.ProbeSMARTFn != nil {
		return c.ProbeSMARTFn(ctx, now)
	}
	nvmes := sysfs.ReadNVMeDevices(c.SysfsRoot)
	phys := findPhysicalSATA(c.sysBlockRoot())
	if len(nvmes) == 0 && len(phys) == 0 {
		return &spi.SMARTProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}

	smartBin := c.lookPath([]string{"/usr/sbin/smartctl", "/usr/bin/smartctl", "/sbin/smartctl"})

	disks := make([]spi.SMARTDisk, 0, len(nvmes)+len(phys))
	nvmeUnpriv := false
	nvmeWearMissing := false
	sataUnpriv := false

	// 1. NVMe: privilege-free sysfs baseline + optional smartctl -j wear enrichment
	for _, n := range nvmes {
		h := n.Healthy
		disk := spi.SMARTDisk{
			Device:  n.Name,
			Model:   n.Model,
			Healthy: &h,
			TempC:   n.TempC,
			State:   n.State,
		}
		if smartBin == "" {
			nvmeWearMissing = true
			disks = append(disks, disk)
			continue
		}
		if !isSafeDevName(n.Name) || ctx.Err() != nil {
			disks = append(disks, disk)
			continue
		}
		res, err := c.runExec(ctx, []string{smartBin, "-j", "-H", "-A", filepath.Join(c.devRoot(), n.Name)}, execx.Options{Timeout: 3 * time.Second})
		if err != nil && isPermissionDenied(res, err) {
			nvmeUnpriv = true
			disks = append(disks, disk)
			continue
		}
		// smartctl may return a non-zero bitmask exit code even when valid JSON was emitted.
		if len(res.Stdout) > 0 {
			var parsed smartctlJSON
			if json.Unmarshal(boundedSlice(res.Stdout, maxParseOutputBytes), &parsed) == nil {
				if parsed.NVMeSmartHealth != nil && parsed.NVMeSmartHealth.PercentageUsed != nil {
					u := *parsed.NVMeSmartHealth.PercentageUsed
					if u >= 0 && u <= maxNVMeWearPct {
						disk.WearPct = &u
					}
				}
				if parsed.SmartStatus != nil {
					combined := h && parsed.SmartStatus.Passed
					disk.Healthy = &combined
				}
				if disk.TempC == nil && parsed.Temperature != nil {
					t := parsed.Temperature.Current
					if !math.IsNaN(t) && !math.IsInf(t, 0) && t > -100 && t < 300 {
						disk.TempC = &t
					}
				}
				if disk.Model == "" && parsed.ModelName != "" {
					disk.Model = parsed.ModelName
				}
			}
		}
		disks = append(disks, disk)
	}

	// 2. Physical SATA/SAS disks via smartctl -j -H -n standby
	if len(phys) > 0 && smartBin != "" {
		for _, dev := range phys {
			if !isSafeDevName(dev) || ctx.Err() != nil {
				break
			}
			res, err := c.runExec(ctx, []string{smartBin, "-j", "-H", "-n", "standby", filepath.Join(c.devRoot(), dev)}, execx.Options{Timeout: 3 * time.Second})
			if err != nil && isPermissionDenied(res, err) {
				sataUnpriv = true
				continue
			}
			if len(res.Stdout) == 0 {
				continue
			}
			var parsed smartctlJSON
			if json.Unmarshal(boundedSlice(res.Stdout, maxParseOutputBytes), &parsed) == nil && parsed.SmartStatus != nil {
				h := parsed.SmartStatus.Passed
				var temp *float64
				if parsed.Temperature != nil {
					t := parsed.Temperature.Current
					if !math.IsNaN(t) && !math.IsInf(t, 0) && t > -100 && t < 300 {
						temp = &t
					}
				}
				disks = append(disks, spi.SMARTDisk{
					Device:  dev,
					Model:   parsed.ModelName,
					Healthy: &h,
					TempC:   temp,
				})
			}
		}
	}

	if len(disks) > 0 {
		status := spi.ProbeReady
		for _, d := range disks {
			if d.Healthy != nil && !*d.Healthy {
				status = spi.ProbeDegraded
				break
			}
		}
		var note string
		switch {
		case nvmeWearMissing:
			note = "nvme wear unavailable: smartctl not installed"
		case nvmeUnpriv:
			note = "nvme wear unprivileged: smartctl requires read privilege"
		case sataUnpriv:
			note = "sata SMART unprivileged: smartctl requires read privilege"
		}
		return &spi.SMARTProbe{
			ProbeState: spi.ProbeState{Status: status, ObservedAt: now, Note: note},
			Disks:      disks,
		}
	}
	if sataUnpriv {
		return &spi.SMARTProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnprivileged, ObservedAt: now, Note: "disk SMART requires read privilege"},
		}
	}
	if len(phys) > 0 && smartBin == "" {
		return &spi.SMARTProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now, Note: "smartctl not installed"},
		}
	}
	return &spi.SMARTProbe{
		ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
	}
}

func findPhysicalSATA(sysBlockRoot string) []string {
	entries, err := os.ReadDir(sysBlockRoot)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "sd") && !strings.HasPrefix(name, "hd") {
			continue
		}
		if !isSafeDevName(name) {
			continue
		}
		// Ensure it is backed by a real hardware device (not virtual)
		if _, err := os.Stat(filepath.Join(sysBlockRoot, name, "device")); err == nil {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func (c *Collector) probePower(now int64) *spi.PowerProbe {
	ps := sysfs.ReadPowerSupplies(c.SysfsRoot)
	if len(ps) == 0 {
		return &spi.PowerProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	onBat := false
	var capPct *int
	for _, p := range ps {
		if strings.EqualFold(p.Status, "Discharging") {
			onBat = true
		}
		if capPct == nil && p.CapacityPct != nil {
			capPct = p.CapacityPct
		}
	}
	return &spi.PowerProbe{
		ProbeState:  spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
		OnBattery:   &onBat,
		CapacityPct: capPct,
	}
}

func (c *Collector) probeRAID(ctx context.Context, now int64) *spi.RAIDProbe {
	if c.ProbeRAIDFn != nil {
		return c.ProbeRAIDFn(ctx, now)
	}
	arrays := sysfs.ReadMDRAID(c.procRoot(), c.sysBlockRoot())
	if len(arrays) == 0 {
		return &spi.RAIDProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	out := make([]spi.RAIDArray, 0, len(arrays))
	status := spi.ProbeReady
	for _, a := range arrays {
		if a.Degraded {
			status = spi.ProbeDegraded
		}
		out = append(out, spi.RAIDArray{
			Name:       a.Name,
			Level:      a.Level,
			State:      a.State,
			Degraded:   a.Degraded,
			Failed:     a.Failed,
			SyncAction: a.SyncAction,
		})
	}
	return &spi.RAIDProbe{
		ProbeState: spi.ProbeState{Status: status, ObservedAt: now},
		Arrays:     out,
	}
}

func (c *Collector) probeZFS(ctx context.Context, now int64) *spi.ZFSProbe {
	if c.ProbeZFSFn != nil {
		return c.ProbeZFSFn(ctx, now)
	}
	// Fast zero-exec check: only invoke zpool when the zfs kernel module is loaded.
	if _, err := os.Stat(filepath.Join(c.sysModuleRoot(), "zfs")); err != nil {
		return &spi.ZFSProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
		}
	}
	zpoolBin := c.lookPath([]string{"/usr/sbin/zpool", "/sbin/zpool", "/usr/bin/zpool", "/usr/local/sbin/zpool"})
	if zpoolBin == "" {
		return &spi.ZFSProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now, Note: "zpool not installed"},
		}
	}
	res, err := c.runExec(ctx, []string{
		zpoolBin, "list", "-H", "-p", "-o", "name,health,size,alloc,free,frag",
	}, execx.Options{Timeout: 3 * time.Second})
	if err != nil {
		msg := strings.ToLower(string(boundedSlice(res.Stdout, 4096)) + " " + string(boundedSlice(res.Stderr, 4096)) + " " + err.Error())
		if isPermissionDenied(res, err) || strings.Contains(msg, "cannot open '/dev/zfs'") {
			return &spi.ZFSProbe{
				ProbeState: spi.ProbeState{Status: spi.ProbeUnprivileged, ObservedAt: now, Note: "zpool requires read privilege"},
			}
		}
		if strings.Contains(msg, "no pools available") {
			return &spi.ZFSProbe{
				ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now, Note: "no pools available"},
			}
		}
		return &spi.ZFSProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeDegraded, ObservedAt: now, Note: "zpool list failed"},
		}
	}
	pools := parseZpoolList(string(boundedSlice(res.Stdout, maxParseOutputBytes)))
	if len(pools) == 0 {
		return &spi.ZFSProbe{
			ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now, Note: "no pools available"},
		}
	}
	status := spi.ProbeReady
	for _, p := range pools {
		if p.Degraded {
			status = spi.ProbeDegraded
			break
		}
	}
	return &spi.ZFSProbe{
		ProbeState: spi.ProbeState{Status: status, ObservedAt: now},
		Pools:      pools,
	}
}

func parseZpoolList(raw string) []spi.ZFSPool {
	var out []spi.ZFSPool
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			fields = strings.Fields(line)
		}
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		health := strings.ToUpper(strings.TrimSpace(fields[1]))
		if name == "" || health == "" {
			continue
		}
		pool := spi.ZFSPool{
			Name:     name,
			Health:   health,
			Degraded: health != "ONLINE",
		}
		if len(fields) >= 3 {
			if v, err := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 64); err == nil {
				pool.SizeBytes = &v
			}
		}
		if len(fields) >= 4 {
			if v, err := strconv.ParseUint(strings.TrimSpace(fields[3]), 10, 64); err == nil {
				pool.AllocBytes = &v
			}
		}
		if len(fields) >= 5 {
			if v, err := strconv.ParseUint(strings.TrimSpace(fields[4]), 10, 64); err == nil {
				pool.FreeBytes = &v
			}
		}
		if len(fields) >= 6 {
			fs := strings.TrimSuffix(strings.TrimSpace(fields[5]), "%")
			if v, err := strconv.Atoi(fs); err == nil && v >= 0 && v <= 100 {
				pool.FragPct = &v
			}
		}
		out = append(out, pool)
	}
	return out
}
