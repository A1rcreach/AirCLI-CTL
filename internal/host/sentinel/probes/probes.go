// Package probes implements capability-driven P2 Sentinel probes:
// systemd (D-Bus), Docker (Engine API unix socket), Kubernetes (injected),
// thermal/power (sysfs), GPU (nvidia-smi via execx or DRM sysfs), and
// privilege-free SMART/NVMe health.
package probes

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/dbusx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sysfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

const (
	defaultDockerSocket  = "/var/run/docker.sock"
	defaultSMARTInterval = 10 * time.Minute
	maxFailedUnitsListed = 20
)

// KubeProbeFunc optionally queries local Kubernetes node readiness and pod count
// when wired by the composition root.
type KubeProbeFunc func(ctx context.Context) (ready bool, pods int, supported bool, err error)

// Collector runs all P2 capability probes with independent SMART cadence caching.
type Collector struct {
	Clock         clock.Clock
	SysfsRoot     string // empty = /sys/class
	DockerSocket  string // empty = /var/run/docker.sock
	SMARTInterval time.Duration
	KubeProbe     KubeProbeFunc

	// Injectable hooks for deterministic unit testing
	ProbeSystemdFn func(ctx context.Context, now int64) *spi.SystemdCapability
	ProbeDockerFn  func(ctx context.Context, now int64) *spi.DockerCapability
	ProbeGPUFn     func(ctx context.Context, now int64) *spi.GPUCapability
	ProbeSMARTFn   func(ctx context.Context, now int64) *spi.SMARTCapability

	smartMu     sync.Mutex
	smartCached *spi.SMARTCapability
	smartAt     time.Time
}

func (c *Collector) now() time.Time {
	if c.Clock != nil {
		return c.Clock.Now()
	}
	return time.Unix(0, 0)
}

// Collect gathers all P2 capabilities, reusing the cached SMART observation
// until SMARTInterval elapses so physical disks are not woken frequently.
func (c *Collector) Collect(ctx context.Context) spi.SentinelCapabilities {
	nowT := c.now()
	now := nowT.Unix()

	return spi.SentinelCapabilities{
		Systemd: c.probeSystemd(ctx, now),
		Docker:  c.probeDocker(ctx, now),
		Kube:    c.probeKube(ctx, now),
		Thermal: c.probeThermal(now),
		GPU:     c.probeGPU(ctx, now),
		SMART:   c.probeSMARTCached(ctx, nowT),
		Power:   c.probePower(now),
	}
}

func (c *Collector) probeSystemd(ctx context.Context, now int64) *spi.SystemdCapability {
	if c.ProbeSystemdFn != nil {
		return c.ProbeSystemdFn(ctx, now)
	}
	conn, err := dbusx.Dial("")
	if err != nil {
		return &spi.SystemdCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now, Note: "systemd dbus unavailable"},
		}
	}
	defer func() { _ = conn.Close() }()

	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	units, err := conn.List(pctx, "*.service")
	if err != nil {
		return &spi.SystemdCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapDegraded, ObservedAt: now, Note: err.Error()},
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
	return &spi.SystemdCapability{
		CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
		FailedCount:     len(failed),
		FailedUnits:     listed,
	}
}

func (c *Collector) probeDocker(ctx context.Context, now int64) *spi.DockerCapability {
	if c.ProbeDockerFn != nil {
		return c.ProbeDockerFn(ctx, now)
	}
	sock := c.DockerSocket
	if sock == "" {
		sock = defaultDockerSocket
	}
	if _, err := os.Stat(sock); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return &spi.DockerCapability{
				CapabilityState: spi.CapabilityState{Status: spi.CapUnprivileged, ObservedAt: now, Note: "docker socket permission denied"},
			}
		}
		return &spi.DockerCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
		}
	}
	client := unixhttp.Client{Socket: sock, Timeout: 2 * time.Second, Limit: 2 << 20}
	resp, err := client.Do(ctx, "GET", "/containers/json?all=1", "", nil)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			return &spi.DockerCapability{
				CapabilityState: spi.CapabilityState{Status: spi.CapUnprivileged, ObservedAt: now, Note: "docker socket permission denied"},
			}
		}
		return &spi.DockerCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapDegraded, ObservedAt: now, Note: err.Error()},
		}
	}
	if !resp.OK() {
		return &spi.DockerCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapDegraded, ObservedAt: now, Note: "docker api non-2xx"},
		}
	}
	var list []struct {
		State string `json:"State"`
	}
	if err := json.Unmarshal(resp.Body, &list); err != nil {
		return &spi.DockerCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapDegraded, ObservedAt: now, Note: "docker api decode error"},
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
	return &spi.DockerCapability{
		CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
		Running:         running,
		Stopped:         stopped,
		Total:           len(list),
	}
}

func (c *Collector) probeKube(ctx context.Context, now int64) *spi.KubeCapability {
	if c.KubeProbe == nil {
		return &spi.KubeCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
		}
	}
	ready, pods, supported, err := c.KubeProbe(ctx)
	if !supported {
		return &spi.KubeCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
		}
	}
	if err != nil {
		return &spi.KubeCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapDegraded, ObservedAt: now, Note: err.Error()},
		}
	}
	return &spi.KubeCapability{
		CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
		NodeReady:       &ready,
		PodCount:        &pods,
	}
}

func (c *Collector) probeThermal(now int64) *spi.ThermalCapability {
	sensors := sysfs.ReadTemperatures(c.SysfsRoot)
	if len(sensors) == 0 {
		return &spi.ThermalCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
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
	return &spi.ThermalCapability{
		CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
		MaxTempC:        &maxTemp,
		HotSensor:       hotName,
		Sensors:         out,
	}
}

func (c *Collector) probeGPU(ctx context.Context, now int64) *spi.GPUCapability {
	if c.ProbeGPUFn != nil {
		return c.ProbeGPUFn(ctx, now)
	}
	// 1. NVIDIA GPU via nvidia-smi (only when /dev/nvidia0 exists and binary is present; never sh -c)
	if _, err := os.Stat("/dev/nvidia0"); err == nil {
		for _, bin := range []string{"/usr/bin/nvidia-smi", "/usr/local/bin/nvidia-smi"} {
			if _, err := os.Stat(bin); err != nil {
				continue
			}
			res, err := execx.Run(ctx, []string{
				bin,
				"--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu",
				"--format=csv,noheader,nounits",
			}, execx.Options{Timeout: 3 * time.Second})
			if err != nil {
				return &spi.GPUCapability{
					CapabilityState: spi.CapabilityState{Status: spi.CapDegraded, ObservedAt: now, Note: "nvidia-smi failed"},
				}
			}
			devs := parseNvidiaSMI(string(res.Stdout))
			if len(devs) > 0 {
				return &spi.GPUCapability{
					CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
					Devices:         devs,
				}
			}
		}
	}
	// 2. Generic DRM sysfs (AMD/Intel)
	drm := sysfs.ReadDRMGPUs(c.SysfsRoot)
	if len(drm) == 0 {
		return &spi.GPUCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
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
		})
	}
	return &spi.GPUCapability{
		CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
		Devices:         devs,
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
		dev := spi.GPUDevice{Name: strings.TrimSpace(parts[0])}
		if v, err := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); err == nil {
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
		if v, err := strconv.ParseFloat(strings.TrimSpace(parts[4]), 64); err == nil {
			dev.TempC = &v
		}
		out = append(out, dev)
	}
	return out
}

func (c *Collector) probeSMARTCached(ctx context.Context, nowT time.Time) *spi.SMARTCapability {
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
	c.smartMu.Lock()
	c.smartCached = fresh
	c.smartAt = nowT
	c.smartMu.Unlock()
	return fresh
}

func (c *Collector) probeSMART(ctx context.Context, now int64) *spi.SMARTCapability {
	if c.ProbeSMARTFn != nil {
		return c.ProbeSMARTFn(ctx, now)
	}
	// 1. Privilege-free NVMe sysfs check first (never elevates privileges).
	nvmes := sysfs.ReadNVMeDevices(c.SysfsRoot)
	if len(nvmes) > 0 {
		disks := make([]spi.SMARTDisk, 0, len(nvmes))
		status := spi.CapReady
		for _, n := range nvmes {
			h := n.Healthy
			if !h {
				status = spi.CapDegraded
			}
			disks = append(disks, spi.SMARTDisk{
				Device:  n.Name,
				Model:   n.Model,
				Healthy: &h,
				TempC:   n.TempC,
				State:   n.State,
			})
		}
		return &spi.SMARTCapability{
			CapabilityState: spi.CapabilityState{Status: status, ObservedAt: now},
			Disks:           disks,
		}
	}

	// 2. Check for physical SATA/SAS disks; if none (cloud VPS/container), report unsupported.
	phys := findPhysicalSATA()
	if len(phys) == 0 {
		return &spi.SMARTCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
		}
	}
	smartBin := ""
	for _, bin := range []string{"/usr/sbin/smartctl", "/usr/bin/smartctl", "/sbin/smartctl"} {
		if _, err := os.Stat(bin); err == nil {
			smartBin = bin
			break
		}
	}
	if smartBin == "" {
		return &spi.SMARTCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now, Note: "smartctl not installed"},
		}
	}

	var disks []spi.SMARTDisk
	unpriv := false
	for _, dev := range phys {
		res, err := execx.Run(ctx, []string{smartBin, "-j", "-H", "-n", "standby", "/dev/" + dev}, execx.Options{Timeout: 3 * time.Second})
		if err != nil {
			msg := strings.ToLower(string(res.Stdout) + string(res.Stderr) + err.Error())
			if strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted") || strings.Contains(msg, "eacces") {
				unpriv = true
				continue
			}
			continue
		}
		var parsed struct {
			ModelName   string `json:"model_name"`
			SmartStatus *struct {
				Passed bool `json:"passed"`
			} `json:"smart_status"`
			Temperature *struct {
				Current float64 `json:"current"`
			} `json:"temperature"`
		}
		if json.Unmarshal(res.Stdout, &parsed) == nil && parsed.SmartStatus != nil {
			h := parsed.SmartStatus.Passed
			var temp *float64
			if parsed.Temperature != nil {
				t := parsed.Temperature.Current
				temp = &t
			}
			disks = append(disks, spi.SMARTDisk{
				Device:  dev,
				Model:   parsed.ModelName,
				Healthy: &h,
				TempC:   temp,
			})
		}
	}
	if len(disks) > 0 {
		return &spi.SMARTCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
			Disks:           disks,
		}
	}
	if unpriv {
		return &spi.SMARTCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnprivileged, ObservedAt: now, Note: "disk SMART requires read privilege"},
		}
	}
	return &spi.SMARTCapability{
		CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
	}
}

func findPhysicalSATA() []string {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "sd") && !strings.HasPrefix(name, "hd") {
			continue
		}
		// Ensure it is backed by a real hardware device (not virtual)
		if _, err := os.Stat(filepath.Join("/sys/block", name, "device")); err == nil {
			out = append(out, name)
		}
	}
	return out
}

func (c *Collector) probePower(now int64) *spi.PowerCapability {
	ps := sysfs.ReadPowerSupplies(c.SysfsRoot)
	if len(ps) == 0 {
		return &spi.PowerCapability{
			CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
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
	return &spi.PowerCapability{
		CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
		OnBattery:       &onBat,
		CapacityPct:     capPct,
	}
}
