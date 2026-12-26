package probes

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

type fixedClock struct{ t time.Time }

func (f *fixedClock) Now() time.Time { return f.t }

func writeFileTest(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProbesTriStateAndSMARTCaching(t *testing.T) {
	root := t.TempDir()
	// Create NVMe + thermal in temp sysfs
	writeFileTest(t, filepath.Join(root, "nvme", "nvme0", "model"), "WD Black\n")
	writeFileTest(t, filepath.Join(root, "nvme", "nvme0", "state"), "live\n")

	var execCalls atomic.Int32
	clk := &fixedClock{t: time.Unix(1700000000, 0)}
	smartCalls := 0
	c := &Collector{
		Clock:         clk,
		SysfsRoot:     root,
		ProcRoot:      t.TempDir(),
		SysBlockRoot:  t.TempDir(),
		SysModuleRoot: t.TempDir(),
		DevRoot:       t.TempDir(),
		DockerSocket:  filepath.Join(root, "missing-docker.sock"),
		SMARTInterval: 10 * time.Minute,
		ExecFn: func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
			execCalls.Add(1)
			return execx.Result{}, nil
		},
		ProbeSystemdFn: func(_ context.Context, now int64) *spi.SystemdProbe {
			return &spi.SystemdProbe{
				ProbeState:  spi.ProbeState{Status: spi.ProbeReady, ObservedAt: now},
				FailedCount: 1,
				FailedUnits: []string{"airctl-demo.service"},
			}
		},
		ProbeGPUFn: func(_ context.Context, now int64) *spi.GPUProbe {
			return &spi.GPUProbe{
				ProbeState: spi.ProbeState{Status: spi.ProbeUnsupported, ObservedAt: now},
			}
		},
		ProbeSMARTFn: func(_ context.Context, now int64) *spi.SMARTProbe {
			smartCalls++
			return &spi.SMARTProbe{
				ProbeState: spi.ProbeState{Status: spi.ProbeUnprivileged, ObservedAt: now, Note: "no cap_sys_rawio"},
			}
		},
	}

	caps1 := c.Collect(context.Background())
	if caps1.Systemd == nil || caps1.Systemd.Status != spi.ProbeReady || caps1.Systemd.FailedCount != 1 {
		t.Fatalf("unexpected systemd cap: %+v", caps1.Systemd)
	}
	if caps1.Docker == nil || caps1.Docker.Status != spi.ProbeUnsupported {
		t.Fatalf("expected docker unsupported on missing socket, got %+v", caps1.Docker)
	}
	if caps1.SMART == nil || caps1.SMART.Status != spi.ProbeUnprivileged {
		t.Fatalf("expected smart unprivileged, got %+v", caps1.SMART)
	}
	if caps1.Thermal == nil || caps1.Thermal.Status != spi.ProbeUnsupported {
		t.Fatalf("expected thermal unsupported on empty hwmon, got %+v", caps1.Thermal)
	}
	if caps1.Power == nil || caps1.Power.Status != spi.ProbeUnsupported {
		t.Fatalf("expected power unsupported, got %+v", caps1.Power)
	}
	if caps1.RAID == nil || caps1.RAID.Status != spi.ProbeUnsupported {
		t.Fatalf("expected raid unsupported on empty roots, got %+v", caps1.RAID)
	}
	if caps1.ZFS == nil || caps1.ZFS.Status != spi.ProbeUnsupported {
		t.Fatalf("expected zfs unsupported without /sys/module/zfs, got %+v", caps1.ZFS)
	}
	if execCalls.Load() != 0 {
		t.Fatalf("expected 0 exec calls on absent hardware, got %d", execCalls.Load())
	}
	if smartCalls != 1 {
		t.Fatalf("expected 1 smart call, got %d", smartCalls)
	}

	// Second call within 10m must reuse cached SMART result
	clk.t = clk.t.Add(2 * time.Minute)
	_ = c.Collect(context.Background())
	if smartCalls != 1 {
		t.Fatalf("expected cached smart call (1), got %d", smartCalls)
	}

	// After 10m, SMART refreshes
	clk.t = clk.t.Add(9 * time.Minute)
	_ = c.Collect(context.Background())
	if smartCalls != 2 {
		t.Fatalf("expected refreshed smart call (2), got %d", smartCalls)
	}
}

func TestParseNvidiaSMIAndPower(t *testing.T) {
	raw := strings.Join([]string{
		"NVIDIA RTX 4090, 42, 2048, 24576, 61, 285.42",
		"NVIDIA L4, 0, 512, 24576, 38, 0.00",
		"NVIDIA T4, 15, 1024, 15360, 45, [N/A]",
		"NVIDIA BadPower, 10, 100, 1000, 40, -12.5",
		"NVIDIA HugePower, 10, 100, 1000, 40, 99999",
		"NVIDIA NaNPower, 10, 100, 1000, 40, NaN",
		"malformed,only,three",
		"",
	}, "\n")
	devs := parseNvidiaSMI(raw)
	if len(devs) != 6 {
		t.Fatalf("expected 6 parsed gpus, got %d: %+v", len(devs), devs)
	}
	if devs[0].PowerW == nil || *devs[0].PowerW != 285.42 {
		t.Fatalf("gpu0 power want 285.42, got %+v", devs[0].PowerW)
	}
	if devs[1].PowerW == nil || *devs[1].PowerW != 0 {
		t.Fatalf("gpu1 power want 0 (not nil), got %+v", devs[1].PowerW)
	}
	for i := 2; i < 6; i++ {
		if devs[i].PowerW != nil {
			t.Fatalf("gpu%d (%s) expected nil power, got %v", i, devs[i].Name, *devs[i].PowerW)
		}
	}
}

func TestProbeGPUNvidiaAndDRMPower(t *testing.T) {
	devRoot := t.TempDir()
	writeFileTest(t, filepath.Join(devRoot, "nvidia0"), "")

	// 1. NVIDIA success with power.draw
	c := &Collector{
		DevRoot: devRoot,
		LookPathFn: func(candidates []string) string {
			return candidates[0]
		},
		ExecFn: func(_ context.Context, argv []string, _ execx.Options) (execx.Result, error) {
			if !strings.Contains(strings.Join(argv, " "), "power.draw") {
				t.Fatalf("expected power.draw in nvidia-smi query: %v", argv)
			}
			return execx.Result{Stdout: []byte("NVIDIA RTX 4090, 65, 4096, 24576, 68, 312.50\n")}, nil
		},
	}
	got := c.probeGPU(context.Background(), 100)
	if got.Status != spi.ProbeReady || len(got.Devices) != 1 || got.Devices[0].PowerW == nil || *got.Devices[0].PowerW != 312.5 {
		t.Fatalf("unexpected nvidia gpu probe: %+v", got)
	}

	// 2. NVIDIA permission denied -> ProbeUnprivileged
	c.ExecFn = func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
		return execx.Result{Stderr: []byte("Permission denied")}, errors.New("exit 1")
	}
	got = c.probeGPU(context.Background(), 100)
	if got.Status != spi.ProbeUnprivileged {
		t.Fatalf("expected unprivileged, got %+v", got)
	}

	// 3. No /dev/nvidia0 -> DRM sysfs fallback with AMD power1_average (0 execs)
	sysRoot := t.TempDir()
	writeFileTest(t, filepath.Join(sysRoot, "drm", "card0", "device", "gpu_busy_percent"), "55\n")
	writeFileTest(t, filepath.Join(sysRoot, "drm", "card0", "device", "hwmon", "hwmon0", "power1_average"), "128500000\n")
	var execCalls int
	c2 := &Collector{
		SysfsRoot: sysRoot,
		DevRoot:   t.TempDir(),
		ExecFn: func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
			execCalls++
			return execx.Result{}, nil
		},
	}
	got = c2.probeGPU(context.Background(), 100)
	if execCalls != 0 || got.Status != spi.ProbeReady || len(got.Devices) != 1 || got.Devices[0].PowerW == nil || *got.Devices[0].PowerW != 128.5 {
		t.Fatalf("unexpected DRM gpu probe (execs=%d): %+v", execCalls, got)
	}
}

func TestProbeSMARTNVMeWearAndDegradation(t *testing.T) {
	sysRoot := t.TempDir()
	writeFileTest(t, filepath.Join(sysRoot, "nvme", "nvme0", "model"), "Samsung 990 PRO\n")
	writeFileTest(t, filepath.Join(sysRoot, "nvme", "nvme0", "state"), "live\n")
	writeFileTest(t, filepath.Join(sysRoot, "nvme", "nvme1", "model"), "WD Black\n")
	writeFileTest(t, filepath.Join(sysRoot, "nvme", "nvme1", "state"), "live\n")

	// 1. No smartctl installed -> sysfs baseline Ready, WearPct nil, explicit note
	cNoBin := &Collector{
		SysfsRoot:    sysRoot,
		SysBlockRoot: t.TempDir(),
		LookPathFn:   func([]string) string { return "" },
	}
	p := cNoBin.probeSMART(context.Background(), 200)
	if p.Status != spi.ProbeReady || len(p.Disks) != 2 || p.Disks[0].WearPct != nil || !strings.Contains(p.Note, "smartctl not installed") {
		t.Fatalf("unexpected no-smartctl nvme probe: %+v", p)
	}

	// 2. smartctl permission denied -> sysfs baseline Ready, WearPct nil, explicit unprivileged note
	cUnpriv := &Collector{
		SysfsRoot:    sysRoot,
		SysBlockRoot: t.TempDir(),
		LookPathFn:   func(c []string) string { return c[0] },
		ExecFn: func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
			return execx.Result{Stderr: []byte("Read NVMe Identify Controller failed: Permission denied")}, errors.New("exit 2")
		},
	}
	p = cUnpriv.probeSMART(context.Background(), 200)
	if p.Status != spi.ProbeReady || p.Disks[0].WearPct != nil || !strings.Contains(p.Note, "unprivileged") {
		t.Fatalf("unexpected unpriv nvme probe: %+v", p)
	}

	// 3. smartctl succeeds: nvme0 has percentage_used=0 (real zero!), nvme1 has 103% and failed SMART (non-zero exit with valid JSON!)
	cOK := &Collector{
		SysfsRoot:    sysRoot,
		SysBlockRoot: t.TempDir(),
		DevRoot:      "/dev",
		LookPathFn:   func(c []string) string { return c[0] },
		ExecFn: func(_ context.Context, argv []string, _ execx.Options) (execx.Result, error) {
			dev := argv[len(argv)-1]
			if strings.HasSuffix(dev, "nvme0") {
				return execx.Result{Stdout: []byte(`{"smart_status":{"passed":true},"temperature":{"current":39},"nvme_smart_health_information_log":{"percentage_used":0}}`)}, nil
			}
			// smartctl returns non-zero exit bitmask when SMART fails, while still emitting valid JSON.
			return execx.Result{
				Code:   8,
				Stdout: []byte(`{"smart_status":{"passed":false},"temperature":{"current":58},"nvme_smart_health_information_log":{"percentage_used":103}}`),
			}, errors.New("exit 8")
		},
	}
	p = cOK.probeSMART(context.Background(), 200)
	if p.Status != spi.ProbeDegraded || len(p.Disks) != 2 {
		t.Fatalf("expected degraded with 2 disks, got %+v", p)
	}
	if p.Disks[0].WearPct == nil || *p.Disks[0].WearPct != 0 || p.Disks[0].Healthy == nil || !*p.Disks[0].Healthy {
		t.Fatalf("nvme0 want wear=0 healthy=true, got %+v", p.Disks[0])
	}
	if p.Disks[1].WearPct == nil || *p.Disks[1].WearPct != 103 || p.Disks[1].Healthy == nil || *p.Disks[1].Healthy {
		t.Fatalf("nvme1 want wear=103 healthy=false, got %+v", p.Disks[1])
	}

	// 4. Canceled ctx must skip smartctl exec cleanly
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var canceledCalls int
	cCanceled := &Collector{
		SysfsRoot:    sysRoot,
		SysBlockRoot: t.TempDir(),
		LookPathFn:   func(c []string) string { return c[0] },
		ExecFn: func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
			canceledCalls++
			return execx.Result{Stdout: []byte("{corrupted")}, nil
		},
	}
	p = cCanceled.probeSMART(ctx, 200)
	if canceledCalls != 0 || len(p.Disks) != 2 || p.Disks[0].WearPct != nil {
		t.Fatalf("canceled ctx must skip smartctl exec (calls=%d): %+v", canceledCalls, p)
	}
}

func TestProbeRAIDAndZFS(t *testing.T) {
	// 1. RAID healthy vs degraded
	proc := t.TempDir()
	sysBlock := t.TempDir()
	writeFileTest(t, filepath.Join(proc, "mdstat"), "md0 : active raid1 sda1[0] sdb1[1]\n      1000 blocks [2/2] [UU]\n")
	writeFileTest(t, filepath.Join(sysBlock, "md0", "md", "array_state"), "clean\n")
	writeFileTest(t, filepath.Join(sysBlock, "md0", "md", "degraded"), "0\n")

	c := &Collector{ProcRoot: proc, SysBlockRoot: sysBlock}
	rp := c.probeRAID(context.Background(), 300)
	if rp.Status != spi.ProbeReady || len(rp.Arrays) != 1 || rp.Arrays[0].Degraded {
		t.Fatalf("expected healthy RAID, got %+v", rp)
	}

	writeFileTest(t, filepath.Join(sysBlock, "md0", "md", "degraded"), "1\n")
	rp = c.probeRAID(context.Background(), 300)
	if rp.Status != spi.ProbeDegraded || !rp.Arrays[0].Degraded || rp.Arrays[0].Failed != 1 {
		t.Fatalf("expected degraded RAID, got %+v", rp)
	}

	// 2. ZFS: module absent -> 0 execs, ProbeUnsupported
	var zfsExecs int
	cZFS := &Collector{
		SysModuleRoot: t.TempDir(),
		LookPathFn:    func(c []string) string { return c[0] },
		ExecFn: func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
			zfsExecs++
			return execx.Result{}, nil
		},
	}
	zp := cZFS.probeZFS(context.Background(), 300)
	if zp.Status != spi.ProbeUnsupported || zfsExecs != 0 {
		t.Fatalf("expected unsupported + 0 execs without zfs module, got %+v (execs=%d)", zp, zfsExecs)
	}

	// 3. ZFS: module loaded, multi-pool ONLINE + DEGRADED
	modRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(modRoot, "zfs"), 0o755); err != nil {
		t.Fatal(err)
	}
	cZFS.SysModuleRoot = modRoot
	cZFS.ExecFn = func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
		return execx.Result{Stdout: []byte("rpool\tONLINE\t100000000000\t25000000000\t75000000000\t12%\ntank\tDEGRADED\t400000000000\t100000000000\t300000000000\t-\n")}, nil
	}
	zp = cZFS.probeZFS(context.Background(), 300)
	if zp.Status != spi.ProbeDegraded || len(zp.Pools) != 2 {
		t.Fatalf("expected degraded ZFS with 2 pools, got %+v", zp)
	}
	if zp.Pools[0].Degraded || zp.Pools[0].FragPct == nil || *zp.Pools[0].FragPct != 12 {
		t.Fatalf("unexpected rpool: %+v", zp.Pools[0])
	}
	if !zp.Pools[1].Degraded || zp.Pools[1].Health != "DEGRADED" || zp.Pools[1].FragPct != nil {
		t.Fatalf("unexpected tank: %+v", zp.Pools[1])
	}

	// 4. ZFS: permission denied -> ProbeUnprivileged
	cZFS.ExecFn = func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
		return execx.Result{Stderr: []byte("cannot open '/dev/zfs': Permission denied")}, errors.New("exit 1")
	}
	zp = cZFS.probeZFS(context.Background(), 300)
	if zp.Status != spi.ProbeUnprivileged {
		t.Fatalf("expected unprivileged ZFS, got %+v", zp)
	}

	// 5. ZFS: no pools available -> ProbeUnsupported
	cZFS.ExecFn = func(_ context.Context, _ []string, _ execx.Options) (execx.Result, error) {
		return execx.Result{Stderr: []byte("no pools available\n")}, errors.New("exit 1")
	}
	zp = cZFS.probeZFS(context.Background(), 300)
	if zp.Status != spi.ProbeUnsupported {
		t.Fatalf("expected unsupported ZFS on no pools, got %+v", zp)
	}

	// 6. Wire JSON round-trip check
	raw, err := json.Marshal(spi.HostTelemetryProbes{RAID: rp, ZFS: zp})
	if err != nil || !strings.Contains(string(raw), `"raid"`) || !strings.Contains(string(raw), `"zfs"`) {
		t.Fatalf("unexpected wire marshal: %s (%v)", string(raw), err)
	}
}

// BenchmarkCollectorCollectDevHost measures one full Collect() pass on the
// current Linux host (zero injected stubs, real /proc and /sys reads).
func BenchmarkCollectorCollectDevHost(b *testing.B) {
	c := &Collector{
		Clock:         &fixedClock{t: time.Unix(1700000000, 0)},
		SMARTInterval: time.Nanosecond, // force fresh SMART check each iteration to measure uncached cost
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.Collect(ctx)
	}
}

// BenchmarkCollectorCollectSyntheticHardware measures Collect() with synthetic
// NVMe + AMD GPU + mdraid + ZFS fixtures (stubbed execx, real sysfs/procfs reads).
func BenchmarkCollectorCollectSyntheticHardware(b *testing.B) {
	sysRoot := b.TempDir()
	procRoot := b.TempDir()
	sysBlock := b.TempDir()
	sysMod := b.TempDir()
	_ = os.MkdirAll(filepath.Join(sysRoot, "nvme", "nvme0"), 0o755)
	_ = os.WriteFile(filepath.Join(sysRoot, "nvme", "nvme0", "model"), []byte("Samsung 990 PRO\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysRoot, "nvme", "nvme0", "state"), []byte("live\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(sysRoot, "drm", "card0", "device", "hwmon", "hwmon0"), 0o755)
	_ = os.WriteFile(filepath.Join(sysRoot, "drm", "card0", "device", "gpu_busy_percent"), []byte("42\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysRoot, "drm", "card0", "device", "hwmon", "hwmon0", "power1_average"), []byte("125000000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procRoot, "mdstat"), []byte("md0 : active raid1 sda1[0] sdb1[1]\n      1000 blocks [2/2] [UU]\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(sysBlock, "md0", "md"), 0o755)
	_ = os.WriteFile(filepath.Join(sysBlock, "md0", "md", "array_state"), []byte("clean\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysBlock, "md0", "md", "degraded"), []byte("0\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(sysMod, "zfs"), 0o755)

	c := &Collector{
		Clock:         &fixedClock{t: time.Unix(1700000000, 0)},
		SysfsRoot:     sysRoot,
		ProcRoot:      procRoot,
		SysBlockRoot:  sysBlock,
		SysModuleRoot: sysMod,
		DevRoot:       b.TempDir(),
		DockerSocket:  filepath.Join(sysRoot, "missing.sock"),
		SMARTInterval: time.Nanosecond,
		LookPathFn:    func(c []string) string { return c[0] },
		ExecFn: func(_ context.Context, argv []string, _ execx.Options) (execx.Result, error) {
			if strings.Contains(argv[0], "zpool") {
				return execx.Result{Stdout: []byte("rpool\tONLINE\t100000000000\t25000000000\t75000000000\t12%\n")}, nil
			}
			return execx.Result{Stdout: []byte(`{"smart_status":{"passed":true},"nvme_smart_health_information_log":{"percentage_used":4}}`)}, nil
		},
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.Collect(ctx)
	}
}
