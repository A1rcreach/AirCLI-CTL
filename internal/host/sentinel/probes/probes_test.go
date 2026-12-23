package probes

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

type fixedClock struct{ t time.Time }

func (f *fixedClock) Now() time.Time { return f.t }

func TestProbesTriStateAndSMARTCaching(t *testing.T) {
	root := t.TempDir()
	// Create NVMe + thermal in temp sysfs
	if err := os.MkdirAll(filepath.Join(root, "nvme", "nvme0"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "nvme", "nvme0", "model"), []byte("WD Black\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "nvme", "nvme0", "state"), []byte("live\n"), 0o644)

	clk := &fixedClock{t: time.Unix(1700000000, 0)}
	smartCalls := 0
	c := &Collector{
		Clock:         clk,
		SysfsRoot:     root,
		DockerSocket:  filepath.Join(root, "missing-docker.sock"),
		SMARTInterval: 10 * time.Minute,
		ProbeSystemdFn: func(_ context.Context, now int64) *spi.SystemdCapability {
			return &spi.SystemdCapability{
				CapabilityState: spi.CapabilityState{Status: spi.CapReady, ObservedAt: now},
				FailedCount:     1,
				FailedUnits:     []string{"airctl-demo.service"},
			}
		},
		ProbeGPUFn: func(_ context.Context, now int64) *spi.GPUCapability {
			return &spi.GPUCapability{
				CapabilityState: spi.CapabilityState{Status: spi.CapUnsupported, ObservedAt: now},
			}
		},
		ProbeSMARTFn: func(_ context.Context, now int64) *spi.SMARTCapability {
			smartCalls++
			return &spi.SMARTCapability{
				CapabilityState: spi.CapabilityState{Status: spi.CapUnprivileged, ObservedAt: now, Note: "no cap_sys_rawio"},
			}
		},
	}

	caps1 := c.Collect(context.Background())
	if caps1.Systemd == nil || caps1.Systemd.Status != spi.CapReady || caps1.Systemd.FailedCount != 1 {
		t.Fatalf("unexpected systemd cap: %+v", caps1.Systemd)
	}
	if caps1.Docker == nil || caps1.Docker.Status != spi.CapUnsupported {
		t.Fatalf("expected docker unsupported on missing socket, got %+v", caps1.Docker)
	}
	if caps1.SMART == nil || caps1.SMART.Status != spi.CapUnprivileged {
		t.Fatalf("expected smart unprivileged, got %+v", caps1.SMART)
	}
	if caps1.Thermal == nil || caps1.Thermal.Status != spi.CapUnsupported {
		t.Fatalf("expected thermal unsupported on empty hwmon, got %+v", caps1.Thermal)
	}
	if caps1.Power == nil || caps1.Power.Status != spi.CapUnsupported {
		t.Fatalf("expected power unsupported, got %+v", caps1.Power)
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

func TestParseNvidiaSMI(t *testing.T) {
	devs := parseNvidiaSMI("NVIDIA RTX 4090, 42, 2048, 24576, 61\n")
	if len(devs) != 1 || devs[0].Name != "NVIDIA RTX 4090" || *devs[0].UtilPct != 42 || *devs[0].TempC != 61 {
		t.Fatalf("unexpected nvidia-smi parse: %+v", devs)
	}
}
