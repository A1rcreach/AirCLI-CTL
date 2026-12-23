package sysfs

import (
	"os"
	"path/filepath"
	"testing"
)

func writeSys(t *testing.T, root, rel, val string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(val), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSysfsReaders(t *testing.T) {
	root := t.TempDir()

	// Empty root returns empty slices (no synthetic zeros)
	if len(ReadTemperatures(root)) != 0 || len(ReadNVMeDevices(root)) != 0 || len(ReadDRMGPUs(root)) != 0 || len(ReadPowerSupplies(root)) != 0 {
		t.Fatal("expected empty slices on empty sysfs root")
	}

	writeSys(t, root, "hwmon/hwmon0/name", "coretemp\n")
	writeSys(t, root, "hwmon/hwmon0/temp1_label", "Package id 0\n")
	writeSys(t, root, "hwmon/hwmon0/temp1_input", "54500\n")
	temps := ReadTemperatures(root)
	if len(temps) != 1 || temps[0].Name != "coretemp:Package id 0" || temps[0].TempC != 54.5 {
		t.Fatalf("unexpected temps: %+v", temps)
	}

	writeSys(t, root, "nvme/nvme0/model", "Samsung 990 PRO\n")
	writeSys(t, root, "nvme/nvme0/state", "live\n")
	writeSys(t, root, "nvme/nvme0/hwmon0/temp1_input", "41000\n")
	nvmes := ReadNVMeDevices(root)
	if len(nvmes) != 1 || !nvmes[0].Healthy || nvmes[0].TempC == nil || *nvmes[0].TempC != 41.0 {
		t.Fatalf("unexpected nvmes: %+v", nvmes)
	}

	writeSys(t, root, "drm/card0/device/gpu_busy_percent", "35\n")
	writeSys(t, root, "drm/card0/device/mem_info_vram_used", "1073741824\n")
	writeSys(t, root, "drm/card0/device/mem_info_vram_total", "8589934592\n")
	gpus := ReadDRMGPUs(root)
	if len(gpus) != 1 || gpus[0].UtilPct == nil || *gpus[0].UtilPct != 35 || gpus[0].MemTotalBytes == nil || *gpus[0].MemTotalBytes != 8589934592 {
		t.Fatalf("unexpected gpus: %+v", gpus)
	}

	writeSys(t, root, "power_supply/BAT0/type", "Battery\n")
	writeSys(t, root, "power_supply/BAT0/status", "Discharging\n")
	writeSys(t, root, "power_supply/BAT0/capacity", "78\n")
	ps := ReadPowerSupplies(root)
	if len(ps) != 1 || ps[0].CapacityPct == nil || *ps[0].CapacityPct != 78 || ps[0].Status != "Discharging" {
		t.Fatalf("unexpected power supplies: %+v", ps)
	}
}
