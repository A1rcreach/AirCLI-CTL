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

func TestReadDRMGPUsPower(t *testing.T) {
	root := t.TempDir()
	// card0: power1_average in microwatts (145.5 W)
	writeSys(t, root, "drm/card0/device/gpu_busy_percent", "75\n")
	writeSys(t, root, "drm/card0/device/hwmon/hwmon0/power1_average", "145500000\n")
	// card1: fallback to power1_input (0 W is real zero, not nil)
	writeSys(t, root, "drm/card1/device/hwmon/hwmon1/power1_input", "0\n")
	// card2: invalid negative power must stay nil
	writeSys(t, root, "drm/card2/device/gpu_busy_percent", "10\n")
	writeSys(t, root, "drm/card2/device/hwmon/hwmon2/power1_average", "-500\n")

	gpus := ReadDRMGPUs(root)
	if len(gpus) != 3 {
		t.Fatalf("expected 3 gpus, got %+v", gpus)
	}
	if gpus[0].PowerW == nil || *gpus[0].PowerW != 145.5 {
		t.Fatalf("card0 power want 145.5, got %+v", gpus[0].PowerW)
	}
	if gpus[1].PowerW == nil || *gpus[1].PowerW != 0 {
		t.Fatalf("card1 power want 0, got %+v", gpus[1].PowerW)
	}
	if gpus[2].PowerW != nil {
		t.Fatalf("card2 negative power must be nil, got %+v", *gpus[2].PowerW)
	}
}

func TestReadMDRAID(t *testing.T) {
	// Empty roots -> nil (absent)
	if got := ReadMDRAID(t.TempDir(), t.TempDir()); len(got) != 0 {
		t.Fatalf("expected nil on empty roots, got %+v", got)
	}

	proc := t.TempDir()
	sysBlock := t.TempDir()

	mdstat := "Personalities : [raid1] [raid5]\n" +
		"md0 : active raid1 sdb1[1] sda1[0]\n" +
		"      1047552 blocks super 1.2 [2/2] [UU]\n\n" +
		"md1 : active (auto-read-only) raid5 sda2[0] sdb2[1] sdc2[3](F)\n" +
		"      2095104 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [UU_]\n" +
		"      [=>...................]  recovery = 12.5% (128/1024)\n\n" +
		"md2 : inactive sdd1[0](S)\n" +
		"      1047552 blocks super 1.2\n\n" +
		"../escape : active raid1 sda1[0]\n" +
		"unused devices: <none>\n"
	writeSys(t, proc, "mdstat", mdstat)

	// sysfs enriches md0 and adds md3; md4 is "clear" and must be ignored
	writeSys(t, sysBlock, "md0/md/array_state", "clean\n")
	writeSys(t, sysBlock, "md0/md/level", "raid1\n")
	writeSys(t, sysBlock, "md0/md/degraded", "0\n")
	writeSys(t, sysBlock, "md0/md/sync_action", "idle\n")

	writeSys(t, sysBlock, "md3/md/array_state", "active\n")
	writeSys(t, sysBlock, "md3/md/level", "raid10\n")
	writeSys(t, sysBlock, "md3/md/degraded", "1\n")
	writeSys(t, sysBlock, "md3/md/sync_action", "recover\n")

	writeSys(t, sysBlock, "md4/md/array_state", "clear\n")

	got := ReadMDRAID(proc, sysBlock)
	if len(got) != 4 {
		t.Fatalf("expected 4 arrays (md0..md3), got %d: %+v", len(got), got)
	}
	if got[0].Name != "md0" || got[0].State != "clean" || got[0].Level != "raid1" || got[0].Degraded || got[0].SyncAction != "idle" {
		t.Fatalf("unexpected md0: %+v", got[0])
	}
	if got[1].Name != "md1" || got[1].Level != "raid5" || !got[1].Degraded || got[1].Failed != 1 || got[1].SyncAction != "recovery" {
		t.Fatalf("unexpected md1: %+v", got[1])
	}
	if got[2].Name != "md2" || got[2].State != "inactive" || !got[2].Degraded {
		t.Fatalf("unexpected md2: %+v", got[2])
	}
	if got[3].Name != "md3" || got[3].Level != "raid10" || !got[3].Degraded || got[3].Failed != 1 || got[3].SyncAction != "recover" {
		t.Fatalf("unexpected md3: %+v", got[3])
	}
}
