// Package sysfs provides stateless, privilege-free readers for Linux /sys and
// /proc hardware telemetry (hwmon, thermal_zone, nvme, drm, power_supply, mdraid).
// Missing or unsupported subsystems return empty slices or nil pointers rather than 0.
package sysfs

import (
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultRoot       = "/sys/class"
	maxSysfsReadBytes = 64 << 10
	maxGPUPowerUW     = 5_000_000_000 // 5000 W sanity bound
)

func resolveRoot(root string) string {
	if root == "" {
		return defaultRoot
	}
	return root
}

func readBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func readTrim(path string) (string, bool) {
	b, err := readBounded(path, maxSysfsReadBytes)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func readInt64(path string) (int64, bool) {
	s, ok := readTrim(path)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// ThermalSensor represents one temperature reading in Celsius.
type ThermalSensor struct {
	Name  string
	TempC float64
}

// ReadTemperatures reads hwmon and thermal_zone sensors under root (default /sys/class).
func ReadTemperatures(root string) []ThermalSensor {
	root = resolveRoot(root)
	var out []ThermalSensor

	// 1. /sys/class/hwmon/hwmon*/temp*_input
	hwmons, _ := filepath.Glob(filepath.Join(root, "hwmon", "hwmon*"))
	sort.Strings(hwmons)
	for _, dir := range hwmons {
		chip, _ := readTrim(filepath.Join(dir, "name"))
		inputs, _ := filepath.Glob(filepath.Join(dir, "temp*_input"))
		sort.Strings(inputs)
		for _, in := range inputs {
			milli, ok := readInt64(in)
			if !ok || milli <= -100000 || milli >= 300000 {
				continue
			}
			base := strings.TrimSuffix(filepath.Base(in), "_input")
			label, _ := readTrim(filepath.Join(dir, base+"_label"))
			name := chip
			if label != "" {
				if name != "" {
					name += ":" + label
				} else {
					name = label
				}
			}
			if name == "" {
				name = filepath.Base(dir) + ":" + base
			}
			out = append(out, ThermalSensor{Name: name, TempC: float64(milli) / 1000.0})
		}
	}

	// 2. Fallback/supplement: /sys/class/thermal/thermal_zone*/temp
	if len(out) == 0 {
		zones, _ := filepath.Glob(filepath.Join(root, "thermal", "thermal_zone*"))
		sort.Strings(zones)
		for _, dir := range zones {
			milli, ok := readInt64(filepath.Join(dir, "temp"))
			if !ok || milli <= -100000 || milli >= 300000 {
				continue
			}
			typ, _ := readTrim(filepath.Join(dir, "type"))
			if typ == "" {
				typ = filepath.Base(dir)
			}
			out = append(out, ThermalSensor{Name: typ, TempC: float64(milli) / 1000.0})
		}
	}
	return out
}

// NVMeDevice holds privilege-free NVMe controller status from /sys/class/nvme.
type NVMeDevice struct {
	Name    string
	Model   string
	State   string
	Healthy bool
	TempC   *float64
}

// ReadNVMeDevices reads NVMe controllers under root/nvme without requiring root privileges.
func ReadNVMeDevices(root string) []NVMeDevice {
	root = resolveRoot(root)
	dirs, _ := filepath.Glob(filepath.Join(root, "nvme", "nvme*"))
	sort.Strings(dirs)
	var out []NVMeDevice
	for _, dir := range dirs {
		name := filepath.Base(dir)
		model, _ := readTrim(filepath.Join(dir, "model"))
		state, _ := readTrim(filepath.Join(dir, "state"))
		if state == "" {
			state = "unknown"
		}
		var tempC *float64
		hwTemps, _ := filepath.Glob(filepath.Join(dir, "hwmon*", "temp1_input"))
		sort.Strings(hwTemps)
		if len(hwTemps) > 0 {
			if milli, ok := readInt64(hwTemps[0]); ok && milli > -100000 && milli < 300000 {
				v := float64(milli) / 1000.0
				tempC = &v
			}
		}
		out = append(out, NVMeDevice{
			Name:    name,
			Model:   model,
			State:   state,
			Healthy: state == "live",
			TempC:   tempC,
		})
	}
	return out
}

// DRMGPU holds GPU metrics read from /sys/class/drm/card*/device.
type DRMGPU struct {
	Name          string
	UtilPct       *float64
	MemUsedBytes  *uint64
	MemTotalBytes *uint64
	TempC         *float64
	PowerW        *float64
}

// ReadDRMGPUs reads AMD/Intel/generic DRM GPU counters from root/drm.
func ReadDRMGPUs(root string) []DRMGPU {
	root = resolveRoot(root)
	cards, _ := filepath.Glob(filepath.Join(root, "drm", "card[0-9]*"))
	sort.Strings(cards)
	var out []DRMGPU
	for _, card := range cards {
		base := filepath.Base(card)
		if strings.Contains(base, "-") {
			continue // skip connectors like card0-HDMI-A-1
		}
		devDir := filepath.Join(card, "device")
		var g DRMGPU
		g.Name = base
		if util, ok := readInt64(filepath.Join(devDir, "gpu_busy_percent")); ok && util >= 0 && util <= 100 {
			v := float64(util)
			g.UtilPct = &v
		}
		if used, ok := readInt64(filepath.Join(devDir, "mem_info_vram_used")); ok && used >= 0 {
			v := uint64(used)
			g.MemUsedBytes = &v
		}
		if total, ok := readInt64(filepath.Join(devDir, "mem_info_vram_total")); ok && total > 0 {
			v := uint64(total)
			g.MemTotalBytes = &v
		}
		hwmons, _ := filepath.Glob(filepath.Join(devDir, "hwmon", "hwmon*"))
		sort.Strings(hwmons)
		for _, hw := range hwmons {
			if g.TempC == nil {
				if milli, ok := readInt64(filepath.Join(hw, "temp1_input")); ok && milli > -100000 && milli < 300000 {
					v := float64(milli) / 1000.0
					g.TempC = &v
				}
			}
			if g.PowerW == nil {
				for _, pf := range []string{"power1_average", "power1_input"} {
					if uw, ok := readInt64(filepath.Join(hw, pf)); ok && uw >= 0 && uw <= maxGPUPowerUW {
						w := math.Round(float64(uw)/1000.0) / 1000.0 // microwatts -> watts (mW precision)
						g.PowerW = &w
						break
					}
				}
			}
		}
		if g.UtilPct != nil || g.MemTotalBytes != nil || g.TempC != nil || g.PowerW != nil {
			out = append(out, g)
		}
	}
	return out
}

// PowerSupply holds battery/UPS status from /sys/class/power_supply.
type PowerSupply struct {
	Name        string
	Type        string
	Status      string
	CapacityPct *int
}

// ReadPowerSupplies reads battery/UPS entries under root/power_supply.
func ReadPowerSupplies(root string) []PowerSupply {
	root = resolveRoot(root)
	dirs, _ := filepath.Glob(filepath.Join(root, "power_supply", "*"))
	sort.Strings(dirs)
	var out []PowerSupply
	for _, dir := range dirs {
		typ, ok := readTrim(filepath.Join(dir, "type"))
		if !ok || (typ != "Battery" && typ != "UPS") {
			continue
		}
		status, _ := readTrim(filepath.Join(dir, "status"))
		var capPtr *int
		if c, ok := readInt64(filepath.Join(dir, "capacity")); ok && c >= 0 && c <= 100 {
			v := int(c)
			capPtr = &v
		}
		out = append(out, PowerSupply{
			Name:        filepath.Base(dir),
			Type:        typ,
			Status:      status,
			CapacityPct: capPtr,
		})
	}
	return out
}
