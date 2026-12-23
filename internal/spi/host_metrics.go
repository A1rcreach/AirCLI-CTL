package spi

import (
	"context"
	"encoding/json"
	"time"
)

// HostFrameKind identifies the payload type carried by a HostMetricsFrame.
type HostFrameKind string

const (
	HostFrameStatic HostFrameKind = "static"
	HostFrameFast   HostFrameKind = "fast"
	HostFrameSlow   HostFrameKind = "slow"
	HostFrameCap    HostFrameKind = "cap"
)

// HostMetricsFrame is the neutral machine-side telemetry frame emitted by the
// host agent metrics sampler.
type HostMetricsFrame struct {
	NodeID string          `json:"node_id,omitempty"`
	Kind   HostFrameKind   `json:"kind"`
	Seq    uint64          `json:"seq"`
	TS     int64           `json:"ts"`
	Data   json.RawMessage `json:"data"`
}

// HostStaticMetrics holds slowly-changing host hardware and OS specifications.
type HostStaticMetrics struct {
	CPUModel      string `json:"cpu_model,omitempty"`
	LogicalCores  int    `json:"logical_cores,omitempty"`
	PhysicalCores int    `json:"physical_cores,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Kernel        string `json:"kernel,omitempty"`
	OS            string `json:"os,omitempty"`
	BootTimeUnix  int64  `json:"boot_time_unix,omitempty"`
}

// HostFastMetrics holds high-frequency (default 2s) scalar host metrics.
// Pointer fields distinguish missing/unbaselined readings (nil) from zero.
type HostFastMetrics struct {
	CPUPercent        *float64 `json:"cpu_percent,omitempty"`
	CPUUserPct        *float64 `json:"cpu_user_pct,omitempty"`
	CPUSystemPct      *float64 `json:"cpu_system_pct,omitempty"`
	CPUIOWaitPct      *float64 `json:"cpu_iowait_pct,omitempty"`
	CPUStealPct       *float64 `json:"cpu_steal_pct,omitempty"`
	CPUIRQPct         *float64 `json:"cpu_irq_pct,omitempty"`
	Load1             *float64 `json:"load1,omitempty"`
	Load5             *float64 `json:"load5,omitempty"`
	Load15            *float64 `json:"load15,omitempty"`
	MemUsedBytes      *uint64  `json:"mem_used_bytes,omitempty"`
	MemTotalBytes     *uint64  `json:"mem_total_bytes,omitempty"`
	MemAvailableBytes *uint64  `json:"mem_available_bytes,omitempty"`
	MemCachedBytes    *uint64  `json:"mem_cached_bytes,omitempty"`
	MemBuffersBytes   *uint64  `json:"mem_buffers_bytes,omitempty"`
	SwapUsedBytes     *uint64  `json:"swap_used_bytes,omitempty"`
	SwapTotalBytes    *uint64  `json:"swap_total_bytes,omitempty"`
	NetRxBytesPerSec  *float64 `json:"net_rx_bps,omitempty"`
	NetTxBytesPerSec  *float64 `json:"net_tx_bps,omitempty"`
	NetRxTotalBytes   *uint64  `json:"net_rx_total_bytes,omitempty"`
	NetTxTotalBytes   *uint64  `json:"net_tx_total_bytes,omitempty"`
	UptimeSec         *int64   `json:"uptime_sec,omitempty"`
}

// HostMountMetric holds capacity and inode metrics for one local mountpoint.
type HostMountMetric struct {
	Mount        string   `json:"mount"`
	FS           string   `json:"fs"`
	UsedBytes    uint64   `json:"used_bytes"`
	TotalBytes   uint64   `json:"total_bytes"`
	InodeUsedPct *float64 `json:"inode_used_pct,omitempty"`
}

// HostNICMetric holds per-interface throughput and error counters.
type HostNICMetric struct {
	Name   string   `json:"name"`
	RxBps  *float64 `json:"rx_bps,omitempty"`
	TxBps  *float64 `json:"tx_bps,omitempty"`
	RxErrs uint64   `json:"rx_errs"`
	TxErrs uint64   `json:"tx_errs"`
	RxDrop uint64   `json:"rx_drop"`
	TxDrop uint64   `json:"tx_drop"`
}

// HostSlowMetrics holds medium-frequency (default 15s) operational metrics.
type HostSlowMetrics struct {
	DiskUsedBytes    *uint64           `json:"disk_used_bytes,omitempty"`
	DiskTotalBytes   *uint64           `json:"disk_total_bytes,omitempty"`
	DiskMount        string            `json:"disk_mount,omitempty"`
	DiskInodeUsedPct *float64          `json:"disk_inode_used_pct,omitempty"`
	Mounts           []HostMountMetric `json:"mounts,omitempty"`
	DiskReadBps      *float64          `json:"disk_read_bps,omitempty"`
	DiskWriteBps     *float64          `json:"disk_write_bps,omitempty"`
	DiskReadIOPS     *float64          `json:"disk_read_iops,omitempty"`
	DiskWriteIOPS    *float64          `json:"disk_write_iops,omitempty"`
	DiskIOUtilPct    *float64          `json:"disk_io_util_pct,omitempty"`
	NICs             []HostNICMetric   `json:"nics,omitempty"`
	TCPConn          *uint64           `json:"tcp_conn,omitempty"`
	UDPConn          *uint64           `json:"udp_conn,omitempty"`
	TCPEstablished   *uint64           `json:"tcp_established,omitempty"`
	FDUsed           *uint64           `json:"fd_used,omitempty"`
	FDMax            *uint64           `json:"fd_max,omitempty"`
	ProcessCount     *uint64           `json:"process_count,omitempty"`
	ThreadCount      *uint64           `json:"thread_count,omitempty"`
	PSICPUSome       *float64          `json:"psi_cpu_some,omitempty"`
	PSIMemSome       *float64          `json:"psi_mem_some,omitempty"`
	PSIIOSome        *float64          `json:"psi_io_some,omitempty"`
	ClockSynced      *bool             `json:"clock_synced,omitempty"`
}

// CapabilityStatus describes the observed readiness of a hardware/runtime probe.
type CapabilityStatus string

const (
	CapReady        CapabilityStatus = "ready"
	CapUnprivileged CapabilityStatus = "unprivileged"
	CapUnsupported  CapabilityStatus = "unsupported"
	CapDegraded     CapabilityStatus = "degraded"
)

// CapabilityState records the observation status and timestamp of one probe.
type CapabilityState struct {
	Status     CapabilityStatus `json:"status"`
	ObservedAt int64            `json:"observed_at"`
	Note       string           `json:"note,omitempty"`
}

type SystemdCapability struct {
	CapabilityState
	FailedCount int      `json:"failed_count"`
	FailedUnits []string `json:"failed_units,omitempty"`
}

type DockerCapability struct {
	CapabilityState
	Running int `json:"running"`
	Stopped int `json:"stopped"`
	Total   int `json:"total"`
}

type KubeCapability struct {
	CapabilityState
	NodeReady *bool `json:"node_ready,omitempty"`
	PodCount  *int  `json:"pod_count,omitempty"`
}

type ThermalReading struct {
	Name  string  `json:"name"`
	TempC float64 `json:"temp_c"`
}

type ThermalCapability struct {
	CapabilityState
	MaxTempC  *float64         `json:"max_temp_c,omitempty"`
	HotSensor string           `json:"hot_sensor,omitempty"`
	Sensors   []ThermalReading `json:"sensors,omitempty"`
}

type GPUDevice struct {
	Name          string   `json:"name"`
	UtilPct       *float64 `json:"util_pct,omitempty"`
	MemUsedBytes  *uint64  `json:"mem_used_bytes,omitempty"`
	MemTotalBytes *uint64  `json:"mem_total_bytes,omitempty"`
	TempC         *float64 `json:"temp_c,omitempty"`
}

type GPUCapability struct {
	CapabilityState
	Devices []GPUDevice `json:"devices,omitempty"`
}

type SMARTDisk struct {
	Device  string   `json:"device"`
	Model   string   `json:"model,omitempty"`
	Healthy *bool    `json:"healthy,omitempty"`
	TempC   *float64 `json:"temp_c,omitempty"`
	State   string   `json:"state,omitempty"`
}

type SMARTCapability struct {
	CapabilityState
	Disks []SMARTDisk `json:"disks,omitempty"`
}

type PowerCapability struct {
	CapabilityState
	OnBattery   *bool `json:"on_battery,omitempty"`
	CapacityPct *int  `json:"capacity_pct,omitempty"`
}

// HostCapabilities holds low-frequency capability-driven host observations.
type HostCapabilities struct {
	Systemd *SystemdCapability `json:"systemd,omitempty"`
	Docker  *DockerCapability  `json:"docker,omitempty"`
	Kube    *KubeCapability    `json:"kube,omitempty"`
	Thermal *ThermalCapability `json:"thermal,omitempty"`
	GPU     *GPUCapability     `json:"gpu,omitempty"`
	SMART   *SMARTCapability   `json:"smart,omitempty"`
	Power   *PowerCapability   `json:"power,omitempty"`
}

// HostProcessTopEntry is one process row from on-demand Top N sampling.
// By design it never carries cmdline or environ.
type HostProcessTopEntry struct {
	PID         int
	Comm        string
	State       string
	CPUPct      float64
	RSSBytes    uint64
	UnitName    string
}

// HostCapabilityProber collects low-frequency capability-driven observations.
type HostCapabilityProber interface {
	Collect(ctx context.Context) HostCapabilities
}

// HostMetricsSink receives typed metrics frames from a HostMetricsSampler.
type HostMetricsSink interface {
	Push(ctx context.Context, frame HostMetricsFrame) error
}

// HostMetricsSampler runs multi-rate host metrics collection and pushes frames.
type HostMetricsSampler interface {
	Run(ctx context.Context, fastInterval time.Duration, sink HostMetricsSink) error
}

// HostProcessTop samples on-demand Top N processes on the host.
type HostProcessTop interface {
	SampleTop(ctx context.Context, limit int) (byCPU, byMem []HostProcessTopEntry, err error)
}
