package api

// NodeTelemetryCapabilityState records the observation status of one P2 probe.
type NodeTelemetryCapabilityState struct {
	Status     string `json:"status"`
	ObservedAt int64  `json:"observed_at"`
	Note       string `json:"note,omitempty"`
}

type NodeTelemetrySystemdCap struct {
	NodeTelemetryCapabilityState
	FailedCount int      `json:"failed_count"`
	FailedUnits []string `json:"failed_units,omitempty"`
}

type NodeTelemetryDockerCap struct {
	NodeTelemetryCapabilityState
	Running int `json:"running"`
	Stopped int `json:"stopped"`
	Total   int `json:"total"`
}

type NodeTelemetryKubeCap struct {
	NodeTelemetryCapabilityState
	NodeReady *bool `json:"node_ready,omitempty"`
	PodCount  *int  `json:"pod_count,omitempty"`
}

type NodeTelemetryThermalReading struct {
	Name  string  `json:"name"`
	TempC float64 `json:"temp_c"`
}

type NodeTelemetryThermalCap struct {
	NodeTelemetryCapabilityState
	MaxTempC  *float64                      `json:"max_temp_c,omitempty"`
	HotSensor string                        `json:"hot_sensor,omitempty"`
	Sensors   []NodeTelemetryThermalReading `json:"sensors,omitempty"`
}

type NodeTelemetryGPUDevice struct {
	Name          string   `json:"name"`
	UtilPct       *float64 `json:"util_pct,omitempty"`
	MemUsedBytes  *uint64  `json:"mem_used_bytes,omitempty"`
	MemTotalBytes *uint64  `json:"mem_total_bytes,omitempty"`
	TempC         *float64 `json:"temp_c,omitempty"`
	PowerW        *float64 `json:"power_w,omitempty"`
}

type NodeTelemetryGPUCap struct {
	NodeTelemetryCapabilityState
	Devices []NodeTelemetryGPUDevice `json:"devices,omitempty"`
}

type NodeTelemetrySMARTDisk struct {
	Device  string   `json:"device"`
	Model   string   `json:"model,omitempty"`
	Healthy *bool    `json:"healthy,omitempty"`
	TempC   *float64 `json:"temp_c,omitempty"`
	WearPct *int     `json:"wear_pct,omitempty"`
	State   string   `json:"state,omitempty"`
}

type NodeTelemetrySMARTCap struct {
	NodeTelemetryCapabilityState
	Disks []NodeTelemetrySMARTDisk `json:"disks,omitempty"`
}

type NodeTelemetryPowerCap struct {
	NodeTelemetryCapabilityState
	OnBattery   *bool `json:"on_battery,omitempty"`
	CapacityPct *int  `json:"capacity_pct,omitempty"`
}

type NodeTelemetryRAIDArray struct {
	Name       string `json:"name"`
	Level      string `json:"level,omitempty"`
	State      string `json:"state"`
	Degraded   bool   `json:"degraded"`
	Failed     int    `json:"failed,omitempty"`
	SyncAction string `json:"sync_action,omitempty"`
}

type NodeTelemetryRAIDCap struct {
	NodeTelemetryCapabilityState
	Arrays []NodeTelemetryRAIDArray `json:"arrays,omitempty"`
}

type NodeTelemetryZFSPool struct {
	Name       string  `json:"name"`
	Health     string  `json:"health"`
	Degraded   bool    `json:"degraded"`
	SizeBytes  *uint64 `json:"size_bytes,omitempty"`
	AllocBytes *uint64 `json:"alloc_bytes,omitempty"`
	FreeBytes  *uint64 `json:"free_bytes,omitempty"`
	FragPct    *int    `json:"frag_pct,omitempty"`
}

type NodeTelemetryZFSCap struct {
	NodeTelemetryCapabilityState
	Pools []NodeTelemetryZFSPool `json:"pools,omitempty"`
}

type NodeTelemetryCapabilities struct {
	Systemd *NodeTelemetrySystemdCap `json:"systemd,omitempty"`
	Docker  *NodeTelemetryDockerCap  `json:"docker,omitempty"`
	Kube    *NodeTelemetryKubeCap    `json:"kube,omitempty"`
	Thermal *NodeTelemetryThermalCap `json:"thermal,omitempty"`
	GPU     *NodeTelemetryGPUCap     `json:"gpu,omitempty"`
	SMART   *NodeTelemetrySMARTCap   `json:"smart,omitempty"`
	Power   *NodeTelemetryPowerCap   `json:"power,omitempty"`
	RAID    *NodeTelemetryRAIDCap    `json:"raid,omitempty"`
	ZFS     *NodeTelemetryZFSCap     `json:"zfs,omitempty"`
}

// NodeTelemetryTopParams requests an on-demand, non-persisted Top N process snapshot.
type NodeTelemetryTopParams struct {
	NodeID string `json:"node_id,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// NodeTelemetryProcess is one process row from node.telemetry.top.
// Intentionally excludes cmdline and environ.
type NodeTelemetryProcess struct {
	PID         int     `json:"pid"`
	Comm        string  `json:"comm"`
	State       string  `json:"state"`
	CPUPct      float64 `json:"cpu_pct"`
	RSSBytes    uint64  `json:"rss_bytes"`
	ServiceName string  `json:"service_name,omitempty"`
}

type NodeTelemetryTopResult struct {
	NodeID        string                 `json:"node_id"`
	TimestampUnix int64                  `json:"ts"`
	ByCPU         []NodeTelemetryProcess `json:"by_cpu"`
	ByMem         []NodeTelemetryProcess `json:"by_mem"`
}
