package api

// Docker network drivers network.create offers; log drivers and the
// limits the engine configuration (engine.set) accepts.
var (
	ExtNetworkDrivers   = []string{"bridge", "macvlan", "ipvlan"}
	ExtEngineLogDrivers = []string{"json-file", "local", "journald"}
)

// Engine configuration bounds (engine.set; 0 = the key absent, the
// engine's default).
const (
	EngineMaxLogFiles  = 100
	EngineMaxTransfers = 64
	EngineMaxShutdown  = 3600
	EngineMaxMirrors   = 8
	EngineMaxDNS       = 4
)

// ExtNetworkCreateParams creates a network: Driver bridge unless set;
// Internal cuts it off from outside; Subnet and Gateway (CIDR, address)
// set its address pool; Parent is the host interface of a macvlan or
// ipvlan network.
type ExtNetworkCreateParams struct {
	Network  string `json:"network"`
	Driver   string `json:"driver,omitempty"`
	Internal bool   `json:"internal,omitempty"`
	Subnet   string `json:"subnet,omitempty"`
	Gateway  string `json:"gateway,omitempty"`
	Parent   string `json:"parent,omitempty"`
}

// ExtNetworkParams names a network (network.remove: one no container
// uses; the engine's own bridge, host and none stay).
type ExtNetworkParams struct {
	Network string `json:"network"`
}

// ExtNetworkConnectParams connects the service's container to Network,
// reachable there by Aliases too.
type ExtNetworkConnectParams struct {
	Name    string   `json:"name"`
	Network string   `json:"network"`
	Aliases []string `json:"aliases,omitempty"`
}

// ExtNetworkDisconnectParams disconnects the service's container from
// Network.
type ExtNetworkDisconnectParams struct {
	Name    string `json:"name"`
	Network string `json:"network"`
}

// ExtVolumeParams names a volume (volume.create makes a local one;
// volume.remove removes one no container uses, with its data).
type ExtVolumeParams struct {
	Volume string `json:"volume"`
}

// ExtEngineConfig is the part of the engine's daemon.json AirCreach
// edits: each field its daemon.json key (live-restore, log-driver,
// log-opts max-size and max-file, max-concurrent-downloads,
// max-concurrent-uploads, shutdown-timeout, registry-mirrors, dns,
// debug). A zero field is the key absent (the engine's default); every
// other key of the file stays as it is.
type ExtEngineConfig struct {
	LiveRestore            bool     `json:"live_restore,omitempty"`
	LogDriver              string   `json:"log_driver,omitempty"`
	LogMaxSize             string   `json:"log_max_size,omitempty"`
	LogMaxFile             int      `json:"log_max_file,omitempty"`
	MaxConcurrentDownloads int      `json:"max_concurrent_downloads,omitempty"`
	MaxConcurrentUploads   int      `json:"max_concurrent_uploads,omitempty"`
	ShutdownTimeout        int      `json:"shutdown_timeout,omitempty"`
	RegistryMirrors        []string `json:"registry_mirrors,omitempty"`
	DNS                    []string `json:"dns,omitempty"`
	Debug                  bool     `json:"debug,omitempty"`
}

// ExtEngineShowResult is the engine's configuration file: its path,
// whether it exists, the fields AirCreach edits and the names of its
// other keys (their values are not shown).
type ExtEngineShowResult struct {
	Path   string          `json:"path"`
	Exists bool            `json:"exists"`
	Config ExtEngineConfig `json:"config"`
	Other  []string        `json:"other"`
}

// ExtEngineChange is one field engine.set changes (values as text, ""
// = absent).
type ExtEngineChange struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// ExtEnginePreviewResult is what engine.set would do: the changed
// fields, whether the engine restarts (any change) and what the restart
// does to running containers (by the engine's live-restore now).
type ExtEnginePreviewResult struct {
	Changes []ExtEngineChange `json:"changes"`
	Restart bool              `json:"restart"`
	Warning *Text             `json:"warning,omitempty"`
}

// Message keys of the engine restart warning.
const (
	ReasonEngineRestart     = "reason.docker.engine_restart"
	ReasonEngineRestartLive = "reason.docker.engine_restart_live"
)
