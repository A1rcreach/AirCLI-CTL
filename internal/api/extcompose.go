package api

// Compose project extensions (docker, service scope, on a service whose
// object is a compose project): show and files read, write puts one of
// its files back (a plan step of service.compose.set, not a command of
// its own), rebuild recreates its containers.
const (
	ExtDockerComposeShow    = "compose.show"
	ExtDockerComposeFiles   = "compose.files"
	ExtDockerComposeWrite   = "compose.write"
	ExtDockerComposeRebuild = "compose.rebuild"
	ExtDockerComposePull    = "compose.pull"
	ExtDockerComposeUp      = "compose.up"
	ExtDockerComposeDown    = "compose.down"
)

// ComposeMaxFile bounds one compose file (bytes).
const ComposeMaxFile = 1 << 20

// ComposeNative is a compose project as its containers report it.
type ComposeNative struct {
	Project     string          `json:"project"`
	WorkingDir  string          `json:"working_dir"`
	ConfigFiles []string        `json:"config_files"`
	Members     []ComposeMember `json:"members"`
}

// ComposeMember is one container of a compose project.
type ComposeMember struct {
	Service  string `json:"service"`
	Name     string `json:"name"`
	ID       string `json:"id"`
	Status   string `json:"status"`
	Health   string `json:"health,omitempty"`
	ExitCode int    `json:"exit_code"`
	// RestartCount is how often the engine restarted the container.
	RestartCount int    `json:"restart_count"`
	Image        string `json:"image"`
	ConfigHash   string `json:"config_hash,omitempty"`
	// Ports are the container's published ports (used by the host agent's
	// PortReporter when attributing listeners to Compose projects).
	Ports []DockerPort `json:"ports,omitempty"`
	// Mounts are the container's mounts (the monitor attributes the
	// host-backed ones to the project's service).
	Mounts []DockerMount `json:"mounts"`
}

// ExtComposeShowResult answers compose.show.
type ExtComposeShowResult struct {
	Project     string                 `json:"project"`
	WorkingDir  string                 `json:"working_dir"`
	ConfigFiles []string               `json:"config_files"`
	Members     []ExtComposeShowMember `json:"members"`
}

// ExtComposeShowMember is a row of compose.show.
type ExtComposeShowMember struct {
	Service    string `json:"service"`
	Container  string `json:"container"`
	ID         string `json:"id"`
	Status     string `json:"status"`
	Health     string `json:"health,omitempty"`
	Image      string `json:"image"`
	ConfigHash string `json:"config_hash,omitempty"`
}

// ExtComposeFilesResult answers compose.files: the files the project
// was brought up from as they are now (Missing: named but gone).
type ExtComposeFilesResult struct {
	Project    string        `json:"project"`
	WorkingDir string        `json:"working_dir"`
	Files      []ComposeFile `json:"files"`
	Missing    []string      `json:"missing"`
}

// ComposeFile is one compose file's text.
type ComposeFile struct {
	Path   string `json:"path"`
	Text   string `json:"text"`
	SHA256 string `json:"sha256"`
}

// ExtComposeWriteParams puts Text into Path, one of the project's files.
type ExtComposeWriteParams struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Text string `json:"text"`
}
