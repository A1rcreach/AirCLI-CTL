package api

// Backup and restore of a docker service (its container configuration
// with the data of chosen mounts), and the image update hint.
// Backup and restore cover Docker services only (not systemd).
const (
	ExtDockerBackup     = "backup"      // plan step of service.backup
	ExtDockerRestore    = "restore"     // plan step of service.restore
	ExtDockerBackups    = "backup.list" // the service archives
	ExtDockerImageCheck = "image.check" // is the registry image newer
)

// OpServiceRestore puts the data of an archive service.backup made back
// into a docker service container.
const OpServiceRestore Op = "service.restore"

const (
	BackupMaxMount  = 4 << 30
	BackupMaxMounts = 16
	BackupMaxList   = 200
)

// ServiceBackupParams: Mounts are the container paths (mount targets) a
// docker service archive holds (none: every bind and volume mount).
type ServiceBackupParams struct {
	Name   string   `json:"name"`
	Mounts []string `json:"mounts,omitempty"`
}

// ServiceRestoreParams: Archive is a file backup.list reports; Mounts
// the ones of it to restore (none: all it holds). Remaps adapt run identity,
// bind paths and host ports for cross-node restore (optional: when empty,
// service.restore loads the remaps sidecar staged next to the archive).
// With remaps, restore rebuilds the managed container from the remapped
// Spec then writes archive data; the service is left stopped.
type ServiceRestoreParams struct {
	Name    string             `json:"name"`
	Archive string             `json:"archive"`
	Mounts  []string           `json:"mounts,omitempty"`
	Remaps  []NodeRestoreRemap `json:"remaps,omitempty"`
}

// ExtBackupParams is the payload of the plan steps backup and restore.
// Create, when set, rebuilds the managed container from that contract
// before writing mount data (cross-node remapped restore). LeaveStopped
// leaves the container stopped after restore (remapped restore always
// sets it; local restore omits Create and keeps prior start-if-was-running).
type ExtBackupParams struct {
	Name         string        `json:"name"`
	Archive      string        `json:"archive"`
	Mounts       []string      `json:"mounts,omitempty"`
	Create       *DockerCreate `json:"create,omitempty"`
	LeaveStopped bool          `json:"leave_stopped,omitempty"`
}

type ExtBackupsResult struct {
	Archives []BackupArchive `json:"archives"`
}

type BackupArchive struct {
	Archive   string   `json:"archive"`
	Size      int64    `json:"size"`
	CreatedAt int64    `json:"created_at"`
	Container string   `json:"container"`
	Image     string   `json:"image"`
	Mounts    []string `json:"mounts"`
}

type ExtImageCheckResult struct {
	Image  string   `json:"image"`
	Local  []string `json:"local"`
	Remote string   `json:"remote"`
	Update bool     `json:"update"`
}

type ServiceTemplate struct {
	ID          string      `json:"id"`
	Description string      `json:"description"`
	Spec        ServiceSpec `json:"spec"`
}

const OpServiceTemplateList Op = "service.template.list"

type ServiceTemplateListResult struct {
	Templates []ServiceTemplate `json:"templates"`
}

