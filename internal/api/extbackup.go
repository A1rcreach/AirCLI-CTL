package api

// Backup and restore of a docker service (its container's configuration
// with the data of chosen mounts), and the image update hint.
const (
	ExtDockerBackup     = "backup"      // plan step of service.backup
	ExtDockerRestore    = "restore"     // plan step of service.restore
	ExtDockerBackups    = "backup.list" // the service's archives
	ExtDockerImageCheck = "image.check" // is the registry's image newer
)

// OpServiceRestore puts the data of an archive service.backup made back
// into a docker service's container.
const OpServiceRestore Op = "service.restore"

// BackupMaxMount bounds the data of one mount in an archive; BackupMaxMounts
// the mounts of one; BackupMaxList the archives backup.list reports.
const (
	BackupMaxMount  = 4 << 30
	BackupMaxMounts = 16
	BackupMaxList   = 200
)

// ServiceBackupParams: Mounts are the container paths (mount targets) a
// docker service's archive holds (none: every bind and volume mount); a
// systemd service's archive is its service directory (no Mounts).
type ServiceBackupParams struct {
	Name   string   `json:"name"`
	Mounts []string `json:"mounts,omitempty"`
}

// ServiceRestoreParams: Archive is a file backup.list reports; Mounts
// the ones of it to restore (none: all it holds). Remaps adapt run identity,
// bind paths and host ports for cross-node restore (optional: when empty,
// service.restore loads the remaps sidecar staged next to the archive).
type ServiceRestoreParams struct {
	Name    string             `json:"name"`
	Archive string             `json:"archive"`
	Mounts  []string           `json:"mounts,omitempty"`
	Remaps  []NodeRestoreRemap `json:"remaps,omitempty"`
}

// ExtBackupParams is the payload of the plan steps backup and restore.
type ExtBackupParams struct {
	Name    string   `json:"name"`
	Archive string   `json:"archive"`
	Mounts  []string `json:"mounts,omitempty"`
}

// ExtBackupsResult lists a service's archives, newest first.
type ExtBackupsResult struct {
	Archives []BackupArchive `json:"archives"`
}

// BackupArchive is one archive: when it was made, from which container
// and image, and the mounts it holds.
type BackupArchive struct {
	Archive   string   `json:"archive"`
	Size      int64    `json:"size"`
	CreatedAt int64    `json:"created_at"`
	Container string   `json:"container"`
	Image     string   `json:"image"`
	Mounts    []string `json:"mounts"`
}

// ExtImageCheckResult compares the container's image with the registry:
// Local are the digests the engine has for it, Remote the registry's
// for its tag; Update says the registry has another one.
type ExtImageCheckResult struct {
	Image  string   `json:"image"`
	Local  []string `json:"local"`
	Remote string   `json:"remote"`
	Update bool     `json:"update"`
}

// ServiceTemplate is a built-in contract of a managed container: a
// service.create fills in its name (and may change anything else).
type ServiceTemplate struct {
	ID          string      `json:"id"`
	Description string      `json:"description"`
	Spec        ServiceSpec `json:"spec"`
}

// OpServiceTemplateList lists the built-in templates.
const OpServiceTemplateList Op = "service.template.list"

// ServiceTemplateListResult lists the built-in templates by ID.
type ServiceTemplateListResult struct {
	Templates []ServiceTemplate `json:"templates"`
}
