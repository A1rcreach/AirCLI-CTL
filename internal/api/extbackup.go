package api

// Image update hint for docker services.
const (
	ExtDockerImageCheck = "image.check" // is the registry image newer
)

// OpServiceRestore restores an ACBK backup snapshot into a service.
const OpServiceRestore Op = "service.restore"

const (
	BackupMaxMount  = 4 << 30
	BackupMaxMounts = 16
	BackupMaxList   = 200
)

// ServiceBackupParams triggers a manual ACBK backup for a service via its
// configured backup policy. Mounts is a required array (empty means all mounts).
type ServiceBackupParams struct {
	Name     string   `json:"name"`
	PolicyID string   `json:"policy_id"`
	Mounts   []string `json:"mounts"`
}

// ServiceRestoreParams restores an ACBK snapshot into a service.
// Remaps adapt run identity, bind paths and host ports for cross-node restore.
type ServiceRestoreParams struct {
	Name       string             `json:"name"`
	SnapshotID string             `json:"snapshot_id"`
	Mounts     []string           `json:"mounts"`
	Remaps     []NodeRestoreRemap `json:"remaps"`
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
