package port

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

// NodeRepo persists the hub directory, join tokens, desired envelopes,
// sync jobs and restore jobs. Owned by control/app/node.
type NodeRepo interface {
	HubGet() (node.HubState, error)
	HubPut(s node.HubState) error

	NodeGet(id string) (node.Node, bool, error)
	NodePut(n node.Node) error
	NodeDelete(id string) error
	NodeList() ([]node.Node, error)
	NodeByName(name string) (node.Node, bool, error)

	TokenGet(id string) (node.JoinToken, bool, error)
	TokenByHash(hash string) (node.JoinToken, bool, error)
	TokenPut(t node.JoinToken) error
	TokenList() ([]node.JoinToken, error)

	DesiredGet(nodeID string) (node.DesiredEnvelope, bool, error)
	DesiredPut(e node.DesiredEnvelope) error
	DesiredDelete(nodeID string) error

	SyncGet(id string) (node.SyncJob, bool, error)
	SyncPut(j node.SyncJob) error
	SyncList() ([]node.SyncJob, error)

	RestoreGet(id string) (node.RestoreJob, bool, error)
	RestorePut(j node.RestoreJob) error
	RestoreList() ([]node.RestoreJob, error)

	PutRestoreChunk(jobID string, index, total int, data []byte) error
	RestoreChunks(jobID string) (total int, parts [][]byte, err error)
	DeleteRestoreChunks(jobID string) error

	PendingConfirmPut(c node.PendingRestoreConfirm) error
	PendingConfirmList() ([]node.PendingRestoreConfirm, error)
	PendingConfirmDelete(jobID string) error

	// PlatformKeyGet returns the hub signing private key (raw ed25519) and
	// CA certificate PEM. ok is false when hub has never been enabled.
	PlatformKeyGet() (priv []byte, caPEM string, ok bool, err error)
	PlatformKeyPut(priv []byte, caPEM string) error
}
