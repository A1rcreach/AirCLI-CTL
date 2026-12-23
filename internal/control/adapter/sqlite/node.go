package sqlite

import (
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

func (t *txn) HubGet() (node.HubState, error) {
	s, ok, err := queryOne(t.tx, func(r rowScanner) (node.HubState, error) {
		var mode, nodeID, endpoint, ca string
		var hb, off int
		var updated, localJoinedAt int64
		var nodeCert, srvCert, listen, localName, localLabelsRaw string
		var nodeKeySealed, srvKeySealed []byte
		var appliedGen int64
		if err := r.Scan(&mode, &nodeID, &endpoint, &ca, &hb, &off, &updated, &nodeCert, &nodeKeySealed, &srvCert, &srvKeySealed, &listen, &appliedGen, &localName, &localLabelsRaw, &localJoinedAt); err != nil {
			return node.HubState{}, err
		}
		localLabels, err := parseLabels(localLabelsRaw)
		if err != nil {
			return node.HubState{}, err
		}
		return node.HubState{
			Mode: node.HubMode(mode), NodeID: nodeID, HubEndpoint: endpoint, CACertPEM: ca,
			HeartbeatSec: hb, OfflineSec: off, UpdatedAt: updated,
			NodeCertPEM: nodeCert, NodeKeySealed: nodeKeySealed, HubServerCertPEM: srvCert, HubServerKeySealed: srvKeySealed, Listen: listen, AppliedGen: appliedGen,
			LocalName: localName, LocalLabels: localLabels, LocalJoinedAt: localJoinedAt,
		}, nil
	}, "SELECT mode, node_id, hub_endpoint, ca_cert_pem, heartbeat_sec, offline_sec, updated_at, node_cert_pem, node_key_sealed, hub_server_cert_pem, hub_server_key_sealed, listen, applied_gen, local_name, local_labels, local_joined_at FROM node_hub WHERE id=1")
	if err != nil {
		return node.HubState{}, err
	}
	if !ok {
		return node.HubState{Mode: node.HubOff, HeartbeatSec: node.DefaultHeartbeatSec, OfflineSec: node.DefaultOfflineSec}, nil
	}
	return s, nil
}

func (t *txn) HubPut(s node.HubState) error {
	localLabelsRaw, err := labelsJSON(s.LocalLabels)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec("INSERT INTO node_hub(id, mode, node_id, hub_endpoint, ca_cert_pem, heartbeat_sec, offline_sec, updated_at, node_cert_pem, node_key_sealed, hub_server_cert_pem, hub_server_key_sealed, listen, applied_gen, local_name, local_labels, local_joined_at) VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET mode=excluded.mode, node_id=excluded.node_id, hub_endpoint=excluded.hub_endpoint, ca_cert_pem=excluded.ca_cert_pem, heartbeat_sec=excluded.heartbeat_sec, offline_sec=excluded.offline_sec, updated_at=excluded.updated_at, node_cert_pem=excluded.node_cert_pem, node_key_sealed=excluded.node_key_sealed, hub_server_cert_pem=excluded.hub_server_cert_pem, hub_server_key_sealed=excluded.hub_server_key_sealed, listen=excluded.listen, applied_gen=excluded.applied_gen, local_name=excluded.local_name, local_labels=excluded.local_labels, local_joined_at=excluded.local_joined_at",
		string(s.Mode), s.NodeID, s.HubEndpoint, s.CACertPEM, s.HeartbeatSec, s.OfflineSec, s.UpdatedAt,
		s.NodeCertPEM, s.NodeKeySealed, s.HubServerCertPEM, s.HubServerKeySealed, s.Listen, s.AppliedGen,
		s.LocalName, localLabelsRaw, s.LocalJoinedAt)
	return err
}

func labelsJSON(m map[string]string) (string, error) {
	if m == nil {
		m = map[string]string{}
	}
	b, err := json.Marshal(m)
	return string(b), err
}

func parseLabels(raw string) (map[string]string, error) {
	out := map[string]string{}
	return out, jsonstrict.Decode([]byte(raw), &out)
}

func capsJSON(c []string) (string, error) {
	if c == nil {
		c = []string{}
	}
	b, err := json.Marshal(c)
	return string(b), err
}

func parseCaps(raw string) ([]string, error) {
	var out []string
	return out, jsonstrict.Decode([]byte(raw), &out)
}

const nodeCols = "id, name, labels, status, cert_fp, prev_cert_fp, public_key, joined_at, last_seen, offline_after, applied_gen, pending_gen, inventory_json, inventory_as_of, capabilities"

func scanNode(s rowScanner) (node.Node, error) {
	var n node.Node
	var labels, caps string
	var status string
	err := s.Scan(&n.ID, &n.Name, &labels, &status, &n.CertFP, &n.PrevCertFP, &n.PublicKey, &n.JoinedAt, &n.LastSeen, &n.OfflineAfter,
		&n.AppliedGen, &n.PendingGen, &n.InventoryJSON, &n.InventoryAsOf, &caps)
	if err != nil {
		return node.Node{}, err
	}
	n.Status = node.Status(status)
	if n.Labels, err = parseLabels(labels); err != nil {
		return node.Node{}, err
	}
	if n.Capabilities, err = parseCaps(caps); err != nil {
		return node.Node{}, err
	}
	return n, nil
}

func (t *txn) NodeGet(id string) (node.Node, bool, error) {
	return queryOne(t.tx, scanNode, "SELECT "+nodeCols+" FROM nodes WHERE id=?", id)
}

func (t *txn) NodeByName(name string) (node.Node, bool, error) {
	return queryOne(t.tx, scanNode, "SELECT "+nodeCols+" FROM nodes WHERE name=?", name)
}

func (t *txn) NodePut(n node.Node) error {
	labels, err := labelsJSON(n.Labels)
	if err != nil {
		return err
	}
	caps, err := capsJSON(n.Capabilities)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec("INSERT INTO nodes("+nodeCols+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, labels=excluded.labels, status=excluded.status, cert_fp=excluded.cert_fp, prev_cert_fp=excluded.prev_cert_fp, public_key=excluded.public_key, joined_at=excluded.joined_at, last_seen=excluded.last_seen, offline_after=excluded.offline_after, applied_gen=excluded.applied_gen, pending_gen=excluded.pending_gen, inventory_json=excluded.inventory_json, inventory_as_of=excluded.inventory_as_of, capabilities=excluded.capabilities",
		n.ID, n.Name, labels, string(n.Status), n.CertFP, n.PrevCertFP, n.PublicKey, n.JoinedAt, n.LastSeen, n.OfflineAfter,
		n.AppliedGen, n.PendingGen, n.InventoryJSON, n.InventoryAsOf, caps)
	return err
}

func (t *txn) NodeDelete(id string) error {
	_, err := t.tx.Exec("DELETE FROM nodes WHERE id=?", id)
	return err
}

func (t *txn) NodeList() ([]node.Node, error) {
	return queryAll(t.tx, scanNode, "SELECT "+nodeCols+" FROM nodes ORDER BY name")
}

const nodeTokenCols = "id, kind, label, hash, expires_at, uses_left, created_by, created_at, revoked_at"

func scanNodeToken(r rowScanner) (node.JoinToken, error) {
	var tok node.JoinToken
	var kind string
	if err := r.Scan(&tok.ID, &kind, &tok.Label, &tok.Hash, &tok.ExpiresAt, &tok.UsesLeft, &tok.CreatedBy, &tok.CreatedAt, &tok.RevokedAt); err != nil {
		return node.JoinToken{}, err
	}
	tok.Kind = node.TokenKind(kind)
	return tok, nil
}

func (t *txn) TokenGet(id string) (node.JoinToken, bool, error) {
	return queryOne(t.tx, scanNodeToken, "SELECT "+nodeTokenCols+" FROM node_tokens WHERE id=?", id)
}

func (t *txn) TokenByHash(hash string) (node.JoinToken, bool, error) {
	return queryOne(t.tx, scanNodeToken, "SELECT "+nodeTokenCols+" FROM node_tokens WHERE hash=?", hash)
}

func (t *txn) TokenPut(tok node.JoinToken) error {
	_, err := t.tx.Exec("INSERT INTO node_tokens("+nodeTokenCols+") VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, label=excluded.label, hash=excluded.hash, expires_at=excluded.expires_at, uses_left=excluded.uses_left, created_by=excluded.created_by, created_at=excluded.created_at, revoked_at=excluded.revoked_at",
		tok.ID, string(tok.Kind), tok.Label, tok.Hash, tok.ExpiresAt, tok.UsesLeft, tok.CreatedBy, tok.CreatedAt, tok.RevokedAt)
	return err
}

func (t *txn) TokenList() ([]node.JoinToken, error) {
	return queryAll(t.tx, scanNodeToken, "SELECT "+nodeTokenCols+" FROM node_tokens ORDER BY created_at DESC")
}

func (t *txn) DesiredGet(nodeID string) (node.DesiredEnvelope, bool, error) {
	return queryOne(t.tx, func(r rowScanner) (node.DesiredEnvelope, error) {
		var e node.DesiredEnvelope
		err := r.Scan(&e.NodeID, &e.Generation, &e.IssuedAt, &e.ExpiresAt, &e.IntentsJSON, &e.Signature)
		return e, err
	}, "SELECT node_id, generation, issued_at, expires_at, intents_json, signature FROM node_desired WHERE node_id=?", nodeID)
}

func (t *txn) DesiredPut(e node.DesiredEnvelope) error {
	_, err := t.tx.Exec("INSERT INTO node_desired(node_id, generation, issued_at, expires_at, intents_json, signature) VALUES(?,?,?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET generation=excluded.generation, issued_at=excluded.issued_at, expires_at=excluded.expires_at, intents_json=excluded.intents_json, signature=excluded.signature",
		e.NodeID, e.Generation, e.IssuedAt, e.ExpiresAt, e.IntentsJSON, e.Signature)
	return err
}

func (t *txn) DesiredDelete(nodeID string) error {
	_, err := t.tx.Exec("DELETE FROM node_desired WHERE node_id=?", nodeID)
	return err
}

func syncObjectsJSON(objs []node.SyncObjectRef) (string, error) {
	b, err := json.Marshal(objs)
	return string(b), err
}

func parseSyncObjects(raw string) ([]node.SyncObjectRef, error) {
	var out []node.SyncObjectRef
	return out, jsonstrict.Decode([]byte(raw), &out)
}

func targetsJSON(tg []string) (string, error) {
	b, err := json.Marshal(tg)
	return string(b), err
}

func parseTargets(raw string) ([]string, error) {
	var out []string
	return out, jsonstrict.Decode([]byte(raw), &out)
}

func targetResultsJSON(r []node.TargetResult) (string, error) {
	if r == nil {
		r = []node.TargetResult{}
	}
	b, err := json.Marshal(r)
	return string(b), err
}

func parseTargetResults(raw string) ([]node.TargetResult, error) {
	var out []node.TargetResult
	if raw == "[]" {
		return out, nil
	}
	return out, jsonstrict.Decode([]byte(raw), &out)
}

const syncJobCols = "id, source_node_id, targets, objects, conflict, phase, error, created_by, created_at, updated_at, payload_sha256, payload_json, target_results"

func scanSyncJob(r rowScanner) (node.SyncJob, error) {
	var j node.SyncJob
	var targets, objects, conflict, phase, results string
	if err := r.Scan(&j.ID, &j.SourceNodeID, &targets, &objects, &conflict, &phase, &j.Error, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt, &j.PayloadSHA256, &j.PayloadJSON, &results); err != nil {
		return node.SyncJob{}, err
	}
	var err error
	j.Conflict = node.ConflictPolicy(conflict)
	j.Phase = node.JobPhase(phase)
	if j.Targets, err = parseTargets(targets); err != nil {
		return node.SyncJob{}, err
	}
	if j.Objects, err = parseSyncObjects(objects); err != nil {
		return node.SyncJob{}, err
	}
	if j.TargetResults, err = parseTargetResults(results); err != nil {
		return node.SyncJob{}, err
	}
	return j, nil
}

func (t *txn) SyncGet(id string) (node.SyncJob, bool, error) {
	return queryOne(t.tx, scanSyncJob, "SELECT "+syncJobCols+" FROM node_sync_jobs WHERE id=?", id)
}

func (t *txn) SyncPut(j node.SyncJob) error {
	targets, err := targetsJSON(j.Targets)
	if err != nil {
		return err
	}
	objects, err := syncObjectsJSON(j.Objects)
	if err != nil {
		return err
	}
	results, err := targetResultsJSON(j.TargetResults)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec("INSERT INTO node_sync_jobs("+syncJobCols+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET source_node_id=excluded.source_node_id, targets=excluded.targets, objects=excluded.objects, conflict=excluded.conflict, phase=excluded.phase, error=excluded.error, created_by=excluded.created_by, created_at=excluded.created_at, updated_at=excluded.updated_at, payload_sha256=excluded.payload_sha256, payload_json=excluded.payload_json, target_results=excluded.target_results",
		j.ID, j.SourceNodeID, targets, objects, string(j.Conflict), string(j.Phase), j.Error, j.CreatedBy, j.CreatedAt, j.UpdatedAt, j.PayloadSHA256, j.PayloadJSON, results)
	return err
}

func (t *txn) SyncList() ([]node.SyncJob, error) {
	return queryAll(t.tx, scanSyncJob, "SELECT "+syncJobCols+" FROM node_sync_jobs ORDER BY created_at DESC")
}

func remapsJSON(r []node.RestoreRemap) (string, error) {
	b, err := json.Marshal(r)
	return string(b), err
}

func parseRemaps(raw string) ([]node.RestoreRemap, error) {
	var out []node.RestoreRemap
	return out, jsonstrict.Decode([]byte(raw), &out)
}

const restoreJobCols = "id, source_node_id, target_node_id, service_name, archive, content_sha256, remaps, phase, error, created_by, created_at, updated_at, payload_json, target_results"

func scanRestoreJob(r rowScanner) (node.RestoreJob, error) {
	var j node.RestoreJob
	var remaps, phase, results string
	if err := r.Scan(&j.ID, &j.SourceNodeID, &j.TargetNodeID, &j.ServiceName, &j.Archive, &j.ContentSHA256, &remaps, &phase, &j.Error, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt, &j.PayloadJSON, &results); err != nil {
		return node.RestoreJob{}, err
	}
	var err error
	j.Phase = node.JobPhase(phase)
	if j.Remaps, err = parseRemaps(remaps); err != nil {
		return node.RestoreJob{}, err
	}
	if j.TargetResults, err = parseTargetResults(results); err != nil {
		return node.RestoreJob{}, err
	}
	return j, nil
}

func (t *txn) RestoreGet(id string) (node.RestoreJob, bool, error) {
	return queryOne(t.tx, scanRestoreJob, "SELECT "+restoreJobCols+" FROM node_restore_jobs WHERE id=?", id)
}

func (t *txn) RestorePut(j node.RestoreJob) error {
	remaps, err := remapsJSON(j.Remaps)
	if err != nil {
		return err
	}
	results, err := targetResultsJSON(j.TargetResults)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec("INSERT INTO node_restore_jobs("+restoreJobCols+") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET source_node_id=excluded.source_node_id, target_node_id=excluded.target_node_id, service_name=excluded.service_name, archive=excluded.archive, content_sha256=excluded.content_sha256, remaps=excluded.remaps, phase=excluded.phase, error=excluded.error, created_by=excluded.created_by, created_at=excluded.created_at, updated_at=excluded.updated_at, payload_json=excluded.payload_json, target_results=excluded.target_results",
		j.ID, j.SourceNodeID, j.TargetNodeID, j.ServiceName, j.Archive, j.ContentSHA256, remaps, string(j.Phase), j.Error, j.CreatedBy, j.CreatedAt, j.UpdatedAt, j.PayloadJSON, results)
	return err
}

func (t *txn) RestoreList() ([]node.RestoreJob, error) {
	return queryAll(t.tx, scanRestoreJob, "SELECT "+restoreJobCols+" FROM node_restore_jobs ORDER BY created_at DESC")
}

func (t *txn) PlatformKeyGet() (priv []byte, caPEM string, ok bool, err error) {
	type pk struct {
		priv  []byte
		caPEM string
	}
	res, ok, err := queryOne(t.tx, func(r rowScanner) (pk, error) {
		var p pk
		err := r.Scan(&p.priv, &p.caPEM)
		return p, err
	}, "SELECT priv_sealed, ca_cert_pem FROM node_platform_keys WHERE id=1")
	return res.priv, res.caPEM, ok, err
}

func (t *txn) PlatformKeyPut(priv []byte, caPEM string) error {
	_, err := t.tx.Exec("INSERT INTO node_platform_keys(id, priv_sealed, ca_cert_pem) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET priv_sealed=excluded.priv_sealed, ca_cert_pem=excluded.ca_cert_pem", priv, caPEM)
	return err
}

func (t *txn) PendingConfirmPut(c node.PendingRestoreConfirm) error {
	ok := 0
	if c.OK {
		ok = 1
	}
	_, err := t.tx.Exec("INSERT INTO node_pending_confirms(job_id, service, archive, content_sha256, node_id, ok, error, updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET service=excluded.service, archive=excluded.archive, content_sha256=excluded.content_sha256, node_id=excluded.node_id, ok=excluded.ok, error=excluded.error, updated_at=excluded.updated_at",
		c.JobID, c.Service, c.Archive, c.ContentSHA256, c.NodeID, ok, c.Error, c.UpdatedAt)
	return err
}

func (t *txn) PendingConfirmList() ([]node.PendingRestoreConfirm, error) {
	return queryAll(t.tx, func(r rowScanner) (node.PendingRestoreConfirm, error) {
		var c node.PendingRestoreConfirm
		var okInt int
		if err := r.Scan(&c.JobID, &c.Service, &c.Archive, &c.ContentSHA256, &c.NodeID, &okInt, &c.Error, &c.UpdatedAt); err != nil {
			return c, err
		}
		c.OK = okInt != 0
		return c, nil
	}, "SELECT job_id, service, archive, content_sha256, node_id, ok, error, updated_at FROM node_pending_confirms ORDER BY updated_at ASC")
}

func (t *txn) PendingConfirmDelete(jobID string) error {
	_, err := t.tx.Exec("DELETE FROM node_pending_confirms WHERE job_id=?", jobID)
	return err
}
