package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

func (t *txn) HubGet() (node.HubState, error) {
	var mode, nodeID, endpoint, ca string
	var hb, off int
	var updated, localJoinedAt int64
	var nodeCert, srvCert, listen, localName, localLabelsRaw string
	var nodeKeySealed, srvKeySealed []byte
	var appliedGen int64
	err := t.tx.QueryRow("SELECT mode, node_id, hub_endpoint, ca_cert_pem, heartbeat_sec, offline_sec, updated_at, node_cert_pem, node_key_sealed, hub_server_cert_pem, hub_server_key_sealed, listen, applied_gen, local_name, local_labels, local_joined_at FROM node_hub WHERE id=1").Scan(
		&mode, &nodeID, &endpoint, &ca, &hb, &off, &updated, &nodeCert, &nodeKeySealed, &srvCert, &srvKeySealed, &listen, &appliedGen, &localName, &localLabelsRaw, &localJoinedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return node.HubState{Mode: node.HubOff, HeartbeatSec: node.DefaultHeartbeatSec, OfflineSec: node.DefaultOfflineSec}, nil
	}
	if err != nil {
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
	if raw == "" {
		return out, nil
	}
	return out, json.Unmarshal([]byte(raw), &out)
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
	if raw == "" {
		return []string{}, nil
	}
	return out, json.Unmarshal([]byte(raw), &out)
}

func scanNode(s interface {
	Scan(dest ...any) error
}) (node.Node, error) {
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
	row := t.tx.QueryRow("SELECT id, name, labels, status, cert_fp, prev_cert_fp, public_key, joined_at, last_seen, offline_after, applied_gen, pending_gen, inventory_json, inventory_as_of, capabilities FROM nodes WHERE id=?", id)
	n, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return node.Node{}, false, nil
	}
	return n, err == nil, err
}

func (t *txn) NodeByName(name string) (node.Node, bool, error) {
	row := t.tx.QueryRow("SELECT id, name, labels, status, cert_fp, prev_cert_fp, public_key, joined_at, last_seen, offline_after, applied_gen, pending_gen, inventory_json, inventory_as_of, capabilities FROM nodes WHERE name=?", name)
	n, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return node.Node{}, false, nil
	}
	return n, err == nil, err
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
	_, err = t.tx.Exec("INSERT INTO nodes(id, name, labels, status, cert_fp, prev_cert_fp, public_key, joined_at, last_seen, offline_after, applied_gen, pending_gen, inventory_json, inventory_as_of, capabilities) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, labels=excluded.labels, status=excluded.status, cert_fp=excluded.cert_fp, prev_cert_fp=excluded.prev_cert_fp, public_key=excluded.public_key, joined_at=excluded.joined_at, last_seen=excluded.last_seen, offline_after=excluded.offline_after, applied_gen=excluded.applied_gen, pending_gen=excluded.pending_gen, inventory_json=excluded.inventory_json, inventory_as_of=excluded.inventory_as_of, capabilities=excluded.capabilities",
		n.ID, n.Name, labels, string(n.Status), n.CertFP, n.PrevCertFP, n.PublicKey, n.JoinedAt, n.LastSeen, n.OfflineAfter,
		n.AppliedGen, n.PendingGen, n.InventoryJSON, n.InventoryAsOf, caps)
	return err
}

func (t *txn) NodeDelete(id string) error {
	_, err := t.tx.Exec("DELETE FROM nodes WHERE id=?", id)
	return err
}

func (t *txn) NodeList() ([]node.Node, error) {
	rows, err := t.tx.Query("SELECT id, name, labels, status, cert_fp, prev_cert_fp, public_key, joined_at, last_seen, offline_after, applied_gen, pending_gen, inventory_json, inventory_as_of, capabilities FROM nodes ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []node.Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (t *txn) TokenGet(id string) (node.JoinToken, bool, error) {
	var tok node.JoinToken
	var kind string
	err := t.tx.QueryRow("SELECT id, kind, label, hash, expires_at, uses_left, created_by, created_at, revoked_at FROM node_tokens WHERE id=?", id).
		Scan(&tok.ID, &kind, &tok.Label, &tok.Hash, &tok.ExpiresAt, &tok.UsesLeft, &tok.CreatedBy, &tok.CreatedAt, &tok.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return node.JoinToken{}, false, nil
	}
	if err != nil {
		return node.JoinToken{}, false, err
	}
	tok.Kind = node.TokenKind(kind)
	return tok, true, nil
}

func (t *txn) TokenByHash(hash string) (node.JoinToken, bool, error) {
	var tok node.JoinToken
	var kind string
	err := t.tx.QueryRow("SELECT id, kind, label, hash, expires_at, uses_left, created_by, created_at, revoked_at FROM node_tokens WHERE hash=?", hash).
		Scan(&tok.ID, &kind, &tok.Label, &tok.Hash, &tok.ExpiresAt, &tok.UsesLeft, &tok.CreatedBy, &tok.CreatedAt, &tok.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return node.JoinToken{}, false, nil
	}
	if err != nil {
		return node.JoinToken{}, false, err
	}
	tok.Kind = node.TokenKind(kind)
	return tok, true, nil
}

func (t *txn) TokenPut(tok node.JoinToken) error {
	_, err := t.tx.Exec("INSERT INTO node_tokens(id, kind, label, hash, expires_at, uses_left, created_by, created_at, revoked_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, label=excluded.label, hash=excluded.hash, expires_at=excluded.expires_at, uses_left=excluded.uses_left, created_by=excluded.created_by, created_at=excluded.created_at, revoked_at=excluded.revoked_at",
		tok.ID, string(tok.Kind), tok.Label, tok.Hash, tok.ExpiresAt, tok.UsesLeft, tok.CreatedBy, tok.CreatedAt, tok.RevokedAt)
	return err
}

func (t *txn) TokenList() ([]node.JoinToken, error) {
	rows, err := t.tx.Query("SELECT id, kind, label, hash, expires_at, uses_left, created_by, created_at, revoked_at FROM node_tokens ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []node.JoinToken
	for rows.Next() {
		var tok node.JoinToken
		var kind string
		if err := rows.Scan(&tok.ID, &kind, &tok.Label, &tok.Hash, &tok.ExpiresAt, &tok.UsesLeft, &tok.CreatedBy, &tok.CreatedAt, &tok.RevokedAt); err != nil {
			return nil, err
		}
		tok.Kind = node.TokenKind(kind)
		out = append(out, tok)
	}
	return out, rows.Err()
}

func (t *txn) DesiredGet(nodeID string) (node.DesiredEnvelope, bool, error) {
	var e node.DesiredEnvelope
	err := t.tx.QueryRow("SELECT node_id, generation, issued_at, expires_at, intents_json, signature FROM node_desired WHERE node_id=?", nodeID).
		Scan(&e.NodeID, &e.Generation, &e.IssuedAt, &e.ExpiresAt, &e.IntentsJSON, &e.Signature)
	if errors.Is(err, sql.ErrNoRows) {
		return node.DesiredEnvelope{}, false, nil
	}
	return e, err == nil, err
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
	if raw == "" {
		return out, nil
	}
	return out, json.Unmarshal([]byte(raw), &out)
}

func targetsJSON(tg []string) (string, error) {
	b, err := json.Marshal(tg)
	return string(b), err
}

func parseTargets(raw string) ([]string, error) {
	var out []string
	if raw == "" {
		return out, nil
	}
	return out, json.Unmarshal([]byte(raw), &out)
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
	if raw == "" || raw == "[]" {
		return out, nil
	}
	return out, json.Unmarshal([]byte(raw), &out)
}

func (t *txn) SyncGet(id string) (node.SyncJob, bool, error) {
	var j node.SyncJob
	var targets, objects, conflict, phase, results string
	err := t.tx.QueryRow("SELECT id, source_node_id, targets, objects, conflict, phase, error, created_by, created_at, updated_at, payload_sha256, payload_json, target_results FROM node_sync_jobs WHERE id=?", id).
		Scan(&j.ID, &j.SourceNodeID, &targets, &objects, &conflict, &phase, &j.Error, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt, &j.PayloadSHA256, &j.PayloadJSON, &results)
	if errors.Is(err, sql.ErrNoRows) {
		return node.SyncJob{}, false, nil
	}
	if err != nil {
		return node.SyncJob{}, false, err
	}
	j.Conflict = node.ConflictPolicy(conflict)
	j.Phase = node.JobPhase(phase)
	if j.Targets, err = parseTargets(targets); err != nil {
		return node.SyncJob{}, false, err
	}
	if j.Objects, err = parseSyncObjects(objects); err != nil {
		return node.SyncJob{}, false, err
	}
	if j.TargetResults, err = parseTargetResults(results); err != nil {
		return node.SyncJob{}, false, err
	}
	return j, true, nil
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
	_, err = t.tx.Exec("INSERT INTO node_sync_jobs(id, source_node_id, targets, objects, conflict, phase, error, created_by, created_at, updated_at, payload_sha256, payload_json, target_results) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET source_node_id=excluded.source_node_id, targets=excluded.targets, objects=excluded.objects, conflict=excluded.conflict, phase=excluded.phase, error=excluded.error, created_by=excluded.created_by, created_at=excluded.created_at, updated_at=excluded.updated_at, payload_sha256=excluded.payload_sha256, payload_json=excluded.payload_json, target_results=excluded.target_results",
		j.ID, j.SourceNodeID, targets, objects, string(j.Conflict), string(j.Phase), j.Error, j.CreatedBy, j.CreatedAt, j.UpdatedAt, j.PayloadSHA256, j.PayloadJSON, results)
	return err
}

func (t *txn) SyncList() ([]node.SyncJob, error) {
	rows, err := t.tx.Query("SELECT id, source_node_id, targets, objects, conflict, phase, error, created_by, created_at, updated_at, payload_sha256, payload_json, target_results FROM node_sync_jobs ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []node.SyncJob
	for rows.Next() {
		var j node.SyncJob
		var targets, objects, conflict, phase, results string
		if err := rows.Scan(&j.ID, &j.SourceNodeID, &targets, &objects, &conflict, &phase, &j.Error, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt, &j.PayloadSHA256, &j.PayloadJSON, &results); err != nil {
			return nil, err
		}
		j.Conflict = node.ConflictPolicy(conflict)
		j.Phase = node.JobPhase(phase)
		if j.Targets, err = parseTargets(targets); err != nil {
			return nil, err
		}
		if j.Objects, err = parseSyncObjects(objects); err != nil {
			return nil, err
		}
		if j.TargetResults, err = parseTargetResults(results); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func remapsJSON(r []node.RestoreRemap) (string, error) {
	b, err := json.Marshal(r)
	return string(b), err
}

func parseRemaps(raw string) ([]node.RestoreRemap, error) {
	var out []node.RestoreRemap
	if raw == "" {
		return out, nil
	}
	return out, json.Unmarshal([]byte(raw), &out)
}

func (t *txn) RestoreGet(id string) (node.RestoreJob, bool, error) {
	var j node.RestoreJob
	var remaps, phase, results string
	err := t.tx.QueryRow("SELECT id, source_node_id, target_node_id, service_name, archive, content_sha256, remaps, phase, error, created_by, created_at, updated_at, payload_json, target_results FROM node_restore_jobs WHERE id=?", id).
		Scan(&j.ID, &j.SourceNodeID, &j.TargetNodeID, &j.ServiceName, &j.Archive, &j.ContentSHA256, &remaps, &phase, &j.Error, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt, &j.PayloadJSON, &results)
	if errors.Is(err, sql.ErrNoRows) {
		return node.RestoreJob{}, false, nil
	}
	if err != nil {
		return node.RestoreJob{}, false, err
	}
	j.Phase = node.JobPhase(phase)
	if j.Remaps, err = parseRemaps(remaps); err != nil {
		return node.RestoreJob{}, false, err
	}
	if j.TargetResults, err = parseTargetResults(results); err != nil {
		return node.RestoreJob{}, false, err
	}
	return j, true, nil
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
	_, err = t.tx.Exec("INSERT INTO node_restore_jobs(id, source_node_id, target_node_id, service_name, archive, content_sha256, remaps, phase, error, created_by, created_at, updated_at, payload_json, target_results) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET source_node_id=excluded.source_node_id, target_node_id=excluded.target_node_id, service_name=excluded.service_name, archive=excluded.archive, content_sha256=excluded.content_sha256, remaps=excluded.remaps, phase=excluded.phase, error=excluded.error, created_by=excluded.created_by, created_at=excluded.created_at, updated_at=excluded.updated_at, payload_json=excluded.payload_json, target_results=excluded.target_results",
		j.ID, j.SourceNodeID, j.TargetNodeID, j.ServiceName, j.Archive, j.ContentSHA256, remaps, string(j.Phase), j.Error, j.CreatedBy, j.CreatedAt, j.UpdatedAt, j.PayloadJSON, results)
	return err
}

func (t *txn) RestoreList() ([]node.RestoreJob, error) {
	rows, err := t.tx.Query("SELECT id, source_node_id, target_node_id, service_name, archive, content_sha256, remaps, phase, error, created_by, created_at, updated_at, payload_json, target_results FROM node_restore_jobs ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []node.RestoreJob
	for rows.Next() {
		var j node.RestoreJob
		var remaps, phase, results string
		if err := rows.Scan(&j.ID, &j.SourceNodeID, &j.TargetNodeID, &j.ServiceName, &j.Archive, &j.ContentSHA256, &remaps, &phase, &j.Error, &j.CreatedBy, &j.CreatedAt, &j.UpdatedAt, &j.PayloadJSON, &results); err != nil {
			return nil, err
		}
		j.Phase = node.JobPhase(phase)
		if j.Remaps, err = parseRemaps(remaps); err != nil {
			return nil, err
		}
		if j.TargetResults, err = parseTargetResults(results); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (t *txn) PlatformKeyGet() (priv []byte, caPEM string, ok bool, err error) {
	err = t.tx.QueryRow("SELECT priv_sealed, ca_cert_pem FROM node_platform_keys WHERE id=1").Scan(&priv, &caPEM)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	return priv, caPEM, true, nil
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
	rows, err := t.tx.Query("SELECT job_id, service, archive, content_sha256, node_id, ok, error, updated_at FROM node_pending_confirms ORDER BY updated_at ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []node.PendingRestoreConfirm
	for rows.Next() {
		var c node.PendingRestoreConfirm
		var okInt int
		if err := rows.Scan(&c.JobID, &c.Service, &c.Archive, &c.ContentSHA256, &c.NodeID, &okInt, &c.Error, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.OK = okInt != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (t *txn) PendingConfirmDelete(jobID string) error {
	_, err := t.tx.Exec("DELETE FROM node_pending_confirms WHERE job_id=?", jobID)
	return err
}
