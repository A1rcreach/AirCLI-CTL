package sqlite

import (
	"database/sql"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
)

func (t *txn) JITGrantGet(id string) (jit.Grant, bool, error) {
	var g jit.Grant
	err := t.tx.QueryRow(`SELECT id,node_id,account,host_user,reason,state,ttl_seconds,granted_at,expires_at,revoked_at FROM jit_grants WHERE id=?`, id).
		Scan(&g.ID, &g.NodeID, &g.Account, &g.HostUser, &g.Reason, &g.State, &g.TTLSeconds, &g.GrantedAt, &g.ExpiresAt, &g.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return jit.Grant{}, false, nil
	}
	if err != nil {
		return jit.Grant{}, false, err
	}
	return g, true, nil
}

func (t *txn) JITGrantPut(g jit.Grant) error {
	_, err := t.exec(`INSERT INTO jit_grants(id,node_id,account,host_user,reason,state,ttl_seconds,granted_at,expires_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?,?)
  ON CONFLICT(id) DO UPDATE SET state=excluded.state, revoked_at=excluded.revoked_at`,
		g.ID, g.NodeID, g.Account, g.HostUser, g.Reason, g.State, g.TTLSeconds, g.GrantedAt, g.ExpiresAt, g.RevokedAt)
	return err
}

func (t *txn) JITGrantList(nodeID string) ([]jit.Grant, error) {
	rows, err := t.tx.Query(`SELECT id,node_id,account,host_user,reason,state,ttl_seconds,granted_at,expires_at,revoked_at FROM jit_grants WHERE (?='' OR node_id=?) ORDER BY granted_at DESC`, nodeID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []jit.Grant{}
	for rows.Next() {
		var g jit.Grant
		if err := rows.Scan(&g.ID, &g.NodeID, &g.Account, &g.HostUser, &g.Reason, &g.State, &g.TTLSeconds, &g.GrantedAt, &g.ExpiresAt, &g.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (t *txn) JITGrantExpired(now int64) ([]jit.Grant, error) {
	rows, err := t.tx.Query(`SELECT id,node_id,account,host_user,reason,state,ttl_seconds,granted_at,expires_at,revoked_at FROM jit_grants WHERE state='active' AND expires_at <= ?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []jit.Grant{}
	for rows.Next() {
		var g jit.Grant
		if err := rows.Scan(&g.ID, &g.NodeID, &g.Account, &g.HostUser, &g.Reason, &g.State, &g.TTLSeconds, &g.GrantedAt, &g.ExpiresAt, &g.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
