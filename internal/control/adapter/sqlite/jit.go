package sqlite

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"

const jitGrantCols = `id,node_id,account,host_user,reason,state,ttl_seconds,granted_at,expires_at,revoked_at`

func scanJITGrant(r rowScanner) (jit.Grant, error) {
	var g jit.Grant
	err := r.Scan(&g.ID, &g.NodeID, &g.Account, &g.HostUser, &g.Reason, &g.State, &g.TTLSeconds, &g.GrantedAt, &g.ExpiresAt, &g.RevokedAt)
	return g, err
}

func (t *txn) JITGrantGet(id string) (jit.Grant, bool, error) {
	return queryOne(t.tx, scanJITGrant, `SELECT `+jitGrantCols+` FROM jit_grants WHERE id=?`, id)
}

func (t *txn) JITGrantPut(g jit.Grant) error {
	_, err := t.exec(`INSERT INTO jit_grants(`+jitGrantCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)
  ON CONFLICT(id) DO UPDATE SET state=excluded.state, revoked_at=excluded.revoked_at`,
		g.ID, g.NodeID, g.Account, g.HostUser, g.Reason, g.State, g.TTLSeconds, g.GrantedAt, g.ExpiresAt, g.RevokedAt)
	return err
}

func (t *txn) JITGrantList(nodeID string) ([]jit.Grant, error) {
	out, err := queryAll(t.tx, scanJITGrant, `SELECT `+jitGrantCols+` FROM jit_grants WHERE (?='' OR node_id=?) ORDER BY granted_at DESC`, nodeID, nodeID)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []jit.Grant{}, nil
	}
	return out, nil
}

func (t *txn) JITGrantExpired(now int64) ([]jit.Grant, error) {
	out, err := queryAll(t.tx, scanJITGrant, `SELECT `+jitGrantCols+` FROM jit_grants WHERE state='active' AND expires_at <= ?`, now)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []jit.Grant{}, nil
	}
	return out, nil
}

func (t *txn) JITGrantNeedsReconcile(now int64) ([]jit.Grant, error) {
	out, err := queryAll(t.tx, scanJITGrant, `SELECT `+jitGrantCols+` FROM jit_grants WHERE state IN ('pending','revoking') OR (state='active' AND expires_at <= ?)`, now)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return []jit.Grant{}, nil
	}
	return out, nil
}
