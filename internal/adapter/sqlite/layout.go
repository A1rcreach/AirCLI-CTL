package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// serviceRootsKey is the meta row holding the service roots (JSON).
const serviceRootsKey = "layout.service_roots"

// ServiceRoots reads the configured service roots; ok is false when none
// were ever configured (the layout's defaults apply).
func (t *txn) ServiceRoots() ([]layout.ServiceRoot, bool, error) {
	var v string
	err := t.tx.QueryRow("SELECT value FROM meta WHERE key=?", serviceRootsKey).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var roots []layout.ServiceRoot
	if err := jsonstrict.Decode([]byte(v), &roots); err != nil {
		return nil, false, fmt.Errorf("corrupt service roots: %w", err)
	}
	return roots, true, nil
}

// PutServiceRoots replaces the configured service roots.
func (t *txn) PutServiceRoots(roots []layout.ServiceRoot) error {
	b, err := json.Marshal(roots)
	if err != nil {
		return err
	}
	_, err = t.exec("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", serviceRootsKey, string(b))
	return err
}
