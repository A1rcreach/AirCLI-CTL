package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (t *txn) ListSites() ([]gateway.Site, error) {
	rows, err := t.tx.Query(`SELECT site FROM gateway_sites ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []gateway.Site
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var s gateway.Site
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return nil, fmt.Errorf("gateway site: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (t *txn) GetSite(name string) (gateway.Site, error) {
	var raw string
	err := t.tx.QueryRow(`SELECT site FROM gateway_sites WHERE name=?`, name).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return gateway.Site{}, fault.New(fault.NotFound, "gateway site %s not found", name)
	}
	if err != nil {
		return gateway.Site{}, err
	}
	var s gateway.Site
	return s, json.Unmarshal([]byte(raw), &s)
}

func (t *txn) PutSite(s gateway.Site, at int64) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = t.tx.Exec(`INSERT INTO gateway_sites(name,site,updated_at) VALUES(?,?,?)
		ON CONFLICT(name) DO UPDATE SET site=excluded.site, updated_at=excluded.updated_at`, s.Name, string(b), at)
	return err
}

func (t *txn) DeleteSite(name string) error {
	res, err := t.tx.Exec(`DELETE FROM gateway_sites WHERE name=?`, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fault.New(fault.NotFound, "gateway site %s not found", name)
	}
	return nil
}
