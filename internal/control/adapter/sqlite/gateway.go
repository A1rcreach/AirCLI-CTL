package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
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
		if err := jsonstrict.Decode([]byte(raw), &s); err != nil {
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
		return gateway.Site{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "gateway site", "name": fmt.Sprint(name)}, "gateway site %s not found", name)
	}
	if err != nil {
		return gateway.Site{}, err
	}
	var s gateway.Site
	return s, jsonstrict.Decode([]byte(raw), &s)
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
		return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "gateway site", "name": fmt.Sprint(name)}, "gateway site %s not found", name)
	}
	return nil
}

// Applied is the last configuration the gateway ran with successfully.
func (t *txn) Applied() ([]gateway.Site, bool, error) {
	var raw string
	err := t.tx.QueryRow(`SELECT sites FROM gateway_applied WHERE id=1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var sites []gateway.Site
	if err := jsonstrict.Decode([]byte(raw), &sites); err != nil {
		return nil, false, fmt.Errorf("gateway applied sites: %w", err)
	}
	return sites, true, nil
}

// PutApplied records the configuration that passed: a certificate whose
// placement changed keeps the one before as its previous; certificates
// it no longer uses are forgotten.
func (t *txn) PutApplied(sites []gateway.Site, placed []port.GatewayPlaced, at int64) error {
	b, err := json.Marshal(sites)
	if err != nil {
		return err
	}
	if _, err := t.tx.Exec(`INSERT INTO gateway_applied(id,sites,updated_at) VALUES(1,?,?)
		ON CONFLICT(id) DO UPDATE SET sites=excluded.sites, updated_at=excluded.updated_at`, string(b), at); err != nil {
		return err
	}
	old, err := t.ListPlaced()
	if err != nil {
		return err
	}
	prev := map[string]port.GatewayPlaced{}
	for _, p := range old {
		prev[p.Name] = p
	}
	if _, err := t.tx.Exec(`DELETE FROM gateway_placed`); err != nil {
		return err
	}
	for _, p := range placed {
		was, ok := prev[p.Name]
		switch {
		case !ok:
		case was.Current == p.Current:
			p.Previous = was.Previous
		default:
			p.Previous = was.Current
		}
		c, v := p.Current, p.Previous
		if _, err := t.tx.Exec(`INSERT INTO gateway_placed(name,target,chain,key_fp,leaf_fp,prev_target,prev_chain,prev_key_fp,prev_leaf_fp,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, p.Name, c.Target, c.Chain, c.KeyFingerprint, c.LeafFingerprint, v.Target, v.Chain, v.KeyFingerprint, v.LeafFingerprint, at); err != nil {
			return err
		}
	}
	return nil
}

// ListPlaced is every certificate's current and previous placement.
func (t *txn) ListPlaced() ([]port.GatewayPlaced, error) {
	rows, err := t.tx.Query(`SELECT name,target,chain,key_fp,leaf_fp,prev_target,prev_chain,prev_key_fp,prev_leaf_fp FROM gateway_placed ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []port.GatewayPlaced
	for rows.Next() {
		var p port.GatewayPlaced
		c, v := &p.Current, &p.Previous
		if err := rows.Scan(&p.Name, &c.Target, &c.Chain, &c.KeyFingerprint, &c.LeafFingerprint, &v.Target, &v.Chain, &v.KeyFingerprint, &v.LeafFingerprint); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
