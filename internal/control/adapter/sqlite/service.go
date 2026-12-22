package sqlite

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

const svcCols = `id,name,home,grp,origin,auto,pinned,runtime,spec,monitor,revision,installed,artifact_digest,note,created_at,updated_at`

func scanService(sc interface{ Scan(...any) error }) (service.Record, error) {
	var r service.Record
	var name, home, grp, runtime, spec, mon string
	if err := sc.Scan(&r.ID, &name, &home, &grp, &r.Origin, &r.Auto, &r.Pinned, &runtime, &spec, &mon, &r.Revision, &r.Installed, &r.ArtifactDigest, &r.Note, &r.CreatedAt, &r.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return r, fault.NotFound
		}
		return r, err
	}
	if err := jsonstrict.Decode([]byte(spec), &r.Spec); err != nil {
		return r, fmt.Errorf("corrupt spec for %s: %w", name, err)
	}
	if err := jsonstrict.Decode([]byte(mon), &r.Monitor); err != nil {
		return r, fmt.Errorf("corrupt monitor for %s: %w", name, err)
	}
	if r.Spec.Name != name || r.Spec.Home != home || r.Spec.Group != grp || string(r.Spec.Runtime.Kind) != runtime {
		return r, fmt.Errorf("corrupt service row %s: columns disagree with the spec", name)
	}
	return r, nil
}

func (t *txn) GetService(name string) (service.Record, error) {
	r, err := scanService(t.tx.QueryRow(`SELECT `+svcCols+` FROM services WHERE name=?`, name))
	if err != nil {
		return r, err
	}
	r.Delivered, err = t.delivered(name)
	return r, err
}

// delivered reads a service's bindings: credential → delivered version.
func (t *txn) delivered(name string) (map[string]int, error) {
	rows, err := t.tx.Query(`SELECT credential,delivered FROM secret_bindings WHERE service=? AND delivered>0`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var c string
		var v int
		if err := rows.Scan(&c, &v); err != nil {
			return nil, err
		}
		out[c] = v
	}
	return out, rows.Err()
}

// bind replaces a service's bindings: one per credential, with the
// version its installed artifact delivers.
func (t *txn) bind(r service.Record) error {
	if _, err := t.exec(`DELETE FROM secret_bindings WHERE service=?`, r.Spec.Name); err != nil {
		return err
	}
	for _, c := range r.Spec.Credentials() {
		ref, err := secretref.Parse(c.Ref)
		if err != nil {
			return err
		}
		if _, err := t.exec(`INSERT INTO secret_bindings(secret,service,credential,delivered) VALUES(?,?,?,?)`, ref.Name, r.Spec.Name, c.Name, r.Delivered[c.Name]); err != nil {
			return err
		}
	}
	return nil
}

func (t *txn) ListServices() ([]service.Record, error) {
	rows, err := t.tx.Query(`SELECT ` + svcCols + ` FROM services ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var out []service.Record
	for rows.Next() {
		r, err := scanService(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	byService := map[string]map[string]int{}
	drows, err := t.tx.Query(`SELECT service, credential, delivered FROM secret_bindings WHERE delivered > 0`)
	if err != nil {
		return nil, err
	}
	for drows.Next() {
		var svcName, cred string
		var ver int
		if err := drows.Scan(&svcName, &cred, &ver); err != nil {
			drows.Close()
			return nil, err
		}
		m := byService[svcName]
		if m == nil {
			m = map[string]int{}
			byService[svcName] = m
		}
		m[cred] = ver
	}
	if err := drows.Close(); err != nil {
		return nil, err
	}
	for i := range out {
		if m := byService[out[i].Spec.Name]; m != nil {
			out[i].Delivered = m
		} else {
			out[i].Delivered = map[string]int{}
		}
	}
	return out, nil
}

func (t *txn) PutService(r service.Record, expect int64) error {
	spec, err := json.Marshal(r.Spec)
	if err != nil {
		return err
	}
	mon, err := json.Marshal(r.Monitor)
	if err != nil {
		return err
	}
	s := r.Spec
	if expect == 0 {
		if _, err := t.exec(`INSERT INTO services(`+svcCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, s.Name, s.Home, s.Group, string(r.Origin), r.Auto, r.Pinned, string(s.Runtime.Kind), string(spec), string(mon), 1, r.Installed, r.ArtifactDigest, r.Note, r.CreatedAt, r.UpdatedAt); err != nil {
			if isUniqueConstraint(err) {
				return fmt.Errorf("%w: service %s exists", fault.Conflict, s.Name)
			}
			return err
		}
		return t.bind(r)
	}
	n, err := t.exec(`UPDATE services SET home=?,grp=?,origin=?,auto=?,pinned=?,runtime=?,spec=?,monitor=?,revision=?,installed=?,artifact_digest=?,note=?,updated_at=? WHERE name=? AND revision=?`,
		s.Home, s.Group, string(r.Origin), r.Auto, r.Pinned, string(s.Runtime.Kind), string(spec), string(mon), expect+1, r.Installed, r.ArtifactDigest, r.Note, r.UpdatedAt, s.Name, expect)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: service %s revision changed", fault.Conflict, s.Name)
	}
	return t.bind(r)
}

func (t *txn) DeleteService(name string, expect int64) error {
	n, err := t.exec(`DELETE FROM services WHERE name=? AND revision=?`, name, expect)
	if err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("%w: service %s revision changed", fault.Conflict, name)
	}
	return nil
}

func (t *txn) Grants(name string) (service.Grants, error) {
	rows, err := t.tx.Query(`SELECT service,kind,spec_digest,reason,granted_by,created_at FROM service_grants WHERE service=?`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := service.Grants{}
	for rows.Next() {
		var a service.Grant
		if err := rows.Scan(&a.Service, &a.Kind, &a.SpecDigest, &a.Reason, &a.GrantedBy, &a.CreatedAt); err != nil {
			return nil, err
		}
		out[a.Kind] = a
	}
	return out, rows.Err()
}

func (t *txn) PutGrant(a service.Grant) error {
	_, err := t.exec(`INSERT INTO service_grants(service,kind,spec_digest,reason,granted_by,created_at) VALUES(?,?,?,?,?,?)
ON CONFLICT(service,kind) DO UPDATE SET spec_digest=excluded.spec_digest,reason=excluded.reason,granted_by=excluded.granted_by,created_at=excluded.created_at`,
		a.Service, a.Kind, a.SpecDigest, a.Reason, a.GrantedBy, a.CreatedAt)
	return err
}

func (t *txn) DeleteGrant(svc, kind string) error {
	_, err := t.exec(`DELETE FROM service_grants WHERE service=? AND kind=?`, svc, kind)
	return err
}
