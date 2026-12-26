package sqlite

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

const svcCols = `id,name,home,grp,origin,auto,pinned,runtime,spec,monitor,revision,installed,artifact_digest,note,created_at,updated_at`

func scanService(sc rowScanner) (service.Record, error) {
	var r service.Record
	var name, home, grp, runtime, spec, mon string
	if err := sc.Scan(&r.ID, &name, &home, &grp, &r.Origin, &r.Auto, &r.Pinned, &runtime, &spec, &mon, &r.Revision, &r.Installed, &r.ArtifactDigest, &r.Note, &r.CreatedAt, &r.UpdatedAt); err != nil {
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
	r, ok, err := queryOne(t.tx, scanService, `SELECT `+svcCols+` FROM services WHERE name=?`, name)
	if err != nil {
		return r, err
	}
	if !ok {
		return r, fault.NotFound
	}
	r.Delivered, err = t.delivered(name)
	return r, err
}

// delivered reads a service's bindings: credential → delivered version.
func (t *txn) delivered(name string) (map[string]int, error) {
	type credVer struct {
		c string
		v int
	}
	out := map[string]int{}
	for cv, err := range querySeq(t.tx, func(r rowScanner) (credVer, error) {
		var cv credVer
		err := r.Scan(&cv.c, &cv.v)
		return cv, err
	}, `SELECT credential,delivered FROM secret_bindings WHERE service=? AND delivered>0`, name) {
		if err != nil {
			return nil, err
		}
		out[cv.c] = cv.v
	}
	return out, nil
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
	out, err := queryAll(t.tx, scanService, `SELECT `+svcCols+` FROM services ORDER BY name`)
	if err != nil || len(out) == 0 {
		return out, err
	}
	type binding struct {
		svc, cred string
		ver       int
	}
	byService := map[string]map[string]int{}
	for b, err := range querySeq(t.tx, func(r rowScanner) (binding, error) {
		var b binding
		err := r.Scan(&b.svc, &b.cred, &b.ver)
		return b, err
	}, `SELECT service, credential, delivered FROM secret_bindings WHERE delivered > 0`) {
		if err != nil {
			return nil, err
		}
		m := byService[b.svc]
		if m == nil {
			m = map[string]int{}
			byService[b.svc] = m
		}
		m[b.cred] = b.ver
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
	if _, err := t.exec("DELETE FROM config_versions WHERE domain IN ('compose','systemd_unit') AND target=?", name); err != nil {
		return err
	}
	return nil
}

func (t *txn) Grants(name string) (service.Grants, error) {
	out := service.Grants{}
	for a, err := range querySeq(t.tx, func(r rowScanner) (service.Grant, error) {
		var a service.Grant
		err := r.Scan(&a.Service, &a.Kind, &a.SpecDigest, &a.Reason, &a.GrantedBy, &a.CreatedAt)
		return a, err
	}, `SELECT service,kind,spec_digest,reason,granted_by,created_at FROM service_grants WHERE service=?`, name) {
		if err != nil {
			return nil, err
		}
		out[a.Kind] = a
	}
	return out, nil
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
